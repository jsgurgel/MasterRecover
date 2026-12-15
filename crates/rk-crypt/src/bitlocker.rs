//! BitLocker (Windows 7 em diante, inclusive BitLocker To Go): metadados FVE, protetores
//! por senha, por chave de recuperação (48 dígitos) e chave em claro (proteção
//! suspensa); FVEK em AES-CCM; setores em AES-CBC (com ou sem o difusor "Elephant")
//! e AES-XTS. Formato conforme a documentação do libbde e do dislocker.

use std::sync::Arc;

use rk_block::{BlockSource, ReadError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cipher::{xor, Aes, Block};
use crate::{corrupt, io, UnlockError};

/// GUID do BitLocker (4967d63b-2e29-4ad8-8399-f6a339e3d001) como fica no disco.
const GUID: [u8; 16] = [0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01];
const SIG: &[u8; 8] = b"-FVE-FS-";
/// Iterações do "stretch" da senha (fixo no BitLocker).
const STRETCH: u64 = 0x10_0000;
/// Tamanho máximo dos metadados FVE.
const MAX_META: usize = 1 << 20;

/// Onde estão os 3 blocos de metadados, se for BitLocker.
pub(crate) fn metadata_offsets(boot: &[u8]) -> Option<[u64; 3]> {
    let rd = |at: usize| -> Option<u64> { Some(u64::from_le_bytes(boot.get(at..at + 8)?.try_into().ok()?)) };
    // Windows 7+: "-FVE-FS-" no lugar do OEM e o GUID em 0xA0.
    if boot.get(3..11) == Some(SIG.as_slice()) && boot.get(0xA0..0xB0) == Some(GUID.as_slice()) {
        return Some([rd(0xB0)?, rd(0xB8)?, rd(0xC0)?]);
    }
    // BitLocker To Go: volume FAT32 "de fachada" com o GUID em 0x1A8.
    if boot.get(0x1A8..0x1B8) == Some(GUID.as_slice()) {
        return Some([rd(0x1B8)?, rd(0x1C0)?, rd(0x1C8)?]);
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    CbcDiffuser128,
    CbcDiffuser256,
    Cbc128,
    Cbc256,
    Xts128,
    Xts256,
}

impl Method {
    fn parse(v: u32) -> Result<Method, UnlockError> {
        Ok(match v & 0xFFFF {
            0x8000 => Method::CbcDiffuser128,
            0x8001 => Method::CbcDiffuser256,
            0x8002 => Method::Cbc128,
            0x8003 => Method::Cbc256,
            0x8004 => Method::Xts128,
            0x8005 => Method::Xts256,
            other => return Err(UnlockError::Unsupported(format!("método de criptografia BitLocker 0x{other:04x}"))),
        })
    }
}

/// Uma entrada dos metadados: (tipo, tipo do valor, dados).
struct Entry<'a> {
    kind: u16,
    vtype: u16,
    data: &'a [u8],
}

fn entries(mut b: &[u8]) -> Vec<Entry<'_>> {
    let mut v = Vec::new();
    while b.len() >= 8 && v.len() < 4096 {
        let u = |i: usize| u16::from_le_bytes([b.get(i).copied().unwrap_or(0), b.get(i + 1).copied().unwrap_or(0)]);
        let size = usize::from(u(0));
        if size < 8 || size > b.len() {
            break;
        }
        v.push(Entry { kind: u(2), vtype: u(4), data: b.get(8..size).unwrap_or_default() });
        b = b.get(size..).unwrap_or_default();
    }
    v
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// AES-CCM do BitLocker (nonce de 12 bytes, MAC de 16 na frente). Confere o MAC.
fn ccm_decrypt(key: &[u8], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let aes = Aes::new(key)?;
    let nonce = data.get(..12)?;
    let mac_enc = data.get(12..28)?;
    let ct = data.get(28..)?;
    let block = |flags: u8, n: u32| {
        let mut a = Block::default();
        if let Some(f) = a.first_mut() {
            *f = flags;
        }
        for (d, s) in a.iter_mut().skip(1).zip(nonce) {
            *d = *s;
        }
        for (d, s) in a.iter_mut().skip(13).zip(&n.to_be_bytes()[1..]) {
            *d = *s;
        }
        a
    };
    let mut pt = Zeroizing::new(ct.to_vec());
    for (i, chunk) in pt.chunks_mut(16).enumerate() {
        let mut s = block(2, u32::try_from(i + 1).ok()?);
        aes.encrypt(&mut s);
        for (x, y) in chunk.iter_mut().zip(s.iter()) {
            *x ^= y;
        }
    }
    let mut s0 = block(2, 0);
    aes.encrypt(&mut s0);
    // CBC-MAC.
    let mut x = block(0x3A, u32::try_from(ct.len()).ok()?);
    aes.encrypt(&mut x);
    for chunk in pt.chunks(16) {
        let mut b = Block::default();
        for (d, s) in b.iter_mut().zip(chunk) {
            *d = *s;
        }
        xor(&mut x, &b);
        aes.encrypt(&mut x);
    }
    let ok = mac_enc.iter().zip(s0.iter()).zip(x.iter()).fold(0u8, |acc, ((m, s), t)| acc | (m ^ s ^ t));
    (ok == 0).then_some(pt)
}

/// Chave de 32 bytes a partir do hash inicial e do salt (1 048 576 rodadas de SHA-256).
fn stretch(initial: &[u8], salt: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut st = Zeroizing::new([0u8; 88]);
    st.get_mut(32..64)?.copy_from_slice(initial.get(..32)?);
    st.get_mut(64..80)?.copy_from_slice(salt.get(..16)?);
    for i in 0..STRETCH {
        st.get_mut(80..88)?.copy_from_slice(&i.to_le_bytes());
        let h = Sha256::digest(&st[..]);
        st.get_mut(..32)?.copy_from_slice(&h);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(st.get(..32)?);
    Some(out)
}

/// Chave de recuperação: 8 grupos de 6 dígitos, cada um múltiplo de 11.
fn recovery_key(s: &str) -> Option<Zeroizing<[u8; 16]>> {
    let groups: Vec<&str> = s.trim().split('-').collect();
    if groups.len() != 8 {
        return None;
    }
    let mut k = Zeroizing::new([0u8; 16]);
    for (i, g) in groups.iter().enumerate() {
        if g.len() != 6 || !g.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: u32 = g.parse().ok()?;
        if !n.is_multiple_of(11) || n / 11 > 0xFFFF {
            return None;
        }
        let v = u16::try_from(n / 11).ok()?;
        k.get_mut(i * 2..i * 2 + 2)?.copy_from_slice(&v.to_le_bytes());
    }
    Some(k)
}

/// Dados de uma entrada de chave (tipo de valor 1): método + bytes da chave.
fn key_payload(pt: &[u8]) -> Option<&[u8]> {
    // Cabeçalho da entrada (8) + método (4).
    let size = usize::from(u16::from_le_bytes([*pt.first()?, *pt.get(1)?]));
    pt.get(12..size.min(pt.len()))
}

/// Volume BitLocker aberto.
pub(crate) struct Opened {
    method: Method,
    fvek: Aes,
    tweak: Option<Aes>,
    xts: Option<crate::cipher::SectorCipher>,
    /// Cabeçalho virtualizado: [0, len) do volume vem de `at` (cifrado).
    hdr_at: u64,
    hdr_len: u64,
    /// Regiões que leem como zero (metadados e a cópia do cabeçalho).
    zero: Vec<(u64, u64)>,
    /// Daqui em diante os dados estão em claro (criptografia não concluída).
    enc_size: u64,
}

pub(crate) fn open(src: &dyn BlockSource, pw: &[u8]) -> Result<Opened, UnlockError> {
    let mut boot = vec![0u8; 512];
    src.read_exact_at(0, &mut boot).map_err(io)?;
    let offs = metadata_offsets(&boot).ok_or(UnlockError::NotEncrypted)?;
    let total = src.len_bytes();
    let mut last = corrupt("nenhuma cópia dos metadados FVE é válida");
    for &off in &offs {
        let mut hdr = vec![0u8; 112];
        if off == 0 || src.read_exact_at(off, &mut hdr).is_err() || hdr.get(..8) != Some(SIG.as_slice()) {
            continue;
        }
        if u16::from_le_bytes([hdr.get(10).copied().unwrap_or(0), hdr.get(11).copied().unwrap_or(0)]) != 2 {
            last = UnlockError::Unsupported("BitLocker do Windows Vista".into());
            continue;
        }
        let size = usize::try_from(le32(&hdr, 64).unwrap_or(0)).unwrap_or(0);
        if !(48..=MAX_META).contains(&size) {
            last = corrupt("tamanho dos metadados FVE");
            continue;
        }
        let mut meta = vec![0u8; 64 + size];
        if src.read_exact_at(off, &mut meta).is_err() {
            continue;
        }
        match try_meta(&meta, pw, total, &offs) {
            Ok(o) => return Ok(o),
            Err(e @ UnlockError::WrongKey) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn try_meta(meta: &[u8], pw: &[u8], total: u64, offs: &[u64; 3]) -> Result<Opened, UnlockError> {
    let method = Method::parse(le32(meta, 64 + 36).unwrap_or(0))?;
    let enc_size = le64(meta, 16).unwrap_or(total).min(total);
    let mut hdr_at = le64(meta, 56).unwrap_or(0);
    let mut hdr_len = u64::from(le32(meta, 28).unwrap_or(0)) * 512;
    let list = entries(meta.get(112..).unwrap_or_default());
    // Windows 8+: entrada com o bloco do cabeçalho (offset e tamanho).
    if let Some(e) = list.iter().find(|e| e.kind == 0x000F && e.vtype == 0x000F) {
        if let (Some(a), Some(l)) = (le64(e.data, 0), le64(e.data, 8)) {
            hdr_at = a;
            hdr_len = l;
        }
    }
    if hdr_at.checked_add(hdr_len).is_none_or(|e| e > total) {
        return Err(corrupt("cabeçalho do volume fora do volume"));
    }
    let pw_text = std::str::from_utf8(pw).ok();
    let rec = pw_text.and_then(recovery_key);
    // Hash inicial conforme o protetor.
    let pw_hash = pw_text.map(|t| {
        let utf16: Zeroizing<Vec<u8>> = Zeroizing::new(t.encode_utf16().flat_map(u16::to_le_bytes).collect());
        Zeroizing::new(Sha256::digest(Sha256::digest(&utf16[..])).to_vec())
    });
    let rec_hash = rec.as_ref().map(|k| Zeroizing::new(Sha256::digest(&k[..]).to_vec()));
    let mut vmk: Option<Zeroizing<Vec<u8>>> = None;
    for e in list.iter().filter(|e| e.kind == 0x0002 && e.vtype == 0x0008) {
        let Some(prot) = e.data.get(26..28).and_then(|b| b.try_into().ok()).map(u16::from_le_bytes) else { continue };
        let inner = entries(e.data.get(28..).unwrap_or_default());
        let Some(enc) = inner.iter().find(|x| x.vtype == 0x0005) else { continue };
        let key: Option<Zeroizing<Vec<u8>>> = match prot {
            // Proteção suspensa: a chave está em claro.
            0x0000 => inner.iter().find(|x| x.vtype == 0x0001).and_then(|x| x.data.get(4..)).map(|k| Zeroizing::new(k.to_vec())),
            0x2000 | 0x0800 => {
                let initial = if prot == 0x2000 { pw_hash.as_ref() } else { rec_hash.as_ref() };
                let Some(initial) = initial else { continue };
                let Some(salt) = inner.iter().find(|x| x.vtype == 0x0003).and_then(|x| x.data.get(4..20)) else { continue };
                stretch(initial, salt).map(|k| Zeroizing::new(k.to_vec()))
            }
            _ => None,
        };
        let Some(key) = key else { continue };
        if let Some(pt) = ccm_decrypt(&key, enc.data) {
            if let Some(k) = key_payload(&pt).and_then(|k| k.get(..32)) {
                vmk = Some(Zeroizing::new(k.to_vec()));
                break;
            }
        }
    }
    let vmk = vmk.ok_or(UnlockError::WrongKey)?;
    let fe = list.iter().find(|e| e.kind == 0x0003 && e.vtype == 0x0005).ok_or_else(|| corrupt("sem FVEK"))?;
    let pt = ccm_decrypt(&vmk, fe.data).ok_or_else(|| corrupt("FVEK não confere com a chave mestra"))?;
    let k = key_payload(&pt).ok_or_else(|| corrupt("FVEK"))?;
    let take = |a: usize, n: usize| k.get(a..a + n).ok_or_else(|| corrupt("FVEK curta"));
    let (fvek, tweak, xts) = match method {
        Method::CbcDiffuser128 => (take(0, 16)?, Some(take(32, 16)?), None),
        Method::CbcDiffuser256 => (take(0, 32)?, Some(take(32, 32)?), None),
        Method::Cbc128 => (take(0, 16)?, None, None),
        Method::Cbc256 => (take(0, 32)?, None, None),
        Method::Xts128 => (take(0, 16)?, None, Some(take(0, 32)?)),
        Method::Xts256 => (take(0, 32)?, None, Some(take(0, 64)?)),
    };
    let bad = || corrupt("chave AES");
    let mut zero: Vec<(u64, u64)> = offs.iter().map(|&o| (o, o.saturating_add(64 * 1024))).collect();
    zero.push((hdr_at, hdr_at.saturating_add(hdr_len)));
    Ok(Opened {
        method,
        fvek: Aes::new(fvek).ok_or_else(bad)?,
        tweak: match tweak {
            Some(t) => Some(Aes::new(t).ok_or_else(bad)?),
            None => None,
        },
        xts: match xts {
            Some(x) => Some(crate::cipher::SectorCipher::new("aes", "xts-plain64", x).map_err(|_| bad())?),
            None => None,
        },
        hdr_at,
        hdr_len,
        zero,
        enc_size,
    })
}

impl Opened {
    /// Decifra um setor de 512 que está em `phys` (offset no volume).
    fn decrypt_sector(&self, phys: u64, d: &mut [u8]) {
        if let Some(x) = &self.xts {
            x.decrypt_unit(phys / 512, d);
            return;
        }
        let mut iv = Block::default();
        for (a, b) in iv.iter_mut().zip(phys.to_le_bytes()) {
            *a = b;
        }
        self.fvek.encrypt(&mut iv);
        // Setor de 512 = 32 blocos, na pilha.
        let mut blocks = [Block::default(); 32];
        let mut saved = [Block::default(); 32];
        let n = d.len().min(512) / 16;
        for ((b, s), c) in blocks.iter_mut().zip(saved.iter_mut()).zip(d.chunks_exact(16)) {
            *b = *Block::from_slice(c);
            *s = *b;
        }
        self.fvek.decrypt_many(blocks.get_mut(..n).unwrap_or_default());
        let mut prev = iv;
        for (b, c) in blocks.iter_mut().zip(&saved).take(n) {
            xor(b, &prev);
            prev = *c;
        }
        for (dst, b) in d.chunks_exact_mut(16).zip(&blocks) {
            dst.copy_from_slice(b);
        }
        if matches!(self.method, Method::CbcDiffuser128 | Method::CbcDiffuser256) {
            if let Some(t) = &self.tweak {
                diffuser_decrypt(d);
                // Chave do setor: E(tweak, offset) || E(tweak, offset com 0x80 no fim).
                let mut a = Block::default();
                for (x, y) in a.iter_mut().zip(phys.to_le_bytes()) {
                    *x = y;
                }
                let mut b = a;
                if let Some(l) = b.last_mut() {
                    *l = 0x80;
                }
                t.encrypt(&mut a);
                t.encrypt(&mut b);
                for (x, k) in d.iter_mut().zip(a.iter().chain(b.iter()).cycle()) {
                    *x ^= k;
                }
            }
        }
    }
}

/// Difusores B e A do "Elephant" (decifrando: B, depois A).
fn diffuser_decrypt(d: &mut [u8]) {
    let mut buf = [0u32; 128];
    let n = (d.len() / 4).min(128);
    for (x, c) in buf.iter_mut().zip(d.chunks_exact(4)) {
        *x = c.try_into().map(u32::from_le_bytes).unwrap_or(0);
    }
    let w = buf.get_mut(..n).unwrap_or_default();
    if n < 8 {
        return;
    }
    let get = |w: &[u32], i: usize| w.get(i % n).copied().unwrap_or(0);
    const RB: [u32; 4] = [0, 10, 0, 25];
    for _ in 0..3 {
        for i in 0..n {
            let v = get(w, i + 2) ^ get(w, i + 5).rotate_left(RB.get(i % 4).copied().unwrap_or(0));
            if let Some(x) = w.get_mut(i) {
                *x = x.wrapping_add(v);
            }
        }
    }
    const RA: [u32; 4] = [9, 0, 13, 0];
    for _ in 0..5 {
        for i in 0..n {
            let v = get(w, i + n - 2) ^ get(w, i + n - 5).rotate_left(RA.get(i % 4).copied().unwrap_or(0));
            if let Some(x) = w.get_mut(i) {
                *x = x.wrapping_add(v);
            }
        }
    }
    for (c, x) in d.chunks_exact_mut(4).zip(w.iter()) {
        c.copy_from_slice(&x.to_le_bytes());
    }
}

/// Fonte decifrada do volume BitLocker (mesmo tamanho do volume).
pub(crate) struct Source {
    pub(crate) inner: Arc<dyn BlockSource>,
    pub(crate) o: Opened,
}

impl Source {
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let len = self.inner.len_bytes();
        if offset > len {
            return Err(ReadError::OutOfRange { offset, len });
        }
        let want = u64::try_from(buf.len()).map_err(|_| ReadError::Overflow)?.min(len - offset);
        let mut done = 0u64;
        let mut sec = [0u8; 512];
        while done < want {
            let pos = offset + done;
            let d = usize::try_from(done).map_err(|_| ReadError::Overflow)?;
            // Trecho alinhado e "simples": lê de uma vez e decifra setor a setor.
            let run = if pos.is_multiple_of(512) { self.simple_run(pos, (want - done) / 512 * 512) } else { 0 };
            if run > 0 {
                let r = usize::try_from(run).map_err(|_| ReadError::Overflow)?;
                let out = buf.get_mut(d..d + r).ok_or(ReadError::Overflow)?;
                let got = self.inner.read_at(pos, out)?;
                if let Some(rest) = out.get_mut(got..) {
                    rest.fill(0);
                }
                if pos < self.o.enc_size {
                    for (i, c) in out.chunks_exact_mut(512).enumerate() {
                        self.o.decrypt_sector(pos + i as u64 * 512, c);
                    }
                }
                done += run;
                continue;
            }
            let s = pos / 512 * 512;
            let in_s = usize::try_from(pos - s).map_err(|_| ReadError::Overflow)?;
            let k = (512 - in_s).min(usize::try_from(want - done).map_err(|_| ReadError::Overflow)?);
            self.sector(s, &mut sec)?;
            buf.get_mut(d..d + k).ok_or(ReadError::Overflow)?.copy_from_slice(sec.get(in_s..in_s + k).ok_or(ReadError::Overflow)?);
            done += k as u64;
        }
        usize::try_from(want).map_err(|_| ReadError::Overflow)
    }

    /// Quantos bytes a partir de `pos` (alinhado) podem ser lidos direto:
    /// fora do cabeçalho virtualizado e das regiões zeradas, sem cruzar o
    /// fim da parte cifrada. 0 = usar o caminho setor a setor.
    fn simple_run(&self, pos: u64, max: u64) -> u64 {
        let o = &self.o;
        if max == 0 || pos < o.hdr_len || o.zero.iter().any(|&(a, b)| pos >= a && pos < b) {
            return 0;
        }
        let mut end = pos.saturating_add(max);
        for &(a, _) in &o.zero {
            if a > pos {
                end = end.min(a);
            }
        }
        if pos < o.enc_size {
            end = end.min(o.enc_size);
        }
        end.saturating_sub(pos) / 512 * 512
    }

    fn sector(&self, s: u64, out: &mut [u8]) -> Result<(), ReadError> {
        let o = &self.o;
        if s < o.hdr_len {
            let phys = o.hdr_at + s;
            self.inner.read_exact_at(phys, out)?;
            o.decrypt_sector(phys, out);
            return Ok(());
        }
        if o.zero.iter().any(|&(a, b)| s >= a && s < b) {
            out.fill(0);
            return Ok(());
        }
        let got = self.inner.read_at(s, out)?;
        if let Some(rest) = out.get_mut(got..) {
            rest.fill(0);
        }
        if s < o.enc_size {
            o.decrypt_sector(s, out);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// AES-CCM do BitLocker no sentido de cifrar (só para montar o teste).
    fn ccm_encrypt(key: &[u8], nonce: &[u8; 12], pt: &[u8]) -> Vec<u8> {
        let aes = Aes::new(key).unwrap();
        let block = |flags: u8, n: u32| {
            let mut a = Block::default();
            a[0] = flags;
            a[1..13].copy_from_slice(nonce);
            a[13..16].copy_from_slice(&n.to_be_bytes()[1..]);
            a
        };
        let mut x = block(0x3A, pt.len() as u32);
        aes.encrypt(&mut x);
        for c in pt.chunks(16) {
            let mut b = Block::default();
            b[..c.len()].copy_from_slice(c);
            xor(&mut x, &b);
            aes.encrypt(&mut x);
        }
        let mut s0 = block(2, 0);
        aes.encrypt(&mut s0);
        let mut out = nonce.to_vec();
        out.extend(x.iter().zip(s0.iter()).map(|(a, b)| a ^ b));
        let mut ct = pt.to_vec();
        for (i, c) in ct.chunks_mut(16).enumerate() {
            let mut s = block(2, i as u32 + 1);
            aes.encrypt(&mut s);
            for (a, b) in c.iter_mut().zip(s.iter()) {
                *a ^= b;
            }
        }
        out.extend(ct);
        out
    }

    fn entry(kind: u16, vtype: u16, data: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend(((data.len() + 8) as u16).to_le_bytes());
        e.extend(kind.to_le_bytes());
        e.extend(vtype.to_le_bytes());
        e.extend(1u16.to_le_bytes());
        e.extend(data);
        e
    }

    /// Proteção suspensa: troca o protetor por senha de uma imagem real por um protetor
    /// com a chave em claro e confere que abre sem senha e decifra igual.
    #[test]
    fn clear_key_protector() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/bde/imgWin10NotCompat.vhd");
        let Ok(mut img) = std::fs::read(&path) else { return };
        let vol = 65536usize;
        let pw = "p!q=r+s?t&4v9Z-0=p'2\"4abc";
        // VMK pela senha, como no `try_meta`.
        let offs = metadata_offsets(&img[vol..vol + 512]).unwrap();
        let m0 = vol + offs[0] as usize;
        let size = le32(&img, m0 + 64).unwrap() as usize;
        let meta = img[m0..m0 + 64 + size].to_vec();
        let list = entries(&meta[112..]);
        let (pos, e) =
            list.iter().enumerate().find(|(_, e)| e.vtype == 8 && u16::from_le_bytes([e.data[26], e.data[27]]) == 0x2000).unwrap();
        let inner = entries(&e.data[28..]);
        let salt = inner.iter().find(|x| x.vtype == 3).unwrap().data[4..20].to_vec();
        let utf16: Vec<u8> = pw.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let k = stretch(&Sha256::digest(Sha256::digest(&utf16)), &salt).unwrap();
        let pt = ccm_decrypt(&k[..], inner.iter().find(|x| x.vtype == 5).unwrap().data).unwrap();
        let old_len = e.data.len() + 8;
        let head = e.data[..28].to_vec();
        // Novo protetor: cabeçalho com proteção 0x0000, chave em claro, VMK cifrada com ela.
        let clear = [0x42u8; 32];
        let mut key_entry = 0x8000u32.to_le_bytes().to_vec();
        key_entry.extend(clear);
        let mut data = head;
        data[26..28].copy_from_slice(&0u16.to_le_bytes());
        data.extend(entry(0, 1, &key_entry));
        data.extend(entry(0, 5, &ccm_encrypt(&clear, &[7u8; 12], &pt)));
        let pad = old_len - 8 - data.len() - 8;
        data.extend(entry(0, 2, &vec![0u8; pad]));
        let new = entry(2, 8, &data);
        assert_eq!(new.len(), old_len);
        // Posição da entrada nos metadados.
        let mut at = 112;
        for e in list.iter().take(pos) {
            at += e.data.len() + 8;
        }
        for &o in &offs {
            let b = vol + o as usize + at;
            img[b..b + old_len].copy_from_slice(&new);
        }
        let src: std::sync::Arc<dyn BlockSource> = std::sync::Arc::new(crate::tests_mem::Mem(img[vol..].to_vec()));
        let u = crate::unlock(src, &[0xFF]).unwrap();
        let mut boot = vec![0u8; 512];
        u.read_exact_at(0, &mut boot).unwrap();
        assert_eq!(&boot[3..11], b"NTFS    ");
    }

    #[test]
    fn recovery_key_format() {
        let k = recovery_key("000011-000022-000033-000044-000055-000066-000077-720885").unwrap();
        assert_eq!(&k[..4], &[1, 0, 2, 0]);
        assert_eq!(&k[14..], &[0xFF, 0xFF]); // 720885 / 11 = 65535
        assert!(recovery_key("000012-000022-000033-000044-000055-000066-000077-000088").is_none());
        assert!(recovery_key("paperino").is_none());
    }
}
