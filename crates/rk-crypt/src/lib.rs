//! # rk-crypt
//!
//! Volumes criptografados com a chave do usuário: **LUKS1 e LUKS2** (o padrão do
//! Linux) e **BitLocker** (Windows 7 em diante, inclusive To Go), lidos direto da
//! imagem ou do disco, sem dm-crypt nem privilégios. LUKS: a senha abre um keyslot
//! (PBKDF2 ou Argon2) e a chave mestra é conferida pelo digest. BitLocker: senha, chave
//! de recuperação ou chave em claro abrem a VMK (AES-CCM, com MAC conferido), que abre a
//! FVEK. Os setores são decifrados na leitura.
//!
//! Tudo é somente leitura. A senha e as chaves derivadas são apagadas da memória ao
//! fim do uso (`zeroize`); a chave mestra fica só dentro da cifra AES.

#![forbid(unsafe_code)]

mod bitlocker;
mod cipher;

use std::sync::Arc;

use base64::Engine as _;
use rk_block::{BlockSource, ReadError, SourceInfo};
use serde_json::Value;
use sha2::Digest as _;
use zeroize::Zeroizing;

pub use cipher::SectorCipher;

const MAGIC1: &[u8; 6] = b"LUKS\xba\xbe";
const MAGIC2: &[u8; 6] = b"SKUL\xba\xbe";

// Limites contra cabeçalhos hostis (custo de CPU e memória ao tentar a senha). Os
// valores do cryptsetup ficam bem abaixo: PBKDF2 ~2 milhões de iterações, Argon2 até
// 4 GiB / 4 threads.
const MAX_PBKDF2_ITER: u32 = 50_000_000;
const MAX_ARGON_MEM_KIB: u32 = 4 * 1024 * 1024;
const MAX_ARGON_TIME: u32 = 1000;
const MAX_ARGON_LANES: u32 = 64;
/// Trabalho total do Argon2 (memória × passadas, em KiB): 64 GiB, dezenas de segundos.
/// O cryptsetup calibra ~2 s (ex.: 1 GiB × 4 passadas = 4 GiB); só os limites separados
/// deixariam um cabeçalho pedir 4 GiB × 1000 passadas (horas).
const MAX_ARGON_WORK_KIB: u64 = 64 * 1024 * 1024;
const MAX_STRIPES: u64 = 65_536;
const MAX_KEY: usize = 64;
const MAX_KEYSLOTS: usize = 32;

/// Tipo de volume criptografado reconhecido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Luks1,
    Luks2,
    BitLocker,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Luks1 => "LUKS1",
            Kind::Luks2 => "LUKS2",
            Kind::BitLocker => "BitLocker",
        }
    }
}

/// Reconhece um volume criptografado pelo primeiro setor (512 bytes; para LUKS
/// bastam 8).
pub fn detect_bytes(b: &[u8]) -> Option<Kind> {
    if bitlocker::metadata_offsets(b).is_some() {
        return Some(Kind::BitLocker);
    }
    if b.get(..6)? != MAGIC1 {
        return None;
    }
    match u16::from_be_bytes([*b.get(6)?, *b.get(7)?]) {
        1 => Some(Kind::Luks1),
        2 => Some(Kind::Luks2),
        _ => None,
    }
}

/// Reconhece um volume criptografado no início da fonte.
pub fn detect(src: &dyn BlockSource) -> Option<Kind> {
    let mut b = [0u8; 512];
    src.read_exact_at(0, &mut b).ok()?;
    detect_bytes(&b)
}

/// Por que não abriu.
#[derive(Debug)]
pub enum UnlockError {
    NotEncrypted,
    /// Nenhum keyslot abriu com essa senha.
    WrongKey,
    Unsupported(String),
    Corrupt(String),
    Io(String),
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnlockError::NotEncrypted => write!(f, "o volume não é criptografado (LUKS ou BitLocker)"),
            UnlockError::WrongKey => write!(f, "senha incorreta (nenhum keyslot abriu)"),
            UnlockError::Unsupported(s) => write!(f, "não suportado: {s}"),
            UnlockError::Corrupt(s) => write!(f, "cabeçalho LUKS danificado: {s}"),
            UnlockError::Io(s) => write!(f, "leitura: {s}"),
        }
    }
}

impl std::error::Error for UnlockError {}

fn corrupt(s: impl Into<String>) -> UnlockError {
    UnlockError::Corrupt(s.into())
}

fn io(e: ReadError) -> UnlockError {
    UnlockError::Io(e.to_string())
}

// ------------------------------------------------------------------ hash

#[derive(Debug, Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

impl Hash {
    fn parse(s: &str) -> Result<Hash, UnlockError> {
        match s.trim_end_matches('\0').to_ascii_lowercase().as_str() {
            "sha1" => Ok(Hash::Sha1),
            "sha256" => Ok(Hash::Sha256),
            "sha512" => Ok(Hash::Sha512),
            other => Err(UnlockError::Unsupported(format!("hash {other}"))),
        }
    }
    fn size(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn go<D: sha2::Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            Hash::Sha1 => go::<sha1::Sha1>(parts),
            Hash::Sha256 => go::<sha2::Sha256>(parts),
            Hash::Sha512 => go::<sha2::Sha512>(parts),
        }
    }
    fn pbkdf2(self, pw: &[u8], salt: &[u8], iter: u32, out: &mut [u8]) -> Result<(), UnlockError> {
        if iter == 0 || iter > MAX_PBKDF2_ITER {
            return Err(corrupt(format!("PBKDF2 com {iter} iterações")));
        }
        match self {
            Hash::Sha1 => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pw, salt, iter, out),
            Hash::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw, salt, iter, out),
            Hash::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pw, salt, iter, out),
        }
        Ok(())
    }
}

/// Junta as listras do "anti-forensic splitter" (AF) do LUKS e devolve a chave.
fn af_merge(material: &[u8], key_len: usize, stripes: usize, h: Hash) -> Option<Zeroizing<Vec<u8>>> {
    let mut d = Zeroizing::new(vec![0u8; key_len]);
    for i in 0..stripes {
        let s = material.get(i * key_len..(i + 1) * key_len)?;
        for (x, y) in d.iter_mut().zip(s) {
            *x ^= y;
        }
        if i + 1 < stripes {
            // diffuse: hash de cada pedaço do tamanho do hash, com o índice na frente.
            let ds = h.size();
            for (j, chunk) in d.chunks_mut(ds).enumerate() {
                let idx = u32::try_from(j).ok()?.to_be_bytes();
                let out = Zeroizing::new(h.digest(&[&idx, chunk]));
                chunk.copy_from_slice(out.get(..chunk.len())?);
            }
        }
    }
    Some(d)
}

/// Decifra a área de um keyslot (setores de 512, IV a partir de 0).
fn read_keyslot(
    src: &dyn BlockSource,
    offset: u64,
    len: usize,
    cipher: &str,
    mode: &str,
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, UnlockError> {
    let c = SectorCipher::new(cipher, mode, key).map_err(|e| UnlockError::Unsupported(e.0))?;
    let padded = len.div_ceil(512) * 512;
    let mut buf = Zeroizing::new(vec![0u8; padded]);
    src.read_exact_at(offset, &mut buf).map_err(io)?;
    for (i, unit) in buf.chunks_mut(512).enumerate() {
        c.decrypt_unit(i as u64, unit);
    }
    buf.truncate(len);
    Ok(buf)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default()).into_owned()
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Parâmetros do segmento de dados já com a chave mestra.
struct Opened {
    cipher: SectorCipher,
    offset: u64,
    len: u64,
    unit: u64,
    /// Somado ao número do setor de 512 no IV.
    iv_tweak: u64,
}

// ------------------------------------------------------------------ LUKS1

fn open_luks1(src: &dyn BlockSource, pw: &[u8]) -> Result<Opened, UnlockError> {
    let mut h = [0u8; 592];
    src.read_exact_at(0, &mut h).map_err(io)?;
    let cipher = cstr(h.get(8..40).unwrap_or_default());
    let mode = cstr(h.get(40..72).unwrap_or_default());
    let hash = Hash::parse(&cstr(h.get(72..104).unwrap_or_default()))?;
    let bad = || corrupt("campo fora do cabeçalho");
    let payload = u64::from(be32(&h, 104).ok_or_else(bad)?) * 512;
    let key_bytes = usize::try_from(be32(&h, 108).ok_or_else(bad)?).map_err(|_| bad())?;
    if key_bytes == 0 || key_bytes > MAX_KEY {
        return Err(corrupt(format!("chave de {key_bytes} bytes")));
    }
    let mk_digest = h.get(112..132).ok_or_else(bad)?;
    let mk_salt = h.get(132..164).ok_or_else(bad)?;
    let mk_iter = be32(&h, 164).ok_or_else(bad)?;
    let total = src.len_bytes();
    for slot in 0..8usize {
        let o = 208 + slot * 48;
        if be32(&h, o) != Some(0x00AC_71F3) {
            continue;
        }
        let iter = be32(&h, o + 4).ok_or_else(bad)?;
        let salt = h.get(o + 8..o + 40).ok_or_else(bad)?;
        let km = u64::from(be32(&h, o + 40).ok_or_else(bad)?) * 512;
        let stripes = u64::from(be32(&h, o + 44).ok_or_else(bad)?);
        if stripes == 0 || stripes > MAX_STRIPES {
            continue;
        }
        let len = key_bytes * usize::try_from(stripes).map_err(|_| bad())?;
        if km.checked_add(len as u64).is_none_or(|e| e > total) {
            continue;
        }
        let mut dk = Zeroizing::new(vec![0u8; key_bytes]);
        hash.pbkdf2(pw, salt, iter, &mut dk)?;
        let material = read_keyslot(src, km, len, &cipher, &mode, &dk)?;
        let Some(mk) = af_merge(&material, key_bytes, len / key_bytes, hash) else { continue };
        let mut check = [0u8; 20];
        hash.pbkdf2(&mk, mk_salt, mk_iter, &mut check)?;
        if check.as_slice() == mk_digest {
            let cipher = SectorCipher::new(&cipher, &mode, &mk).map_err(|e| UnlockError::Unsupported(e.0))?;
            let len = total.checked_sub(payload).ok_or_else(|| corrupt("dados começam depois do fim do volume"))?;
            return Ok(Opened { cipher, offset: payload, len, unit: 512, iv_tweak: 0 });
        }
    }
    Err(UnlockError::WrongKey)
}

// ------------------------------------------------------------------ LUKS2

/// Lê o cabeçalho LUKS2 (primário; se o checksum falhar, a cópia secundária) e
/// devolve o JSON.
fn luks2_json(src: &dyn BlockSource) -> Result<Value, UnlockError> {
    let mut last = corrupt("nenhuma cópia do cabeçalho LUKS2 é válida");
    let mut offsets = vec![0u64];
    offsets.extend((14..=22).map(|k| 1u64 << k)); // 16 KiB .. 4 MiB
    for (i, &at) in offsets.iter().enumerate() {
        let mut bin = vec![0u8; 4096];
        if src.read_exact_at(at, &mut bin).is_err() {
            continue;
        }
        let magic = if i == 0 { MAGIC1 } else { MAGIC2 };
        if bin.get(..6) != Some(magic.as_slice()) || bin.get(6..8) != Some([0u8, 2].as_slice()) {
            continue;
        }
        let Some(size) = be64(&bin, 8) else { continue };
        if !(16384..=(4 << 20)).contains(&size) || !size.is_power_of_two() || be64(&bin, 256) != Some(at) {
            last = corrupt("tamanho ou posição do cabeçalho inválidos");
            continue;
        }
        if cstr(bin.get(72..104).unwrap_or_default()) != "sha256" {
            last = UnlockError::Unsupported("checksum do cabeçalho que não é sha256".into());
            continue;
        }
        let mut full = vec![0u8; usize::try_from(size).map_err(|_| corrupt("tamanho"))?];
        if src.read_exact_at(at, &mut full).is_err() {
            continue;
        }
        let want: Vec<u8> = full.get(448..480).unwrap_or_default().to_vec();
        if let Some(c) = full.get_mut(448..512) {
            c.fill(0);
        }
        if sha2::Sha256::digest(&full).as_slice() != want.as_slice() {
            last = corrupt("checksum do cabeçalho não confere");
            continue;
        }
        let json = full.get(4096..).unwrap_or_default();
        let end = json.iter().position(|&c| c == 0).unwrap_or(json.len());
        match serde_json::from_slice::<Value>(json.get(..end).unwrap_or_default()) {
            Ok(v) if v.is_object() => return Ok(v),
            _ => last = corrupt("JSON do cabeçalho inválido"),
        }
    }
    Err(last)
}

/// Campo de um objeto JSON (ou `null`), sem indexação que possa entrar em pânico.
fn field<'a>(v: &'a Value, k: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    v.get(k).unwrap_or(&NULL)
}

fn num(v: &Value) -> Option<u64> {
    // Números do LUKS2 vêm como texto (u64 não cabe em double) ou como número pequeno.
    match v {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn b64(v: &Value) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(v.as_str()?).ok()
}

/// "aes-xts-plain64" → ("aes", "xts-plain64").
fn split_cipher(s: &str) -> Result<(&str, &str), UnlockError> {
    s.split_once('-').ok_or_else(|| UnlockError::Unsupported(format!("cifra {s}")))
}

fn derive(kdf: &Value, pw: &[u8], out: &mut [u8]) -> Result<(), UnlockError> {
    let salt = b64(field(kdf, "salt")).ok_or_else(|| corrupt("kdf sem salt"))?;
    let ty = field(kdf, "type").as_str().unwrap_or("");
    if ty == "pbkdf2" {
        let hash = Hash::parse(field(kdf, "hash").as_str().unwrap_or(""))?;
        let iter = u32::try_from(num(field(kdf, "iterations")).unwrap_or(0)).map_err(|_| corrupt("iterações"))?;
        return hash.pbkdf2(pw, &salt, iter, out);
    }
    let alg = match ty {
        "argon2i" => argon2::Algorithm::Argon2i,
        "argon2id" => argon2::Algorithm::Argon2id,
        other => return Err(UnlockError::Unsupported(format!("kdf {other}"))),
    };
    let get = |k: &str| u32::try_from(num(field(kdf, k)).unwrap_or(0)).unwrap_or(u32::MAX);
    let (t, m, p) = (get("time"), get("memory"), get("cpus"));
    if t == 0
        || t > MAX_ARGON_TIME
        || m == 0
        || m > MAX_ARGON_MEM_KIB
        || p == 0
        || p > MAX_ARGON_LANES
        || u64::from(m) * u64::from(t) > MAX_ARGON_WORK_KIB
    {
        return Err(corrupt(format!("Argon2 com tempo {t}, memória {m} KiB, {p} threads")));
    }
    let params = argon2::Params::new(m, t, p, Some(out.len())).map_err(|e| corrupt(format!("Argon2: {e}")))?;
    // Até 4 GiB: reserva antes, para faltar memória virar erro e não abortar o processo.
    let mut blocks: Vec<argon2::Block> = Vec::new();
    blocks
        .try_reserve_exact(params.block_count())
        .map_err(|_| UnlockError::Unsupported(format!("memória insuficiente para o Argon2 ({} MiB)", m / 1024)))?;
    blocks.resize(params.block_count(), argon2::Block::new());
    argon2::Argon2::new(alg, argon2::Version::V0x13, params)
        .hash_password_into_with_memory(pw, &salt, out, &mut blocks)
        .map_err(|e| corrupt(format!("Argon2: {e}")))
}

fn open_luks2(src: &dyn BlockSource, pw: &[u8]) -> Result<Opened, UnlockError> {
    let j = luks2_json(src)?;
    if let Some(req) = field(field(field(&j, "config"), "requirements"), "mandatory").as_array() {
        if !req.is_empty() {
            let names: Vec<&str> = req.iter().filter_map(Value::as_str).collect();
            return Err(UnlockError::Unsupported(format!("requisitos {}", names.join(", "))));
        }
    }
    let total = src.len_bytes();
    let digests = field(&j, "digests").as_object().ok_or_else(|| corrupt("sem digests"))?;
    let keyslots = field(&j, "keyslots").as_object().ok_or_else(|| corrupt("sem keyslots"))?;
    let segments = field(&j, "segments").as_object().ok_or_else(|| corrupt("sem segmentos"))?;
    let mut unsupported = None;
    for (sid, slot) in keyslots.iter().take(MAX_KEYSLOTS) {
        if field(slot, "type").as_str() != Some("luks2") {
            continue;
        }
        // Digest que cobre este keyslot (e por ele, o segmento).
        let Some(dg) =
            digests.values().find(|d| field(d, "keyslots").as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(sid))))
        else {
            continue;
        };
        let r = (|| -> Result<Option<Opened>, UnlockError> {
            let key_size = usize::try_from(num(field(slot, "key_size")).unwrap_or(0)).unwrap_or(0);
            if key_size == 0 || key_size > MAX_KEY {
                return Err(corrupt(format!("chave de {key_size} bytes")));
            }
            let af = &field(slot, "af");
            if field(af, "type").as_str() != Some("luks1") {
                return Err(UnlockError::Unsupported(format!("AF {}", field(af, "type"))));
            }
            let stripes = num(field(af, "stripes")).unwrap_or(0);
            if stripes == 0 || stripes > MAX_STRIPES {
                return Err(corrupt(format!("{stripes} listras")));
            }
            let af_hash = Hash::parse(field(af, "hash").as_str().unwrap_or(""))?;
            let area = &field(slot, "area");
            if field(area, "type").as_str() != Some("raw") {
                return Err(UnlockError::Unsupported(format!("área {}", field(area, "type"))));
            }
            let a_off = num(field(area, "offset")).ok_or_else(|| corrupt("área sem offset"))?;
            let a_key = usize::try_from(num(field(area, "key_size")).unwrap_or(0)).unwrap_or(0);
            if a_key == 0 || a_key > MAX_KEY {
                return Err(corrupt("chave da área"));
            }
            let len = key_size * usize::try_from(stripes).map_err(|_| corrupt("listras"))?;
            if a_off.checked_add(len as u64).is_none_or(|e| e > total) {
                return Err(corrupt("área do keyslot fora do volume"));
            }
            let (c, m) = split_cipher(field(area, "encryption").as_str().unwrap_or(""))?;
            let mut dk = Zeroizing::new(vec![0u8; a_key]);
            derive(field(slot, "kdf"), pw, &mut dk)?;
            let material = read_keyslot(src, a_off, len, c, m, &dk)?;
            let mk = af_merge(&material, key_size, len / key_size, af_hash).ok_or_else(|| corrupt("AF"))?;
            // Confere a chave mestra.
            if field(dg, "type").as_str() != Some("pbkdf2") {
                return Err(UnlockError::Unsupported(format!("digest {}", field(dg, "type"))));
            }
            let want = b64(field(dg, "digest")).ok_or_else(|| corrupt("digest"))?;
            let salt = b64(field(dg, "salt")).ok_or_else(|| corrupt("salt do digest"))?;
            let iter = u32::try_from(num(field(dg, "iterations")).unwrap_or(0)).map_err(|_| corrupt("iterações"))?;
            if want.is_empty() || want.len() > 64 {
                return Err(corrupt("digest"));
            }
            let mut got = vec![0u8; want.len()];
            Hash::parse(field(dg, "hash").as_str().unwrap_or(""))?.pbkdf2(&mk, &salt, iter, &mut got)?;
            if got != want {
                return Ok(None);
            }
            // Segmento de dados ligado ao digest.
            let seg_id = field(dg, "segments").as_array().and_then(|a| a.first()).and_then(Value::as_str).unwrap_or("0");
            let seg = segments.get(seg_id).ok_or_else(|| corrupt("segmento ausente"))?;
            if field(seg, "type").as_str() != Some("crypt") {
                return Err(UnlockError::Unsupported(format!("segmento {}", field(seg, "type"))));
            }
            let offset = num(field(seg, "offset")).ok_or_else(|| corrupt("segmento sem offset"))?;
            let avail = total.checked_sub(offset).ok_or_else(|| corrupt("segmento começa depois do fim"))?;
            let len = match field(seg, "size").as_str() {
                Some("dynamic") => avail,
                _ => num(field(seg, "size")).ok_or_else(|| corrupt("tamanho do segmento"))?.min(avail),
            };
            let unit = num(field(seg, "sector_size")).unwrap_or(512);
            if !matches!(unit, 512 | 1024 | 2048 | 4096) {
                return Err(corrupt(format!("setor de {unit} bytes")));
            }
            let iv_tweak = num(field(seg, "iv_tweak")).unwrap_or(0);
            let (c, m) = split_cipher(field(seg, "encryption").as_str().unwrap_or(""))?;
            let cipher = SectorCipher::new(c, m, &mk).map_err(|e| UnlockError::Unsupported(e.0))?;
            Ok(Some(Opened { cipher, offset, len: len / unit * unit, unit, iv_tweak }))
        })();
        match r {
            Ok(Some(o)) => return Ok(o),
            Ok(None) => {}
            Err(UnlockError::Unsupported(s)) => unsupported = Some(s),
            Err(e @ (UnlockError::Io(_) | UnlockError::Corrupt(_))) if keyslots.len() == 1 => return Err(e),
            Err(_) => {}
        }
    }
    Err(unsupported.map_or(UnlockError::WrongKey, UnlockError::Unsupported))
}

// ------------------------------------------------------------------ fonte decifrada

/// Volume LUKS aberto.
struct LuksSource {
    inner: Arc<dyn BlockSource>,
    kind: Kind,
    o: Opened,
}

/// O volume aberto: lê os dados decifrados.
pub struct CryptSource(Inner);

enum Inner {
    Luks(LuksSource),
    BitLocker(bitlocker::Source),
}

impl CryptSource {
    pub fn kind(&self) -> Kind {
        match &self.0 {
            Inner::Luks(l) => l.kind,
            Inner::BitLocker(_) => Kind::BitLocker,
        }
    }
}

/// Abre o volume que começa no início de `src` com a senha (no BitLocker, a senha ou
/// a chave de recuperação de 48 dígitos; com a proteção suspensa, qualquer valor).
pub fn unlock(src: Arc<dyn BlockSource>, passphrase: &[u8]) -> Result<CryptSource, UnlockError> {
    let kind = detect(src.as_ref()).ok_or(UnlockError::NotEncrypted)?;
    let o = match kind {
        Kind::Luks1 => open_luks1(src.as_ref(), passphrase)?,
        Kind::Luks2 => open_luks2(src.as_ref(), passphrase)?,
        Kind::BitLocker => {
            let o = bitlocker::open(src.as_ref(), passphrase)?;
            return Ok(CryptSource(Inner::BitLocker(bitlocker::Source { inner: src, o })));
        }
    };
    Ok(CryptSource(Inner::Luks(LuksSource { inner: src, kind, o })))
}

impl BlockSource for CryptSource {
    fn sector_size(&self) -> u32 {
        match &self.0 {
            Inner::Luks(l) => l.sector_size(),
            Inner::BitLocker(b) => b.inner.sector_size(),
        }
    }
    fn len_bytes(&self) -> u64 {
        match &self.0 {
            Inner::Luks(l) => l.len_bytes(),
            Inner::BitLocker(b) => b.inner.len_bytes(),
        }
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        match &self.0 {
            Inner::Luks(l) => l.read_at(offset, buf),
            Inner::BitLocker(b) => b.read(offset, buf),
        }
    }
    fn info(&self) -> SourceInfo {
        match &self.0 {
            Inner::Luks(l) => l.info(),
            Inner::BitLocker(b) => b.inner.info(),
        }
    }
}

/// Maior leitura decifrada de uma vez (o resto vem em pedaços).
const CHUNK: u64 = 1 << 20;

impl BlockSource for LuksSource {
    fn sector_size(&self) -> u32 {
        u32::try_from(self.o.unit).unwrap_or(512)
    }
    fn len_bytes(&self) -> u64 {
        self.o.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let len = self.o.len;
        if offset > len {
            return Err(ReadError::OutOfRange { offset, len });
        }
        let want = u64::try_from(buf.len()).map_err(|_| ReadError::Overflow)?.min(len - offset);
        let unit = self.o.unit;
        let mut done = 0u64;
        while done < want {
            let pos = offset + done;
            let first = pos / unit * unit;
            let n = (want - done).min(CHUNK);
            let last = (pos + n).div_ceil(unit) * unit;
            let mut tmp = vec![0u8; usize::try_from(last - first).map_err(|_| ReadError::Overflow)?];
            let abs = self.o.offset.checked_add(first).ok_or(ReadError::Overflow)?;
            self.inner.read_exact_at(abs, &mut tmp)?;
            for (i, u) in tmp.chunks_mut(usize::try_from(unit).map_err(|_| ReadError::Overflow)?).enumerate() {
                let byte = first + i as u64 * unit;
                // IV como o dm-crypt no LUKS: número do setor de 512 (+ iv_tweak), mesmo
                // com setor de dados de 4096 (o LUKS não usa "iv_large_sectors").
                self.o.cipher.decrypt_unit((byte / 512).wrapping_add(self.o.iv_tweak), u);
            }
            let from = usize::try_from(pos - first).map_err(|_| ReadError::Overflow)?;
            let k = usize::try_from(n).map_err(|_| ReadError::Overflow)?;
            let d = usize::try_from(done).map_err(|_| ReadError::Overflow)?;
            buf.get_mut(d..d + k).ok_or(ReadError::Overflow)?.copy_from_slice(tmp.get(from..from + k).ok_or(ReadError::Overflow)?);
            done += n;
        }
        usize::try_from(want).map_err(|_| ReadError::Overflow)
    }
    fn info(&self) -> SourceInfo {
        let mut i = self.inner.info();
        i.len_bytes = self.o.len;
        i.logical_sector_size = self.sector_size();
        i
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn argon2_total_work_is_capped() {
        let kdf = |t: u32, m: u32| serde_json::json!({ "type": "argon2id", "salt": "AAAAAAAAAAAAAAAAAAAAAA==", "time": t, "memory": m, "cpus": 4 });
        let mut out = [0u8; 32];
        // Cada valor dentro do limite, mas 4 GiB × 1000 passadas levaria horas.
        assert!(matches!(derive(&kdf(1000, 4 * 1024 * 1024), b"x", &mut out), Err(UnlockError::Corrupt(_))));
        assert!(matches!(derive(&kdf(17, 4 * 1024 * 1024), b"x", &mut out), Err(UnlockError::Corrupt(_))));
        // Parâmetros pequenos e válidos seguem funcionando.
        assert!(derive(&kdf(4, 1024), b"x", &mut out).is_ok());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// IEEE 1619 (XTS-AES-128), vetor 4: setor 0, chaves 2718… / 3141….
    #[test]
    fn xts_ieee1619_vector() {
        let key = hex("27182818284590452353602874713526");
        let key2 = hex("31415926535897932384626433832795");
        let mut k = key.clone();
        k.extend(&key2);
        let c = SectorCipher::new("aes", "xts-plain64", &k).unwrap();
        let pt: Vec<u8> = (0..512).map(|i| (i % 256) as u8).collect();
        // Primeiros 32 bytes do texto cifrado do vetor 4.
        let ct_head = hex("27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c");
        // O XTS decifra cada bloco de 16 de forma independente: basta o começo.
        let mut buf = vec![0u8; 512];
        buf[..32].copy_from_slice(&ct_head);
        c.decrypt_unit(0, &mut buf);
        assert_eq!(&buf[..32], &pt[..32]);
    }

    #[test]
    fn af_merge_one_stripe_is_identity() {
        let m = vec![7u8; 32];
        assert_eq!(af_merge(&m, 32, 1, Hash::Sha256).unwrap().as_slice(), m.as_slice());
    }

    #[test]
    fn detect_magic() {
        assert_eq!(detect_bytes(b"LUKS\xba\xbe\x00\x02"), Some(Kind::Luks2));
        assert_eq!(detect_bytes(b"LUKS\xba\xbe\x00\x01"), Some(Kind::Luks1));
        assert_eq!(detect_bytes(b"LUKS\xba\xbe\x00\x03"), None);
        assert_eq!(detect_bytes(b"LUK"), None);
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests_mem {
    use rk_block::{BlockSource, ReadError, SourceInfo, SourceKind};

    pub(crate) struct Mem(pub(crate) Vec<u8>);
    impl BlockSource for Mem {
        fn sector_size(&self) -> u32 {
            512
        }
        fn len_bytes(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
            let o = usize::try_from(off).unwrap_or(usize::MAX).min(self.0.len());
            let n = buf.len().min(self.0.len() - o);
            buf[..n].copy_from_slice(&self.0[o..o + n]);
            Ok(n)
        }
        fn info(&self) -> SourceInfo {
            SourceInfo {
                path: "mem".into(),
                kind: SourceKind::ImageFile,
                len_bytes: self.0.len() as u64,
                logical_sector_size: 512,
                model: None,
                serial: None,
                rotational: None,
            }
        }
    }
}
