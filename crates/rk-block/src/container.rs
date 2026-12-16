//! Imagens em contêiner: VHDX (Hyper-V / Backup do Windows) e E01 (EnCase / libewf).
//! Cada uma vira um `BlockSource` com o disco virtual, lido pela mesma `FileSource`
//! somente leitura do arquivo contêiner (guia, seção 11).
//!
//! Todo campo vem de um arquivo possivelmente hostil: offsets e tamanhos são conferidos
//! contra o tamanho do arquivo, as tabelas têm teto e a descompressão tem limite de saída.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::aff4::Aff4Source;
use crate::error::{OpenError, ReadError};
use crate::file_source::FileSource;
use crate::source::{BlockSource, SourceInfo, SourceKind};

/// Teto de entradas de tabela (BAT/EWF) mantidas na memória.
const MAX_ENTRIES: u64 = 64 << 20;

pub(crate) fn bad(msg: impl Into<String>) -> OpenError {
    OpenError::UnsupportedFileType(msg.into())
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
pub(crate) fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

pub(crate) fn read_vec(f: &FileSource, off: u64, len: u64) -> Result<Vec<u8>, OpenError> {
    let n = usize::try_from(len).map_err(|_| bad("estrutura grande demais"))?;
    let mut v = vec![0u8; n];
    f.read_exact_at(off, &mut v).map_err(|e| bad(format!("leitura do contêiner: {e}")))?;
    Ok(v)
}

/// Copia para `buf` a parte de [`pos`, `pos+buf.len()`) que cai no bloco de `block`
/// bytes do disco virtual; devolve (offset no bloco, quantos bytes).
fn span(pos: u64, block: u64, want: usize) -> (u64, usize) {
    let within = pos.checked_rem(block).unwrap_or(0);
    let left = block.saturating_sub(within);
    (within, usize::try_from(left).unwrap_or(usize::MAX).min(want))
}

// ------------------------------------------------------------------ CRC-32C

fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
        }
    }
    !crc
}

/// Confere o CRC-32C de uma estrutura do VHDX (campo de checksum em `at`, zerado no cálculo).
fn vhdx_crc_ok(b: &[u8], at: usize) -> bool {
    let Some(want) = u32_at(b, at) else { return false };
    let mut c = b.to_vec();
    if let Some(f) = c.get_mut(at..at.saturating_add(4)) {
        f.fill(0);
    }
    crc32c(&c) == want
}

// ------------------------------------------------------------------ VHDX

/// GUID no formato do disco (3 primeiros campos little-endian).
fn guid(s: &str) -> [u8; 16] {
    let h: Vec<u8> = s
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<Vec<char>>()
        .chunks(2)
        .map(|p| p.iter().collect::<String>())
        .map(|x| u8::from_str_radix(&x, 16).unwrap_or(0))
        .collect();
    let mut g = [0u8; 16];
    let order = [3usize, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    for (i, &src) in order.iter().enumerate() {
        if let (Some(d), Some(&v)) = (g.get_mut(i), h.get(src)) {
            *d = v;
        }
    }
    g
}

pub struct VhdxSource {
    file: FileSource,
    info: SourceInfo,
    block: u64,
    chunk_ratio: u64,
    bat: Vec<u64>,
}

impl VhdxSource {
    pub fn open(file: FileSource, path: &Path) -> Result<Self, OpenError> {
        let flen = file.len_bytes();
        let ident = read_vec(&file, 0, 8)?;
        if ident != b"vhdxfile" {
            return Err(bad("não é VHDX"));
        }
        // Cabeçalho: duas cópias (64 e 128 KiB); vale a válida de maior sequência.
        let mut best: Option<(u64, Vec<u8>)> = None;
        for off in [64u64 << 10, 128 << 10] {
            let h = read_vec(&file, off, 4096)?;
            if h.get(..4) == Some(b"head") && vhdx_crc_ok(&h, 4) {
                let seq = u64_at(&h, 8).unwrap_or(0);
                if best.as_ref().is_none_or(|b| seq > b.0) {
                    best = Some((seq, h));
                }
            }
        }
        let (_, head) = best.ok_or_else(|| bad("VHDX: cabeçalhos corrompidos"))?;
        if u16_at(&head, 66) != Some(1) {
            return Err(bad("VHDX: versão não suportada"));
        }
        let mut warnings = Vec::new();
        if head.get(48..64).is_some_and(|g| g.iter().any(|&x| x != 0)) {
            warnings.push("o VHDX tem um log pendente (não foi fechado direito); os últimos dados gravados podem faltar");
        }
        // Tabela de regiões (192 KiB; cópia em 256 KiB).
        let mut regions = None;
        for off in [192u64 << 10, 256 << 10] {
            let r = read_vec(&file, off, 64 << 10)?;
            if r.get(..4) == Some(b"regi") && vhdx_crc_ok(&r, 4) {
                regions = Some(r);
                break;
            }
        }
        let regions = regions.ok_or_else(|| bad("VHDX: tabela de regiões corrompida"))?;
        let count = usize::try_from(u32_at(&regions, 8).unwrap_or(0)).unwrap_or(0).min(2047);
        let (bat_guid, meta_guid) = (guid("2DC27766-F623-4200-9D64-115E9BFD4A08"), guid("8B7CA206-4790-4B9A-B8FE-575F050F886E"));
        let (mut bat_r, mut meta_r) = (None, None);
        for i in 0..count {
            let at = i.saturating_mul(32).saturating_add(16);
            let Some(e) = regions.get(at..at.saturating_add(32)) else { break };
            let (off, len) = (u64_at(e, 16).unwrap_or(0), u64::from(u32_at(e, 24).unwrap_or(0)));
            if off.checked_add(len).is_none_or(|end| end > flen) {
                return Err(bad("VHDX: região fora do arquivo"));
            }
            if e.get(..16) == Some(&bat_guid[..]) {
                bat_r = Some((off, len));
            } else if e.get(..16) == Some(&meta_guid[..]) {
                meta_r = Some((off, len));
            } else if u32_at(e, 28).unwrap_or(0) & 1 != 0 {
                return Err(bad("VHDX: região obrigatória desconhecida"));
            }
        }
        let (bat_r, meta_r) = (bat_r.ok_or_else(|| bad("VHDX sem BAT"))?, meta_r.ok_or_else(|| bad("VHDX sem metadados"))?);
        let meta = read_vec(&file, meta_r.0, meta_r.1.min(1 << 20))?;
        if meta.get(..8) != Some(b"metadata") {
            return Err(bad("VHDX: metadados corrompidos"));
        }
        let item = |g: &str| -> Option<Vec<u8>> {
            let want = guid(g);
            let n = usize::from(u16_at(&meta, 10)?).min(2047);
            (0..n).find_map(|i| {
                let at = i.checked_mul(32)?.checked_add(32)?;
                let e = meta.get(at..at.checked_add(32)?)?;
                if e.get(..16)? != want {
                    return None;
                }
                let (o, l) = (usize::try_from(u32_at(e, 16)?).ok()?, usize::try_from(u32_at(e, 20)?).ok()?);
                meta.get(o..o.checked_add(l)?).map(<[u8]>::to_vec)
            })
        };
        let params = item("CAA16737-FA36-4D43-B3B6-33F0AA44E76B").ok_or_else(|| bad("VHDX: sem parâmetros"))?;
        let block = u64::from(u32_at(&params, 0).unwrap_or(0));
        if u32_at(&params, 4).unwrap_or(0) & 2 != 0 {
            return Err(bad("VHDX diferencial (depende de outro arquivo): abra o VHDX pai ou mescle os discos antes"));
        }
        let size = item("2FA54224-CD1B-4876-B211-5DBED83BF4B8").and_then(|v| u64_at(&v, 0)).ok_or_else(|| bad("VHDX: sem tamanho"))?;
        let sector = item("8141BF1D-A96F-4709-BA47-F233A8FAAB5F").and_then(|v| u32_at(&v, 0)).unwrap_or(512);
        if !(1 << 20..=256 << 20).contains(&block) || !block.is_power_of_two() || !matches!(sector, 512 | 4096) || size == 0 {
            return Err(bad("VHDX: parâmetros inválidos"));
        }
        let chunk_ratio = (1u64 << 23).saturating_mul(u64::from(sector)).checked_div(block).unwrap_or(1);
        let blocks = size.div_ceil(block);
        let entries = blocks.saturating_add(blocks.saturating_sub(1).checked_div(chunk_ratio).unwrap_or(0)).saturating_add(1);
        if entries > MAX_ENTRIES || entries.saturating_mul(8) > bat_r.1 {
            return Err(bad("VHDX: BAT menor que o disco"));
        }
        let raw = read_vec(&file, bat_r.0, entries.saturating_mul(8))?;
        let bat: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8]))).collect();
        let mut info = file.info();
        info.path = crate::util::sanitize_display(&path.to_string_lossy(), 4096);
        info.kind = SourceKind::ImageFile;
        info.len_bytes = size;
        info.logical_sector_size = sector;
        info.model = Some(match warnings.first() {
            Some(w) => format!("Imagem VHDX — atenção: {w}"),
            None => "Imagem VHDX".into(),
        });
        Ok(VhdxSource { file, info, block, chunk_ratio: chunk_ratio.max(1), bat })
    }
}

impl BlockSource for VhdxSource {
    fn sector_size(&self) -> u32 {
        self.info.logical_sector_size
    }
    fn len_bytes(&self) -> u64 {
        self.info.len_bytes
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let len = self.info.len_bytes;
        if offset > len {
            return Err(ReadError::OutOfRange { offset, len });
        }
        let want = usize::try_from(len.saturating_sub(offset)).unwrap_or(usize::MAX).min(buf.len());
        let mut done = 0usize;
        while done < want {
            let pos = offset.checked_add(done as u64).ok_or(ReadError::Overflow)?;
            let (within, n) = span(pos, self.block, want.saturating_sub(done));
            let b = pos.checked_div(self.block).ok_or(ReadError::Overflow)?;
            let idx = b.saturating_add(b.checked_div(self.chunk_ratio).unwrap_or(0));
            let dst = buf.get_mut(done..done.saturating_add(n)).ok_or(ReadError::Overflow)?;
            let entry = usize::try_from(idx).ok().and_then(|i| self.bat.get(i)).copied().unwrap_or(0);
            match entry & 7 {
                6 | 7 => {
                    let at = (entry >> 20 << 20).checked_add(within).ok_or(ReadError::Overflow)?;
                    self.file.read_exact_at(at, dst)?;
                }
                _ => dst.fill(0), // não presente, zero, não mapeado: zeros
            }
            done = done.saturating_add(n);
        }
        Ok(want)
    }
    fn info(&self) -> SourceInfo {
        self.info.clone()
    }
}

// ------------------------------------------------------------------ E01 (EWF)

/// Nomes dos segmentos: .E01 … .E99, .EAA … .EZZ, .FAA … (mantendo maiúsculas/minúsculas).
fn segment_path(first: &Path, n: u32) -> Option<PathBuf> {
    let ext = first.extension()?.to_str()?;
    let lower = ext.starts_with('e');
    let s = if n <= 99 {
        format!("E{n:02}")
    } else {
        let k = n.checked_sub(100)?;
        let (a, rest) = (k / (26 * 26), k % (26 * 26));
        let first = char::from(b'E'.checked_add(u8::try_from(a).ok()?)?);
        if first > 'Z' {
            return None;
        }
        format!(
            "{first}{}{}",
            char::from(b'A'.checked_add(u8::try_from(rest / 26).ok()?)?),
            char::from(b'A'.checked_add(u8::try_from(rest % 26).ok()?)?)
        )
    };
    Some(first.with_extension(if lower { s.to_lowercase() } else { s }))
}

#[derive(Clone, Copy)]
struct Chunk {
    seg: u32,
    off: u64,
    len: u64,
    compressed: bool,
}

pub struct EwfSource {
    segs: Vec<FileSource>,
    info: SourceInfo,
    chunk_size: u64,
    chunks: Vec<Chunk>,
    cache: Mutex<Option<(usize, Vec<u8>)>>,
}

impl EwfSource {
    pub fn open(first: FileSource, path: &Path) -> Result<Self, OpenError> {
        const SIG: &[u8] = b"EVF\x09\x0d\x0a\xff\x00";
        let mut segs = vec![first];
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut geometry: Option<(u64, u64, u64)> = None; // (setores/chunk, bytes/setor, setores)
        let mut done = false;
        for n in 1u32..=2000 {
            let seg_idx = usize::try_from(n.saturating_sub(1)).unwrap_or(usize::MAX);
            if seg_idx >= segs.len() {
                let p = segment_path(path, n).ok_or_else(|| bad("E01: segmentos demais"))?;
                match FileSource::open(&p) {
                    Ok(f) => segs.push(f),
                    Err(_) => return Err(bad(format!("E01: falta o segmento {}", p.display()))),
                }
            }
            let f = segs.get(seg_idx).ok_or_else(|| bad("E01: segmento"))?;
            let flen = f.len_bytes();
            let head = read_vec(f, 0, 13)?;
            if head.get(..8) != Some(SIG) {
                return Err(bad("não é E01 (EWF); o formato Ex01 (EWF2) não é suportado"));
            }
            if u16_at(&head, 9).map(u32::from) != Some(n) {
                return Err(bad("E01: segmentos fora de ordem"));
            }
            let mut off = 13u64;
            let mut sectors_end = 0u64;
            let mut steps = 0u32;
            loop {
                steps = steps.saturating_add(1);
                if steps > 100_000 || off.checked_add(76).is_none_or(|e| e > flen) {
                    return Err(bad("E01: seções corrompidas"));
                }
                let d = read_vec(f, off, 76)?;
                let kind: Vec<u8> = d.get(..16).unwrap_or_default().iter().copied().take_while(|&c| c != 0).collect();
                let next = u64_at(&d, 16).unwrap_or(0);
                let size = u64_at(&d, 24).unwrap_or(0);
                let data = off.saturating_add(76);
                match kind.as_slice() {
                    b"volume" | b"disk" => {
                        let v = read_vec(f, data, 24)?;
                        let g =
                            (u64::from(u32_at(&v, 8).unwrap_or(0)), u64::from(u32_at(&v, 12).unwrap_or(0)), u64_at(&v, 16).unwrap_or(0));
                        geometry = Some(g);
                    }
                    b"sectors" => sectors_end = off.saturating_add(size).min(flen),
                    b"table" => {
                        let h = read_vec(f, data, 24)?;
                        let count = u64::from(u32_at(&h, 0).unwrap_or(0));
                        let base = u64_at(&h, 8).unwrap_or(0);
                        if count > MAX_ENTRIES || chunks.len() as u64 > MAX_ENTRIES {
                            return Err(bad("E01: tabela grande demais"));
                        }
                        let raw = read_vec(f, data.saturating_add(24), count.saturating_mul(4))?;
                        let offs: Vec<(u64, bool)> = raw
                            .chunks_exact(4)
                            .map(|c| {
                                let v = u32::from_le_bytes(c.try_into().unwrap_or([0; 4]));
                                (base.saturating_add(u64::from(v & 0x7FFF_FFFF)), v & 0x8000_0000 != 0)
                            })
                            .collect();
                        for (i, &(o, comp)) in offs.iter().enumerate() {
                            let end = offs.get(i.saturating_add(1)).map_or(if sectors_end > o { sectors_end } else { off }, |x| x.0);
                            if end <= o || end > flen {
                                return Err(bad("E01: tabela de chunks inválida"));
                            }
                            chunks.push(Chunk { seg: n.saturating_sub(1), off: o, len: end.saturating_sub(o), compressed: comp });
                        }
                    }
                    b"done" => {
                        done = true;
                        break;
                    }
                    b"next" => break,
                    _ => {}
                }
                if next <= off {
                    break;
                }
                off = next;
            }
            if done {
                break;
            }
        }
        if !done {
            return Err(bad("E01: sem a seção final"));
        }
        let (spc, bps, sectors) = geometry.ok_or_else(|| bad("E01: sem a seção de volume"))?;
        if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || spc > 65536 {
            return Err(bad("E01: geometria inválida"));
        }
        let chunk_size = spc.saturating_mul(bps);
        let size = sectors.saturating_mul(bps);
        if (chunks.len() as u64).saturating_mul(chunk_size) < size {
            return Err(bad("E01: faltam chunks para o tamanho declarado"));
        }
        let mut info = segs.first().map(FileSource::info).ok_or_else(|| bad("E01"))?;
        info.path = crate::util::sanitize_display(&path.to_string_lossy(), 4096);
        info.kind = SourceKind::ImageFile;
        info.len_bytes = size;
        info.logical_sector_size = u32::try_from(bps).unwrap_or(512);
        info.model = Some(format!("Imagem E01 ({} segmento(s))", segs.len()));
        Ok(EwfSource { segs, info, chunk_size, chunks, cache: Mutex::new(None) })
    }

    fn chunk(&self, i: usize) -> Result<Vec<u8>, ReadError> {
        let io = |m: &str| ReadError::Io { offset: 0, source: std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string()) };
        let c = *self.chunks.get(i).ok_or(ReadError::Overflow)?;
        let f = self.segs.get(usize::try_from(c.seg).unwrap_or(usize::MAX)).ok_or(ReadError::Overflow)?;
        let cs = usize::try_from(self.chunk_size).map_err(|_| ReadError::Overflow)?;
        if c.compressed {
            let mut raw = vec![0u8; usize::try_from(c.len.min(self.chunk_size.saturating_mul(2).saturating_add(1024))).unwrap_or(0)];
            f.read_exact_at(c.off, &mut raw)?;
            let mut out =
                miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw, cs).map_err(|_| io("chunk comprimido corrompido"))?;
            out.resize(cs, 0);
            Ok(out)
        } else {
            let mut out = vec![0u8; cs];
            let n = usize::try_from(c.len).unwrap_or(0).min(cs);
            f.read_exact_at(c.off, out.get_mut(..n).unwrap_or_default())?;
            Ok(out)
        }
    }
}

impl BlockSource for EwfSource {
    fn sector_size(&self) -> u32 {
        self.info.logical_sector_size
    }
    fn len_bytes(&self) -> u64 {
        self.info.len_bytes
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let len = self.info.len_bytes;
        if offset > len {
            return Err(ReadError::OutOfRange { offset, len });
        }
        let want = usize::try_from(len.saturating_sub(offset)).unwrap_or(usize::MAX).min(buf.len());
        let mut done = 0usize;
        while done < want {
            let pos = offset.checked_add(done as u64).ok_or(ReadError::Overflow)?;
            let (within, n) = span(pos, self.chunk_size, want.saturating_sub(done));
            let i = usize::try_from(pos.checked_div(self.chunk_size).ok_or(ReadError::Overflow)?).map_err(|_| ReadError::Overflow)?;
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.as_ref().is_none_or(|(ci, _)| *ci != i) {
                *cache = Some((i, self.chunk(i)?));
            }
            let data = cache.as_ref().map(|(_, d)| d.as_slice()).unwrap_or_default();
            let w = usize::try_from(within).map_err(|_| ReadError::Overflow)?;
            let src = data.get(w..w.saturating_add(n)).ok_or(ReadError::Overflow)?;
            buf.get_mut(done..done.saturating_add(n)).ok_or(ReadError::Overflow)?.copy_from_slice(src);
            done = done.saturating_add(n);
        }
        Ok(want)
    }
    fn info(&self) -> SourceInfo {
        self.info.clone()
    }
}

// ------------------------------------------------------------------ abertura

/// Disco, imagem crua, VHDX, E01 ou AFF4, reconhecido pelo conteúdo (não pela extensão).
pub enum AnySource {
    Raw(FileSource),
    Vhdx(Box<VhdxSource>),
    Ewf(Box<EwfSource>),
    Aff4(Box<Aff4Source>),
}

impl AnySource {
    pub fn open(path: &Path) -> Result<Self, OpenError> {
        let f = FileSource::open(path)?;
        if f.info().kind == SourceKind::ImageFile {
            let mut sig = [0u8; 8];
            if f.read_exact_at(0, &mut sig).is_ok() {
                if &sig == b"vhdxfile" {
                    return Ok(AnySource::Vhdx(Box::new(VhdxSource::open(f, path)?)));
                }
                if &sig == b"EVF\x09\x0d\x0a\xff\x00" {
                    return Ok(AnySource::Ewf(Box::new(EwfSource::open(f, path)?)));
                }
                if sig.starts_with(b"PK\x03\x04") && Aff4Source::probe(&f) {
                    return Ok(AnySource::Aff4(Box::new(Aff4Source::open(f, path)?)));
                }
            }
        }
        Ok(AnySource::Raw(f))
    }

    /// SMART: só para discos de verdade.
    pub fn health(&self) -> Option<crate::smart::Health> {
        match self {
            AnySource::Raw(f) => f.health(),
            _ => None,
        }
    }

    fn inner(&self) -> &dyn BlockSource {
        match self {
            AnySource::Raw(f) => f,
            AnySource::Vhdx(v) => v.as_ref(),
            AnySource::Ewf(e) => e.as_ref(),
            AnySource::Aff4(a) => a.as_ref(),
        }
    }
}

impl BlockSource for AnySource {
    fn sector_size(&self) -> u32 {
        self.inner().sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.inner().len_bytes()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        self.inner().read_at(offset, buf)
    }
    fn info(&self) -> SourceInfo {
        self.inner().info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn guid_layout_matches_disk_order() {
        let g = guid("2DC27766-F623-4200-9D64-115E9BFD4A08");
        assert_eq!(g, [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08]);
    }

    #[test]
    fn segment_names() {
        let p = Path::new("/x/caso.E01");
        assert_eq!(segment_path(p, 2), Some(PathBuf::from("/x/caso.E02")));
        assert_eq!(segment_path(p, 99), Some(PathBuf::from("/x/caso.E99")));
        assert_eq!(segment_path(p, 100), Some(PathBuf::from("/x/caso.EAA")));
        assert_eq!(segment_path(p, 101), Some(PathBuf::from("/x/caso.EAB")));
        assert_eq!(segment_path(p, 126), Some(PathBuf::from("/x/caso.EBA")));
        assert_eq!(segment_path(Path::new("c.e01"), 3), Some(PathBuf::from("c.e03")));
    }
}
