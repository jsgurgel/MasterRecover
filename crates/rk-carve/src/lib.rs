//! # rk-carve
//! Carving linear por assinatura com validação estrutural (guia, seções 9 e 10).
//!
//! Para cada offset alinhado (padrão 512 bytes) que começa com uma assinatura
//! conhecida, um parser específico percorre a estrutura do formato e devolve o
//! tamanho exato do arquivo, ou `None` se a estrutura não fecha. Só arquivos que
//! passam na validação são relatados: isso reduz drasticamente os falsos positivos.

#![forbid(unsafe_code)]

mod jpegdec;
mod more;
mod text;

use rk_block::{BlockSource, CachedSource};
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

pub use jpegdec::{classify, BlockClass};

const MIB: u64 = 1024 * 1024;

/// Como os bytes do arquivo estão dispostos no disco a partir do início.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Layout {
    /// Contíguo (o caso comum).
    Linear,
    /// ext2/ext3 com ponteiros indiretos: depois de 12 blocos de dados vem 1 bloco
    /// indireto; depois de mais `bs/4` blocos, o duplo-indireto e assim por diante.
    /// É o "pulo de bloco indireto" do PhotoRec.
    Ext2Indirect { bs: u64 },
    /// Lista explícita de blocos (offset absoluto de cada bloco lógico), reconstruída
    /// a partir de um bloco indireto do ext2/3 achado no disco.
    Blocks { bs: u64, offs: std::rc::Rc<Vec<u64>> },
}

impl Layout {
    /// Bloco físico (relativo ao início do arquivo) do bloco lógico `lb` no padrão ext2.
    fn ext2_phys_block(bs: u64, lb: u64) -> Option<u64> {
        let p = bs / 4; // ponteiros por bloco
        if lb < 12 {
            return Some(lb);
        }
        let k = lb - 12;
        if k < p {
            return Some(lb + 1); // 1 bloco indireto antes
        }
        let j = k - p;
        if j < p.checked_mul(p)? {
            // [12 dados][ind][p dados][dind] e então grupos de [ind][p dados]
            let base = 12 + 1 + p + 1;
            return base.checked_add((j / p).checked_mul(p + 1)?)?.checked_add(1 + j % p);
        }
        None // triplo-indireto (arquivos enormes): não suportado
    }

    fn block_size(&self) -> Option<u64> {
        match self {
            Layout::Linear => None,
            Layout::Ext2Indirect { bs } | Layout::Blocks { bs, .. } => Some(*bs),
        }
    }

    /// Offset absoluto do bloco lógico `lb` de um arquivo que começa em `base`.
    fn block_off(&self, base: u64, lb: u64) -> Option<u64> {
        match self {
            Layout::Linear => None,
            Layout::Ext2Indirect { bs } => base.checked_add(Self::ext2_phys_block(*bs, lb)?.checked_mul(*bs)?),
            Layout::Blocks { offs, .. } => offs.get(usize::try_from(lb).ok()?).copied(),
        }
    }

    /// Maior tamanho lógico que este mapa consegue descrever.
    fn max_len(&self) -> u64 {
        match self {
            Layout::Blocks { bs, offs } => (offs.len() as u64).saturating_mul(*bs),
            _ => u64::MAX,
        }
    }

    /// Trechos físicos (absolutos) para `len` bytes lógicos.
    fn runs(&self, base: u64, len: u64) -> Option<Vec<Run>> {
        let Some(bs) = self.block_size() else {
            return Some(vec![Run::Data { offset: base, len }]);
        };
        let mut runs: Vec<Run> = Vec::new();
        let mut done = 0u64;
        let mut lb = 0u64;
        while done < len {
            let take = (len - done).min(bs);
            let off = self.block_off(base, lb)?;
            match runs.last_mut() {
                Some(Run::Data { offset, len: l }) if offset.checked_add(*l) == Some(off) => *l += take,
                _ => runs.push(Run::Data { offset: off, len: take }),
            }
            done += take;
            lb += 1;
        }
        Some(runs)
    }
}

/// Leitor com cache sobre a fonte, limitado a uma janela [base, base+max) em
/// posições LÓGICAS do arquivo (traduzidas pelo `layout`).
pub(crate) struct Reader<'a> {
    src: &'a dyn BlockSource,
    base: u64,
    max: u64,
    layout: Layout,
}

impl Reader<'_> {
    pub(crate) fn bytes(&self, off: u64, n: usize) -> Option<Vec<u8>> {
        let end = off.checked_add(u64::try_from(n).ok()?)?;
        if end > self.max {
            return None;
        }
        let mut v = vec![0u8; n];
        match self.layout.block_size() {
            None => self.src.read_exact_at(self.base.checked_add(off)?, &mut v).ok()?,
            Some(bs) => {
                let mut done = 0usize;
                while done < n {
                    let lo = off.checked_add(done as u64)?;
                    let within = lo % bs;
                    let take = usize::try_from((bs - within).min((n - done) as u64)).ok()?;
                    let phys = self.layout.block_off(self.base, lo / bs)?.checked_add(within)?;
                    self.src.read_exact_at(phys, v.get_mut(done..done.checked_add(take)?)?).ok()?;
                    done += take;
                }
            }
        }
        Some(v)
    }
    pub(crate) fn u8(&self, off: u64) -> Option<u8> {
        self.bytes(off, 1)?.first().copied()
    }
    pub(crate) fn be16(&self, off: u64) -> Option<u16> {
        Some(u16::from_be_bytes(self.bytes(off, 2)?.try_into().ok()?))
    }
    pub(crate) fn be32(&self, off: u64) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(off, 4)?.try_into().ok()?))
    }
    pub(crate) fn le16(&self, off: u64) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(off, 2)?.try_into().ok()?))
    }
    pub(crate) fn be24(&self, off: u64) -> Option<u32> {
        let b = self.bytes(off, 3)?;
        Some(u32::from_be_bytes([0, *b.first()?, *b.get(1)?, *b.get(2)?]))
    }
    pub(crate) fn le32(&self, off: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(off, 4)?.try_into().ok()?))
    }
    pub(crate) fn le64(&self, off: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(off, 8)?.try_into().ok()?))
    }
    pub(crate) fn be64(&self, off: u64) -> Option<u64> {
        Some(u64::from_be_bytes(self.bytes(off, 8)?.try_into().ok()?))
    }
    /// Procura `pat` a partir de `from`, em blocos, até `limit` (exclusivo).
    pub(crate) fn find(&self, pat: &[u8], from: u64, limit: u64) -> Option<u64> {
        let limit = limit.min(self.max);
        let mut pos = from;
        let block = 256 * 1024usize;
        let overlap = pat.len().saturating_sub(1);
        while pos < limit {
            let n = usize::try_from((limit - pos).min(block as u64)).ok()?;
            let chunk = self.bytes(pos, n)?;
            if let Some(i) = chunk.windows(pat.len()).position(|w| w == pat) {
                return pos.checked_add(i as u64);
            }
            if n <= overlap {
                return None;
            }
            pos = pos.checked_add((n - overlap) as u64)?;
        }
        None
    }
}

/// Resultado de um parser: tamanho, extensão e se houve verificação forte (CRC etc.).
pub(crate) struct Hit {
    pub(crate) len: u64,
    pub(crate) ext: &'static str,
    pub(crate) strong: bool,
}

type Parser = fn(&Reader<'_>) -> Option<Hit>;

struct Format {
    magic: &'static [u8],
    /// Offset da assinatura dentro do arquivo (ex.: `ftyp` fica no byte 4).
    at: usize,
    max: u64,
    parse: Parser,
}

const FORMATS: &[Format] = &[
    Format { magic: b"\xFF\xD8\xFF", at: 0, max: 128 * MIB, parse: jpeg },
    Format { magic: b"\x89PNG\r\n\x1a\n", at: 0, max: 512 * MIB, parse: png },
    Format { magic: b"GIF8", at: 0, max: 128 * MIB, parse: gif },
    Format { magic: b"BM", at: 0, max: 512 * MIB, parse: bmp },
    Format { magic: b"%PDF-", at: 0, max: 1024 * MIB, parse: pdf },
    Format { magic: b"PK\x03\x04", at: 0, max: 4096 * MIB, parse: zip },
    Format { magic: b"RIFF", at: 0, max: 4096 * MIB, parse: riff },
    Format { magic: b"ftyp", at: 4, max: 64 * 1024 * MIB, parse: isobmff },
    Format { magic: b"SQLite format 3\0", at: 0, max: 64 * 1024 * MIB, parse: sqlite },
    Format { magic: b"7z\xBC\xAF\x27\x1C", at: 0, max: 64 * 1024 * MIB, parse: sevenzip },
    Format { magic: b"\x1A\x45\xDF\xA3", at: 0, max: 64 * 1024 * MIB, parse: ebml },
    // Fase 2: formatos adicionais (crates/rk-carve/src/more.rs)
    Format { magic: b"II*\0", at: 0, max: 1024 * MIB, parse: more::tiff },
    Format { magic: b"MM\0*", at: 0, max: 1024 * MIB, parse: more::tiff },
    Format { magic: b"ID3", at: 0, max: 512 * MIB, parse: more::mp3 },
    Format { magic: b"\xFF\xFB", at: 0, max: 512 * MIB, parse: more::mp3 },
    Format { magic: b"\xFF\xF3", at: 0, max: 512 * MIB, parse: more::mp3 },
    Format { magic: b"fLaC", at: 0, max: 2048 * MIB, parse: more::flac },
    Format { magic: b"OggS\0\x02", at: 0, max: 4096 * MIB, parse: more::ogg },
    Format { magic: b"Rar!\x1A\x07", at: 0, max: 64 * 1024 * MIB, parse: more::rar },
    Format { magic: b"\x1F\x8B\x08", at: 0, max: 4096 * MIB, parse: more::gzip },
    Format { magic: b"BZh", at: 0, max: 4096 * MIB, parse: more::bzip2 },
    Format { magic: b"\xFD7zXZ\0", at: 0, max: 64 * 1024 * MIB, parse: more::xz },
    Format { magic: b"ustar", at: 257, max: 64 * 1024 * MIB, parse: more::tar },
    Format { magic: b"8BPS\0\x01", at: 0, max: 4096 * MIB, parse: more::psd },
    Format { magic: b"{\\rtf1", at: 0, max: 256 * MIB, parse: more::rtf },
    Format { magic: b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", at: 0, max: 4096 * MIB, parse: more::ole2 },
    Format { magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11", at: 0, max: 64 * 1024 * MIB, parse: more::asf },
    Format { magic: b"FLV\x01", at: 0, max: 64 * 1024 * MIB, parse: more::flv },
    Format { magic: b"MThd\0\0\0\x06", at: 0, max: 64 * MIB, parse: more::midi },
    Format { magic: b"!BDN", at: 0, max: 64 * 1024 * MIB, parse: more::pst },
    // Texto (crates/rk-carve/src/text.rs)
    Format { magic: b"<!DOCTYPE html", at: 0, max: 64 * MIB, parse: text::html },
    Format { magic: b"<!DOCTYPE HTML", at: 0, max: 64 * MIB, parse: text::html },
    Format { magic: b"<!doctype html", at: 0, max: 64 * MIB, parse: text::html },
    Format { magic: b"<html", at: 0, max: 64 * MIB, parse: text::html },
    Format { magic: b"<HTML", at: 0, max: 64 * MIB, parse: text::html },
    Format { magic: b"<?xml version=", at: 0, max: 256 * MIB, parse: text::xml },
    Format { magic: b"\xEF\xBB\xBF<?xml version=", at: 0, max: 256 * MIB, parse: text::xml },
    Format { magic: b"Return-Path: ", at: 0, max: 256 * MIB, parse: text::eml },
    Format { magic: b"Received: ", at: 0, max: 256 * MIB, parse: text::eml },
    Format { magic: b"Delivered-To: ", at: 0, max: 256 * MIB, parse: text::eml },
    Format { magic: b"MIME-Version: ", at: 0, max: 256 * MIB, parse: text::eml },
    Format { magic: b"From: ", at: 0, max: 256 * MIB, parse: text::eml },
    Format { magic: b"From ", at: 0, max: 16 * 1024 * MIB, parse: text::mbox },
    Format { magic: b"BEGIN:VCARD", at: 0, max: 64 * MIB, parse: text::vcard },
    Format { magic: b"BEGIN:VCALENDAR", at: 0, max: 64 * MIB, parse: text::ical },
];

// ------------------------------------------------------------------ parsers

fn jpeg(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 2u64;
    let mut saw_sos = false;
    let mut saw_frame = false;
    let mut guard = 0u32;
    loop {
        guard = guard.saturating_add(1);
        if guard > 100_000 || r.u8(pos)? != 0xFF {
            return None;
        }
        let mut m = r.u8(pos + 1)?;
        while m == 0xFF {
            pos += 1; // bytes de preenchimento
            m = r.u8(pos + 1)?;
        }
        match m {
            0xD9 => return (saw_sos && saw_frame).then_some(Hit { len: pos + 2, ext: "jpg", strong: false }),
            0xD0..=0xD7 | 0x01 => pos += 2,
            0xDA => {
                let l = u64::from(r.be16(pos + 2)?);
                if l < 2 {
                    return None;
                }
                saw_sos = true;
                // Dados entrópicos: avança até um marcador que não seja FF00 nem RSTn.
                pos = jpeg_entropy_end(r, pos + 2 + l)?;
            }
            0x00 => return None,
            _ => {
                if matches!(m, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
                    saw_frame = true;
                }
                let l = u64::from(r.be16(pos + 2)?);
                if l < 2 {
                    return None;
                }
                pos += 2 + l;
            }
        }
    }
}

fn png(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 8u64;
    let mut first = true;
    loop {
        let len = u64::from(r.be32(pos)?);
        if len > 0x7FFF_FFFF {
            return None;
        }
        let typ = r.bytes(pos + 4, 4)?;
        if first && typ != b"IHDR" {
            return None;
        }
        first = false;
        if !typ.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        let crc = r.be32(pos + 8 + len)?;
        if crc32_range(r, pos + 4, len + 4)? != crc {
            return None;
        }
        pos += 12 + len;
        if typ == b"IEND" {
            return Some(Hit { len: pos, ext: "png", strong: true });
        }
    }
}

fn gif(r: &Reader<'_>) -> Option<Hit> {
    let h = r.bytes(0, 6)?;
    if h != b"GIF87a" && h != b"GIF89a" {
        return None;
    }
    let flags = r.u8(10)?;
    let mut pos = 13u64;
    if flags & 0x80 != 0 {
        pos += 3 * (1u64 << ((flags & 7) + 1));
    }
    let skip_sub_blocks = |mut p: u64| -> Option<u64> {
        loop {
            let n = u64::from(r.u8(p)?);
            p += 1 + n;
            if n == 0 {
                return Some(p);
            }
        }
    };
    let mut frames = 0u32;
    loop {
        match r.u8(pos)? {
            0x3B => return (frames > 0).then_some(Hit { len: pos + 1, ext: "gif", strong: false }),
            0x21 => pos = skip_sub_blocks(pos + 2)?,
            0x2C => {
                let f = r.u8(pos + 9)?;
                pos += 10;
                if f & 0x80 != 0 {
                    pos += 3 * (1u64 << ((f & 7) + 1));
                }
                pos = skip_sub_blocks(pos + 1)?; // +1: LZW min code size
                frames = frames.saturating_add(1);
            }
            _ => return None,
        }
    }
}

fn bmp(r: &Reader<'_>) -> Option<Hit> {
    let size = u64::from(r.le32(2)?);
    let reserved = r.le32(6)?;
    let data_off = u64::from(r.le32(10)?);
    let dib = r.le32(14)?;
    if reserved != 0 || !matches!(dib, 12 | 40 | 52 | 56 | 108 | 124) || data_off < 14 + u64::from(dib) || data_off >= size || size < 30 {
        return None;
    }
    r.bytes(size - 1, 1)?; // o arquivo inteiro cabe na fonte
    Some(Hit { len: size, ext: "bmp", strong: false })
}

fn pdf(r: &Reader<'_>) -> Option<Hit> {
    // Fim = último "%%EOF" antes do próximo cabeçalho "%PDF-" (atualizações incrementais
    // geram vários %%EOF). Exige "startxref" antes do fim.
    let next = r.find(b"%PDF-", 5, r.max).unwrap_or(r.max);
    let mut end = None;
    let mut p = 5u64;
    while let Some(e) = r.find(b"%%EOF", p, next) {
        end = Some(e + 5);
        p = e + 5;
    }
    let mut end = end?;
    // Inclui o fim de linha após %%EOF, se houver.
    for _ in 0..2 {
        match r.u8(end) {
            Some(b'\r' | b'\n') => end += 1,
            _ => break,
        }
    }
    r.find(b"startxref", 0, end)?;
    Some(Hit { len: end, ext: "pdf", strong: false })
}

fn zip(r: &Reader<'_>) -> Option<Hit> {
    // Procura o "End of Central Directory" cujo diretório central aponta de volta
    // para um conjunto coerente a partir do início deste arquivo.
    let mut p = 4u64;
    loop {
        let e = r.find(b"PK\x05\x06", p, r.max)?;
        let cd_size = u64::from(r.le32(e + 12)?);
        let cd_off = u64::from(r.le32(e + 16)?);
        let comment = u64::from(r.be16(e + 20).map(u16::swap_bytes)?);
        if cd_off.checked_add(cd_size) == Some(e) && r.bytes(cd_off, 4)? == b"PK\x01\x02" {
            let head = r.bytes(0, usize::try_from(e.min(MIB)).ok()?)?;
            let has = |s: &[u8]| head.windows(s.len()).any(|w| w == s);
            let ext = if has(b"word/") {
                "docx"
            } else if has(b"xl/") {
                "xlsx"
            } else if has(b"ppt/") {
                "pptx"
            } else if has(b"application/vnd.oasis.opendocument.text") {
                "odt"
            } else if has(b"application/vnd.oasis.opendocument.spreadsheet") {
                "ods"
            } else if has(b"application/epub+zip") {
                "epub"
            } else if has(b"AndroidManifest.xml") {
                "apk"
            } else if has(b"META-INF/MANIFEST.MF") {
                "jar"
            } else {
                "zip"
            };
            return Some(Hit { len: e + 22 + comment, ext, strong: true });
        }
        p = e + 4;
    }
}

fn riff(r: &Reader<'_>) -> Option<Hit> {
    let size = u64::from(r.le32(4)?) + 8;
    let ext = match r.bytes(8, 4)?.as_slice() {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        b"WEBP" => "webp",
        _ => return None,
    };
    // Valida os chunks de topo até o fim declarado.
    let mut p = 12u64;
    while p + 8 <= size {
        let id = r.bytes(p, 4)?;
        if !id.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
            return None;
        }
        let l = u64::from(r.le32(p + 4)?);
        p += 8 + l + (l & 1);
    }
    if p != size && p != size + 1 {
        return None;
    }
    r.bytes(size - 1, 1)?;
    Some(Hit { len: size, ext, strong: false })
}

fn isobmff(r: &Reader<'_>) -> Option<Hit> {
    let brand = r.bytes(8, 4)?;
    let ext = match brand.as_slice() {
        b"qt  " => "mov",
        b"heic" | b"heix" | b"mif1" | b"msf1" | b"hevc" => "heic",
        b"M4A " | b"M4B " => "m4a",
        b"3gp4" | b"3gp5" | b"3gp6" | b"3g2a" => "3gp",
        b"avif" => "avif",
        b"crx " => "cr3",
        _ => "mp4",
    };
    let mut p = 0u64;
    let (mut moov, mut mdat, mut meta) = (false, false, false);
    let mut guard = 0u32;
    loop {
        guard = guard.saturating_add(1);
        if guard > 10_000 {
            return None;
        }
        let Some(sz32) = r.be32(p) else { break };
        let Some(typ) = r.bytes(p + 4, 4) else { break };
        if !typ.iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ' || *c == 0xA9) {
            break;
        }
        let size = match sz32 {
            0 => return None, // "até o fim do arquivo": tamanho desconhecido no carving
            1 => r.be64(p + 8)?,
            s => u64::from(s),
        };
        if size < 8 {
            break;
        }
        match typ.as_slice() {
            b"moov" => moov = true,
            b"mdat" => mdat = true,
            b"meta" => meta = true,
            _ => {}
        }
        let next = p.checked_add(size)?;
        if next > r.max {
            return None;
        }
        r.bytes(next - 1, 1)?;
        p = next;
    }
    let ok = (moov && mdat) || (ext == "heic" || ext == "avif") && meta && mdat;
    ok.then_some(Hit { len: p, ext, strong: false })
}

fn sqlite(r: &Reader<'_>) -> Option<Hit> {
    let ps = match r.be16(16)? {
        1 => 65_536u64,
        v if (512..=32_768).contains(&v) && v.is_power_of_two() => u64::from(v),
        _ => return None,
    };
    let pages = u64::from(r.be32(28)?);
    if pages == 0 {
        return None;
    }
    let len = ps.checked_mul(pages)?;
    r.bytes(len - 1, 1)?;
    Some(Hit { len, ext: "sqlite", strong: false })
}

fn sevenzip(r: &Reader<'_>) -> Option<Hit> {
    let start_crc = r.le32(8)?;
    let hdr = r.bytes(12, 20)?;
    if crc32(&hdr) != start_crc {
        return None;
    }
    let off = r.le64(12)?;
    let size = r.le64(20)?;
    let len = 32u64.checked_add(off)?.checked_add(size)?;
    r.bytes(len - 1, 1)?;
    Some(Hit { len, ext: "7z", strong: true })
}

/// Lê um inteiro de tamanho variável EBML; retorna (valor, bytes usados).
fn ebml_vint(r: &Reader<'_>, p: u64, keep_marker: bool) -> Option<(u64, u64)> {
    let first = r.u8(p)?;
    let n = first.leading_zeros() as u64 + 1;
    if n > 8 {
        return None;
    }
    let mut v = if keep_marker { u64::from(first) } else { u64::from(first) & ((1u64 << (8 - n)) - 1) };
    for i in 1..n {
        v = (v << 8) | u64::from(r.u8(p + i)?);
    }
    Some((v, n))
}

fn ebml(r: &Reader<'_>) -> Option<Hit> {
    // Cabeçalho EBML e em seguida o elemento Segment (0x18538067) com tamanho.
    let (_, idl) = ebml_vint(r, 0, true)?;
    let (hsize, hl) = ebml_vint(r, idl, false)?;
    let seg = idl + hl + hsize;
    let head = r.bytes(idl + hl, usize::try_from(hsize.min(256)).ok()?)?;
    let ext = if head.windows(4).any(|w| w == b"webm") { "webm" } else { "mkv" };
    let (id, il) = ebml_vint(r, seg, true)?;
    if id != 0x1853_8067 {
        return None;
    }
    let (ssize, sl) = ebml_vint(r, seg + il, false)?;
    if ssize >= (1u64 << (7 * sl)) - 1 {
        return None; // tamanho "desconhecido" (gravação ao vivo)
    }
    let len = seg + il + sl + ssize;
    r.bytes(len - 1, 1)?;
    Some(Hit { len, ext, strong: false })
}

pub(crate) fn crc32_update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    c
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, data)
}

/// CRC32 de `len` bytes a partir de `off`, lido em blocos (memória constante).
pub(crate) fn crc32_range(r: &Reader<'_>, off: u64, len: u64) -> Option<u32> {
    let mut c = 0xFFFF_FFFFu32;
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(MIB);
        let b = r.bytes(off.checked_add(done)?, usize::try_from(n).ok()?)?;
        c = crc32_update(c, &b);
        done += n;
    }
    Some(!c)
}

/// Fim dos dados entrópicos de um JPEG: posição do próximo marcador real
/// (ignora FF00 de preenchimento e marcadores RSTn), lendo em blocos.
fn jpeg_entropy_end(r: &Reader<'_>, mut p: u64) -> Option<u64> {
    const B: u64 = 256 * 1024;
    loop {
        let n = (r.max.checked_sub(p)?).min(B);
        if n < 2 {
            return None;
        }
        let blk = r.bytes(p, usize::try_from(n).ok()?)?;
        let mut i = 0usize;
        while i + 1 < blk.len() {
            if blk.get(i) == Some(&0xFF) {
                let nx = *blk.get(i + 1)?;
                if !(nx == 0x00 || nx == 0xFF || (0xD0..=0xD7).contains(&nx)) {
                    return p.checked_add(i as u64);
                }
            }
            i += 1;
        }
        p = p.checked_add(n - 1)?; // sobrepõe 1 byte para não perder FF na borda
    }
}

// ------------------------------------------------------------------ motor

#[derive(Debug, Clone)]
pub struct CarveOptions {
    /// Alinhamento dos candidatos (512 = início de setor; 1 = qualquer byte, lento).
    pub align: u64,
    /// Offset onde começar (retomada de sessão).
    pub start: u64,
    /// Faixas [início, fim) ocupadas por arquivos vivos: não procuramos inícios de
    /// arquivo dentro delas ("só espaço livre"). Ordenadas e sem sobreposição.
    pub skip: Vec<(u64, u64)>,
    /// Início de cada volume na fonte (para traduzir números de bloco do ext2/3).
    /// Vazio = a própria fonte é o volume (offset 0).
    pub volume_starts: Vec<u64>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self { align: 512, start: 0, skip: Vec::new(), volume_starts: Vec::new() }
    }
}

/// Teto de blocos de ponteiros indexados e de candidatos a nova tentativa.
const MAX_PTR_INDEX: usize = 500_000;
/// Teto de tentativas de parser na segunda passada.
const MAX_RETRY_PARSES: u32 = 50_000;
const MAX_RETRIES: usize = 200_000;
/// Reparos de JPEG partido por varredura (cada um lê até 16 MiB adiante).
const MAX_JPEG_REPAIRS: u32 = 512;

/// Se `b` parece um bloco de ponteiros do ext2/3, devolve a lista de ponteiros:
/// valores u32 não nulos, distintos, menores que `max_block`, em poucas sequências
/// contínuas, seguidos só de zeros. Dados comuns quase nunca têm essa forma.
fn pointer_list(b: &[u8], max_block: u64) -> Option<Vec<u32>> {
    let first = u32::from_le_bytes(b.get(..4)?.try_into().ok()?);
    let second = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?);
    if first == 0 || second == 0 || u64::from(first) >= max_block || u64::from(second) >= max_block {
        return None; // filtro rápido
    }
    let mut out: Vec<u32> = Vec::new();
    let mut runs = 0usize;
    let mut ended = false;
    for w in b.chunks_exact(4) {
        let v = rk_core::bytes::u32_at(w, 0).unwrap_or(0);
        if ended {
            if v != 0 {
                return None;
            }
            continue;
        }
        if v == 0 {
            ended = true;
            continue;
        }
        if u64::from(v) >= max_block {
            return None;
        }
        if out.last().and_then(|l| l.checked_add(1)) != Some(v) {
            runs += 1;
        }
        out.push(v);
    }
    // Poucas sequências (arquivo pouco fragmentado) e nenhum bloco repetido.
    if out.len() < 2 || runs > (out.len() / 4).max(2) {
        return None;
    }
    let mut sorted = out.clone();
    sorted.sort_unstable();
    sorted.dedup();
    (sorted.len() == out.len()).then_some(out)
}

/// Normaliza faixas: ordena, descarta vazias e junta as que se tocam.
pub fn merge_ranges(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.retain(|(a, b)| b > a);
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (a, b) in v {
        match out.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// O bloco em `off` parece um bloco indireto do ext2/3? (ponteiros u32 consecutivos
/// seguidos só de zeros). Muito improvável em dados de verdade.
fn looks_indirect(src: &dyn BlockSource, file_start: u64, bs: u64) -> bool {
    let Some(off) = file_start.checked_add(12 * bs) else { return false };
    let Ok(n) = usize::try_from(bs) else { return false };
    let mut b = vec![0u8; n];
    if src.read_exact_at(off, &mut b).is_err() {
        return false;
    }
    let mut prev: Option<u32> = None;
    let mut ended = false;
    let mut count = 0usize;
    for w in b.chunks_exact(4) {
        let v = rk_core::bytes::u32_at(w, 0).unwrap_or(0);
        if ended {
            if v != 0 {
                return false;
            }
            continue;
        }
        if v == 0 {
            ended = true;
            continue;
        }
        if let Some(p) = prev {
            if p.checked_add(1) != Some(v) {
                return false;
            }
        }
        prev = Some(v);
        count += 1;
    }
    let Some(last) = prev else { return false };
    let first = u64::from(last).saturating_sub(count as u64 - 1);
    // O 1º ponteiro é o número (no sistema de arquivos) do bloco logo após o indireto,
    // que fica 13 blocos depois do início do arquivo; o volume não pode começar
    // depois do arquivo: first ≤ início/bs + 13. Blocos 0–12 de um volume são metadados.
    let plausible = first >= 13 && first <= file_start / bs + 13;
    // Um único ponteiro seguido de zeros é fraco demais sozinho: exige o encaixe exato
    // quando o volume começa no início da fonte.
    plausible && (count >= 2 || first == file_start / bs + 13)
}

/// Varre a fonte inteira procurando arquivos por assinatura.
/// `progress` recebe (bytes processados, total).
/// `progress(feito, total)` devolve `false` para interromper (pausar/cancelar); a
/// varredura então para no início do bloco atual e `ScanResult` traz o que achou até ali.
/// Use [`CarveOptions::start`] para retomar a partir de um checkpoint.
pub fn carve(src: &dyn BlockSource, opts: &CarveOptions, progress: impl FnMut(u64, u64) -> bool) -> ScanResult {
    carve_visit(src, opts, progress, &mut |_, _| {})
}

/// Como [`carve`], mas entrega cada trecho lido a `visit(offset, bytes)` (uma vez
/// por trecho, sem sobreposição), para outras buscas aproveitarem a mesma leitura
/// do disco (ex.: registros de uma MFT anterior a uma formatação).
pub fn carve_visit(
    src: &dyn BlockSource,
    opts: &CarveOptions,
    mut progress: impl FnMut(u64, u64) -> bool,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> ScanResult {
    text::reset();
    let total = src.len_bytes();
    let align = opts.align.max(1);
    let cached = CachedSourceRef::new(src);
    let mut out = Out::new();
    let block = 4 * MIB;
    let max_magic = FORMATS.iter().map(|f| f.at + f.magic.len()).max().unwrap_or(16);
    let mut pos = opts.start.checked_div(align).unwrap_or(0).saturating_mul(align);
    let skip = &opts.skip;
    let mut skip_i = skip.partition_point(|&(_, b)| b <= pos);
    let mut buf = vec![0u8; usize::try_from(block).unwrap_or(4 << 20) + max_magic];
    // Blocos de ponteiros do ext2/3 vistos no caminho: (tamanho do bloco, 1º ponteiro) → offsets.
    let mut ptr_index: std::collections::HashMap<(u64, u32), Vec<u64>> = std::collections::HashMap::new();
    let mut ptr_count = 0usize;
    // Candidatos para nova tentativa com o mapa de blocos: (offset, formato, entrada atual).
    let mut retries: Vec<(u64, usize, Option<usize>)> = Vec::new();
    // JPEG partido em dois: tentativas de decodificação e de reparo (cada reparo lê até 16 MiB).
    // Bytes decodificados ao todo nos reparos de JPEG partido (~4 min no pior caso).
    let mut jpeg_budget: u64 = 8 << 30;
    let mut jpeg_repairs: u32 = 0;
    let prof = rk_block::readahead::profile_for(&src.info());
    let read_len = buf.len();
    rk_block::readahead::with_read_ahead(src, read_len, prof, |ra| {
        while pos < total {
            if !progress(pos, total) {
                out.res.stopped_at = Some(pos);
                return;
            }
            // O trecho lido vira o buffer atual; o anterior volta para as threads de leitura.
            let got = ra.read(pos, block).map(|v| {
                let n = v.len();
                let old = std::mem::replace(&mut buf, v);
                ra.recycle(old);
                n
            });
            let n = match got {
                Ok(n) if n > 0 => n,
                Ok(_) => break,
                Err(e) => {
                    out.res.warnings.push(format!("leitura falhou em {pos}: {e}; pulando 4 MiB"));
                    pos = pos.saturating_add(block);
                    continue;
                }
            };
            let scan_len = (n as u64).min(block);
            if let Some(chunk) = buf.get(..usize::try_from(scan_len).unwrap_or(0)) {
                visit(pos, chunk);
            }
            // Indexa blocos de ponteiros (1 KiB e 4 KiB) deste trecho.
            for bs in [4096u64, 1024] {
                let mut k = (bs - pos % bs) % bs;
                while k + bs <= scan_len && ptr_count < MAX_PTR_INDEX {
                    let (Ok(a), Ok(b)) = (usize::try_from(k), usize::try_from(k + bs)) else { break };
                    if let Some(list) = buf.get(a..b).and_then(|blk| pointer_list(blk, total / bs + 1)) {
                        if let Some(&first) = list.first() {
                            ptr_index.entry((bs, first)).or_default().push(pos + k);
                            ptr_count += 1;
                        }
                    }
                    k += bs;
                }
            }
            let mut rel = 0u64;
            let mut jumped_to: Option<u64> = None;
            while rel < scan_len {
                let abs = pos + rel;
                // Espaço ocupado por arquivo vivo: pula até o fim da faixa.
                while skip.get(skip_i).is_some_and(|&(_, b)| b <= abs) {
                    skip_i += 1;
                }
                if let Some(&(a, b)) = skip.get(skip_i) {
                    if a <= abs {
                        jumped_to = Some(b.div_ceil(align).saturating_mul(align));
                    }
                }
                let i = usize::try_from(rel).unwrap_or(usize::MAX);
                let n_formats = if jumped_to.is_some() { 0 } else { FORMATS.len() };
                for (fi, f) in FORMATS.iter().enumerate().take(n_formats) {
                    let s = i + f.at;
                    if buf.get(..n).and_then(|b| b.get(s..s + f.magic.len())) != Some(f.magic) {
                        continue;
                    }
                    // PhotoRec: se no 13º bloco houver um bloco indireto do ext2/3,
                    // lê o arquivo pulando os blocos de ponteiros.
                    let mut found = None;
                    if f.magic.len() >= 3 {
                        for bs in [4096u64, 1024, 2048] {
                            if abs.is_multiple_of(bs) && abs.saturating_add(13 * bs) <= total && looks_indirect(&cached, abs, bs) {
                                let lay = Layout::Ext2Indirect { bs };
                                found = try_parse(&cached, f, abs, total, &lay).map(|h| (h, lay));
                                break;
                            }
                        }
                    }
                    if found.is_none() {
                        found = try_parse(&cached, f, abs, total, &Layout::Linear).map(|h| (h, Layout::Linear));
                    }
                    // JPEG: confere decodificando; se os dados quebram no meio, tenta remontar
                    // os dois pedaços (o 2º vem depois de uma lacuna de outros dados).
                    let mut jump_override = None;
                    if fi == 0 && !matches!(found, Some((_, Layout::Ext2Indirect { .. }))) {
                        let check = match &found {
                            Some((hit, _)) => jpegdec::check(&cached, abs, hit.len),
                            None => jpegdec::Check::Broken(0),
                        };
                        match (check, found.as_mut()) {
                            (jpegdec::Check::Ok(len), Some((hit, _))) if len == hit.len => hit.strong = true,
                            (jpegdec::Check::Broken(_), _) if jpeg_repairs < MAX_JPEG_REPAIRS && jpeg_budget > 0 => {
                                jpeg_repairs += 1;
                                let unit = if abs.is_multiple_of(4096) { 4096 } else { 512 };
                                let max = f.max.min(total - abs);
                                if let Some(r) = jpegdec::repair(&cached, abs, unit, max, &mut jpeg_budget) {
                                    let mut offs = Vec::new();
                                    for &(start, len) in &r.pieces {
                                        offs.extend((0..len.div_ceil(unit)).map(|k| start + k * unit));
                                    }
                                    let cut = r.pieces.first().map_or(0, |p| p.1);
                                    jump_override = Some(abs + cut);
                                    found = Some((
                                        Hit { len: r.len, ext: "jpg", strong: false },
                                        Layout::Blocks { bs: unit, offs: std::rc::Rc::new(offs) },
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    let Some((hit, layout)) = found else {
                        // Falhou: talvez fragmentado no ext2/3. Tenta de novo no fim, com o índice.
                        if f.magic.len() >= 3 && retries.len() < MAX_RETRIES {
                            retries.push((abs, fi, None));
                        }
                        continue;
                    };
                    let Some(id) = out.add(abs, &hit, &layout) else { continue };
                    if !hit.strong && retries.len() < MAX_RETRIES {
                        retries.push((abs, fi, Some(id)));
                    }
                    // Não procura assinaturas dentro do arquivo encontrado (evita miniaturas
                    // embutidas e duplicatas): pula para o fim, alinhado.
                    let end = match (jump_override, layout.runs(abs, hit.len).and_then(|r| r.last().cloned())) {
                        // Remontado: a lacuna entre os pedaços ainda tem de ser varrida.
                        (Some(e), _) => e,
                        (None, Some(Run::Data { offset, len })) if layout == Layout::Linear || offset > abs => offset.saturating_add(len),
                        _ => abs.saturating_add(hit.len),
                    };
                    jumped_to = Some(end.div_ceil(align).saturating_mul(align));
                    break;
                }
                if let Some(next) = jumped_to.take() {
                    if next >= pos + scan_len {
                        pos = next;
                        rel = u64::MAX;
                        break;
                    }
                    rel = next - pos;
                } else {
                    rel += align;
                }
            }
            if rel != u64::MAX {
                pos = pos.saturating_add(scan_len);
            }
        }
    });
    if out.res.stopped_at.is_some() {
        return out.res;
    }
    // Segunda chance: reconstrói pelo bloco indireto (fragmentos fora de ordem).
    let starts: Vec<u64> = if opts.volume_starts.is_empty() { vec![0] } else { opts.volume_starts.clone() };
    let mut parses = 0u32;
    'retries: for (abs, fi, existing) in retries {
        let Some(f) = FORMATS.get(fi) else { continue };
        'found: for &vs in &starts {
            for bs in [4096u64, 1024] {
                let Some(rel) = abs.checked_sub(vs) else { continue };
                if rel % bs != 0 {
                    continue;
                }
                // O 13º bloco de dados fica logo após os 12 diretos, contíguos ao início.
                let Some(first) = u32::try_from(rel / bs + 12).ok() else { continue };
                let Some(cands) = ptr_index.get(&(bs, first)) else { continue };
                for &ind in cands.iter().take(8) {
                    let mut blk = vec![0u8; usize::try_from(bs).unwrap_or(4096)];
                    if cached.read_exact_at(ind, &mut blk).is_err() {
                        continue;
                    }
                    let Some(list) = pointer_list(&blk, total / bs + 1) else { continue };
                    let mut offs: Vec<u64> = (0..12).map(|k| abs + k * bs).collect();
                    offs.extend(list.iter().filter_map(|&p| vs.checked_add(u64::from(p).checked_mul(bs)?)));
                    if offs.iter().any(|&o| o.saturating_add(bs) > total) {
                        continue;
                    }
                    let lay = Layout::Blocks { bs, offs: std::rc::Rc::new(offs) };
                    parses += 1;
                    if parses > MAX_RETRY_PARSES {
                        out.res.warnings.push("muitos candidatos fragmentados: parte não foi reconstruída".into());
                        break 'retries;
                    }
                    if let Some(hit) = try_parse(&cached, f, abs, total, &lay) {
                        match existing {
                            Some(id) => out.replace(id, abs, &hit, &lay),
                            None => {
                                out.add(abs, &hit, &lay);
                            }
                        }
                        break 'found;
                    }
                }
            }
        }
    }
    let _ = progress(total, total);
    out.res
}

/// Roda o parser de `f` em `abs` com o mapa `layout`, contendo pânicos.
fn try_parse(src: &dyn BlockSource, f: &Format, abs: u64, total: u64, layout: &Layout) -> Option<Hit> {
    let max = f.max.min(total.checked_sub(abs)?).min(layout.max_len());
    let r = Reader { src, base: abs, max, layout: layout.clone() };
    let hit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (f.parse)(&r))).ok().flatten()?;
    (hit.len > 0).then_some(hit)
}

/// Monta o resultado do carving (pastas por extensão).
struct Out {
    res: ScanResult,
    folders: Vec<(&'static str, usize)>,
}

impl Out {
    fn new() -> Self {
        let mut res = ScanResult::default();
        res.entries.push(Entry {
            id: 0,
            parent: None,
            name: "[Carving]".into(),
            is_dir: true,
            size: 0,
            mtime: None,
            origin: Origin::Carved,
            confidence: Confidence::Medium,
            content: Content::None,
            source: "carve".into(),
        });
        Self { res, folders: Vec::new() }
    }

    fn folder(&mut self, ext: &'static str) -> usize {
        if let Some((_, id)) = self.folders.iter().find(|(e, _)| *e == ext) {
            return *id;
        }
        let id = self.res.entries.len();
        self.res.entries.push(Entry {
            id,
            parent: Some(0),
            name: ext.to_string(),
            is_dir: true,
            size: 0,
            mtime: None,
            origin: Origin::Carved,
            confidence: Confidence::Medium,
            content: Content::None,
            source: "carve".into(),
        });
        self.folders.push((ext, id));
        id
    }

    fn entry(&mut self, id: usize, abs: u64, hit: &Hit, layout: &Layout) -> Option<Entry> {
        let runs = layout.runs(abs, hit.len)?;
        let parent = self.folder(hit.ext);
        Some(Entry {
            id,
            parent: Some(parent),
            name: format!("f{abs:012}.{}", hit.ext),
            is_dir: false,
            size: hit.len,
            mtime: None,
            origin: Origin::Carved,
            confidence: if hit.strong { Confidence::High } else { Confidence::Medium },
            content: Content::Runs(runs),
            source: "carve".into(),
        })
    }

    fn add(&mut self, abs: u64, hit: &Hit, layout: &Layout) -> Option<usize> {
        self.folder(hit.ext); // cria a pasta ANTES de reservar o id do arquivo
        let id = self.res.entries.len();
        let e = self.entry(id, abs, hit, layout)?;
        self.res.entries.push(e);
        Some(id)
    }

    fn replace(&mut self, id: usize, abs: u64, hit: &Hit, layout: &Layout) {
        if let Some(e) = self.entry(id, abs, hit, layout) {
            if let Some(slot) = self.res.entries.get_mut(id) {
                *slot = e;
            }
        }
    }
}

/// Cache local para as muitas leituras pequenas dos parsers.
struct CachedSourceRef<'a> {
    inner: CachedSource<Borrowed<'a>>,
}
impl<'a> CachedSourceRef<'a> {
    fn new(src: &'a dyn BlockSource) -> Self {
        Self { inner: CachedSource::new(Borrowed(src), 64 * 1024, 64) }
    }
}
impl BlockSource for CachedSourceRef<'_> {
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, rk_block::ReadError> {
        self.inner.read_at(offset, buf)
    }
    fn info(&self) -> rk_block::SourceInfo {
        self.inner.info()
    }
}
struct Borrowed<'a>(&'a dyn BlockSource);
impl BlockSource for Borrowed<'_> {
    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.0.len_bytes()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, rk_block::ReadError> {
        self.0.read_at(offset, buf)
    }
    fn info(&self) -> rk_block::SourceInfo {
        self.0.info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_known() {
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    }
}
