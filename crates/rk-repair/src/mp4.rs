//! Reconstrói o índice (`moov`) de um MP4/MOV que ficou sem ele: gravação interrompida,
//! bateria que acabou, arquivo recuperado sem o fim.
//!
//! O índice diz onde está cada quadro e como decodificá-lo. A parte "como" (codec,
//! resolução, parâmetros) vem de um vídeo íntegro da mesma câmera; a parte "onde" é
//! refeita percorrendo os dados. Os dados em si são copiados sem alteração.

use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::aac;
use crate::nal::{Codec, Hevc, Nal, Poc, Slice, H264};
use crate::{u32s, us, Error, Notes};

/// Maior `moov` aceito na referência.
const MAX_MOOV: u64 = 256 << 20;
const MAX_SAMPLES: usize = 20_000_000;
/// Quanto dado desconhecido pode haver entre duas amostras.
const MAX_GAP: u64 = 64 << 20;
/// Um quadro pode ser até tantas vezes maior que o maior da referência (com um piso).
const FRAME_RATIO: u64 = 8;
const MIN_FRAME_LIMIT: u64 = 512 << 10;
const MAX_NALS_PER_FRAME: usize = 4096;

// ------------------------------------------------------------ leitura

/// Leitura posicional com janela, para andar pelos dados sem carregar o arquivo.
pub struct Window<R> {
    r: R,
    len: u64,
    at: u64,
    buf: Vec<u8>,
}

impl<R: Read + Seek> Window<R> {
    const SIZE: usize = 1 << 20;

    pub fn new(mut r: R) -> io::Result<Self> {
        let len = r.seek(SeekFrom::End(0))?;
        Ok(Window { r, len, at: 0, buf: Vec::new() })
    }

    pub fn size(&self) -> u64 {
        self.len
    }

    /// Até `n` bytes em `pos` (menos no fim do arquivo).
    pub fn peek(&mut self, pos: u64, n: usize) -> io::Result<&[u8]> {
        let want = us(self.len.saturating_sub(pos)).min(n);
        let have = pos >= self.at && pos - self.at + want as u64 <= self.buf.len() as u64;
        if !have {
            let size = Self::SIZE.max(want);
            let size = us(self.len.saturating_sub(pos)).min(size);
            self.buf.resize(size, 0);
            self.at = pos;
            self.r.seek(SeekFrom::Start(pos))?;
            if let Err(e) = self.r.read_exact(&mut self.buf) {
                self.buf.clear();
                return Err(e);
            }
        }
        let o = us(pos - self.at);
        Ok(self.buf.get(o..o + want).unwrap_or_default())
    }

    pub fn into_inner(self) -> R {
        self.r
    }
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn be64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

type FourCc = [u8; 4];

/// Átomos de um trecho em memória: (tipo, átomo inteiro, conteúdo).
fn atoms(d: &[u8]) -> Vec<(FourCc, &[u8], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let (Some(n), Some(t)) = (be32(d, at), d.get(at + 4..at + 8).and_then(|t| FourCc::try_from(t).ok())) {
        let (size, head) = match n {
            0 => (d.len() - at, 8),
            1 => (be64(d, at + 8).and_then(|v| usize::try_from(v).ok()).unwrap_or(0), 16),
            n => (n as usize, 8),
        };
        let Some(all) = at.checked_add(size).and_then(|e| d.get(at..e)).filter(|_| size >= head) else { break };
        out.push((t, all, all.get(head..).unwrap_or_default()));
        at += size;
    }
    out
}

fn child<'a>(d: &'a [u8], t: &FourCc) -> Option<&'a [u8]> {
    atoms(d).into_iter().find(|a| &a.0 == t).map(|a| a.2)
}

fn child_raw<'a>(d: &'a [u8], t: &FourCc) -> Option<&'a [u8]> {
    atoms(d).into_iter().find(|a| &a.0 == t).map(|a| a.1)
}

/// Um átomo do nível de cima do arquivo.
#[derive(Debug, Clone, Copy)]
struct Top {
    kind: FourCc,
    at: u64,
    head: u64,
    /// Tamanho declarado (pode passar do fim do arquivo); 0 = até o fim.
    size: u64,
}

fn printable(t: &FourCc) -> bool {
    t.iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ' || *c == 0xA9)
}

fn top_level<R: Read + Seek>(w: &mut Window<R>) -> io::Result<Vec<Top>> {
    let mut out = Vec::new();
    let mut at = 0u64;
    while out.len() < 10_000 {
        let h = w.peek(at, 16)?;
        let (Some(n), Some(kind)) = (be32(h, 0), h.get(4..8).and_then(|t| FourCc::try_from(t).ok())) else { break };
        if !printable(&kind) {
            break;
        }
        let (size, head) = match n {
            0 => (0, 8),
            1 => (be64(h, 8).unwrap_or(0), 16),
            n => (u64::from(n), 8),
        };
        out.push(Top { kind, at, head, size });
        if size < head {
            break;
        }
        match at.checked_add(size) {
            Some(e) if e < w.size() => at = e,
            _ => break,
        }
    }
    Ok(out)
}

// ------------------------------------------------------------ referência

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// H.264 ou HEVC com prefixo de tamanho de `n` bytes.
    Nal(Codec, usize),
    /// Quadro com tamanho próprio e marca "icpf".
    ProRes,
    /// Um JPEG por quadro.
    Mjpeg,
    Aac(aac::Config),
    /// Amostras de tamanho fixo (bytes por instante) e tamanho típico do bloco.
    Pcm {
        frame: u64,
        chunk: u64,
    },
    /// Metadados e outros: reconhecida, mas não reconstruída.
    Other,
}

impl Kind {
    fn video(&self) -> bool {
        matches!(self, Kind::Nal(..) | Kind::ProRes | Kind::Mjpeg)
    }
}

/// Trilha da referência, com o que é reaproveitado.
#[derive(Debug, Clone)]
struct Track {
    kind: Kind,
    fourcc: String,
    /// Átomos copiados como estão.
    tkhd: Vec<u8>,
    hdlr: Vec<u8>,
    media_head: Vec<u8>,
    dinf: Vec<u8>,
    stsd: Vec<u8>,
    mdhd: Vec<u8>,
    timescale: u32,
    delta: u32,
    /// Maior amostra da referência.
    max_sample: u64,
    /// Início da trilha na linha do tempo (atraso do codificador de áudio).
    priming: u64,
}

pub struct Reference {
    ftyp: Vec<u8>,
    mvhd: Vec<u8>,
    timescale: u32,
    tracks: Vec<Track>,
}

fn sample_entry_extensions(entry: &[u8], video: bool) -> &[u8] {
    // entry: conteúdo da entrada (depois de tamanho e tipo).
    if video {
        return entry.get(78..).unwrap_or_default();
    }
    let version = entry.get(8..10).and_then(|v| v.try_into().ok()).map_or(0, u16::from_be_bytes);
    let skip = match version {
        1 => 28 + 16,
        2 => 28 + 36,
        _ => 28,
    };
    entry.get(skip..).unwrap_or_default()
}

/// `AudioSpecificConfig` dentro do `esds` (ou do `wave` do QuickTime).
fn audio_config(ext: &[u8]) -> Option<aac::Config> {
    let esds = child(ext, b"esds").or_else(|| child(child(ext, b"wave")?, b"esds"))?;
    let mut d = esds.get(4..)?;
    // Descritores: tag, tamanho em até 4 bytes de 7 bits.
    loop {
        let tag = *d.first()?;
        let mut n = 0usize;
        let mut i = 1;
        loop {
            let b = *d.get(i)?;
            n = (n << 7) | usize::from(b & 0x7F);
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
            if i > 4 {
                return None;
            }
        }
        let body = d.get(i..)?;
        match tag {
            3 => {
                let flags = *body.get(2)?;
                let mut o = 3;
                if flags & 0x80 != 0 {
                    o += 2;
                }
                if flags & 0x40 != 0 {
                    o += 1 + usize::from(*body.get(3)?);
                }
                if flags & 0x20 != 0 {
                    o += 2;
                }
                d = body.get(o..)?;
            }
            4 => d = body.get(13..)?,
            5 => return aac::Config::parse(body.get(..n)?),
            _ => return None,
        }
    }
}

/// Valor mais comum de uma tabela de pares (quantidade, valor).
fn most_common(pairs: impl Iterator<Item = (u64, u64)>) -> Option<u64> {
    let mut m = std::collections::HashMap::<u64, u64>::new();
    for (n, v) in pairs {
        let e = m.entry(v).or_default();
        *e = e.saturating_add(n);
    }
    m.into_iter().max_by_key(|&(v, n)| (n, v)).map(|x| x.0)
}

/// `media_time` de uma lista de edição com um só trecho.
fn priming(trak: &[u8]) -> u64 {
    let Some(b) = child(trak, b"edts").and_then(|e| child(e, b"elst")) else { return 0 };
    if be32(b, 4) != Some(1) {
        return 0;
    }
    let t = if b.first() == Some(&1) { be64(b, 16) } else { be32(b, 12).map(u64::from) };
    // Só atrasos pequenos são do codificador; -1 (vazio) e cortes ficam de fora.
    t.filter(|t| *t <= 4096).unwrap_or(0)
}

fn track(trak: &[u8]) -> Option<Track> {
    let mdia = child(trak, b"mdia")?;
    let mdhd = child_raw(mdia, b"mdhd")?;
    let body = child(mdia, b"mdhd")?;
    let timescale = if body.first()? == &1 { be32(body, 20)? } else { be32(body, 12)? };
    if timescale == 0 {
        return None;
    }
    let hdlr = child_raw(mdia, b"hdlr")?;
    let handler = child(mdia, b"hdlr")?.get(8..12)?;
    let minf = child(mdia, b"minf")?;
    let stbl = child(minf, b"stbl")?;
    let stsd = child(stbl, b"stsd")?;
    let (fourcc, _, entry) = atoms(stsd.get(8..)?).into_iter().next()?;
    let video = handler == b"vide";
    let ext = sample_entry_extensions(entry, video);
    let table = |t: &FourCc, width: usize| -> Vec<Vec<u64>> {
        let Some(b) = child(stbl, t) else { return Vec::new() };
        let n = be32(b, 4).unwrap_or(0) as usize;
        b.get(8..)
            .unwrap_or_default()
            .chunks_exact(width * 4)
            .take(n)
            .map(|r| r.chunks_exact(4).map(|c| u64::from(be32(c, 0).unwrap_or(0))).collect())
            .collect()
    };
    let pair = |r: &Vec<u64>| (r.first().copied().unwrap_or(0), r.get(1).copied().unwrap_or(0));
    let stts = table(b"stts", 2);
    let delta = most_common(stts.iter().map(pair)).and_then(|d| u32::try_from(d).ok()).unwrap_or(0);
    let stsz = child(stbl, b"stsz")?;
    let fixed = u64::from(be32(stsz, 4)?);
    let max_sample =
        if fixed > 0 { fixed } else { stsz.get(12..)?.chunks_exact(4).map(|c| u64::from(be32(c, 0).unwrap_or(0))).max().unwrap_or(0) };
    let kind = match &fourcc {
        b"avc1" | b"avc3" => child(ext, b"avcC").and_then(H264::parse).map(|(c, n)| Kind::Nal(Codec::H264(c), n)),
        b"hvc1" | b"hev1" => child(ext, b"hvcC").and_then(Hevc::parse).map(|(c, n)| Kind::Nal(Codec::Hevc(c), n)),
        b"apch" | b"apcn" | b"apcs" | b"apco" | b"ap4h" | b"ap4x" => Some(Kind::ProRes),
        b"jpeg" | b"mjpg" => Some(Kind::Mjpeg),
        b"mp4a" => audio_config(ext).map(Kind::Aac),
        b"sowt" | b"twos" | b"lpcm" | b"in24" | b"in32" | b"fl32" | b"ipcm" | b"raw " | b"ulaw" | b"alaw" => {
            let channels = u64::from(u16::from_be_bytes(entry.get(16..18)?.try_into().ok()?));
            let frame = if &fourcc == b"lpcm" && entry.get(8..10)? == [0, 2] {
                // Versão 2: bytes por pacote.
                u64::from(be32(entry, 8 + 20 + 28)?)
            } else {
                let bytes = match &fourcc {
                    b"in24" => 3,
                    b"in32" | b"fl32" => 4,
                    b"ulaw" | b"alaw" => 1,
                    _ => u64::from(u16::from_be_bytes(entry.get(18..20)?.try_into().ok()?)).div_ceil(8),
                };
                bytes * channels
            };
            let per = table(b"stsc", 3);
            let chunk = most_common(per.iter().map(|r| (1, r.get(1).copied().unwrap_or(0)))).unwrap_or(0);
            (1..=256).contains(&frame).then_some(Kind::Pcm { frame, chunk: chunk.clamp(1, 1 << 24) * frame })
        }
        _ => None,
    }
    .unwrap_or(Kind::Other);
    // Sem tabela de tempos (MP4 fragmentado) não há ritmo para copiar.
    let (kind, delta) = match kind {
        Kind::Aac(_) if delta == 0 => (kind, 1024),
        _ if delta == 0 => (Kind::Other, 0),
        _ => (kind, delta),
    };
    let head = [b"vmhd", b"smhd", b"gmhd", b"nmhd"].into_iter().find_map(|t| child_raw(minf, t)).unwrap_or_default();
    Some(Track {
        kind,
        fourcc: String::from_utf8_lossy(&fourcc).trim().to_string(),
        tkhd: child_raw(trak, b"tkhd")?.to_vec(),
        hdlr: hdlr.to_vec(),
        media_head: head.to_vec(),
        dinf: child_raw(minf, b"dinf").unwrap_or_default().to_vec(),
        stsd: child_raw(stbl, b"stsd")?.to_vec(),
        mdhd: mdhd.to_vec(),
        timescale,
        delta,
        max_sample,
        priming: if video { 0 } else { priming(trak) },
    })
}

impl Reference {
    pub fn read<R: Read + Seek>(r: R) -> Result<Reference, Error> {
        let mut w = Window::new(r)?;
        let top = top_level(&mut w)?;
        let moov = top
            .iter()
            .find(|t| &t.kind == b"moov")
            .filter(|t| t.size <= MAX_MOOV && t.size >= t.head)
            .ok_or(Error::Msg("o vídeo de referência também está sem índice; escolha um que abra normalmente"))?;
        let all = w.peek(moov.at + moov.head, us(moov.size - moov.head))?.to_vec();
        let bad = Error::Msg("o índice do vídeo de referência está danificado");
        let Some(mvhd) = child_raw(&all, b"mvhd") else { return Err(bad) };
        let Some(timescale) =
            child(&all, b"mvhd").and_then(|b| if b.first() == Some(&1) { be32(b, 20) } else { be32(b, 12) }).filter(|t| *t > 0)
        else {
            return Err(bad);
        };
        let tracks: Vec<Track> = atoms(&all).into_iter().filter(|a| &a.0 == b"trak").take(32).filter_map(|a| track(a.2)).collect();
        if !tracks.iter().any(|t| t.kind != Kind::Other) {
            let list: Vec<&str> = tracks.iter().map(|t| t.fourcc.as_str()).collect();
            return Err(Error::Codec(list.join(", ")));
        }
        let mvhd = mvhd.to_vec();
        let ftyp = match top.iter().find(|t| &t.kind == b"ftyp").filter(|t| t.size <= 4096) {
            Some(t) => w.peek(t.at, us(t.size))?.to_vec(),
            None => Vec::new(),
        };
        Ok(Reference { ftyp, mvhd, timescale, tracks })
    }
}

// ------------------------------------------------------------ varredura

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: u64,
    len: u32,
    key: bool,
    /// Chave da ordem de exibição.
    poc: Option<(u64, i64)>,
    /// Campo de vídeo entrelaçado: (inferior, número do quadro).
    field: Option<(bool, u32)>,
}

struct Scanner<'a, R> {
    w: &'a mut Window<R>,
    end: u64,
    /// Maior quadro de vídeo aceito.
    max_frame: u64,
}

impl<R: Read + Seek> Scanner<'_, R> {
    /// NAL em `pos`: (bytes com o prefixo, classificação).
    fn nal(&mut self, c: &Codec, size: usize, pos: u64) -> io::Result<Option<(u64, Nal)>> {
        let left = self.end.saturating_sub(pos);
        let h = self.w.peek(pos, size + 64)?;
        let Some(p) = h.get(..size) else { return Ok(None) };
        let n = p.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
        if !(1..=self.max_frame).contains(&n) || n + size as u64 > left {
            return Ok(None);
        }
        let body = h.get(size..).unwrap_or_default();
        let body = body.get(..us(n).min(body.len())).unwrap_or_default();
        Ok(c.nal(body).map(|k| (n + size as u64, k)))
    }

    /// Quadro de vídeo H.264/HEVC (todas as NALs até o começo do próximo).
    fn nal_frame(&mut self, c: &Codec, size: usize, pos: u64) -> io::Result<Option<(Sample, Slice)>> {
        let mut at = pos;
        let mut first: Option<Slice> = None;
        for _ in 0..MAX_NALS_PER_FRAME {
            let Some((n, kind)) = self.nal(c, size, at)? else { break };
            match (kind, &first) {
                (Nal::Delimiter, _) if at > pos => break,
                (Nal::Prefix, Some(_)) => break,
                (Nal::Slice(s), None) => {
                    // Quadro que começa no meio: as primeiras fatias se perderam.
                    if !s.first {
                        return Ok(None);
                    }
                    first = Some(s);
                }
                (Nal::Slice(s), Some(_)) if s.first => break,
                _ => {}
            }
            at += n;
            if at - pos > self.max_frame {
                return Ok(None);
            }
        }
        let Some(s) = first else { return Ok(None) };
        let Ok(len) = u32::try_from(at - pos) else { return Ok(None) };
        Ok(Some((Sample { at: pos, len, key: s.key, poc: None, field: s.bottom.zip(s.frame_num.map(|f| f.0)) }, s)))
    }

    fn prores(&mut self, pos: u64) -> io::Result<Option<u32>> {
        let left = self.end.saturating_sub(pos);
        let h = self.w.peek(pos, 12)?;
        Ok(be32(h, 0).filter(|n| h.get(4..8) == Some(b"icpf") && *n > 28 && u64::from(*n) <= left))
    }

    /// Fim de um JPEG: segmentos até o SOS, depois a marca EOI.
    fn jpeg(&mut self, pos: u64, max: u64) -> io::Result<Option<u32>> {
        if self.w.peek(pos, 3)? != [0xFF, 0xD8, 0xFF] {
            return Ok(None);
        }
        let limit = self.end.min(pos.saturating_add(max));
        let mut at = pos + 2;
        loop {
            let h = self.w.peek(at, 4)?;
            let &[0xFF, m, a, b] = h else { return Ok(None) };
            if !(0xC0..=0xFE).contains(&m) || (0xD0..=0xD9).contains(&m) {
                return Ok(None);
            }
            at += 2 + u64::from(u16::from_be_bytes([a, b]));
            if at >= limit {
                return Ok(None);
            }
            if m == 0xDA {
                break;
            }
        }
        while at < limit {
            let n = us((limit - at).min(1 << 16));
            let b = self.w.peek(at, n)?;
            if let Some(i) = b.windows(2).position(|x| x == [0xFF, 0xD9]) {
                return Ok(u32::try_from(at + i as u64 + 2 - pos).ok());
            }
            at += (n as u64).saturating_sub(1).max(1);
        }
        Ok(None)
    }

    /// Amostra de vídeo em `pos`.
    fn video(&mut self, t: &Track, pos: u64) -> io::Result<Option<(Sample, Option<Slice>)>> {
        let plain = |n: Option<u32>| n.map(|len| (Sample { at: pos, len, key: true, poc: None, field: None }, None));
        Ok(match &t.kind {
            Kind::Nal(c, size) => self.nal_frame(c, *size, pos)?.map(|(s, x)| (s, Some(x))),
            Kind::ProRes => plain(self.prores(pos)?),
            Kind::Mjpeg => plain(self.jpeg(pos, self.max_frame)?),
            _ => None,
        })
    }

    fn aac(&mut self, c: &aac::Config, pos: u64) -> io::Result<Option<u32>> {
        // Um quadro AAC tem no máximo 768 bytes por canal.
        let n = us(self.end.saturating_sub(pos).min(u64::from(c.channels) * 768 + 16));
        Ok(aac::frame_len(self.w.peek(pos, n)?, c).and_then(|n| u32::try_from(n).ok()))
    }
}

/// Amostras achadas, por trilha da referência.
struct Found {
    samples: Vec<Vec<Sample>>,
    /// Bytes que não viraram amostra.
    skipped: u64,
}

fn scan<R: Read + Seek>(
    w: &mut Window<R>,
    start: u64,
    end: u64,
    tracks: &[Track],
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<Found, Error> {
    let max_frame = tracks.iter().filter(|t| t.kind.video()).map(|t| t.max_sample).max().unwrap_or(0);
    let mut s = Scanner { w, end, max_frame: max_frame.saturating_mul(FRAME_RATIO).clamp(MIN_FRAME_LIMIT, 1 << 30) };
    let vi = tracks.iter().position(|t| t.kind.video());
    let ai = tracks.iter().position(|t| matches!(t.kind, Kind::Aac(_)));
    let pi = tracks.iter().position(|t| matches!(t.kind, Kind::Pcm { .. }));
    let video = vi.and_then(|i| tracks.get(i));
    let mut found = Found { samples: vec![Vec::new(); tracks.len()], skipped: 0 };
    let mut poc = Poc::default();
    let mut pos = start;
    let mut total = 0usize;
    // Depois de um trecho desconhecido, só aceita áudio confirmado pelo quadro seguinte.
    let mut lost = false;
    let mut gap = 0u64;
    let mut last_report = start;
    while pos < end {
        if pos - last_report >= 4 << 20 {
            last_report = pos;
            if !progress(pos - start, end - start) {
                return Err(Error::Cancelled);
            }
        }
        if total >= MAX_SAMPLES {
            found.skipped += end - pos;
            break;
        }
        let mut push = |i: Option<usize>, smp: Sample| {
            if let Some(v) = i.and_then(|i| found.samples.get_mut(i)) {
                v.push(smp);
            }
            total += 1;
        };
        if let Some(t) = video {
            let hit = s.video(t, pos)?;
            // Com PCM por perto, o som pode imitar um quadro: exige a sequência.
            if let Some((mut smp, slice)) = hit.filter(|(_, x)| pi.is_none() || x.as_ref().is_none_or(|x| poc.follows(x))) {
                smp.poc = slice.as_ref().and_then(|x| poc.next(x));
                pos += u64::from(smp.len);
                push(vi, smp);
                (lost, gap) = (false, 0);
                continue;
            }
        }
        if let Some(Kind::Aac(c)) = ai.and_then(|i| tracks.get(i)).map(|t| &t.kind) {
            if let Some(n) = s.aac(c, pos)? {
                let next = pos + u64::from(n);
                let sure = !lost
                    || next >= end
                    || s.aac(c, next)?.is_some()
                    || match video {
                        Some(t) => s.video(t, next)?.is_some(),
                        None => false,
                    };
                if sure {
                    push(ai, Sample { at: pos, len: n, key: true, poc: None, field: None });
                    pos = next;
                    (lost, gap) = (false, 0);
                    continue;
                }
            }
        }
        if let Some(Kind::Pcm { frame, chunk }) = pi.and_then(|i| tracks.get(i)).map(|t| &t.kind) {
            // PCM não tem marca nenhuma: o bloco vai até o próximo quadro de vídeo.
            let mut n = 0u64;
            let limit = match video {
                Some(_) => (end - pos).min(chunk.saturating_mul(8).max(8 << 20)),
                None => end - pos,
            };
            while let Some(t) = video {
                if n >= limit || n > 0 && s.video(t, pos + n)?.is_some_and(|(_, x)| x.is_none_or(|x| poc.follows(&x))) {
                    break;
                }
                n += frame;
            }
            let n = if video.is_none() { limit } else { n.min(limit) } / frame * frame;
            if n > 0 {
                let mut at = pos;
                while at < pos + n {
                    let len = u32s((pos + n - at).min((1 << 30) / frame * frame));
                    push(pi, Sample { at, len, key: true, poc: None, field: None });
                    at += u64::from(len);
                }
                pos += n;
                (lost, gap) = (false, 0);
                continue;
            }
        }
        // Outra trilha (GPS, telemetria), enchimento ou dado danificado.
        lost = true;
        pos += 1;
        gap += 1;
        found.skipped += 1;
        if gap > MAX_GAP {
            found.skipped += end - pos;
            break;
        }
    }
    Ok(found)
}

/// Junta os dois campos de um quadro entrelaçado quando vieram como amostras vizinhas.
fn join_fields(v: &mut Vec<Sample>) {
    let mut out: Vec<Sample> = Vec::with_capacity(v.len());
    for s in v.drain(..) {
        if let (Some(p), Some((bottom, num))) = (out.last_mut(), s.field) {
            if p.field.is_some_and(|(b, n)| b != bottom && n == num) && p.at + u64::from(p.len) == s.at {
                if let Some(len) = p.len.checked_add(s.len) {
                    p.len = len;
                    p.poc = p.poc.min(s.poc);
                    p.field = None;
                    continue;
                }
            }
        }
        out.push(s);
    }
    *v = out;
}

// ------------------------------------------------------------ escrita

fn atom(t: &FourCc, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(body.len() + 8);
    v.extend(u32::try_from(body.len() + 8).unwrap_or(0).to_be_bytes());
    v.extend(t);
    v.extend(body);
    v
}

fn full(t: &FourCc, count: usize, rows: impl Iterator<Item = u32>) -> Vec<u8> {
    let mut b = vec![0u8; 4];
    b.extend(u32::try_from(count).unwrap_or(0).to_be_bytes());
    for r in rows {
        b.extend(r.to_be_bytes());
    }
    atom(t, &b)
}

/// Agrupa valores iguais seguidos: (quantidade, valor).
fn runs(v: impl Iterator<Item = u32>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for x in v {
        match out.last_mut() {
            Some((n, y)) if *y == x => *n += 1,
            _ => out.push((1, x)),
        }
    }
    out
}

/// Troca a duração num cabeçalho (`mvhd`, `tkhd` ou `mdhd`) copiado da referência.
fn set_duration(h: &mut [u8], v0: usize, v1: usize, dur: u64) {
    let long = h.get(8) == Some(&1);
    if long {
        if let Some(s) = h.get_mut(v1..v1 + 8) {
            s.copy_from_slice(&dur.to_be_bytes());
        }
    } else if let Some(s) = h.get_mut(v0..v0 + 4) {
        s.copy_from_slice(&u32::try_from(dur).unwrap_or(u32::MAX).to_be_bytes());
    }
}

struct Built {
    trak: Vec<u8>,
    movie_duration: u64,
}

/// a * b / c sem estourar no meio.
fn scale(a: u64, b: u64, c: u64) -> u64 {
    u64::try_from(u128::from(a) * u128::from(b) / u128::from(c.max(1))).unwrap_or(u64::MAX)
}

/// Tempos de decodificação de cada amostra (n + 1 valores; o último é o fim).
fn times(n: usize, delta: u64, total: Option<u64>) -> Vec<u64> {
    match total {
        Some(t) if n > 0 => (0..=n as u64).map(|i| scale(t, i, n as u64)).collect(),
        _ => (0..=n as u64).map(|i| i * delta).collect(),
    }
}

fn build_track(t: &Track, v: &[Sample], total: Option<u64>, movie_ts: u32) -> Built {
    // PCM: uma "amostra" do índice é um instante de áudio, não o bloco.
    let frame = if let Kind::Pcm { frame, .. } = t.kind { Some(frame) } else { None };
    let units: Vec<u64> = v.iter().map(|s| frame.map_or(1, |f| u64::from(s.len) / f)).collect();
    let count: u64 = units.iter().sum();
    let delta = u64::from(t.delta.max(1));
    let mut stbl = t.stsd.clone();
    let duration;
    let mut shift = 0;
    if frame.is_some() {
        duration = count * delta;
        stbl.extend(full(b"stts", 1, [u32::try_from(count).unwrap_or(u32::MAX), t.delta.max(1)].into_iter()));
    } else {
        let dts = times(v.len(), delta, total);
        duration = dts.last().copied().unwrap_or(0);
        let r = runs(dts.windows(2).map(|w| if let &[a, b] = w { u32::try_from(b - a).unwrap_or(u32::MAX) } else { 0 }));
        stbl.extend(full(b"stts", r.len(), r.iter().flat_map(|&(n, d)| [n, d])));
        // Ordem de exibição: a posição de cada quadro na ordem da contagem.
        if v.iter().all(|s| s.poc.is_some()) {
            let mut order: Vec<usize> = (0..v.len()).collect();
            order.sort_by_key(|&i| v.get(i).and_then(|s| s.poc));
            if order.iter().enumerate().any(|(a, b)| a != *b) {
                let mut show = vec![0u64; v.len()];
                for (rank, &i) in order.iter().enumerate() {
                    if let (Some(s), Some(d)) = (show.get_mut(i), dts.get(rank)) {
                        *s = *d;
                    }
                }
                shift = show.iter().zip(&dts).map(|(s, d)| d.saturating_sub(*s)).max().unwrap_or(0);
                let r = runs(show.iter().zip(&dts).map(|(s, d)| u32::try_from((s + shift).saturating_sub(*d)).unwrap_or(0)));
                stbl.extend(full(b"ctts", r.len(), r.iter().flat_map(|&(n, o)| [n, o])));
            }
        }
        if t.kind.video() && v.iter().any(|s| !s.key) {
            let keys: Vec<u32> = v.iter().zip(1u32..).filter(|(s, _)| s.key).map(|(_, i)| i).collect();
            stbl.extend(full(b"stss", keys.len(), keys.iter().copied()));
        }
    }
    // Blocos: amostras vizinhas no arquivo.
    let mut chunks: Vec<(u64, u64)> = Vec::new();
    let mut expect = None;
    for (s, n) in v.iter().zip(&units) {
        match chunks.last_mut() {
            Some((_, c)) if expect == Some(s.at) && *c + n < 1 << 31 => *c += n,
            _ => chunks.push((s.at, *n)),
        }
        expect = Some(s.at + u64::from(s.len));
    }
    let mut stsc: Vec<(u32, u32)> = Vec::new();
    for ((_, n), i) in chunks.iter().zip(1u32..) {
        let n = u32::try_from(*n).unwrap_or(u32::MAX);
        if stsc.last().is_none_or(|l| l.1 != n) {
            stsc.push((i, n));
        }
    }
    stbl.extend(full(b"stsc", stsc.len(), stsc.iter().flat_map(|&(i, n)| [i, n, 1])));
    let mut stsz = vec![0u8; 4];
    stsz.extend(u32::try_from(frame.unwrap_or(0)).unwrap_or(0).to_be_bytes());
    stsz.extend(u32::try_from(count).unwrap_or(u32::MAX).to_be_bytes());
    if frame.is_none() {
        for s in v {
            stsz.extend(s.len.to_be_bytes());
        }
    }
    stbl.extend(atom(b"stsz", &stsz));
    let mut co = vec![0u8; 4];
    co.extend(u32::try_from(chunks.len()).unwrap_or(0).to_be_bytes());
    for (at, _) in &chunks {
        co.extend(at.to_be_bytes());
    }
    stbl.extend(atom(b"co64", &co));

    let mut minf = t.media_head.clone();
    minf.extend(&t.dinf);
    minf.extend(atom(b"stbl", &stbl));
    let mut mdhd = t.mdhd.clone();
    set_duration(&mut mdhd, 24, 32, duration);
    let mut mdia = mdhd;
    mdia.extend(&t.hdlr);
    mdia.extend(atom(b"minf", &minf));
    let movie_duration = scale(duration, u64::from(movie_ts), u64::from(t.timescale));
    let mut trak = t.tkhd.clone();
    set_duration(&mut trak, 28, 36, movie_duration);
    let shift = shift.max(t.priming);
    if shift > 0 {
        // O primeiro quadro exibido sai no instante zero, junto com o áudio.
        let mut e = vec![1, 0, 0, 0, 0, 0, 0, 1];
        e.extend(movie_duration.to_be_bytes());
        e.extend(shift.to_be_bytes());
        e.extend([0, 1, 0, 0]);
        trak.extend(atom(b"edts", &atom(b"elst", &e)));
    }
    trak.extend(atom(b"mdia", &mdia));
    Built { trak: atom(b"trak", &trak), movie_duration }
}

/// Arquivo já tem índice?
pub fn has_index<R: Read + Seek>(r: R) -> io::Result<bool> {
    let mut w = Window::new(r)?;
    let top = top_level(&mut w)?;
    Ok(top.iter().any(|t| &t.kind == b"moov" && t.size >= t.head && t.at + t.size <= w.size()))
}

/// Repara `broken` usando `reference`; escreve o vídeo completo em `out`.
pub fn repair<R: Read + Seek, Q: Read + Seek>(
    broken: R,
    reference: Q,
    out: &mut dyn Write,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<Notes, Error> {
    let re = Reference::read(reference)?;
    let mut w = Window::new(broken)?;
    let top = top_level(&mut w)?;
    // Dados: o `mdat`; sem ele (início perdido), o arquivo inteiro.
    let (start, end) = match top.iter().find(|t| &t.kind == b"mdat") {
        Some(t) => {
            let start = t.at + t.head;
            let end = if t.size >= t.head && t.size > 0 { t.at.saturating_add(t.size).min(w.size()) } else { w.size() };
            // Câmera que não chegou a gravar o tamanho: os dados vão até o fim.
            if end <= start {
                (start, w.size())
            } else {
                (start, end)
            }
        }
        None => (0, w.size()),
    };
    let mut f = scan(&mut w, start, end, &re.tracks, progress)?;
    for v in &mut f.samples {
        join_fields(v);
    }
    if f.samples.iter().all(Vec::is_empty) {
        return Err(Error::Msg("nenhum quadro reconhecido: a referência precisa ser da mesma câmera e no mesmo modo de gravação"));
    }

    // Tempo: se o ritmo do vídeo real difere do nominal (celulares variam), o áudio manda.
    let count = |t: &Track, v: &[Sample]| -> u64 {
        match t.kind {
            Kind::Pcm { frame, .. } => v.iter().map(|s| u64::from(s.len) / frame).sum(),
            _ => v.len() as u64,
        }
    };
    let units = |t: &Track, v: &[Sample]| count(t, v).saturating_mul(u64::from(t.delta.max(1)));
    let audio = re
        .tracks
        .iter()
        .zip(&f.samples)
        .filter(|(t, v)| matches!(t.kind, Kind::Aac(_) | Kind::Pcm { .. }) && !v.is_empty())
        .map(|(t, v)| (units(t, v), u64::from(t.timescale)))
        .next();

    let mut notes = Notes::default();
    let payload = end - start;
    let head = re.ftyp.len() as u64 + 16;
    let mut moov = re.mvhd.clone();
    let mut longest = 0;
    let mut traks = Vec::new();
    for (t, v) in re.tracks.iter().zip(&mut f.samples) {
        if v.is_empty() {
            if t.kind == Kind::Other {
                notes.push(format!("trilha {} não reconstruída", t.fourcc));
            }
            continue;
        }
        // Offsets no arquivo novo.
        for s in v.iter_mut() {
            s.at = s.at - start + head;
        }
        let mut total = None;
        if let (true, Some((a_units, a_scale))) = (t.kind.video(), audio) {
            let a = a_units as f64 / a_scale as f64;
            let d = units(t, v) as f64 / f64::from(t.timescale);
            if (a - d).abs() > 0.25 && (a / d - 1.0).abs() > 0.01 && (0.2..5.0).contains(&(a / d)) {
                total = Some(scale(a_units, u64::from(t.timescale), a_scale));
                notes.push("o ritmo dos quadros foi ajustado pela duração do áudio".into());
            }
        }
        let b = build_track(t, v, total, re.timescale);
        longest = longest.max(b.movie_duration);
        traks.extend(b.trak);
        notes.tracks.push((t.fourcc.clone(), count(t, v)));
    }
    set_duration(&mut moov, 24, 32, longest);
    moov.extend(traks);
    if f.skipped > 0 {
        notes.skipped = f.skipped;
    }
    notes.seconds = Some(longest as f64 / f64::from(re.timescale));

    // ftyp + mdat (tamanho de 64 bits) + índice no fim.
    out.write_all(&re.ftyp)?;
    out.write_all(&1u32.to_be_bytes())?;
    out.write_all(b"mdat")?;
    out.write_all(&(payload + 16).to_be_bytes())?;
    let mut r = w.into_inner();
    r.seek(SeekFrom::Start(start))?;
    let copied = io::copy(&mut r.take(payload), out)?;
    if copied != payload {
        return Err(Error::Msg("o arquivo mudou durante a leitura"));
    }
    out.write_all(&atom(b"moov", &moov))?;
    Ok(notes)
}
