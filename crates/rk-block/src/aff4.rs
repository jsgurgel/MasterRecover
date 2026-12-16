//! Imagens AFF4 (padrão v1.0), formato aberto de perícia: um ZIP com os metadados em
//! Turtle (`information.turtle`), blocos comprimidos em lotes ("bevies") e um mapa que
//! diz de onde vem cada trecho do disco. Aceita imagens divididas em vários arquivos.
//!
//! Tudo vem de um arquivo possivelmente hostil: contagens têm teto, offsets são
//! conferidos contra o tamanho do arquivo e a descompressão tem limite de saída.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use crate::container::{bad, read_vec, u16_at, u32_at, u64_at};
use crate::error::{OpenError, ReadError};
use crate::file_source::FileSource;
use crate::source::{BlockSource, SourceInfo, SourceKind};
use crate::util::sanitize_display;

const MAX_ENTRIES: u64 = 4 << 20;
const MAX_DIR: u64 = 512 << 20;
const MAX_TURTLE: u64 = 16 << 20;
const MAX_TOKENS: usize = 2_000_000;
const MAX_MAP: u64 = 1 << 30;
const MAX_CHUNK: u64 = 16 << 20;
const MAX_BEVIES: u64 = 4 << 20;
const MAX_SIBLINGS: usize = 256;
const SCHEMA: &str = "http://aff4.org/Schema#";
const CACHE: usize = 16;

// ------------------------------------------------------------------ ZIP

#[derive(Clone, Copy)]
struct Entry {
    header: u64,
    stored: u64,
    size: u64,
    method: u16,
}

struct Volume {
    f: FileSource,
    entries: HashMap<String, Entry>,
}

/// Nome da parte com os `%XX` desfeitos.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        let hex = s.get(i.saturating_add(1)..i.saturating_add(3)).filter(|_| c == b'%').and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(c));
        i = i.saturating_add(if hex.is_some() { 3 } else { 1 });
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Volume {
    fn open(f: FileSource) -> Result<Volume, OpenError> {
        let len = f.len_bytes();
        // Fim do índice: nos últimos 64 KiB (o comentário tem tamanho variável).
        let tail = len.min(65_557);
        let base = len.saturating_sub(tail);
        let t = read_vec(&f, base, tail)?;
        let p = t.windows(4).rposition(|w| w == b"PK\x05\x06").ok_or_else(|| bad("AFF4 sem o índice do ZIP"))?;
        let e = || bad("índice do ZIP inválido");
        let (mut count, mut size, mut off) = (
            u64::from(u16_at(&t, p.saturating_add(10)).ok_or_else(e)?),
            u64::from(u32_at(&t, p.saturating_add(12)).ok_or_else(e)?),
            u64::from(u32_at(&t, p.saturating_add(16)).ok_or_else(e)?),
        );
        // ZIP64: o localizador fica 20 bytes antes.
        if let Some(l) = p.checked_sub(20).filter(|&l| t.get(l..).is_some_and(|r| r.starts_with(b"PK\x06\x07"))) {
            let at = u64_at(&t, l.saturating_add(8)).ok_or_else(e)?;
            let h = read_vec(&f, at, 56)?;
            if !h.starts_with(b"PK\x06\x06") {
                return Err(e());
            }
            count = u64_at(&h, 32).ok_or_else(e)?;
            size = u64_at(&h, 40).ok_or_else(e)?;
            off = u64_at(&h, 48).ok_or_else(e)?;
        }
        if count > MAX_ENTRIES || size > MAX_DIR || off.checked_add(size).is_none_or(|x| x > len) {
            return Err(e());
        }
        let d = read_vec(&f, off, size)?;
        let mut entries = HashMap::new();
        let mut at = 0usize;
        for _ in 0..count {
            let h = d.get(at..).filter(|h| h.starts_with(b"PK\x01\x02")).ok_or_else(e)?;
            let (nl, xl, cl) = (
                usize::from(u16_at(h, 28).ok_or_else(e)?),
                usize::from(u16_at(h, 30).ok_or_else(e)?),
                usize::from(u16_at(h, 32).ok_or_else(e)?),
            );
            let name = h.get(46..46usize.saturating_add(nl)).ok_or_else(e)?;
            let x0 = 46usize.saturating_add(nl);
            let extra = h.get(x0..x0.saturating_add(xl)).ok_or_else(e)?;
            let mut en = Entry {
                header: u64::from(u32_at(h, 42).ok_or_else(e)?),
                stored: u64::from(u32_at(h, 20).ok_or_else(e)?),
                size: u64::from(u32_at(h, 24).ok_or_else(e)?),
                method: u16_at(h, 10).ok_or_else(e)?,
            };
            // Campo extra do ZIP64: só os valores que não couberam, nesta ordem.
            let mut x = extra;
            while let (Some(id), Some(n)) = (u16_at(x, 0), u16_at(x, 2)) {
                let Some(body) = x.get(4..4usize.saturating_add(usize::from(n))) else { break };
                if id == 1 {
                    let mut k = 0usize;
                    for v in [&mut en.size, &mut en.stored, &mut en.header] {
                        if *v == u64::from(u32::MAX) {
                            *v = u64_at(body, k).ok_or_else(e)?;
                            k = k.saturating_add(8);
                        }
                    }
                }
                x = x.get(4usize.saturating_add(usize::from(n))..).unwrap_or_default();
            }
            entries.insert(unescape(&String::from_utf8_lossy(name)), en);
            at = at.saturating_add(x0).saturating_add(xl).saturating_add(cl);
        }
        Ok(Volume { f, entries })
    }

    /// Onde começam os dados de uma parte (depois do cabeçalho local).
    fn data(&self, e: &Entry) -> Result<u64, OpenError> {
        let h = read_vec(&self.f, e.header, 30)?;
        let (n, x) = (u16_at(&h, 26).unwrap_or(0), u16_at(&h, 28).unwrap_or(0));
        let at = e.header.saturating_add(30).saturating_add(u64::from(n)).saturating_add(u64::from(x));
        if !h.starts_with(b"PK\x03\x04") || at.checked_add(e.stored).is_none_or(|z| z > self.f.len_bytes()) {
            return Err(bad("parte do AFF4 fora do arquivo"));
        }
        Ok(at)
    }

    /// Conteúdo de uma parte pequena.
    fn read(&self, name: &str, max: u64) -> Result<Vec<u8>, OpenError> {
        let e = self.entries.get(name).ok_or_else(|| bad("parte do AFF4 ausente"))?;
        if e.size > max || e.stored > max {
            return Err(bad("parte do AFF4 grande demais"));
        }
        let raw = read_vec(&self.f, self.data(e)?, e.stored)?;
        match e.method {
            0 => Ok(raw),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, usize::try_from(max).unwrap_or(usize::MAX))
                .map_err(|_| bad("parte do AFF4 corrompida")),
            m => Err(bad(format!("compressão {m} no ZIP do AFF4"))),
        }
    }
}

// ------------------------------------------------------------------ Turtle

/// Sujeito → lista de (predicado, valor), com os prefixos expandidos.
type Graph = HashMap<String, Vec<(String, String)>>;

/// O subconjunto de Turtle usado no AFF4: prefixos, IRIs, textos com tipo, `;`, `,` e `.`.
fn turtle(s: &str, g: &mut Graph) -> Option<()> {
    enum T {
        Term(String),
        Punct(u8),
    }
    let b = s.as_bytes();
    let mut prefix: HashMap<String, String> = HashMap::new();
    let mut toks: Vec<T> = Vec::new();
    let mut i = 0usize;
    let until =
        |from: usize, f: &dyn Fn(u8) -> bool| b.get(from..).and_then(|r| r.iter().position(|c| f(*c))).map(|n| n.saturating_add(from));
    while let Some(&c) = b.get(i) {
        if toks.len() > MAX_TOKENS {
            return None;
        }
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i = i.checked_add(1)?,
            b'#' => i = until(i, &|c| c == b'\n').unwrap_or(b.len()),
            b'<' => {
                let e = until(i, &|c| c == b'>')?;
                toks.push(T::Term(s.get(i.checked_add(1)?..e)?.to_string()));
                i = e.checked_add(1)?;
            }
            b'"' => {
                let mut v = Vec::new();
                i = i.checked_add(1)?;
                loop {
                    match *b.get(i)? {
                        b'"' => break,
                        b'\\' => {
                            i = i.checked_add(1)?;
                            v.push(match *b.get(i)? {
                                b'n' => b'\n',
                                b't' => b'\t',
                                b'r' => b'\r',
                                c => c,
                            });
                        }
                        c => v.push(c),
                    }
                    i = i.checked_add(1)?;
                }
                i = i.checked_add(1)?;
                // Tipo ou idioma: não muda o valor.
                if b.get(i..)?.starts_with(b"^^") || b.get(i) == Some(&b'@') {
                    i = if b.get(i.saturating_add(2)) == Some(&b'<') {
                        until(i, &|c| c == b'>')?.checked_add(1)?
                    } else {
                        until(i, &|c| c.is_ascii_whitespace() || matches!(c, b',' | b';')).unwrap_or(b.len())
                    };
                }
                toks.push(T::Term(String::from_utf8_lossy(&v).into_owned()));
            }
            b';' | b',' | b'.' => {
                toks.push(T::Punct(c));
                i = i.checked_add(1)?;
            }
            _ => {
                let e = until(i, &|c| c.is_ascii_whitespace() || matches!(c, b';' | b',' | b'<' | b'"')).unwrap_or(b.len());
                let w = s.get(i..e.max(i.checked_add(1)?))?;
                let w = w.strip_suffix('.').filter(|w| !w.is_empty()).unwrap_or(w);
                i = i.checked_add(w.len())?;
                if w == "@prefix" || w == "@base" {
                    let colon = until(i, &|c| c == b':')?;
                    let (lt, gt) = (until(colon, &|c| c == b'<')?, until(colon, &|c| c == b'>')?);
                    prefix.insert(s.get(i..colon)?.trim().to_string(), s.get(lt.checked_add(1)?..gt)?.to_string());
                    i = until(gt, &|c| c == b'.')?.checked_add(1)?;
                    continue;
                }
                toks.push(T::Term(match w.split_once(':') {
                    Some((p, r)) if prefix.contains_key(p) => format!("{}{r}", prefix.get(p)?),
                    _ if w == "a" => "a".into(),
                    _ => w.to_string(),
                }));
            }
        }
    }
    let (mut subj, mut pred): (Option<String>, Option<String>) = (None, None);
    for t in toks {
        match t {
            T::Term(v) => match (&subj, &pred) {
                (None, _) => subj = Some(v),
                (Some(_), None) => pred = Some(v),
                (Some(a), Some(p)) => g.entry(a.clone()).or_default().push((p.clone(), v)),
            },
            T::Punct(b';') => pred = None,
            T::Punct(b'.') => (subj, pred) = (None, None),
            T::Punct(_) => {}
        }
    }
    Some(())
}

fn get<'a>(g: &'a Graph, s: &str, p: &str) -> Option<&'a str> {
    g.get(s)?.iter().find(|(q, _)| q.strip_prefix(SCHEMA) == Some(p)).map(|(_, v)| v.as_str())
}

fn num(g: &Graph, s: &str, p: &str) -> Option<u64> {
    get(g, s, p)?.trim().parse().ok()
}

fn is_a(g: &Graph, s: &str, class: &str) -> bool {
    g.get(s).is_some_and(|v| v.iter().any(|(p, o)| p == "a" && o.strip_prefix(SCHEMA) == Some(class)))
}

// ------------------------------------------------------------------ descompressão

/// Snappy (bloco): tamanho em varint e depois literais e cópias.
fn snappy(d: &[u8], max: usize) -> Option<Vec<u8>> {
    let (mut want, mut shift, mut i) = (0usize, 0u32, 0usize);
    loop {
        let b = *d.get(i)?;
        i = i.checked_add(1)?;
        want |= usize::from(b & 0x7F).checked_shl(shift)?;
        if b & 0x80 == 0 {
            break;
        }
        shift = shift.checked_add(7).filter(|s| *s < 32)?;
    }
    if want > max {
        return None;
    }
    let mut out = Vec::with_capacity(want);
    while i < d.len() {
        let tag = *d.get(i)?;
        i = i.checked_add(1)?;
        let le = |at: usize, n: usize| -> Option<usize> {
            d.get(at..at.checked_add(n)?).map(|b| b.iter().rev().fold(0usize, |v, x| (v << 8) | usize::from(*x)))
        };
        let (len, off) = match tag & 3 {
            0 => {
                let mut n = usize::from(tag >> 2);
                if n >= 60 {
                    let k = n.checked_sub(59)?;
                    n = le(i, k)?;
                    i = i.checked_add(k)?;
                }
                let n = n.checked_add(1)?;
                out.extend_from_slice(d.get(i..i.checked_add(n)?)?);
                i = i.checked_add(n)?;
                if out.len() > want {
                    return None;
                }
                continue;
            }
            1 => {
                let o = (usize::from(tag >> 5) << 8) | usize::from(*d.get(i)?);
                i = i.checked_add(1)?;
                (usize::from((tag >> 2) & 7).checked_add(4)?, o)
            }
            k => {
                let n = if k == 2 { 2 } else { 4 };
                let o = le(i, n)?;
                i = i.checked_add(n)?;
                (usize::from(tag >> 2).checked_add(1)?, o)
            }
        };
        copy_back(&mut out, off, len, want)?;
    }
    (out.len() == want).then_some(out)
}

/// Repete `len` bytes a partir de `off` bytes atrás (pode se sobrepor).
fn copy_back(out: &mut Vec<u8>, off: usize, len: usize, max: usize) -> Option<()> {
    let from = out.len().checked_sub(off).filter(|_| off > 0)?;
    if out.len().checked_add(len)? > max {
        return None;
    }
    for k in from..from.checked_add(len)? {
        let b = *out.get(k)?;
        out.push(b);
    }
    Some(())
}

/// LZ4 (bloco, sem quadro).
fn lz4(d: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let more = |i: &mut usize, mut n: usize| -> Option<usize> {
        if n == 15 {
            loop {
                let b = *d.get(*i)?;
                *i = i.checked_add(1)?;
                n = n.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    loop {
        let tok = *d.get(i)?;
        i = i.checked_add(1)?;
        let lit = more(&mut i, usize::from(tok >> 4))?;
        out.extend_from_slice(d.get(i..i.checked_add(lit)?)?);
        i = i.checked_add(lit)?;
        if out.len() > max {
            return None;
        }
        // O último trecho só tem literais.
        if i >= d.len() {
            return Some(out);
        }
        let off = usize::from(u16_at(d, i)?);
        i = i.checked_add(2)?;
        let len = more(&mut i, usize::from(tok & 15))?.checked_add(4)?;
        copy_back(&mut out, off, len, max)?;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Method {
    Stored,
    Snappy,
    Lz4,
    Deflate,
    Zlib,
}

fn method(iri: &str) -> Option<Method> {
    Some(match iri {
        "http://code.google.com/p/snappy/" | "https://github.com/google/snappy" => Method::Snappy,
        "https://code.google.com/p/lz4/" | "https://github.com/lz4/lz4" => Method::Lz4,
        "https://tools.ietf.org/html/rfc1951" | "http://tools.ietf.org/html/rfc1951" => Method::Deflate,
        "https://www.ietf.org/rfc/rfc1950.txt" | "https://tools.ietf.org/html/rfc1950" => Method::Zlib,
        "http://aff4.org/Schema#NullCompressor" | "http://aff4.org/Schema#compression/stored" => Method::Stored,
        _ => return None,
    })
}

// ------------------------------------------------------------------ fonte

struct Bevy {
    vol: usize,
    data: u64,
    len: u64,
    index: u64,
    chunks: u64,
}

struct Stream {
    chunk: u64,
    per_bevy: u64,
    size: u64,
    method: Method,
    bevies: Vec<Bevy>,
}

#[derive(Clone, Copy)]
enum Target {
    Stream(usize),
    /// Conteúdo repetido definido pelo padrão: um byte, ou a marca de ilegível/desconhecido.
    Byte(u8),
    Text(&'static [u8]),
}

struct Seg {
    start: u64,
    len: u64,
    at: u64,
    to: Target,
}

type Chunk = ((usize, u64), std::sync::Arc<Vec<u8>>);

pub struct Aff4Source {
    vols: Vec<Volume>,
    streams: Vec<Stream>,
    map: Vec<Seg>,
    gap: Target,
    info: SourceInfo,
    cache: Mutex<Vec<Chunk>>,
}

fn fill(iri: &str) -> Option<Target> {
    let name = iri.strip_prefix(SCHEMA).or_else(|| iri.strip_prefix("http://afflib.org/2012/SymbolicStream#"))?;
    Some(match name {
        "Zero" => Target::Byte(0),
        "UnknownData" => Target::Text(b"UNKNOWN"),
        "UnreadableData" => Target::Text(b"UNREADABLEDATA"),
        n => Target::Byte(u8::from_str_radix(n.strip_prefix("SymbolicStream")?, 16).ok()?),
    })
}

/// Nome da parte de um objeto: com o IRI inteiro ou relativo ao volume.
fn part(vols: &[Volume], iri: &str, suffix: &str) -> Option<(usize, Entry)> {
    let full = format!("{iri}/{suffix}");
    let short = full.strip_prefix("aff4://").unwrap_or(&full);
    vols.iter().enumerate().find_map(|(i, v)| v.entries.get(&full).or_else(|| v.entries.get(short)).map(|e| (i, *e)))
}

impl Aff4Source {
    /// É um AFF4? (ZIP com `information.turtle`.)
    pub fn probe(f: &FileSource) -> bool {
        let n = f.len_bytes().min(1 << 20);
        usize::try_from(n)
            .ok()
            .and_then(|n| {
                let mut v = vec![0u8; n];
                f.read_exact_at(f.len_bytes().checked_sub(n as u64)?, &mut v).ok()?;
                v.windows(18).any(|w| w == b"information.turtle").then_some(())
            })
            .is_some()
    }

    pub fn open(f: FileSource, path: &Path) -> Result<Aff4Source, OpenError> {
        let mut g = Graph::new();
        let text = |v: &Volume, g: &mut Graph| -> Result<(), OpenError> {
            let t = v.read("information.turtle", MAX_TURTLE)?;
            turtle(&String::from_utf8_lossy(&t), g).ok_or_else(|| bad("metadados do AFF4 inválidos"))
        };
        let first = Volume::open(f)?;
        text(&first, &mut g)?;
        let mut vols = vec![first];
        // A imagem e o mapa dela. Com mais de uma imagem no arquivo, a maior.
        let mut images: Vec<(u64, String)> = g
            .keys()
            .filter(|s| {
                is_a(&g, s, "Image") || is_a(&g, s, "DiskImage") || is_a(&g, s, "ContiguousImage") || is_a(&g, s, "DiscontiguousImage")
            })
            .filter(|s| get(&g, s, "dataStream").is_some())
            .map(|s| (num(&g, s, "size").unwrap_or(0), s.clone()))
            .collect();
        images.sort();
        let image = images.pop().map(|x| x.1).ok_or_else(|| bad("o AFF4 não contém imagem de disco"))?;
        let data = get(&g, &image, "dataStream").unwrap_or_default().to_string();
        let mut needed: Vec<String> = Vec::new();
        let mut map = Vec::new();
        let mut gap = Target::Byte(0);
        let direct = is_a(&g, &data, "ImageStream");
        if direct {
            needed.push(data.clone());
        } else {
            let (v, e) = part(&vols, &data, "map").ok_or_else(|| bad("mapa do AFF4 ausente"))?;
            let (_, ei) = part(&vols, &data, "idx").ok_or_else(|| bad("índice do mapa do AFF4 ausente"))?;
            let vol = vols.get(v).ok_or_else(|| bad("volume AFF4 ausente"))?;
            let raw = |e: &Entry| -> Result<Vec<u8>, OpenError> {
                let name = vol.entries.iter().find(|(_, x)| x.header == e.header).map(|x| x.0.as_str()).unwrap_or_default();
                vol.read(name, MAX_MAP)
            };
            let idx = String::from_utf8_lossy(&raw(&ei)?).into_owned();
            let mut targets: Vec<Target> = Vec::new();
            for t in idx.lines().map(str::trim).filter(|t| !t.is_empty()) {
                targets.push(match fill(t) {
                    Some(f) => f,
                    None => {
                        let k = needed.iter().position(|n| n == t).unwrap_or_else(|| {
                            needed.push(t.to_string());
                            needed.len().saturating_sub(1)
                        });
                        Target::Stream(k)
                    }
                });
            }
            if let Some(t) = get(&g, &data, "mapGapDefaultStream").and_then(fill) {
                gap = t;
            }
            let m = raw(&e)?;
            map.reserve_exact(m.len() / 28);
            for r in m.chunks_exact(28) {
                let (Some(start), Some(len), Some(at), Some(id)) = (u64_at(r, 0), u64_at(r, 8), u64_at(r, 16), u32_at(r, 24)) else {
                    break;
                };
                let to = *usize::try_from(id)
                    .ok()
                    .and_then(|i| targets.get(i))
                    .ok_or_else(|| bad("mapa do AFF4 aponta para um fluxo inexistente"))?;
                if start.checked_add(len).is_none() || at.checked_add(len).is_none() {
                    return Err(bad("mapa do AFF4 inválido"));
                }
                map.push(Seg { start, len, at, to });
            }
            map.sort_by_key(|s| s.start);
        }
        // Imagem dividida: os outros arquivos ficam na mesma pasta.
        let absent = |vols: &[Volume], needed: &[String]| needed.iter().any(|n| part(vols, n, "00000000").is_none());
        if absent(&vols, &needed) {
            let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let mut files: Vec<_> = std::fs::read_dir(dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p != path && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("aff4")))
                .take(MAX_SIBLINGS)
                .collect();
            files.sort();
            for p in files {
                let Ok(v) = FileSource::open(&p).and_then(Volume::open) else { continue };
                let one = [v];
                if needed.iter().any(|n| part(&vols, n, "00000000").is_none() && part(&one, n, "00000000").is_some()) {
                    let [v] = one;
                    // Um volume ilegível não impede de tentar os outros.
                    if text(&v, &mut g).is_ok() {
                        vols.push(v);
                    }
                }
                if !absent(&vols, &needed) {
                    break;
                }
            }
        }
        let mut streams = Vec::with_capacity(needed.len());
        for n in &needed {
            let s = Self::stream(&vols, &g, n)?;
            streams.push(s);
        }
        let size = num(&g, &image, "size").or_else(|| num(&g, &data, "size")).ok_or_else(|| bad("AFF4 sem o tamanho da imagem"))?;
        if size == 0 {
            return Err(OpenError::Empty);
        }
        if direct {
            map.push(Seg { start: 0, len: streams.first().map_or(0, |s| s.size), at: 0, to: Target::Stream(0) });
        }
        let text = |p: &str| get(&g, &image, p).map(|v| sanitize_display(v, 64)).filter(|v| !v.is_empty());
        let model = match (text("diskMake"), text("diskModel")) {
            (Some(a), Some(b)) => Some(format!("{a} {b}")),
            (a, b) => a.or(b),
        };
        let block =
            num(&g, &image, "blockSize").and_then(|b| u32::try_from(b).ok()).filter(|b| b.is_power_of_two() && (512..=4096).contains(b));
        let info = SourceInfo {
            path: path.display().to_string(),
            kind: SourceKind::ImageFile,
            len_bytes: size,
            logical_sector_size: block.unwrap_or(512),
            model,
            serial: text("diskSerial"),
            rotational: None,
        };
        Ok(Aff4Source { vols, streams, map, gap, info, cache: Mutex::new(Vec::new()) })
    }

    fn stream(vols: &[Volume], g: &Graph, iri: &str) -> Result<Stream, OpenError> {
        let (Some(chunk), Some(size)) = (num(g, iri, "chunkSize"), num(g, iri, "size")) else {
            return Err(bad("faltam arquivos desta imagem AFF4 dividida; deixe todos na mesma pasta"));
        };
        let per_bevy = num(g, iri, "chunksInSegment").unwrap_or(1024);
        let m = match get(g, iri, "compressionMethod") {
            Some(m) => method(m).ok_or_else(|| bad("compressão não suportada no AFF4"))?,
            None => Method::Stored,
        };
        if chunk == 0 || chunk > MAX_CHUNK || per_bevy == 0 || per_bevy > 1 << 24 {
            return Err(bad("tamanho de bloco inválido no AFF4"));
        }
        let span = chunk.checked_mul(per_bevy).ok_or_else(|| bad("tamanho de bloco inválido no AFF4"))?;
        let n = size.div_ceil(span);
        if n > MAX_BEVIES {
            return Err(bad("fluxo do AFF4 grande demais"));
        }
        let mut bevies = Vec::new();
        for i in 0..n {
            let name = format!("{i:08}");
            let (Some((vol, d)), Some((vi, x))) = (part(vols, iri, &name), part(vols, iri, &format!("{name}.index"))) else {
                return Err(bad("faltam arquivos desta imagem AFF4 dividida; deixe todos na mesma pasta"));
            };
            let v = vols.get(vol).filter(|_| vi == vol && d.method == 0 && x.method == 0).ok_or_else(|| bad("bloco do AFF4 inválido"))?;
            bevies.push(Bevy { vol, data: v.data(&d)?, len: d.stored, index: v.data(&x)?, chunks: x.stored / 12 });
        }
        Ok(Stream { chunk, per_bevy, size, method: m, bevies })
    }

    /// Bloco `n` do fluxo `s`, descomprimido.
    fn chunk(&self, s: usize, n: u64) -> Result<std::sync::Arc<Vec<u8>>, ReadError> {
        if let Some(c) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|c| c.0 == (s, n)) {
            return Ok(std::sync::Arc::clone(&c.1));
        }
        let st = self.streams.get(s).ok_or(ReadError::Overflow)?;
        let at = n.saturating_mul(st.chunk);
        let broken = || ReadError::Io { offset: at, source: io::Error::new(io::ErrorKind::InvalidData, "bloco corrompido na imagem AFF4") };
        let (b, k) = (n.checked_div(st.per_bevy).unwrap_or(u64::MAX), n.checked_rem(st.per_bevy).unwrap_or(0));
        let bevy = usize::try_from(b).ok().and_then(|b| st.bevies.get(b)).filter(|b| k < b.chunks).ok_or_else(broken)?;
        let vol = self.vols.get(bevy.vol).ok_or_else(broken)?;
        let mut e = [0u8; 12];
        vol.f.read_exact_at(bevy.index.saturating_add(k.saturating_mul(12)), &mut e)?;
        let (off, len) = (u64_at(&e, 0).unwrap_or(u64::MAX), u64::from(u32_at(&e, 8).unwrap_or(0)));
        // Comprimido pode passar um pouco do original; mais que o dobro é lixo.
        if off.checked_add(len).is_none_or(|z| z > bevy.len) || len > st.chunk.saturating_mul(2) {
            return Err(broken());
        }
        let mut raw = vec![0u8; usize::try_from(len).map_err(|_| ReadError::Overflow)?];
        vol.f.read_exact_at(bevy.data.saturating_add(off), &mut raw)?;
        let want = usize::try_from(st.chunk.min(st.size.saturating_sub(at))).map_err(|_| ReadError::Overflow)?;
        let full = usize::try_from(st.chunk).map_err(|_| ReadError::Overflow)?;
        // Bloco do tamanho cheio foi guardado sem compressão.
        let out = if len == st.chunk || st.method == Method::Stored {
            raw
        } else {
            match st.method {
                Method::Snappy => snappy(&raw, full),
                Method::Lz4 => lz4(&raw, full),
                Method::Deflate => miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, full).ok(),
                Method::Zlib => miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&raw, full).ok(),
                Method::Stored => None,
            }
            .ok_or_else(broken)?
        };
        if out.len() < want {
            return Err(broken());
        }
        let out = std::sync::Arc::new(out);
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= CACHE {
            c.remove(0);
        }
        c.push(((s, n), std::sync::Arc::clone(&out)));
        Ok(out)
    }

    fn piece(&self, to: Target, at: u64, out: &mut [u8]) -> Result<(), ReadError> {
        match to {
            Target::Byte(b) => out.fill(b),
            Target::Text(p) => {
                // A marca recomeça a cada 1 MiB, como na implementação de referência.
                let o = usize::try_from(at & 0xF_FFFF).unwrap_or(0);
                let mut tile = (0..1usize << 20).zip(p.iter().cycle()).map(|x| *x.1).cycle().skip(o);
                out.fill_with(|| tile.next().unwrap_or(0));
            }
            Target::Stream(s) => {
                let chunk = self.streams.get(s).ok_or(ReadError::Overflow)?.chunk;
                let mut done = 0usize;
                while done < out.len() {
                    let pos = at.checked_add(done as u64).ok_or(ReadError::Overflow)?;
                    let c = self.chunk(s, pos.checked_div(chunk).ok_or(ReadError::Overflow)?)?;
                    let o = usize::try_from(pos.checked_rem(chunk).ok_or(ReadError::Overflow)?).map_err(|_| ReadError::Overflow)?;
                    let src = c.get(o..).filter(|r| !r.is_empty()).ok_or(ReadError::Overflow)?;
                    let n = src.len().min(out.len().saturating_sub(done));
                    let dst = out.get_mut(done..done.saturating_add(n)).ok_or(ReadError::Overflow)?;
                    dst.copy_from_slice(src.get(..n).ok_or(ReadError::Overflow)?);
                    done = done.saturating_add(n);
                }
            }
        }
        Ok(())
    }
}

impl BlockSource for Aff4Source {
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
            let i = self.map.partition_point(|s| s.start <= pos);
            let hit = i.checked_sub(1).and_then(|k| self.map.get(k)).filter(|s| pos.saturating_sub(s.start) < s.len);
            let (to, at, left) = match hit {
                Some(s) => {
                    let o = pos.saturating_sub(s.start);
                    (s.to, s.at.checked_add(o).ok_or(ReadError::Overflow)?, s.len.saturating_sub(o))
                }
                None => (self.gap, pos, self.map.get(i).map_or(u64::MAX, |s| s.start.saturating_sub(pos))),
            };
            // Um trecho sobreposto pelo seguinte vale só até ele.
            let left = self.map.get(i).map_or(left, |s| left.min(s.start.saturating_sub(pos)));
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(want.saturating_sub(done)).max(1);
            self.piece(to, at, buf.get_mut(done..done.saturating_add(n)).ok_or(ReadError::Overflow)?)?;
            done = done.saturating_add(n);
        }
        Ok(want)
    }

    fn info(&self) -> SourceInfo {
        self.info.clone()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn snappy_and_lz4_vectors() {
        // Literal + cópia sobreposta; o tamanho declarado tem de bater com o produzido.
        assert_eq!(snappy(&[10, 0x00, b'a', 0x15, 0x01], 100).unwrap(), b"aaaaaaaaaa");
        assert_eq!(snappy(&[11, 0x00, b'a', 0x15, 0x01], 100), None);
        assert_eq!(snappy(&[8, 0x00, b'a', 0x0D, 0x01], 100).unwrap(), b"aaaaaaaa");
        assert_eq!(snappy(&[8, 0x00, b'a', 0x0D, 0x05], 100), None);
        assert_eq!(snappy(&[0xFF; 8], 100), None);
        assert_eq!(lz4(&[0x10, b'a', 1, 0, 0x10, b'b'], 100).unwrap(), b"aaaaab");
        assert_eq!(lz4(&[0x10, b'a', 0, 0, 0x00], 100), None);
        assert_eq!(lz4(&[0xF0, 255, 255], 100), None);
    }

    #[test]
    fn turtle_subset() {
        let mut g = Graph::new();
        let t = "@prefix : <aff4://v> .\n@prefix aff4: <http://aff4.org/Schema#> .\n@prefix xsd: <x#> .\n<aff4://a> a aff4:Image , aff4:DiskImage ; aff4:size \"12\"^^xsd:long ; aff4:diskModel \"a \\\"b\\\"\" ; aff4:stored : .\n: a aff4:ZipVolume .";
        turtle(t, &mut g).unwrap();
        assert!(is_a(&g, "aff4://a", "DiskImage") && is_a(&g, "aff4://v", "ZipVolume"));
        assert_eq!(num(&g, "aff4://a", "size"), Some(12));
        assert_eq!(get(&g, "aff4://a", "diskModel"), Some("a \"b\""));
        for cut in 0..t.len() {
            let _ = turtle(&t[..cut], &mut Graph::new());
        }
    }

    /// Imagens de referência do padrão (testdata/get_aff4.sh): cada fluxo confere com o
    /// SHA-1 que o programa que criou a imagem gravou nos metadados.
    #[test]
    fn reference_streams_match_declared_sha1() {
        use sha1::{Digest, Sha1};
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/aff4");
        let names = [
            ("Base-Linear.aff4", 1),
            ("Base-Linear-AllHashes.aff4", 1),
            ("Base-Allocated.aff4", 1),
            ("Base-Linear-ReadError.aff4", 1),
            ("Base-Linear_1.aff4", 2),
            ("Base-ExabyteSparse.aff4", 1),
        ];
        for (name, streams) in names {
            let path = dir.join(name);
            if !path.exists() {
                eprintln!("ausente: {name}");
                continue;
            }
            let src = Aff4Source::open(FileSource::open(&path).unwrap(), &path).unwrap();
            let declared: String =
                src.vols.iter().map(|v| String::from_utf8(v.read("information.turtle", MAX_TURTLE).unwrap()).unwrap()).collect();
            assert_eq!(src.streams.len(), streams, "{name}");
            for (i, s) in src.streams.iter().enumerate() {
                let mut h = Sha1::new();
                let mut left = s.size;
                for n in 0..s.size.div_ceil(s.chunk) {
                    let c = src.chunk(i, n).unwrap();
                    let take = left.min(s.chunk);
                    h.update(&c[..take as usize]);
                    left = left.saturating_sub(take);
                }
                let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                assert!(declared.contains(&hex), "{name}: fluxo {i} com SHA-1 {hex}, não declarado");
            }
        }
    }
}
