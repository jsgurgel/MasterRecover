//! Reparo de arquivos recuperados com defeito: vídeos MP4/MOV sem índice, documentos do
//! Office/LibreOffice (ZIP) e PDF com a estrutura quebrada.
//!
//! O arquivo de origem só é lido; o resultado é sempre um arquivo novo. Toda a entrada é
//! tratada como hostil (tamanhos e contagens têm teto).

mod aac;
mod aac_tables;
mod bits;
pub mod doc;
pub mod mp4;
mod nal;
pub mod pdf;

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Conversões que saturam: um valor absurdo falha depois, na checagem de limites.
pub(crate) fn us(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

pub(crate) fn u32s(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Msg(&'static str),
    /// Codecs da referência que não sabemos separar.
    Codec(String),
    Cancelled,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Msg(m) => f.write_str(m),
            Error::Codec(c) => write!(f, "formato de vídeo não suportado no reparo: {c}"),
            Error::Cancelled => f.write_str("reparo cancelado"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// O que foi feito, para mostrar ao usuário.
#[derive(Debug, Default, Clone)]
pub struct Notes {
    /// Avisos em português (traduzidos na saída).
    pub list: Vec<String>,
    /// Vídeo: codec e quantidade de quadros de cada trilha.
    pub tracks: Vec<(String, u64)>,
    /// Bytes de dados que não foram reconhecidos.
    pub skipped: u64,
    pub seconds: Option<f64>,
    /// Documentos: partes ou objetos recuperados e perdidos.
    pub kept: u64,
    pub lost: u64,
}

impl Notes {
    pub(crate) fn push(&mut self, s: String) {
        if !self.list.contains(&s) {
            self.list.push(s);
        }
    }
}

/// Tipo do arquivo a reparar, pelo conteúdo e, na falta dele, pela extensão.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Video,
    Document,
    Pdf,
}

pub fn detect(path: &Path) -> Result<Kind, Error> {
    let mut head = Vec::new();
    File::open(path)?.take(1024).read_to_end(&mut head)?;
    const TOP: [&[u8]; 7] = [b"ftyp", b"mdat", b"moov", b"wide", b"free", b"skip", b"pnot"];
    if head.get(4..8).is_some_and(|t| TOP.contains(&t)) {
        return Ok(Kind::Video);
    }
    if head.starts_with(b"PK\x03\x04") {
        return Ok(Kind::Document);
    }
    if head.windows(5).any(|w| w == b"%PDF-") {
        return Ok(Kind::Pdf);
    }
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "mp4" | "mov" | "m4v" | "3gp" | "m4a" => Ok(Kind::Video),
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp" | "epub" | "zip" => Ok(Kind::Document),
        "pdf" => Ok(Kind::Pdf),
        _ => Err(Error::Msg("tipo de arquivo não suportado no reparo (vídeo MP4/MOV, documento do Office/LibreOffice ou PDF)")),
    }
}

/// Repara `input` e grava em `out`, que não pode existir. Em caso de erro, nada fica lá.
/// `progress` recebe (feito, total) e devolve `false` para cancelar.
pub fn repair_file(
    input: &Path,
    reference: Option<&Path>,
    out: &Path,
    progress: &mut dyn FnMut(u64, u64) -> bool,
) -> Result<(Kind, Notes), Error> {
    let kind = detect(input)?;
    let mut src = File::open(input)?;
    let reference = match (kind, reference) {
        (Kind::Video, _) if mp4::has_index(&mut src)? => {
            return Err(Error::Msg("este vídeo já tem o índice; o defeito é outro"));
        }
        (Kind::Video, None) => {
            return Err(Error::Msg("escolha também um vídeo de referência: um que abra normalmente, gravado pela mesma câmera"));
        }
        (Kind::Video, Some(r)) => Some(File::open(r)?),
        _ => None,
    };
    let small = |src: &mut File| -> Result<Vec<u8>, Error> {
        let len = src.seek(SeekFrom::End(0))?;
        if len > doc::MAX_DOC {
            return Err(Error::Msg("documento grande demais para reparar"));
        }
        src.seek(SeekFrom::Start(0))?;
        let mut v = Vec::new();
        src.take(doc::MAX_DOC).read_to_end(&mut v)?;
        Ok(v)
    };
    let file = OpenOptions::new().write(true).create_new(true).open(out).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => Error::Msg("já existe um arquivo com esse nome; escolha outro"),
        _ => Error::Io(e),
    })?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let r = match (kind, reference) {
        (Kind::Video, Some(r)) => mp4::repair(src, r, &mut w, progress),
        (Kind::Pdf, _) => small(&mut src).and_then(|d| pdf::repair(&d, &mut w)),
        _ => small(&mut src).and_then(|d| doc::repair(&d, &mut w)),
    };
    let r = r.and_then(|n| {
        w.flush()?;
        w.get_ref().sync_all()?;
        Ok((kind, n))
    });
    if r.is_err() {
        // O arquivo foi criado aqui (create_new): apagar não atinge nada do usuário.
        drop(w);
        let _ = std::fs::remove_file(out);
    }
    r
}
