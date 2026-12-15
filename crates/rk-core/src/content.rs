//! Leitura do conteúdo de uma entrada a partir dos seus trechos.

use std::io::Write;

use rk_block::BlockSource;

use crate::model::{Content, Entry, Run};

#[derive(Debug)]
pub enum ContentError {
    Read(rk_block::ReadError),
    Write(std::io::Error),
    /// Os trechos não cobrem o tamanho declarado (metadados inconsistentes).
    Incomplete {
        expected: u64,
        got: u64,
    },
    /// Não se sabe onde está o conteúdo (ex.: NTFS comprimido/criptografado, ou
    /// arquivo que só aparece no histórico $UsnJrnl). Exportar daria um arquivo falso.
    Missing,
    /// Bloco comprimido que não descomprime (sobrescrito ou danificado).
    Corrupt,
}

impl std::fmt::Display for ContentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentError::Read(e) => write!(f, "leitura: {e}"),
            ContentError::Missing => write!(f, "conteúdo não localizado no disco"),
            ContentError::Corrupt => write!(f, "bloco comprimido danificado"),
            ContentError::Write(e) => write!(f, "gravação: {e}"),
            ContentError::Incomplete { expected, got } => {
                write!(f, "conteúdo incompleto: esperado {expected} bytes, obtido {got}")
            }
        }
    }
}
impl std::error::Error for ContentError {}

const BUF: usize = 1 << 20;
const MAX_COMPRESSED: u64 = 1 << 20;

/// Copia até `entry.size` bytes do conteúdo para `out`, limitado a `max` bytes.
/// Retorna quantos bytes foram escritos.
pub fn copy_content(src: &dyn BlockSource, entry: &Entry, out: &mut dyn Write, max: u64) -> Result<u64, ContentError> {
    let want = entry.size.min(max);
    let mut written: u64 = 0;
    match &entry.content {
        Content::None if !entry.is_dir => return Err(ContentError::Missing),
        Content::None => {}
        Content::Inline(data) => {
            let n = usize::try_from(want).unwrap_or(usize::MAX).min(data.len());
            out.write_all(data.get(..n).unwrap_or_default()).map_err(ContentError::Write)?;
            written = u64::try_from(n).unwrap_or(0);
        }
        Content::Runs(runs) => {
            let mut buf = vec![0u8; BUF];
            for run in runs {
                if written >= want {
                    break;
                }
                let take = run.len().min(want.saturating_sub(written));
                match run {
                    Run::Zero { .. } => {
                        let zeros = [0u8; 4096];
                        let mut left = take;
                        while left > 0 {
                            let n = usize::try_from(left.min(4096)).unwrap_or(4096);
                            out.write_all(zeros.get(..n).unwrap_or_default()).map_err(ContentError::Write)?;
                            left = left.saturating_sub(u64::try_from(n).unwrap_or(4096));
                        }
                    }
                    Run::Compressed { offset, disk_len, codec, skip, .. } => {
                        // Btrfs: no máximo 128 KiB por bloco; tetos folgados contra lixo.
                        if *disk_len > MAX_COMPRESSED {
                            return Err(ContentError::Incomplete { expected: want, got: written });
                        }
                        let mut raw = vec![0u8; usize::try_from(*disk_len).unwrap_or(0)];
                        src.read_exact_at(*offset, &mut raw).map_err(ContentError::Read)?;
                        let end = skip.saturating_add(take);
                        let plain = crate::decompress::decompress(*codec, &raw, usize::try_from(end).unwrap_or(usize::MAX))
                            .ok_or(ContentError::Corrupt)?;
                        let from = usize::try_from(*skip).unwrap_or(usize::MAX);
                        let to = usize::try_from(end).unwrap_or(usize::MAX);
                        match plain.get(from..to) {
                            Some(p) => out.write_all(p).map_err(ContentError::Write)?,
                            None => return Err(ContentError::Corrupt),
                        }
                    }
                    Run::Data { offset, .. } => {
                        let mut done = 0u64;
                        while done < take {
                            let n = usize::try_from(take.saturating_sub(done).min(BUF as u64)).unwrap_or(BUF);
                            let pos = offset.checked_add(done).ok_or(ContentError::Incomplete { expected: want, got: written })?;
                            let dst = buf.get_mut(..n).unwrap_or_default();
                            let got = src.read_at(pos, dst).map_err(ContentError::Read)?;
                            if got == 0 {
                                return Err(ContentError::Incomplete { expected: want, got: written });
                            }
                            out.write_all(buf.get(..got).unwrap_or_default()).map_err(ContentError::Write)?;
                            done = done.saturating_add(u64::try_from(got).unwrap_or(0));
                        }
                    }
                }
                written = written.saturating_add(take);
            }
        }
    }
    if written < want && !matches!(entry.content, Content::None) {
        return Err(ContentError::Incomplete { expected: want, got: written });
    }
    Ok(written)
}

/// Lê o conteúdo para a memória (para validação/pré-visualização), com teto.
pub fn read_to_vec(src: &dyn BlockSource, entry: &Entry, max: u64) -> Result<Vec<u8>, ContentError> {
    let mut v = Vec::new();
    copy_content(src, entry, &mut v, max)?;
    Ok(v)
}
