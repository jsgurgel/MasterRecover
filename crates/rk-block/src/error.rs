//! Erros da camada de blocos.

use std::fmt;
use std::io;

/// Erro ao ler de uma [`crate::BlockSource`].
#[derive(Debug)]
pub enum ReadError {
    /// O pedido começa fora dos limites da fonte.
    OutOfRange { offset: u64, len: u64 },
    /// Cálculo de offset/tamanho estourou (pedido malformado).
    Overflow,
    /// Erro de E/S do sistema operacional no offset indicado (ex.: setor ilegível).
    Io { offset: u64, source: io::Error },
    /// A fonte terminou antes do esperado em uma leitura exata.
    ShortRead { offset: u64, wanted: usize, got: usize },
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::OutOfRange { offset, len } => {
                write!(f, "offset {offset} fora dos limites da fonte ({len} bytes)")
            }
            ReadError::Overflow => write!(f, "offset ou tamanho inválido (estouro aritmético)"),
            ReadError::Io { offset, source } => write!(f, "erro de E/S no offset {offset}: {source}"),
            ReadError::ShortRead { offset, wanted, got } => {
                write!(f, "leitura curta no offset {offset}: pedidos {wanted} bytes, lidos {got}")
            }
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ReadError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Erro ao abrir uma fonte.
#[derive(Debug)]
pub enum OpenError {
    /// Não é arquivo regular nem dispositivo de bloco (ex.: FIFO, diretório, socket).
    UnsupportedFileType(String),
    /// Fonte vazia (0 bytes).
    Empty,
    /// Erro do sistema operacional ao abrir/consultar.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::UnsupportedFileType(t) => write!(f, "tipo de arquivo não suportado: {t}"),
            OpenError::Empty => write!(f, "a fonte está vazia (0 bytes)"),
            OpenError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<io::Error> for OpenError {
    fn from(e: io::Error) -> Self {
        OpenError::Io(e)
    }
}
