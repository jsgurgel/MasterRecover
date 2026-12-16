//! # rk-core
//! Modelo de resultados, janelas de partição, leitura de conteúdo e exportação segura.

#![forbid(unsafe_code)]

pub mod bytes;
pub mod content;
pub mod custody;
pub mod decompress;
pub mod export;
pub mod i18n;
pub mod imaging;
pub mod model;
pub mod office;
pub mod report;
pub mod search;
pub mod subsource;

pub use content::{copy_content, read_to_vec, ContentError};
pub use model::{Codec, Confidence, Content, Entry, Origin, Run, ScanResult};
pub use subsource::SubSource;
