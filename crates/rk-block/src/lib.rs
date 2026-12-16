//! # rk-block
//!
//! Camada de blocos **somente leitura** do MasterRecover.
//!
//! Nenhum tipo público desta crate expõe operações de escrita. Esta é a primeira das
//! três barreiras contra gravar no disco de origem (ver guia, seção 4.3).

#![deny(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

mod aff4;
mod aligned;
mod cache;
pub mod container;
mod enumerate;
mod error;
mod file_source;
mod owner;
pub mod readahead;
pub mod smart;
mod source;
pub mod util;
#[cfg(windows)]
mod windisk;
mod winpath;

pub use cache::CachedSource;
pub use container::AnySource;
pub use enumerate::{list_disks, DiskEntry};
pub use error::{OpenError, ReadError};
pub use file_source::FileSource;
pub use owner::Owner;
pub use smart::Health;
pub use source::{BlockSource, SourceInfo, SourceKind};
#[cfg(windows)]
pub use windisk::{disks_of_dir, disks_of_source, pipe_server_pid};
