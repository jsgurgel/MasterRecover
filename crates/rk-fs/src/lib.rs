//! # rk-fs
//! Analisadores de sistemas de arquivos. Cada um recebe uma fonte que começa no
//! início do volume e devolve um [`rk_core::ScanResult`].

#![forbid(unsafe_code)]

pub mod ext;
pub mod fat;
pub mod ntfs;

use rk_block::BlockSource;
use rk_core::ScanResult;

/// Sistema de arquivos detectado no início de um volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ntfs,
    Fat32,
    Exfat,
    Fat16,
    Fat12,
    Ext2,
    Ext3,
    Ext4,
    Unknown,
}

impl FsKind {
    pub fn label(self) -> &'static str {
        match self {
            FsKind::Ntfs => "NTFS",
            FsKind::Fat32 => "FAT32",
            FsKind::Exfat => "exFAT",
            FsKind::Fat16 => "FAT16",
            FsKind::Fat12 => "FAT12",
            FsKind::Ext2 => "ext2",
            FsKind::Ext3 => "ext3",
            FsKind::Ext4 => "ext4",
            FsKind::Unknown => "desconhecido",
        }
    }
}

pub fn detect(src: &dyn BlockSource) -> FsKind {
    let mut b = vec![0u8; 512];
    if src.read_exact_at(0, &mut b).is_err() {
        return FsKind::Unknown;
    }
    if ntfs::parse_boot(&b).is_some() {
        return FsKind::Ntfs;
    }
    if fat::is_exfat(&b) {
        return FsKind::Exfat;
    }
    if fat::is_fat32(&b) {
        return FsKind::Fat32;
    }
    match fat::fat1x_kind(&b) {
        Some(12) => return FsKind::Fat12,
        Some(16) => return FsKind::Fat16,
        _ => {}
    }
    match ext::detect(src) {
        Some(ext::ExtVersion::Ext2) => FsKind::Ext2,
        Some(ext::ExtVersion::Ext3) => FsKind::Ext3,
        Some(ext::ExtVersion::Ext4) => FsKind::Ext4,
        None => FsKind::Unknown,
    }
}

/// Varre o volume com o analisador adequado. Um pânico dentro de um analisador
/// (bug) é contido aqui e vira aviso, para não derrubar a sessão.
pub fn scan(src: &dyn BlockSource) -> (FsKind, Option<ScanResult>) {
    let kind = detect(src);
    let run = || match kind {
        FsKind::Ntfs => ntfs::scan(src),
        FsKind::Fat32 => fat::scan_fat32(src),
        FsKind::Exfat => fat::scan_exfat(src),
        FsKind::Fat16 | FsKind::Fat12 => fat::scan_fat1x(src),
        FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4 => ext::scan(src),
        _ => None,
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(r) => (kind, r),
        Err(_) => (
            kind,
            Some(ScanResult {
                entries: vec![],
                warnings: vec![format!("erro interno no analisador {}: varredura interrompida (bug a reportar)", kind.label())],
                stopped_at: None,
            }),
        ),
    }
}
