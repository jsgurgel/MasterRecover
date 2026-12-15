//! # rk-fs
//! Analisadores de sistemas de arquivos. Cada um recebe uma fonte que começa no
//! início do volume e devolve um [`rk_core::ScanResult`].

#![forbid(unsafe_code)]

pub mod btrfs;
pub mod ext;
pub mod fat;
pub mod hfsplus;
pub mod ntfs;
pub mod xfs;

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
    Xfs,
    Btrfs,
    HfsPlus,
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
            FsKind::Xfs => "XFS",
            FsKind::Btrfs => "Btrfs",
            FsKind::HfsPlus => "HFS+",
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
    if xfs::detect(src) {
        return FsKind::Xfs;
    }
    if btrfs::detect(src) {
        return FsKind::Btrfs;
    }
    if hfsplus::detect(src) {
        return FsKind::HfsPlus;
    }
    match ext::detect(src) {
        Some(ext::ExtVersion::Ext2) => FsKind::Ext2,
        Some(ext::ExtVersion::Ext3) => FsKind::Ext3,
        Some(ext::ExtVersion::Ext4) => FsKind::Ext4,
        None => FsKind::Unknown,
    }
}

/// Sistema de arquivos que começa em `b` (o início de um volume; o ext precisa de
/// 2048 bytes): (tipo, tamanho do volume em bytes). Só olha os bytes dados.
pub fn volume_at(b: &[u8]) -> Option<(FsKind, u64)> {
    use rk_core::bytes::{u16_at, u64_at, u8_at};
    if u16_at(b, 510) == Some(0xAA55) || ntfs::parse_boot(b).is_some() {
        if let Some(boot) = ntfs::parse_boot(b) {
            // O setor de boot reserva fica logo após os setores contados.
            let len = boot.total_sectors.checked_add(1)?.checked_mul(boot.bytes_per_sector)?;
            return Some((FsKind::Ntfs, len));
        }
        if fat::is_exfat(b) {
            let shift = u32::from(u8_at(b, 108)?);
            if !(9..=12).contains(&shift) {
                return None;
            }
            return Some((FsKind::Exfat, u64_at(b, 72)?.checked_mul(1u64 << shift)?));
        }
        if fat::is_fat32(b) {
            let (_, heap, count, _) = fat::boot_geometry(b)?;
            let total = u64::from(rk_core::bytes::u32_at(b, 0x20)?).checked_mul(u64::from(u16_at(b, 0x0B)?))?;
            return (count > 0 && heap < total).then_some((FsKind::Fat32, total));
        }
        if let Some(bits) = fat::fat1x_kind(b) {
            let kind = if bits == 12 { FsKind::Fat12 } else { FsKind::Fat16 };
            return Some((kind, fat::fat1x_len(b)?));
        }
    }
    if b.get(0..4) == Some(&b"XFSB"[..]) {
        return Some((FsKind::Xfs, xfs::volume_len(b)?));
    }
    if matches!(b.get(1024..1026), Some(b"H+" | b"HX")) {
        if let Some(len) = hfsplus::volume_len(b) {
            return Some((FsKind::HfsPlus, len));
        }
    }
    if b.get(0x10040..0x10048) == Some(&b"_BHRfS_M"[..]) {
        return Some((FsKind::Btrfs, btrfs::volume_len(b)?));
    }
    let sb = b.get(1024..2048)?;
    let len = ext::primary_super_len(sb)?;
    let compat = rk_core::bytes::u32_at(sb, 0x5C)?;
    let incompat = rk_core::bytes::u32_at(sb, 0x60)?;
    let kind = if incompat & (0x40 | 0x80 | 0x200) != 0 {
        FsKind::Ext4
    } else if compat & 0x4 != 0 {
        FsKind::Ext3
    } else {
        FsKind::Ext2
    };
    Some((kind, len))
}

/// Procura inícios de volume (setores de boot, superblocos ext/XFS e Btrfs) em
/// `buf`, que começa no offset absoluto `base`, nas posições alinhadas a 512 bytes.
pub fn find_volumes(buf: &[u8], base: u64, out: &mut Vec<u64>) {
    const MAX: usize = 100_000;
    let mut i = usize::try_from((512 - base % 512) % 512).unwrap_or(usize::MAX);
    while let Some(b) = buf.get(i..) {
        if b.len() < 512 || out.len() >= MAX {
            return;
        }
        let boot = b.get(510..512) == Some(&[0x55, 0xAA][..]) || b.get(3..11) == Some(&b"NTFS    "[..]);
        let ext = b.get(1080..1082) == Some(&[0x53, 0xEF][..])
            || b.get(0..4) == Some(&b"XFSB"[..])
            || matches!(b.get(1024..1026), Some(b"H+" | b"HX"));
        if (boot || ext) && volume_at(b).is_some() {
            out.push(base.saturating_add(i as u64));
        }
        // Btrfs: o superbloco fica 64 KiB depois do início do volume.
        if b.get(0x40..0x48) == Some(&b"_BHRfS_M"[..]) && b.get(0x30..0x38) == Some(&0x10000u64.to_le_bytes()[..]) {
            if let Some(start) = base.saturating_add(i as u64).checked_sub(0x10000) {
                out.push(start);
            }
        }
        i = i.saturating_add(512);
    }
}

/// Um volume achado fora da tabela de partições.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LostVolume {
    pub start: u64,
    pub len: u64,
    pub kind: FsKind,
}

/// Escolhe, entre os inícios achados por [`find_volumes`], os volumes que não estão
/// em `known` (faixas absolutas de volumes já reconhecidos). Descarta cópias de
/// segurança (boot reserva do NTFS no fim do volume, setor 6 do FAT32) e volumes
/// dentro de outro já aceito (ex.: uma imagem de disco guardada como arquivo).
pub fn lost_volumes(src: &dyn BlockSource, hits: &[u64], known: &[(u64, u64)]) -> Vec<LostVolume> {
    let total = src.len_bytes();
    let mut hits = hits.to_vec();
    hits.sort_unstable();
    hits.dedup();
    let mut b = vec![0u8; 0x11000]; // o Btrfs precisa do superbloco em 64 KiB
    let mut found: Vec<(LostVolume, Vec<u8>)> = Vec::new();
    for &h in &hits {
        let Ok(n) = src.read_at(h, &mut b) else { continue };
        let Some((kind, len)) = b.get(..n).and_then(volume_at) else { continue };
        if len == 0 || h.checked_add(len).is_none_or(|e| e > total.saturating_add(4096)) {
            continue; // maior que o disco: cópia no fim de outro volume ou lixo
        }
        found.push((LostVolume { start: h, len: len.min(total - h), kind }, b.get(..512).unwrap_or_default().to_vec()));
    }
    let same_sector = |at: u64, want: &[u8]| -> bool {
        let mut s = vec![0u8; 512];
        src.read_exact_at(at, &mut s).is_ok() && s == want
    };
    let mut out: Vec<LostVolume> = Vec::new();
    for (v, sector) in &found {
        // FAT32: a reserva fica `bk` setores depois do original, idêntica a ele.
        if v.kind == FsKind::Fat32 {
            let bk = u64::from(rk_core::bytes::u16_at(sector, 0x32).unwrap_or(6));
            let bps = u64::from(rk_core::bytes::u16_at(sector, 0x0B).unwrap_or(512));
            if bk > 0 && v.start.checked_sub(bk.saturating_mul(bps)).is_some_and(|o| same_sector(o, sector)) {
                continue;
            }
        }
        // NTFS: a reserva fica no último setor; o original, `total_sectors` antes.
        if v.kind == FsKind::Ntfs {
            if let Some(boot) = ntfs::parse_boot(sector) {
                let back = boot.total_sectors.saturating_mul(boot.bytes_per_sector);
                if back > 0 && v.start.checked_sub(back).is_some_and(|o| same_sector(o, sector)) {
                    continue;
                }
            }
        }
        let inside = |s: u64, r: &(u64, u64)| s >= r.0 && s < r.0.saturating_add(r.1);
        if known.iter().any(|r| inside(v.start, r)) || out.iter().any(|o| inside(v.start, &(o.start, o.len))) {
            continue;
        }
        out.push(*v);
        if out.len() >= 64 {
            break;
        }
    }
    out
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
        FsKind::Xfs => xfs::scan(src),
        FsKind::Btrfs => btrfs::scan(src),
        FsKind::HfsPlus => hfsplus::scan(src),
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
                ..Default::default()
            }),
        ),
    }
}
