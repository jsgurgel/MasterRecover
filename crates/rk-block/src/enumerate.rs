//! Enumeração de discos físicos disponíveis (somente leitura de informações).

use crate::source::SourceInfo;

/// Um disco encontrado no sistema.
#[derive(Debug, Clone)]
pub struct DiskEntry {
    /// Caminho para abrir com [`crate::FileSource::open`].
    pub path: String,
    pub len_bytes: u64,
    pub model: Option<String>,
    pub rotational: Option<bool>,
    pub removable: Option<bool>,
    /// Preenchido quando foi possível abrir o disco (exige privilégios).
    pub opened: Option<SourceInfo>,
}

#[cfg(unix)]
pub fn list_disks() -> std::io::Result<Vec<DiskEntry>> {
    use crate::file_source::FileSource;
    use crate::util::sanitize_display;
    use std::fs;
    use std::path::Path;

    let read = |p: &Path| -> Option<String> {
        let raw = fs::read(p).ok()?;
        let raw = raw.get(..raw.len().min(512))?;
        let s = sanitize_display(&String::from_utf8_lossy(raw), 128);
        (!s.is_empty()).then_some(s)
    };
    let mut out = Vec::new();
    for entry in fs::read_dir("/sys/block")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        // Nome vem do kernel, mas validamos mesmo assim antes de montar um caminho.
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            continue;
        }
        if name.starts_with("ram") || name.starts_with("zram") {
            continue;
        }
        let dir = entry.path();
        // `size` em /sys é sempre em unidades de 512 bytes.
        let sectors: u64 = read(&dir.join("size")).and_then(|s| s.parse().ok()).unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let path = format!("/dev/{name}");
        out.push(DiskEntry {
            len_bytes: sectors.saturating_mul(512),
            model: read(&dir.join("device/model")),
            rotational: read(&dir.join("queue/rotational")).map(|v| v == "1"),
            removable: read(&dir.join("removable")).map(|v| v == "1"),
            opened: FileSource::open(Path::new(&path)).ok().map(|s| crate::BlockSource::info(&s)),
            path,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

#[cfg(windows)]
pub fn list_disks() -> std::io::Result<Vec<DiskEntry>> {
    use crate::file_source::FileSource;
    use crate::windisk::{device_details, disk_size, open_disk_query};
    use crate::BlockSource;
    use std::path::Path;

    let mut out = Vec::new();
    for n in 0..64u32 {
        // Consulta sem acesso aos dados: funciona sem administrador, como o /sys no Linux.
        let Ok(q) = open_disk_query(n) else { continue };
        let Ok(len_bytes) = disk_size(&q) else { continue };
        if len_bytes == 0 {
            continue;
        }
        let (desc, rotational) = device_details(&q);
        let path = format!(r"\\.\PhysicalDrive{n}");
        out.push(DiskEntry {
            opened: FileSource::open(Path::new(&path)).ok().map(|s| s.info()),
            path,
            len_bytes,
            model: desc.model,
            rotational,
            removable: desc.removable,
        });
    }
    Ok(out)
}
