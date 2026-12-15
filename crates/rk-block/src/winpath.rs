//! Validação de caminhos do Windows (código puro, testável em qualquer plataforma).
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeSet;

use crate::error::OpenError;

/// Classifica o caminho: `Ok(true)` = disco/volume, `Ok(false)` = arquivo de imagem.
///
/// Segurança: o processo pode estar elevado, então aceitamos só uma LISTA FECHADA:
/// `\\.\PhysicalDriveN`, `\\.\X:`, `\\?\Volume{GUID}`, `\\?\X:\...` e caminhos locais
/// comuns. Qualquer outro `\\.\...`, `\\?\...`, `\??\...` ou UNC `\\servidor\...` é
/// recusado: isso impede abrir named pipes (`\\.\pipe\x`), portas (`COM1`) e
/// compartilhamentos de rede. `/` é tratado como `\`, como o próprio Windows faz.
pub(crate) fn classify(path: &str) -> Result<bool, OpenError> {
    let s = path.replace('/', "\\");
    let deny = || Err(OpenError::UnsupportedFileType("caminho não permitido (só discos, volumes e arquivos locais)".into()));
    let drive_letter = |t: &str| {
        let b = t.as_bytes();
        b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':')
    };
    if let Some(rest) = s.strip_prefix(r"\\.\") {
        let phys = rest.get(..13).is_some_and(|p| p.eq_ignore_ascii_case("PhysicalDrive"))
            && rest.get(13..).is_some_and(|d| !d.is_empty() && d.len() <= 4 && d.bytes().all(|b| b.is_ascii_digit()));
        let vol = rest.len() == 2 && drive_letter(rest);
        return if phys || vol { Ok(true) } else { deny() };
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if let Some(g) = rest.strip_prefix("Volume{").and_then(|g| g.strip_suffix('}')) {
            if g.len() == 36 && g.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return Ok(true);
            }
            return deny();
        }
        return if drive_letter(rest) && rest.get(2..3) == Some("\\") { Ok(false) } else { deny() };
    }
    if s.starts_with(r"\\") || s.starts_with(r"\??\") {
        return deny();
    }
    Ok(false)
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// `\\?\Volume{GUID}\pasta` → `\\?\Volume{GUID}` (sem a barra: abre o volume, não a raiz).
pub(crate) fn volume_of_final_path(p: &str) -> Option<&str> {
    let end = p.find('}')?.checked_add(1)?;
    let vol = p.get(..end)?;
    let boundary = matches!(p.as_bytes().get(end), None | Some(b'\\'));
    (boundary && vol.starts_with(r"\\?\Volume{") && matches!(classify(vol), Ok(true))).then_some(vol)
}

/// Interpreta VOLUME_DISK_EXTENTS: u32 de contagem, 4 bytes de folga e itens de 24 bytes
/// que começam com o número do disco. `None` se vier vazio ou truncado.
pub(crate) fn parse_extents(b: &[u8]) -> Option<BTreeSet<u32>> {
    let count = usize::try_from(le_u32(b, 0)?).ok()?;
    let end = count.checked_mul(24)?.checked_add(8)?;
    if count == 0 {
        return None;
    }
    b.get(8..end)?.chunks_exact(24).map(|e| le_u32(e, 0)).collect()
}

/// O que interessa de STORAGE_DEVICE_DESCRIPTOR.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DeviceDescriptor {
    pub model: Option<String>,
    pub serial: Option<String>,
    pub removable: Option<bool>,
}

/// Texto ASCII terminado em zero no offset `off` do descritor (0 = ausente).
fn descriptor_str(b: &[u8], off_field: usize) -> Option<String> {
    let off = usize::try_from(le_u32(b, off_field)?).ok()?;
    if off == 0 {
        return None;
    }
    let raw = b.get(off..)?;
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let s = crate::util::sanitize_display(&String::from_utf8_lossy(raw.get(..end)?), 128);
    (!s.is_empty()).then_some(s)
}

/// STORAGE_DEVICE_DESCRIPTOR: RemovableMedia no byte 10; offsets de fabricante (12),
/// produto (16) e número de série (24) apontam para textos dentro do próprio buffer.
pub(crate) fn parse_device_descriptor(b: &[u8]) -> Option<DeviceDescriptor> {
    let removable = b.get(10).map(|&r| r != 0);
    removable?;
    let vendor = descriptor_str(b, 12);
    let product = descriptor_str(b, 16);
    let model = match (vendor, product) {
        (Some(v), Some(p)) if !p.starts_with(&v) => Some(format!("{v} {p}")),
        (v, p) => p.or(v),
    };
    Some(DeviceDescriptor { model, serial: descriptor_str(b, 24), removable })
}

/// Campo BusType de STORAGE_DEVICE_DESCRIPTOR.
pub(crate) fn parse_bus_type(b: &[u8]) -> Option<u32> {
    le_u32(b, 28)
}

/// BusTypeVirtual, BusTypeFileBackedVirtual (VHD) e BusTypeSpaces.
pub(crate) fn is_virtual_bus(t: u32) -> bool {
    matches!(t, 14..=16)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn extents_are_parsed_and_truncation_is_refused() {
        let mut b = vec![0u8; 8 + 48];
        b[0] = 2;
        b[8] = 3;
        b[8 + 24] = 1;
        assert_eq!(parse_extents(&b), Some(BTreeSet::from([1, 3])));
        assert_eq!(parse_extents(&b[..40]), None, "truncado");
        b[0] = 0;
        assert_eq!(parse_extents(&b), None, "sem discos");
        b[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_extents(&b), None, "contagem absurda");
        assert_eq!(parse_extents(&[]), None);
    }

    #[test]
    fn volume_is_extracted_from_final_path() {
        let v = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}";
        assert_eq!(volume_of_final_path(&format!(r"{v}\Users\a}}b")), Some(v));
        assert_eq!(volume_of_final_path(v), Some(v));
        for p in [r"\\?\UNC\srv\share\x", r"\\?\C:\x", r"\\?\Volume{zz}\x", "", &format!("{v}x")] {
            assert_eq!(volume_of_final_path(p), None, "{p}");
        }
    }

    #[test]
    fn device_descriptor_strings() {
        let mut b = vec![0u8; 64];
        b[10] = 1;
        b[12] = 40; // fabricante
        b[16] = 46; // produto
        b[24] = 0; // sem número de série
        b[40..45].copy_from_slice(b"ACME\0");
        b[46..55].copy_from_slice(b"Disco X1\0");
        let d = parse_device_descriptor(&b).unwrap();
        assert_eq!(d.model.as_deref(), Some("ACME Disco X1"));
        assert_eq!(d.serial, None);
        assert_eq!(d.removable, Some(true));
        b[16] = 200; // offset fora do buffer: ignorado, sem pânico
        assert_eq!(parse_device_descriptor(&b).unwrap().model.as_deref(), Some("ACME"));
        assert_eq!(parse_device_descriptor(&b[..8]), None);
    }

    #[test]
    fn bus_type_field() {
        let mut b = vec![0u8; 40];
        b[28] = 15;
        assert_eq!(parse_bus_type(&b), Some(15));
        assert!(is_virtual_bus(14) && is_virtual_bus(15) && is_virtual_bus(16));
        assert!(!is_virtual_bus(7) && !is_virtual_bus(11) && !is_virtual_bus(17)); // USB, SATA, NVMe
        assert_eq!(parse_bus_type(&b[..20]), None);
    }

    #[test]
    fn accepts_disks_volumes_and_local_files() {
        assert!(matches!(classify(r"\\.\PhysicalDrive0"), Ok(true)));
        assert!(matches!(classify(r"\\.\physicaldrive12"), Ok(true)));
        assert!(matches!(classify(r"\\.\E:"), Ok(true)));
        assert!(matches!(classify("//./PhysicalDrive1"), Ok(true)));
        assert!(matches!(classify(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}"), Ok(true)));
        assert!(matches!(classify(r"C:\imagens\disco.img"), Ok(false)));
        assert!(matches!(classify(r"\\?\D:\x.e01"), Ok(false)));
        assert!(matches!(classify("disco.img"), Ok(false)));
    }

    #[test]
    fn rejects_pipes_ports_unc_and_odd_namespaces() {
        for p in [
            r"\\.\pipe\evil",
            "//./pipe/evil",
            r"\\.\COM1",
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive0\x",
            r"\\.\PhysicalDrive99999",
            r"\\.\C:\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
            r"\\?\GLOBALROOT\Device\Harddisk0",
            r"\\?\UNC\srv\share\a.img",
            r"\\servidor\share\a.img",
            r"\\localhost\pipe\x",
            r"\??\C:\x",
            "\\\\.\\PhysicalDrive\u{663}",
            "\\\\.\\Physical\u{e9}Drive0",
        ] {
            assert!(classify(p).is_err(), "deveria recusar: {p}");
        }
    }
}
