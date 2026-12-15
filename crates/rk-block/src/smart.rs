//! Saúde do disco (SMART), só leitura (guia, seção 11): o suficiente para avisar o
//! usuário a tempo de copiar um disco que está morrendo, antes de varrê-lo.
//!
//! A interpretação dos dados é código puro e testado. A leitura usa comandos que não
//! gravam nada: ATA SMART READ DATA (via SG_IO no Linux; IOCTL_STORAGE_PREDICT_FAILURE no
//! Windows) e a página de log 02h (SMART/Health) do NVMe. Exige privilégio (o helper
//! elevado tem). Se o disco ou a ponte USB não responder, não há informação: `None`.

use std::fs::File;

use crate::source::SourceInfo;

/// Resumo da saúde do disco.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Health {
    /// "ata" ou "nvme".
    pub protocol: &'static str,
    /// O próprio disco prevê falha (quando informado).
    pub failing: Option<bool>,
    pub power_on_hours: Option<u64>,
    pub temperature_c: Option<i64>,
    /// ATA: setores realocados (5), pendentes (197) e incorrigíveis (198/187).
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrectable: Option<u64>,
    /// NVMe: erros de mídia, % de vida usada, aviso crítico.
    pub media_errors: Option<u64>,
    pub percent_used: Option<u64>,
    pub critical_warning: Option<u8>,
    /// Avisos prontos para o usuário (vazio = nada preocupante).
    pub warnings: Vec<String>,
}

fn raw48(e: &[u8]) -> Option<u64> {
    let b = e.get(5..11)?;
    Some(b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
}

/// Interpreta a estrutura de 512 bytes do ATA SMART READ DATA (30 atributos de 12 bytes
/// a partir do offset 2). `failing`: veredito do disco, se conhecido.
pub fn parse_ata(data: &[u8], failing: Option<bool>) -> Option<Health> {
    if data.len() < 362 {
        return None;
    }
    let mut h = Health { protocol: "ata", failing, ..Default::default() };
    let mut any = false;
    for k in 0..30usize {
        let at = k.checked_mul(12)?.checked_add(2)?;
        let e = data.get(at..at.checked_add(12)?)?;
        let id = *e.first()?;
        if id == 0 {
            continue;
        }
        any = true;
        let raw = raw48(e)?;
        match id {
            5 => h.reallocated = Some(raw),
            9 => h.power_on_hours = Some(raw & 0xFFFF_FFFF),
            187 => h.uncorrectable = Some(h.uncorrectable.unwrap_or(0).max(raw & 0xFFFF)),
            194 => h.temperature_c = Some(i64::try_from(raw & 0xFF).unwrap_or(0)),
            197 => h.pending = Some(raw & 0xFFFF_FFFF),
            198 => h.uncorrectable = Some(h.uncorrectable.unwrap_or(0).max(raw & 0xFFFF_FFFF)),
            _ => {}
        }
    }
    if !any {
        return None;
    }
    h.warnings = warnings(&h);
    Some(h)
}

fn le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    // Campos de 128 bits do NVMe: os 64 bits baixos bastam (e saturam se houver mais).
    let s = b.get(at..at.checked_add(n)?)?;
    let lo = s.iter().take(8).rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    Some(if s.iter().skip(8).any(|&x| x != 0) { u64::MAX } else { lo })
}

/// Interpreta a página de log 02h do NVMe (512 bytes).
pub fn parse_nvme(data: &[u8]) -> Option<Health> {
    if data.len() < 512 {
        return None;
    }
    let cw = *data.first()?;
    let kelvin = le(data, 1, 2)?;
    let mut h = Health {
        protocol: "nvme",
        failing: Some(cw & 0x0D != 0), // reserva baixa, confiabilidade degradada, só leitura
        critical_warning: Some(cw),
        temperature_c: (kelvin > 0).then(|| i64::try_from(kelvin).unwrap_or(0).saturating_sub(273)),
        percent_used: Some(u64::from(*data.get(5)?)),
        power_on_hours: Some(le(data, 128, 16)?),
        media_errors: Some(le(data, 160, 16)?),
        ..Default::default()
    };
    h.warnings = warnings(&h);
    Some(h)
}

fn warnings(h: &Health) -> Vec<String> {
    let mut w = Vec::new();
    let copy = "Copie o disco para uma imagem (botão \"Copiar para imagem…\") antes de varrê-lo: cada leitura pode piorar o estado.";
    if h.failing == Some(true) {
        w.push(format!("O próprio disco informa que está FALHANDO. {copy}"));
    }
    let bad = h.reallocated.unwrap_or(0).saturating_add(h.pending.unwrap_or(0)).saturating_add(h.uncorrectable.unwrap_or(0));
    if bad > 0 && h.failing != Some(true) {
        w.push(format!(
            "O disco tem setores com defeito (realocados: {}, pendentes: {}, incorrigíveis: {}). {copy}",
            h.reallocated.unwrap_or(0),
            h.pending.unwrap_or(0),
            h.uncorrectable.unwrap_or(0)
        ));
    }
    if h.media_errors.unwrap_or(0) > 0 && h.failing != Some(true) {
        w.push(format!("O SSD registrou {} erro(s) de mídia. {copy}", h.media_errors.unwrap_or(0)));
    }
    if h.percent_used.unwrap_or(0) >= 100 {
        w.push("O SSD passou da vida útil estimada pelo fabricante.".into());
    }
    if h.temperature_c.unwrap_or(0) >= 60 {
        w.push(format!("Temperatura alta: {} °C. Deixe o disco esfriar e ventile.", h.temperature_c.unwrap_or(0)));
    }
    w
}

/// Lê a saúde de um disco aberto (somente leitura). `None` se não for disco ou se o
/// dispositivo não responder.
pub(crate) fn query(file: &File, info: &SourceInfo) -> Option<Health> {
    sys::query(file, info)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys {
    use super::*;
    use std::ffi::c_void;
    use std::os::unix::io::AsRawFd;

    /// `struct sg_io_hdr` (scsi/sg.h).
    #[repr(C)]
    struct SgIoHdr {
        interface_id: i32,
        dxfer_direction: i32,
        cmd_len: u8,
        mx_sb_len: u8,
        iovec_count: u16,
        dxfer_len: u32,
        dxferp: *mut c_void,
        cmdp: *const u8,
        sbp: *mut u8,
        timeout: u32,
        flags: u32,
        pack_id: i32,
        usr_ptr: *mut c_void,
        status: u8,
        masked_status: u8,
        msg_status: u8,
        sb_len_wr: u8,
        host_status: u16,
        driver_status: u16,
        resid: i32,
        duration: u32,
        info: u32,
    }
    const SG_IO: libc::c_ulong = 0x2285;
    const SG_DXFER_FROM_DEV: i32 = -3;

    /// `struct nvme_admin_cmd` (linux/nvme_ioctl.h).
    #[repr(C)]
    #[derive(Default)]
    struct NvmeAdminCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }
    const NVME_IOCTL_ADMIN_CMD: libc::c_ulong = 0xC048_4E41;

    fn ata_smart_read(file: &File) -> Option<Vec<u8>> {
        // ATA PASS-THROUGH(16), PIO de entrada, SMART READ DATA (B0h/D0h): só leitura.
        let cdb: [u8; 16] = [0x85, 0x08, 0x0E, 0, 0xD0, 0, 1, 0, 0, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0];
        let mut data = vec![0u8; 512];
        let mut sense = [0u8; 32];
        let mut h = SgIoHdr {
            interface_id: i32::from(b'S'),
            dxfer_direction: SG_DXFER_FROM_DEV,
            cmd_len: 16,
            mx_sb_len: 32,
            iovec_count: 0,
            dxfer_len: 512,
            dxferp: data.as_mut_ptr().cast(),
            cmdp: cdb.as_ptr(),
            sbp: sense.as_mut_ptr(),
            timeout: 5000,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        };
        // SAFETY: descritor válido; `h` aponta para buffers vivos durante a chamada,
        // com os tamanhos declarados (512 de dados, 32 de sense, CDB de 16).
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), SG_IO as _, &mut h as *mut SgIoHdr) };
        (rc == 0 && h.status == 0 && h.host_status == 0 && h.driver_status & 0x0F == 0 && h.resid == 0).then_some(data)
    }

    fn nvme_health_log(file: &File) -> Option<Vec<u8>> {
        let mut data = vec![0u8; 512];
        let mut c = NvmeAdminCmd {
            opcode: 0x02, // Get Log Page
            nsid: 0xFFFF_FFFF,
            addr: data.as_mut_ptr() as u64,
            data_len: 512,
            cdw10: (127 << 16) | 0x02, // 128 dwords da página 02h
            timeout_ms: 5000,
            ..Default::default()
        };
        // SAFETY: descritor válido; `addr` aponta para 512 bytes vivos durante a chamada.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), NVME_IOCTL_ADMIN_CMD as _, &mut c as *mut NvmeAdminCmd) };
        (rc == 0).then_some(data)
    }

    pub(super) fn query(file: &File, info: &SourceInfo) -> Option<Health> {
        if info.kind != crate::source::SourceKind::BlockDevice {
            return None;
        }
        if info.path.contains("nvme") {
            return nvme_health_log(file).and_then(|d| parse_nvme(&d));
        }
        ata_smart_read(file).and_then(|d| parse_ata(&d, None))
    }
}

#[cfg(windows)]
mod sys {
    use super::*;

    pub(super) fn query(file: &File, info: &SourceInfo) -> Option<Health> {
        if info.kind != crate::source::SourceKind::BlockDevice {
            return None;
        }
        crate::windisk::nvme_health_log(file)
            .and_then(|d| parse_nvme(&d))
            .or_else(|| crate::windisk::predict_failure(file).and_then(|(failing, d)| parse_ata(&d, Some(failing))))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod sys {
    use super::*;
    pub(super) fn query(_file: &File, _info: &SourceInfo) -> Option<Health> {
        None
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn ata_attr(buf: &mut [u8], slot: usize, id: u8, raw: u64) {
        let at = 2 + slot * 12;
        buf[at] = id;
        buf[at + 3] = 100;
        buf[at + 5..at + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }

    #[test]
    fn healthy_ata_disk_has_no_warnings() {
        let mut d = vec![0u8; 512];
        ata_attr(&mut d, 0, 9, 12_345);
        ata_attr(&mut d, 1, 194, 0x0028_0012_0024); // 36 °C (mín/máx nos bytes altos)
        ata_attr(&mut d, 2, 5, 0);
        let h = parse_ata(&d, Some(false)).unwrap_or_default();
        assert_eq!((h.power_on_hours, h.temperature_c, h.reallocated), (Some(12_345), Some(36), Some(0)));
        assert!(h.warnings.is_empty(), "{:?}", h.warnings);
    }

    #[test]
    fn failing_ata_disk_warns_to_image_first() {
        let mut d = vec![0u8; 512];
        ata_attr(&mut d, 0, 5, 24);
        ata_attr(&mut d, 1, 197, 8);
        let h = parse_ata(&d, None).unwrap_or_default();
        assert_eq!((h.reallocated, h.pending), (Some(24), Some(8)));
        assert!(h.warnings.iter().any(|w| w.contains("Copiar para imagem")));
        assert!(parse_ata(&vec![0u8; 512], None).is_none(), "sem atributos = sem informação");
        assert!(parse_ata(&[1, 2, 3], None).is_none());
    }

    #[test]
    fn nvme_health_log() {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&310u16.to_le_bytes()); // 37 °C
        d[5] = 3;
        d[128..136].copy_from_slice(&900u64.to_le_bytes());
        let h = parse_nvme(&d).unwrap_or_default();
        assert_eq!((h.temperature_c, h.percent_used, h.power_on_hours, h.failing), (Some(37), Some(3), Some(900), Some(false)));
        assert!(h.warnings.is_empty());
        d[0] = 0x04; // confiabilidade degradada
        d[160] = 2;
        let h = parse_nvme(&d).unwrap_or_default();
        assert_eq!((h.failing, h.media_errors), (Some(true), Some(2)));
        assert!(h.warnings.iter().any(|w| w.contains("FALHANDO")));
    }
}
