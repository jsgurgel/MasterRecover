//! Windows: descobre em quais discos físicos está uma fonte ou uma pasta de destino.
//!
//! Serve à trava "nunca exportar para o disco de origem". Regra: na dúvida, ERRO (quem
//! chama recusa a exportação). Os handles são abertos com acesso 0 (só consulta), o que
//! dispensa administrador e torna impossível ler ou gravar dados por eles.
#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::winpath::{
    classify, is_virtual_bus, parse_bus_type, parse_device_descriptor, parse_extents, volume_of_final_path, DeviceDescriptor,
};

const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
/// Necessário para abrir um handle de diretório.
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `GetFinalPathNameByHandleW`: devolve `\\?\Volume{GUID}\...`.
const VOLUME_NAME_GUID: u32 = 0x1;
/// CTL_CODE('V', 0, METHOD_BUFFERED, FILE_ANY_ACCESS); não exportada pelo windows-sys 0.59.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

fn open_query(path: &Path, flags: u32) -> io::Result<File> {
    OpenOptions::new().access_mode(0).share_mode(SHARE_ALL).custom_flags(flags).open(path)
}

/// DeviceIoControl síncrono com entrada opcional; devolve só os bytes preenchidos.
fn ioctl(file: &File, code: u32, input: &[u8], cap: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; cap];
    let mut ret = 0u32;
    let in_len = u32::try_from(input.len()).map_err(io::Error::other)?;
    let out_len = u32::try_from(cap).map_err(io::Error::other)?;
    let in_ptr = if input.is_empty() { std::ptr::null() } else { input.as_ptr().cast::<c_void>() };
    // SAFETY: handle válido enquanto `file` vive; ponteiros e tamanhos vêm de fatias vivas
    // durante a chamada; todos os códigos usados são METHOD_BUFFERED (o kernel copia os
    // dados, sem exigir alinhamento); sem OVERLAPPED, a chamada é síncrona.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            in_ptr,
            in_len,
            out.as_mut_ptr().cast::<c_void>(),
            out_len,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    out.truncate(usize::try_from(ret).unwrap_or(0));
    Ok(out)
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Discos de um volume aberto (vários em volumes estendidos ou espelhados).
fn volume_disks(vol: &File) -> io::Result<BTreeSet<u32>> {
    // Espaço para 128 extents. Mais que isso dá ERROR_MORE_DATA, e recusamos.
    let raw = ioctl(vol, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], 8 + 24 * 128)?;
    parse_extents(&raw).ok_or_else(|| io::Error::other("resposta inesperada sobre os discos do volume"))
}

/// Discos físicos de uma fonte `\\.\PhysicalDriveN`, `\\.\X:` ou `\\?\Volume{GUID}`.
pub fn disks_of_source(path: &str) -> io::Result<BTreeSet<u32>> {
    if !classify(path).map_err(|e| io::Error::other(e.to_string()))? {
        return Err(io::Error::other("a fonte não é um disco"));
    }
    let f = open_query(Path::new(path), 0)?;
    if let Ok(d) = volume_disks(&f) {
        return Ok(d);
    }
    // STORAGE_DEVICE_NUMBER { DeviceType, DeviceNumber, PartitionNumber }
    let raw = ioctl(&f, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], 12)?;
    let n = le_u32(&raw, 4).ok_or_else(|| io::Error::other("número do disco indisponível"))?;
    Ok(BTreeSet::from([n]))
}

/// Discos físicos onde fica a pasta `dir`, resolvendo junções, `subst` e pontos de
/// montagem. Erro para rede e para discos virtuais (VHD, Espaços de Armazenamento):
/// não dá para provar que por trás deles não está o próprio disco de origem.
pub fn disks_of_dir(dir: &Path) -> io::Result<BTreeSet<u32>> {
    let d = open_query(dir, FILE_FLAG_BACKUP_SEMANTICS)?;
    let mut buf = vec![0u16; 32_768];
    let cap = u32::try_from(buf.len()).map_err(io::Error::other)?;
    // SAFETY: handle válido; `buf` tem `cap` unidades graváveis.
    let n = unsafe { GetFinalPathNameByHandleW(d.as_raw_handle(), buf.as_mut_ptr(), cap, VOLUME_NAME_GUID) };
    let full = usize::try_from(n).ok().filter(|&n| n > 0).and_then(|n| buf.get(..n)).map(String::from_utf16_lossy);
    let vol = full
        .as_deref()
        .and_then(volume_of_final_path)
        .ok_or_else(|| io::Error::other("a pasta não está em um disco local; use um disco ligado a este computador"))?;
    let disks = volume_disks(&open_query(Path::new(vol), 0)?)?;
    for n in &disks {
        let disk = open_query(Path::new(&format!(r"\\.\PhysicalDrive{n}")), 0)?;
        if is_virtual_bus(bus_type(&disk)?) {
            return Err(io::Error::other("a pasta está em um disco virtual; use um disco físico comum"));
        }
    }
    Ok(disks)
}

fn query_property(dev: &File, property: i32, cap: usize) -> io::Result<Vec<u8>> {
    let mut q = Vec::with_capacity(std::mem::size_of::<STORAGE_PROPERTY_QUERY>());
    q.extend_from_slice(&property.to_le_bytes());
    q.extend_from_slice(&PropertyStandardQuery.to_le_bytes());
    q.resize(std::mem::size_of::<STORAGE_PROPERTY_QUERY>(), 0);
    ioctl(dev, IOCTL_STORAGE_QUERY_PROPERTY, &q, cap)
}

fn bus_type(disk: &File) -> io::Result<u32> {
    let raw = query_property(disk, StorageDeviceProperty, 1024)?;
    parse_bus_type(&raw).ok_or_else(|| io::Error::other("tipo do disco indisponível"))
}

/// Modelo, número de série, mídia removível e se é rotacional (HDD) de um disco ou volume
/// aberto com qualquer acesso. Campos que o driver não informa ficam `None`.
pub(crate) fn device_details(dev: &File) -> (DeviceDescriptor, Option<bool>) {
    let desc = query_property(dev, StorageDeviceProperty, 4096).ok().and_then(|r| parse_device_descriptor(&r)).unwrap_or_default();
    // DEVICE_SEEK_PENALTY_DESCRIPTOR { Version, Size, IncursSeekPenalty: u8 }: penalidade = HDD.
    let rotational = query_property(dev, StorageDeviceSeekPenaltyProperty, 16).ok().and_then(|r| r.get(8).map(|&b| b != 0));
    (desc, rotational)
}

pub(crate) fn open_disk_query(n: u32) -> io::Result<File> {
    open_query(Path::new(&format!(r"\\.\PhysicalDrive{n}")), 0)
}

/// Tamanho de `\\.\PhysicalDriveN` sem precisar de administrador (para listar discos).
pub(crate) fn disk_size(f: &File) -> io::Result<u64> {
    let raw = ioctl(f, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], std::mem::size_of::<DISK_GEOMETRY_EX>().max(256))?;
    // DISK_GEOMETRY_EX { Geometry: DISK_GEOMETRY (24 bytes), DiskSize: i64, ... }
    let size = raw.get(24..32).and_then(|b| b.try_into().ok()).map(i64::from_le_bytes);
    size.and_then(|s| u64::try_from(s).ok()).ok_or_else(|| io::Error::other("tamanho do disco indisponível"))
}

/// PID do processo que criou o pipe nomeado aberto em `f` (lado cliente).
pub fn pipe_server_pid(f: &File) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: handle de pipe válido enquanto `f` vive; `pid` é uma variável local.
    if unsafe { GetNamedPipeServerProcessId(f.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// SMART do ATA pelo IOCTL_STORAGE_PREDICT_FAILURE (acesso qualquer): (o disco prevê
/// falha, 512 bytes de dados do fabricante = estrutura SMART READ DATA nos discos ATA).
pub(crate) fn predict_failure(dev: &File) -> Option<(bool, Vec<u8>)> {
    const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002D_1100;
    let out = ioctl(dev, IOCTL_STORAGE_PREDICT_FAILURE, &[], 4 + 512).ok()?;
    let failing = le_u32(&out, 0)? != 0;
    Some((failing, out.get(4..4 + 512)?.to_vec()))
}

/// Página de log 02h (SMART/Health) de um NVMe, por IOCTL_STORAGE_QUERY_PROPERTY com
/// StorageDeviceProtocolSpecificProperty (só leitura).
pub(crate) fn nvme_health_log(dev: &File) -> Option<Vec<u8>> {
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const SPECIFIC_LEN: u32 = 40; // STORAGE_PROTOCOL_SPECIFIC_DATA
    let mut q = Vec::with_capacity(8 + 40 + 512);
    q.extend_from_slice(&STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY.to_le_bytes());
    q.extend_from_slice(&0u32.to_le_bytes()); // PropertyStandardQuery
    for v in [PROTOCOL_TYPE_NVME, NVME_DATA_TYPE_LOG_PAGE, 0x02, 0, SPECIFIC_LEN, 512, 0, 0, 0, 0] {
        q.extend_from_slice(&v.to_le_bytes());
    }
    q.resize(8 + 40 + 512, 0);
    let out = ioctl(dev, IOCTL_STORAGE_QUERY_PROPERTY, &q, q.len()).ok()?;
    // STORAGE_PROTOCOL_DATA_DESCRIPTOR: Version, Size, depois a estrutura específica,
    // cujo ProtocolDataOffset (relativo a ela) aponta os dados.
    let off = usize::try_from(le_u32(&out, 8 + 16)?).ok()?;
    let len = usize::try_from(le_u32(&out, 8 + 20)?).ok()?;
    let start = off.checked_add(8)?;
    (len >= 512).then(|| out.get(start..start.checked_add(512)?).map(<[u8]>::to_vec))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Roda em Windows real: a pasta temporária tem de estar em algum disco, ou ser
    /// recusada com erro claro (VM com disco virtual); nunca um conjunto vazio.
    #[test]
    fn temp_dir_resolves_or_refuses() {
        match disks_of_dir(&std::env::temp_dir()) {
            Ok(d) => assert!(!d.is_empty()),
            Err(e) => assert!(!e.to_string().is_empty()),
        }
    }

    #[test]
    fn source_must_be_a_device() {
        assert!(disks_of_source(r"C:\x.img").is_err());
        assert!(disks_of_source(r"\\.\pipe\x").is_err());
    }
}
