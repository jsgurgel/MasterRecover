//! Fonte baseada em arquivo do SO: imagem RAW/dd ou dispositivo de bloco.
//!
//! Garantias de segurança:
//! - o arquivo é aberto **somente para leitura** (sem `write`, `append`, `truncate`, `create`);
//! - antes de abrir, o tipo é verificado (só arquivo regular ou dispositivo de bloco),
//!   para não travar em FIFOs nem abrir diretórios/sockets;
//! - depois de abrir, o tipo é conferido de novo no descritor aberto (evita TOCTOU);
//! - toda aritmética de offset é verificada.

use std::fs::File;
use std::io;
use std::path::Path;

use crate::aligned::AlignedBuf;
use crate::error::{OpenError, ReadError};
use crate::source::{clamp_request, BlockSource, SourceInfo, SourceKind};

/// Maior pedido único ao SO (limita a memória do buffer intermediário).
const MAX_IO_CHUNK: usize = 4 * 1024 * 1024;

pub struct FileSource {
    file: File,
    info: SourceInfo,
    /// Alinhamento exigido para offset/tamanho das leituras ao SO (1 = livre).
    io_align: u64,
    /// Se o endereço do buffer também precisa estar alinhado (I/O direto).
    needs_aligned_buf: bool,
}

impl FileSource {
    /// Abre uma imagem ou dispositivo em modo somente leitura.
    pub fn open(path: &Path) -> Result<Self, OpenError> {
        platform::open(path)
    }

    fn read_os(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(u64::try_from(done).map_err(|_| io::Error::other("overflow"))?)
                .ok_or_else(|| io::Error::other("overflow"))?;
            let rest = buf.get_mut(done..).unwrap_or_default();
            match platform::pread(&self.file, rest, pos) {
                Ok(0) => break,
                Ok(n) => done = done.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }

    /// Leitura de um pedaço já limitado a `MAX_IO_CHUNK`, respeitando alinhamento.
    fn read_chunk(&self, offset: u64, out: &mut [u8]) -> Result<usize, ReadError> {
        if self.io_align <= 1 && !self.needs_aligned_buf {
            return self.read_os(offset, out).map_err(|source| ReadError::Io { offset, source });
        }
        let align = self.io_align.max(1);
        let len_u64 = u64::try_from(out.len()).map_err(|_| ReadError::Overflow)?;
        let start = offset.checked_sub(offset.checked_rem(align).ok_or(ReadError::Overflow)?).ok_or(ReadError::Overflow)?;
        let end = offset.checked_add(len_u64).ok_or(ReadError::Overflow)?;
        let end_aligned = match end.checked_rem(align).ok_or(ReadError::Overflow)? {
            0 => end,
            r => end.checked_add(align.checked_sub(r).ok_or(ReadError::Overflow)?).ok_or(ReadError::Overflow)?,
        };
        let span = usize::try_from(end_aligned.checked_sub(start).ok_or(ReadError::Overflow)?).map_err(|_| ReadError::Overflow)?;
        let mut bounce = AlignedBuf::new(span).ok_or(ReadError::Overflow)?;
        let got = self.read_os(start, bounce.as_mut_slice()).map_err(|source| ReadError::Io { offset: start, source })?;
        let skip = usize::try_from(offset.checked_sub(start).ok_or(ReadError::Overflow)?).map_err(|_| ReadError::Overflow)?;
        let avail = got.saturating_sub(skip).min(out.len());
        let src = bounce.as_slice().get(skip..skip.saturating_add(avail)).ok_or(ReadError::Overflow)?;
        out.get_mut(..avail).ok_or(ReadError::Overflow)?.copy_from_slice(src);
        Ok(avail)
    }
}

impl FileSource {
    /// Saúde do disco (SMART), se for um disco que responde. Só leitura.
    pub fn health(&self) -> Option<crate::smart::Health> {
        crate::smart::query(&self.file, &self.info)
    }
}

impl BlockSource for FileSource {
    fn sector_size(&self) -> u32 {
        self.info.logical_sector_size
    }

    fn len_bytes(&self) -> u64 {
        self.info.len_bytes
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let n = clamp_request(offset, buf.len(), self.info.len_bytes)?;
        let mut done = 0usize;
        while done < n {
            let take = (n.saturating_sub(done)).min(MAX_IO_CHUNK);
            let pos = offset.checked_add(u64::try_from(done).map_err(|_| ReadError::Overflow)?).ok_or(ReadError::Overflow)?;
            let dst = buf.get_mut(done..done.saturating_add(take)).ok_or(ReadError::Overflow)?;
            let got = self.read_chunk(pos, dst)?;
            if got == 0 {
                break;
            }
            done = done.saturating_add(got);
        }
        Ok(done)
    }

    fn info(&self) -> SourceInfo {
        self.info.clone()
    }
}

/// Valida um tamanho de setor informado pelo SO (potência de 2 entre 512 e 64 KiB).
fn sane_sector_size(v: u64) -> u32 {
    if (512..=65536).contains(&v) && v.is_power_of_two() {
        u32::try_from(v).unwrap_or(512)
    } else {
        512
    }
}

// ---------------------------------------------------------------------------
// Unix / Linux
// ---------------------------------------------------------------------------
#[cfg(unix)]
mod platform {
    use super::*;
    use crate::util::sanitize_display;
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    pub fn pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        file.read_at(buf, offset)
    }

    pub fn open(path: &Path) -> Result<FileSource, OpenError> {
        // 1) Verificar o tipo ANTES de abrir (abrir um FIFO bloquearia).
        let pre = fs::metadata(path)?;
        let ft = pre.file_type();
        let is_block = ft.is_block_device();
        if !(ft.is_file() || is_block) {
            return Err(OpenError::UnsupportedFileType(describe_type(&ft)));
        }

        // 2) Abrir SOMENTE LEITURA. O_NONBLOCK garante que nunca travamos no open()
        //    caso o caminho seja trocado por um FIFO entre o stat e o open.
        let base_flags = libc::O_CLOEXEC | libc::O_NONBLOCK;
        let mut direct = false;
        let mut file = if is_block {
            match OpenOptions::new().read(true).custom_flags(base_flags | libc::O_DIRECT).open(path) {
                Ok(f) => {
                    direct = true;
                    f
                }
                // Alguns drivers não aceitam O_DIRECT: cai para leitura normal.
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => OpenOptions::new().read(true).custom_flags(base_flags).open(path)?,
                Err(e) => return Err(e.into()),
            }
        } else {
            OpenOptions::new().read(true).custom_flags(base_flags).open(path)?
        };

        // 3) Conferir no descritor aberto que é o mesmo objeto e do mesmo tipo.
        let post = file.metadata()?;
        if post.dev() != pre.dev() || post.ino() != pre.ino() || post.file_type() != ft {
            return Err(OpenError::UnsupportedFileType("o arquivo mudou entre a verificação e a abertura".into()));
        }

        let path_str = sanitize_display(&path.to_string_lossy(), 4096);
        let info = if is_block {
            let len = file.seek(SeekFrom::End(0))?;
            file.seek(SeekFrom::Start(0))?;
            let sys = sysfs_dir_for(post.rdev());
            let sector =
                sys.as_ref().and_then(|d| read_sys_u64(&queue_dir(d).join("logical_block_size"))).map(sane_sector_size).unwrap_or(512);
            let disk_dir = sys.as_ref().map(|d| disk_dir(d));
            SourceInfo {
                path: path_str,
                kind: SourceKind::BlockDevice,
                len_bytes: len,
                logical_sector_size: sector,
                model: disk_dir.as_ref().and_then(|d| read_sys_str(&d.join("device/model"))),
                serial: disk_dir.as_ref().and_then(|d| read_sys_str(&d.join("device/serial"))),
                rotational: sys.as_ref().and_then(|d| read_sys_u64(&queue_dir(d).join("rotational"))).map(|v| v == 1),
            }
        } else {
            SourceInfo {
                path: path_str,
                kind: SourceKind::ImageFile,
                len_bytes: post.len(),
                logical_sector_size: 512,
                model: None,
                serial: None,
                rotational: None,
            }
        };
        if info.len_bytes == 0 {
            return Err(OpenError::Empty);
        }
        let io_align = if direct { u64::from(info.logical_sector_size) } else { 1 };
        Ok(FileSource { file, info, io_align, needs_aligned_buf: direct })
    }

    fn describe_type(ft: &fs::FileType) -> String {
        if ft.is_dir() {
            "diretório".into()
        } else if ft.is_fifo() {
            "FIFO (pipe)".into()
        } else if ft.is_socket() {
            "socket".into()
        } else if ft.is_char_device() {
            "dispositivo de caractere".into()
        } else {
            "desconhecido".into()
        }
    }

    /// `/sys/dev/block/MAJ:MIN` resolvido (pode ser disco ou partição).
    fn sysfs_dir_for(rdev: u64) -> Option<PathBuf> {
        let (maj, min) = (libc::major(rdev), libc::minor(rdev));
        fs::canonicalize(format!("/sys/dev/block/{maj}:{min}")).ok()
    }

    /// Partições não têm `queue/`; ela fica no disco pai.
    fn disk_dir(d: &Path) -> PathBuf {
        if d.join("partition").exists() {
            d.parent().map(Path::to_path_buf).unwrap_or_else(|| d.to_path_buf())
        } else {
            d.to_path_buf()
        }
    }

    fn queue_dir(d: &Path) -> PathBuf {
        disk_dir(d).join("queue")
    }

    pub(crate) fn read_sys_str(p: &Path) -> Option<String> {
        let raw = fs::read(p).ok()?;
        let raw = raw.get(..raw.len().min(512))?;
        let s = sanitize_display(&String::from_utf8_lossy(raw), 128);
        (!s.is_empty()).then_some(s)
    }

    pub(crate) fn read_sys_u64(p: &Path) -> Option<u64> {
        read_sys_str(p)?.parse().ok()
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod platform {
    use super::*;
    use crate::util::sanitize_display;
    use std::fs::OpenOptions;
    use std::os::windows::fs::{FileExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;

    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;

    pub fn pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        file.seek_read(buf, offset)
    }

    pub fn open(path: &Path) -> Result<FileSource, OpenError> {
        let device = crate::winpath::classify(&path.to_string_lossy())?;
        if !device {
            let md = std::fs::metadata(path)?;
            if !md.is_file() {
                return Err(OpenError::UnsupportedFileType("não é arquivo regular".into()));
            }
        }
        // read(true) sem write => GENERIC_READ apenas. Compartilha leitura/escrita
        // porque o próprio SO pode estar usando o disco.
        let file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(path)?;
        let path_str = sanitize_display(&path.to_string_lossy(), 4096);
        let info = if device {
            let (len, sector) = ioctl::length_and_sector(&file)?;
            let (desc, rotational) = crate::windisk::device_details(&file);
            SourceInfo {
                path: path_str,
                kind: SourceKind::BlockDevice,
                len_bytes: len,
                logical_sector_size: sane_sector_size(u64::from(sector)),
                model: desc.model,
                serial: desc.serial,
                rotational,
            }
        } else {
            let md = file.metadata()?;
            if !md.is_file() {
                return Err(OpenError::UnsupportedFileType("não é arquivo regular".into()));
            }
            SourceInfo {
                path: path_str,
                kind: SourceKind::ImageFile,
                len_bytes: md.len(),
                logical_sector_size: 512,
                model: None,
                serial: None,
                rotational: None,
            }
        };
        if info.len_bytes == 0 {
            return Err(OpenError::Empty);
        }
        // Leituras de disco físico no Windows precisam ser alinhadas ao setor.
        let io_align = if device { u64::from(info.logical_sector_size) } else { 1 };
        Ok(FileSource { file, info, io_align, needs_aligned_buf: device })
    }

    mod ioctl {
        #![allow(unsafe_code)]
        use super::*;
        use std::ffi::c_void;
        use windows_sys::Win32::System::Ioctl::{
            DISK_GEOMETRY_EX, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;

        /// Consulta tamanho total e tamanho de setor de um disco/volume.
        pub fn length_and_sector(file: &File) -> io::Result<(u64, u32)> {
            let h = file.as_raw_handle();
            let mut len_info = GET_LENGTH_INFORMATION { Length: 0 };
            let mut ret: u32 = 0;
            // SAFETY: `h` é um handle válido enquanto `file` vive; buffer de saída é uma
            // struct local com o tamanho informado; sem OVERLAPPED (chamada síncrona).
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_DISK_GET_LENGTH_INFO,
                    std::ptr::null(),
                    0,
                    (&mut len_info as *mut GET_LENGTH_INFORMATION).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<GET_LENGTH_INFORMATION>()).unwrap_or(0),
                    &mut ret,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let len = u64::try_from(len_info.Length).map_err(|_| io::Error::other("tamanho negativo"))?;

            // SAFETY: DISK_GEOMETRY_EX é POD; zerado é um valor válido.
            let mut geo: DISK_GEOMETRY_EX = unsafe { std::mem::zeroed() };
            // SAFETY: mesmas garantias da chamada anterior.
            let ok = unsafe {
                DeviceIoControl(
                    h,
                    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                    std::ptr::null(),
                    0,
                    (&mut geo as *mut DISK_GEOMETRY_EX).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<DISK_GEOMETRY_EX>()).unwrap_or(0),
                    &mut ret,
                    std::ptr::null_mut(),
                )
            };
            // Volumes podem não responder à geometria: assume 512.
            let sector = if ok != 0 { geo.Geometry.BytesPerSector } else { 512 };
            Ok((len, sector))
        }
    }
}
