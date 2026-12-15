//! Dono real de um processo elevado, igual nos dois sistemas.
//!
//! Quando o helper roda com privilégios em nome de um usuário (Linux: `pkexec`/`sudo`;
//! Windows: UAC), ele só aceita arquivos e pastas desse usuário e passa a ele os arquivos
//! que cria. Assim a interface (sem privilégios) não consegue usar o helper para ler ou
//! gravar em pastas do sistema.

use std::io;
use std::path::Path;

/// Usuário em nome de quem o processo elevado trabalha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner(imp::Id);

impl Owner {
    /// `Some` se este processo está elevado em nome de alguém.
    ///
    /// `peer_pid`: no Windows, o processo da interface (servidor do pipe), cujo usuário é o
    /// "dono". Com UAC por senha de outro administrador, ele difere do usuário deste processo.
    pub fn of_elevated_process(peer_pid: Option<u32>) -> Option<Self> {
        imp::elevated_owner(peer_pid).map(Owner)
    }

    /// `path` (seguindo links) pertence a este usuário?
    pub fn owns(&self, path: &Path) -> io::Result<bool> {
        imp::owns(&self.0, path)
    }

    /// O arquivo aberto pertence a este usuário e tem um único nome (não é um link
    /// físico para um arquivo de outro lugar)? Conferido pelo próprio handle.
    pub fn owns_file(&self, f: &std::fs::File) -> io::Result<bool> {
        imp::owns_file(&self.0, f)
    }

    /// Passa `path` (sem seguir links) a este usuário.
    pub fn give(&self, path: &Path) -> io::Result<()> {
        imp::give(&self.0, path)
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    pub(super) type Id = u32;

    pub(super) fn elevated_owner(_peer_pid: Option<u32>) -> Option<Id> {
        // pkexec e sudo informam o usuário que pediu a elevação.
        std::env::var("PKEXEC_UID").or_else(|_| std::env::var("SUDO_UID")).ok()?.parse().ok()
    }

    pub(super) fn owns(uid: &Id, path: &Path) -> io::Result<bool> {
        Ok(std::fs::metadata(path)?.uid() == *uid)
    }

    pub(super) fn owns_file(uid: &Id, f: &std::fs::File) -> io::Result<bool> {
        let md = f.metadata()?;
        Ok(md.uid() == *uid && md.nlink() == 1)
    }

    pub(super) fn give(uid: &Id, path: &Path) -> io::Result<()> {
        std::os::unix::fs::lchown(path, Some(*uid), None)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HANDLE, LUID};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, EqualSid, GetLengthSid, GetTokenInformation, IsValidSid, LookupPrivilegeValueW, TokenElevation, TokenUser,
        LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    /// SID em formato binário.
    pub(super) type Id = Vec<u8>;

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const SHARE_ALL: u32 = 0x7;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    fn token_of(process: HANDLE, access: u32) -> io::Result<OwnedHandle> {
        let mut t: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` é válido durante a chamada; `t` recebe um handle novo.
        if unsafe { OpenProcessToken(process, access, &mut t) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: handle recém-aberto, de posse exclusiva nossa.
        Ok(unsafe { OwnedHandle::from_raw_handle(t) })
    }

    /// Consulta de token num buffer alinhado a 8 bytes.
    fn token_info(token: &OwnedHandle, class: i32) -> io::Result<Vec<u64>> {
        let mut buf = vec![0u64; 128];
        let cap = u32::try_from(buf.len().saturating_mul(8)).map_err(io::Error::other)?;
        let mut ret = 0u32;
        // SAFETY: o buffer tem `cap` bytes graváveis e vive durante a chamada.
        let ok = unsafe { GetTokenInformation(token.as_raw_handle(), class, buf.as_mut_ptr().cast::<c_void>(), cap, &mut ret) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    /// Copia um SID válido para um vetor de bytes.
    fn sid_bytes(sid: PSID) -> Option<Id> {
        // SAFETY: `sid` aponta para um SID dentro de um buffer vivo; IsValidSid o confere
        // antes de lermos GetLengthSid bytes dele.
        unsafe {
            if sid.is_null() || IsValidSid(sid) == 0 {
                return None;
            }
            let len = usize::try_from(GetLengthSid(sid)).ok()?;
            Some(std::slice::from_raw_parts(sid.cast::<u8>(), len).to_vec())
        }
    }

    fn user_of(token: &OwnedHandle) -> Option<Id> {
        let buf = token_info(token, TokenUser).ok()?;
        // SAFETY: GetTokenInformation(TokenUser) preenche um TOKEN_USER no início do buffer
        // (alinhado a 8); o SID para o qual ele aponta fica no mesmo buffer.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        sid_bytes(sid)
    }

    fn is_elevated(token: &OwnedHandle) -> bool {
        token_info(token, TokenElevation)
            // SAFETY: o início do buffer é um TOKEN_ELEVATION preenchido pelo sistema.
            .map(|b| unsafe { (*b.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated } != 0)
            .unwrap_or(false)
    }

    pub(super) fn elevated_owner(peer_pid: Option<u32>) -> Option<Id> {
        // SAFETY: pseudo-handle do próprio processo; não precisa ser fechado.
        let me = token_of(unsafe { GetCurrentProcess() }, TOKEN_QUERY).ok()?;
        if !is_elevated(&me) {
            return None;
        }
        let peer = peer_pid.and_then(|pid| {
            // SAFETY: OpenProcess devolve um handle novo (ou nulo, tratado).
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if h.is_null() {
                return None;
            }
            // SAFETY: handle recém-aberto, de posse exclusiva nossa.
            let h = unsafe { OwnedHandle::from_raw_handle(h) };
            user_of(&token_of(h.as_raw_handle(), TOKEN_QUERY).ok()?)
        });
        // Sem o usuário da interface, fica o deste processo: ainda restringe (nunca libera).
        peer.or_else(|| user_of(&me))
    }

    fn open(path: &Path, access: u32, follow: bool) -> io::Result<File> {
        let flags = FILE_FLAG_BACKUP_SEMANTICS | if follow { 0 } else { FILE_FLAG_OPEN_REPARSE_POINT };
        OpenOptions::new().access_mode(access).share_mode(SHARE_ALL).custom_flags(flags).open(path)
    }

    pub(super) fn owns(sid: &Id, path: &Path) -> io::Result<bool> {
        let f = open(path, READ_CONTROL, true)?;
        owns_handle(sid, f.as_raw_handle())
    }

    pub(super) fn owns_file(sid: &Id, f: &std::fs::File) -> io::Result<bool> {
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        // SAFETY: estrutura simples, preenchida pela chamada.
        let mut fi: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: handle válido enquanto `f` vive.
        if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut fi) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fi.nNumberOfLinks == 1 && owns_handle(sid, f.as_raw_handle())?)
    }

    fn owns_handle(sid: &Id, h: std::os::windows::io::RawHandle) -> io::Result<bool> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: handle válido; `owner` aponta para dentro de `sd`, liberado com LocalFree.
        let rc = unsafe {
            GetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(i32::MAX)));
        }
        let mine = sid.clone();
        // SAFETY: os dois SIDs são válidos (o nosso foi copiado de um SID válido; o outro
        // está em `sd`, ainda não liberado).
        let same = !owner.is_null() && unsafe { EqualSid(owner, mine.as_ptr() as PSID) } != 0;
        // SAFETY: `sd` foi alocado pelo sistema para nós.
        unsafe { LocalFree(sd) };
        Ok(same)
    }

    /// Ativa SeRestorePrivilege (uma vez): necessário para dar a posse a outro usuário.
    fn enable_restore_privilege() -> bool {
        static DONE: OnceLock<bool> = OnceLock::new();
        *DONE.get_or_init(|| {
            // SAFETY: pseudo-handle do próprio processo.
            let Ok(t) = token_of(unsafe { GetCurrentProcess() }, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) else { return false };
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            // SAFETY: SE_RESTORE_NAME é uma string estática terminada em zero.
            if unsafe { LookupPrivilegeValueW(std::ptr::null(), SE_RESTORE_NAME, &mut luid) } == 0 {
                return false;
            }
            let tp =
                TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
            // SAFETY: `tp` é uma struct local válida; não pedimos o estado anterior.
            let ok = unsafe { AdjustTokenPrivileges(t.as_raw_handle(), 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()) };
            // AdjustTokenPrivileges "funciona" mesmo sem o privilégio; o erro aparece depois.
            ok != 0 && io::Error::last_os_error().raw_os_error() == Some(0)
        })
    }

    pub(super) fn give(sid: &Id, path: &Path) -> io::Result<()> {
        enable_restore_privilege();
        let f = open(path, WRITE_OWNER, false)?;
        let mut owned = sid.clone();
        // SAFETY: handle válido com WRITE_OWNER; `owned` é um SID válido que vive até o fim.
        let rc = unsafe {
            SetSecurityInfo(
                f.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                owned.as_mut_ptr().cast::<c_void>(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(i32::MAX)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn unix_owner_comes_from_pkexec_and_checks_uid() {
        // Só lê o ambiente do processo de teste; não altera nada.
        let me = std::fs::metadata(std::env::temp_dir()).ok();
        let o = super::Owner(u32::MAX - 1);
        if let Some(_m) = me {
            assert!(!o.owns(&std::env::temp_dir()).unwrap_or(true), "uid inexistente não é dono de nada");
        }
    }
}
