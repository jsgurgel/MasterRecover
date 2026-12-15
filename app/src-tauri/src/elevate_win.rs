//! Windows: inicia o `rk-helper` elevado pelo UAC, o equivalente ao `pkexec` do Linux.
//!
//! Um processo elevado pelo UAC não herda a entrada/saída da interface. Por isso a
//! interface cria dois pipes nomeados ANTES de pedir a elevação:
//! - nome aleatório de 128 bits e `FILE_FLAG_FIRST_PIPE_INSTANCE`: ninguém pode ter
//!   criado esses nomes antes de nós;
//! - uma instância só e `PIPE_REJECT_REMOTE_CLIENTS`: só um cliente, e local;
//! - depois de conectar, o PID do cliente tem de ser o do helper que o UAC iniciou.
#![allow(unsafe_code)]

use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_CANCELLED, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND};
use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetProcessId, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// Helper elevado em execução.
pub struct Elevated {
    /// Processo do helper (não dá para encerrá-lo daqui: ele sai quando `requests` fecha).
    pub process: OwnedHandle,
    /// Pedidos para o helper.
    pub requests: File,
    /// Respostas e eventos do helper.
    pub responses: File,
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// 128 bits aleatórios (chaves do `RandomState` vêm do gerador do sistema).
fn random_name() -> String {
    let mut parts = [0u64; 2];
    for (i, p) in parts.iter_mut().enumerate() {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u128(Instant::now().elapsed().as_nanos());
        h.write_u32(std::process::id());
        *p = h.finish();
    }
    format!("rk-{:016x}{:016x}", parts[0], parts[1])
}

fn create_pipe(name: &str, direction: u32) -> Result<File, String> {
    let path = wide(std::ffi::OsStr::new(&format!(r"\\.\pipe\{name}")));
    // SAFETY: `path` é UTF-16 terminado em zero e vive durante a chamada; segurança
    // padrão (dono: este usuário; o helper elevado é administrador).
    let h = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            direction | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            std::ptr::null(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(format!("não foi possível criar o canal com o helper: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: handle recém-criado, de posse exclusiva nossa.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(h) }))
}

fn connect(pipe: &File) -> std::io::Result<()> {
    // SAFETY: handle de pipe servidor válido; chamada síncrona (sem OVERLAPPED).
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut()) } != 0 {
        return Ok(());
    }
    // SAFETY: sem pré-condições.
    if unsafe { GetLastError() } == ERROR_PIPE_CONNECTED {
        return Ok(()); // o cliente conectou entre a criação e esta chamada
    }
    Err(std::io::Error::last_os_error())
}

fn client_pid(pipe: &File) -> Option<u32> {
    let mut pid = 0u32;
    // SAFETY: handle de pipe válido; `pid` é local.
    (unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } != 0).then_some(pid)
}

fn exited(process: &OwnedHandle) -> bool {
    // SAFETY: handle de processo válido; espera zero.
    unsafe { WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
}

/// Mostra o pedido do UAC e inicia `helper` elevado. Bloqueia até o usuário responder.
pub fn launch(helper: &Path) -> Result<Elevated, String> {
    let name = random_name();
    let requests = create_pipe(&format!("{name}-req"), PIPE_ACCESS_OUTBOUND)?;
    let responses = create_pipe(&format!("{name}-resp"), PIPE_ACCESS_INBOUND)?;

    // SAFETY: inicializa COM nesta thread, como o ShellExecuteEx recomenda. Se já estava
    // inicializada (em outro modo), o erro é inofensivo.
    unsafe { CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) };
    let verb = wide(std::ffi::OsStr::new("runas"));
    let file = wide(helper.as_os_str());
    let params = wide(std::ffi::OsStr::new(&format!("--pipe {name}")));
    // SAFETY: SHELLEXECUTEINFOW é POD; zerado é válido e preenchemos o necessário abaixo.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: `info` e as strings apontadas vivem durante a chamada.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: sem pré-condições.
        return Err(if unsafe { GetLastError() } == ERROR_CANCELLED {
            "acesso negado: o pedido de permissão de administrador foi recusado".into()
        } else {
            format!("não foi possível iniciar o helper: {}", std::io::Error::last_os_error())
        });
    }
    if info.hProcess.is_null() {
        return Err("o Windows não informou o processo do helper".into());
    }
    // SAFETY: com SEE_MASK_NOCLOSEPROCESS o handle é nosso e precisa ser fechado.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    // SAFETY: handle de processo válido.
    let helper_pid = unsafe { GetProcessId(process.as_raw_handle()) };

    // Espera o helper conectar nos dois pipes, sem ficar preso se ele morrer antes.
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let r = connect(&requests).and_then(|()| connect(&responses)).map(|()| (requests, responses));
        let _ = tx.send(r);
    });
    let start = Instant::now();
    let (requests, responses) = loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(Ok(p)) => break p,
            Ok(Err(e)) => return Err(format!("o helper não conectou: {e}")),
            Err(_) if exited(&process) || start.elapsed() > Duration::from_secs(60) => {
                // Desbloqueia a thread conectando nós mesmos; o PID não vai bater e
                // a conexão é descartada abaixo.
                for s in ["req", "resp"] {
                    let _ = std::fs::OpenOptions::new().read(s == "req").write(s == "resp").open(format!(r"\\.\pipe\{name}-{s}"));
                }
                return Err("o helper terminou antes de conectar".into());
            }
            Err(_) => {}
        }
    };
    if client_pid(&requests) != Some(helper_pid) || client_pid(&responses) != Some(helper_pid) {
        return Err("outro processo tentou se conectar ao helper; operação cancelada".into());
    }
    Ok(Elevated { process, requests, responses })
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_are_valid_and_distinct() {
        let a = super::random_name();
        let b = super::random_name();
        assert_ne!(a, b);
        assert!(a.len() == 35 && a.starts_with("rk-") && a[3..].bytes().all(|c| c.is_ascii_hexdigit()));
    }
}
