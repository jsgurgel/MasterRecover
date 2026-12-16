//! Interface gráfica do MasterRecover (processo SEM privilégios).
//!
//! Toda leitura de disco acontece no `rk-helper`, iniciado como processo filho e
//! acessado só pela entrada/saída padrão (ou, no Windows elevado, por pipes exclusivos).
//! Para discos físicos o helper é elevado: `pkexec` no Linux e UAC no Windows (o sistema
//! pede a permissão). Para imagens, sem elevação. O comportamento é o mesmo nos dois.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)] // única exceção: elevate_win (Windows)

#[cfg(windows)]
mod elevate_win;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

/// Comandos que a interface pode repassar ao helper (lista fechada).
const ALLOWED: &[&str] = &[
    "set_lang",
    "list_disks",
    "open",
    "scan",
    "image",
    "status",
    "children",
    "query",
    "preview",
    "export",
    "report",
    "hash",
    "case_open",
    "case_report",
    "hex",
    "sector_map",
    "scan_at",
    "save_session",
    "load_session",
    "pause",
    "resume",
    "stop",
];

/// Processo do helper.
enum Proc {
    Child(Child),
    /// Windows elevado: este processo (sem privilégios) não pode encerrá-lo; ele sai
    /// sozinho quando o canal de pedidos fecha.
    #[cfg(windows)]
    Elevated(#[allow(dead_code)] std::os::windows::io::OwnedHandle),
}

struct Helper {
    proc: Proc,
    stdin: Box<dyn Write + Send>,
    elevated: bool,
}

#[derive(Default)]
struct Inner {
    helper: Option<Helper>,
    next_id: u64,
    /// Aumenta a cada helper iniciado; distingue o atual de um antigo que ainda está saindo.
    generation: u64,
    /// Há um helper sendo iniciado (possivelmente esperando a senha).
    starting: bool,
    pending: HashMap<u64, Sender<Value>>,
}

#[derive(Default, Clone)]
struct HelperState(Arc<Mutex<Inner>>);

impl HelperState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Encerra o helper. Fechar a entrada padrão faz ele sair sozinho — necessário porque,
/// quando elevado (root), este processo sem privilégios não pode matá-lo com sinal.
#[allow(irrefutable_let_patterns)] // no Linux só existe Proc::Child
fn stop_helper(h: Helper) {
    let Helper { proc, stdin, .. } = h;
    drop(stdin);
    if let Proc::Child(mut child) = proc {
        let _ = child.kill();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// Decide se a elevação é permitida. No AppImage, nunca (ver SECURITY-REVIEW.md).
fn check_elevation(elevated: bool, in_appimage: bool) -> Result<(), String> {
    if elevated && in_appimage {
        return Err("no AppImage, discos físicos não podem ser lidos com elevação; instale o pacote .deb ou use uma imagem de disco".into());
    }
    Ok(())
}

type Spawned = (Proc, Box<dyn Write + Send>, Box<dyn Read + Send>);

/// Inicia o helper e devolve o processo e os canais de pedido e resposta.
fn spawn_helper(path: &std::path::Path, elevated: bool) -> Result<Spawned, String> {
    #[cfg(windows)]
    if elevated {
        // UAC: o Windows mostra o pedido de permissão de administrador.
        let e = elevate_win::launch(path)?;
        return Ok((Proc::Elevated(e.process), Box::new(e.requests), Box::new(e.responses)));
    }
    let mut cmd = if elevated {
        // pkexec exige caminho absoluto; ele próprio mostra o pedido de senha do sistema.
        let mut c = Command::new("pkexec");
        c.arg(path);
        c
    } else {
        Command::new(path)
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000; // sem janela de console
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("não foi possível iniciar o helper: {e}"))?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        return Err("sem canais com o helper".into());
    };
    let stdin: Box<dyn Write + Send> = Box::new(stdin);
    Ok((Proc::Child(child), stdin, Box::new(stdout)))
}

fn helper_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("pasta do aplicativo desconhecida")?;
    let name = if cfg!(windows) { "rk-helper.exe" } else { "rk-helper" };
    let p = dir.join(name);
    if !p.is_file() {
        return Err(format!("componente rk-helper não encontrado em {}", dir.display()));
    }
    Ok(p)
}

/// (Re)inicia o helper. `elevated` = com privilégios para ler discos físicos.
///
/// Assíncrono: espera a senha do sistema (até 5 min) fora da thread da janela.
#[tauri::command]
async fn helper_start(app: AppHandle, state: State<'_, HelperState>, elevated: bool) -> Result<Value, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        // Um pedido por vez: dois cliques não podem abrir dois pedidos de senha.
        if std::mem::replace(&mut st.lock().starting, true) {
            return Err("já há um pedido de acesso em andamento; responda à janela de senha".into());
        }
        let r = start_helper(&app, &st, elevated);
        st.lock().starting = false;
        r
    })
    .await
    .map_err(|e| e.to_string())?
}

fn start_helper(app: &AppHandle, st: &HelperState, elevated: bool) -> Result<Value, String> {
    let generation = {
        let mut inner = st.lock();
        if let Some(h) = inner.helper.as_ref() {
            if h.elevated == elevated {
                return Ok(json!({ "ok": true, "elevated": elevated, "reused": true }));
            }
        }
        if let Some(h) = inner.helper.take() {
            stop_helper(h);
        }
        for (_, tx) in inner.pending.drain() {
            let _ = tx.send(json!({ "ok": false, "error": "helper reiniciado" }));
        }
        inner.generation = inner.generation.wrapping_add(1);
        inner.generation
    };
    // AppImage: o binário vem de uma montagem controlada pelo usuário; executá-lo como
    // root via pkexec permitiria que um malware do usuário trocasse o helper. Recusa.
    check_elevation(elevated, std::env::var_os("APPIMAGE").is_some())?;
    let path = helper_path()?;
    let (proc, stdin, stdout) = spawn_helper(&path, elevated)?;

    // Espera a mensagem "ready" (ou o fim, se a senha for recusada).
    let (ready_tx, ready_rx) = channel::<Value>();
    let st2 = st.clone();
    let app = app.clone();
    std::thread::spawn(move || {
        let st = st2;
        let reader = BufReader::new(stdout);
        let mut ready = Some(ready_tx);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
            if v.get("event").and_then(Value::as_str) == Some("ready") {
                if let Some(tx) = ready.take() {
                    let _ = tx.send(v);
                }
                continue;
            }
            if let Some(id) = v.get("id").and_then(Value::as_u64) {
                let tx = st.lock().pending.remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.send(v);
                }
            } else {
                let _ = app.emit("helper-event", v);
            }
        }
        // Helper terminou: avisa quem estava esperando. Se outro helper já tomou o lugar
        // deste (geração nova), não mexe em nada: o estado agora é do novo.
        let mut inner = st.lock();
        if inner.generation != generation {
            return;
        }
        for (_, tx) in inner.pending.drain() {
            let _ = tx.send(json!({ "ok": false, "error": "o helper foi encerrado" }));
        }
        inner.helper = None;
        drop(inner);
        let _ = app.emit("helper-event", json!({ "event": "helper_exit" }));
    });
    let helper = Helper { proc, stdin, elevated };
    let Ok(ready) = ready_rx.recv_timeout(Duration::from_secs(300)) else {
        stop_helper(helper);
        return Err("acesso negado ou helper não respondeu (a senha foi recusada?)".into());
    };
    st.lock().helper = Some(helper);
    Ok(json!({ "ok": true, "elevated": ready.get("elevated").cloned().unwrap_or(json!(false)) }))
}

/// Repassa um pedido ao helper e espera a resposta.
#[tauri::command]
async fn helper_call(state: State<'_, HelperState>, mut req: Value) -> Result<Value, String> {
    let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("").to_string();
    if !ALLOWED.contains(&cmd.as_str()) {
        return Err("comando não permitido".into());
    }
    let (tx, rx) = channel();
    let id = {
        let mut inner = state.lock();
        inner.next_id = inner.next_id.wrapping_add(1);
        let id = inner.next_id;
        req.as_object_mut().ok_or("pedido inválido")?.insert("id".into(), json!(id));
        let line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let h = inner.helper.as_mut().ok_or("helper não iniciado")?;
        writeln!(h.stdin, "{line}").map_err(|e| format!("helper indisponível: {e}"))?;
        h.stdin.flush().map_err(|e| e.to_string())?;
        // O leitor só entrega respostas com este mesmo lock, então não há corrida aqui.
        inner.pending.insert(id, tx);
        id
    };
    let timeout = if ["export", "load_session", "open", "case_report"].contains(&cmd.as_str()) { 6 * 3600 } else { 120 };
    let r = tauri::async_runtime::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(timeout))).await.map_err(|e| e.to_string())?;
    match r {
        Ok(v) => Ok(v),
        Err(_) => {
            // Sem resposta: descarta o pedido pendente para não acumular memória.
            state.lock().pending.remove(&id);
            Err("o helper não respondeu a tempo".to_string())
        }
    }
}

// Os seletores bloqueiam até o usuário responder. Com `command(async)` rodam fora da
// thread principal; nela, o diálogo nunca abriria e a janela travaria.
#[tauri::command(async)]
fn pick_folder(app: AppHandle) -> Option<String> {
    app.dialog().file().blocking_pick_folder().map(|p| p.to_string())
}

/// Textos dos diálogos no idioma da interface: `names[i]` substitui o texto padrão `i`
/// (curto e sem quebras; o resto é ignorado).
fn label(names: &Option<Vec<String>>, i: usize, default: &str) -> String {
    names
        .as_ref()
        .and_then(|n| n.get(i))
        .map(|s| s.chars().filter(|c| !c.is_control()).take(80).collect::<String>())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

#[tauri::command(async)]
fn pick_file(app: AppHandle, kind: String, names: Option<Vec<String>>) -> Option<String> {
    let d = app.dialog().file();
    let d = match kind.as_str() {
        "image" => d
            .add_filter(
                label(&names, 0, "Imagens de disco"),
                &["img", "dd", "raw", "bin", "iso", "001", "vhdx", "VHDX", "E01", "e01", "aff4", "AFF4"],
            )
            .add_filter(label(&names, 1, "Todos os arquivos"), &["*"]),
        "video" => d
            .add_filter(label(&names, 0, "Vídeos"), &["mp4", "mov", "m4v", "3gp", "MP4", "MOV", "M4V", "3GP"])
            .add_filter(label(&names, 1, "Todos os arquivos"), &["*"]),
        "session" => d.add_filter(label(&names, 0, "Sessão do MasterRecover"), &["mrsession"]),
        _ => d,
    };
    d.blocking_pick_file().map(|p| p.to_string())
}

#[tauri::command(async)]
fn save_file(app: AppHandle, names: Option<Vec<String>>) -> Option<String> {
    // O nome sugerido vira só um nome de arquivo (sem pastas).
    let file = label(&names, 1, "recuperacao").replace(['/', '\\', ':'], "_");
    app.dialog()
        .file()
        .add_filter(label(&names, 0, "Sessão do MasterRecover"), &["mrsession"])
        .set_file_name(format!("{file}.mrsession"))
        .blocking_save_file()
        .map(|p| p.to_string())
}

/// Onde salvar um arquivo reparado; `name` é só a sugestão.
#[tauri::command(async)]
fn save_as(app: AppHandle, name: String) -> Option<String> {
    let name = label(&Some(vec![name]), 0, "reparado").replace(['/', '\\', ':'], "_");
    app.dialog().file().set_file_name(name).blocking_save_file().map(|p| p.to_string())
}

/// Reparo em andamento: um por vez, com cancelamento.
#[derive(Default)]
struct RepairState {
    running: AtomicBool,
    cancel: AtomicBool,
}

/// Repara um arquivo recuperado. Roda neste processo, sem privilégios: só alcança o que o
/// próprio usuário alcança, e o helper (que pode estar elevado) não grava em seu nome.
#[tauri::command]
async fn repair_file(app: AppHandle, file: String, reference: Option<String>, out: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let st = app.state::<RepairState>();
        if st.running.swap(true, Ordering::SeqCst) {
            return Err("já há um reparo em andamento".to_string());
        }
        st.cancel.store(false, Ordering::SeqCst);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rk_repair::repair_file(&PathBuf::from(file), reference.map(PathBuf::from).as_deref(), &PathBuf::from(out), &mut |done, total| {
                let _ = app.emit("helper-event", json!({ "event": "repair_progress", "done": done, "total": total }));
                !st.cancel.load(Ordering::SeqCst)
            })
        }));
        st.running.store(false, Ordering::SeqCst);
        match r {
            Ok(Ok((kind, n))) => Ok(json!({
                "kind": match kind { rk_repair::Kind::Video => "video", rk_repair::Kind::Document => "document", rk_repair::Kind::Pdf => "pdf" },
                "tracks": n.tracks, "seconds": n.seconds, "skipped": n.skipped,
                "kept": n.kept, "lost": n.lost, "notes": n.list.iter().take(200).collect::<Vec<_>>(),
            })),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("erro interno durante o reparo".to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn repair_cancel(st: State<'_, RepairState>) {
    st.cancel.store(true, Ordering::SeqCst);
}

fn main() {
    let state = HelperState::default();
    let on_exit = state.clone();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .manage(RepairState::default())
        .invoke_handler(tauri::generate_handler![
            helper_start,
            helper_call,
            pick_folder,
            pick_file,
            save_file,
            save_as,
            repair_file,
            repair_cancel
        ])
        .setup(|app| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_title("MasterRecover");
            }
            Ok(())
        })
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(move |_, ev| {
            if let tauri::RunEvent::Exit = ev {
                if let Some(h) = on_exit.lock().helper.take() {
                    stop_helper(h);
                }
            }
        }),
        Err(e) => eprintln!("erro ao iniciar a interface: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appimage_never_elevates() {
        assert!(check_elevation(true, true).is_err());
        assert!(check_elevation(false, true).is_ok());
        assert!(check_elevation(true, false).is_ok());
        assert!(check_elevation(false, false).is_ok());
    }

    #[test]
    fn only_known_commands_are_forwarded() {
        for c in ["list_disks", "open", "export", "preview"] {
            assert!(ALLOWED.contains(&c));
        }
        for c in ["", "shell", "exec", "OPEN", "write"] {
            assert!(!ALLOWED.contains(&c));
        }
    }
}
