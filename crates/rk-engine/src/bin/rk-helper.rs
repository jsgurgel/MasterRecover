//! `rk-helper`: processo que lê os discos em nome da interface.
//!
//! Fala JSON, uma mensagem por linha, SOMENTE com o processo pai (a interface): pela
//! entrada/saída padrão herdadas ou, no Windows elevado, por dois pipes nomeados locais
//! criados pela interface. Não abre sockets nem portas.
//!
//! Pedido:  {"id": 1, "cmd": "open", "path": "/dev/sdb"}
//! Resposta: {"id": 1, "ok": true, ...}
//! Evento:  {"event": "progress", ...}   (sem "id")

#![forbid(unsafe_code)]

use std::io::{BufRead, Read, Write};
use std::sync::{Arc, Mutex};

use rk_engine::Engine;
use serde_json::{json, Value};

/// Maior linha de pedido aceita (proteção de memória).
const MAX_LINE: usize = 1 << 20;

/// Canais de comunicação com a interface.
type Channels = (Box<dyn Read + Send>, Box<dyn Write + Send>, Option<u32>);

/// Linux, e Windows sem elevação: entrada/saída padrão herdadas da interface.
/// Windows elevado pelo UAC: o sistema não deixa herdar a entrada/saída, então a interface
/// cria dois pipes nomeados (`--pipe rk-<32 hex>`) e este processo se conecta a eles.
fn channels() -> Result<Channels, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok((Box::new(std::io::stdin()), Box::new(std::io::stdout()), None)),
        [flag, name] if flag == "--pipe" => pipe::connect(name),
        _ => Err("argumentos inválidos".into()),
    }
}

/// Nome aceito: só `rk-` seguido de 32 dígitos hexadecimais (nada de caminhos).
fn valid_pipe_name(name: &str) -> bool {
    name.strip_prefix("rk-").is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(windows)]
mod pipe {
    use super::*;
    use std::fs::OpenOptions;

    pub fn connect(name: &str) -> Result<Channels, String> {
        if !valid_pipe_name(name) {
            return Err("nome de pipe inválido".into());
        }
        let open = |suffix: &str, write: bool| {
            OpenOptions::new()
                .read(!write)
                .write(write)
                .open(format!(r"\\.\pipe\{name}-{suffix}"))
                .map_err(|e| format!("pipe {suffix}: {e}"))
        };
        let req = open("req", false)?;
        let resp = open("resp", true)?;
        // Quem criou o pipe é a interface: o usuário dela é o "dono" (ver rk_block::Owner).
        let peer = rk_block::pipe_server_pid(&resp).ok();
        Ok((Box::new(req), Box::new(resp), peer))
    }
}

#[cfg(not(windows))]
mod pipe {
    use super::*;
    pub fn connect(name: &str) -> Result<Channels, String> {
        let _ = valid_pipe_name(name);
        Err("--pipe só existe no Windows".into())
    }
}

fn main() {
    let (input, output, peer) = match channels() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rk-helper: {e}");
            std::process::exit(2);
        }
    };
    // Elevado (pkexec/sudo no Linux, UAC no Windows): restringe ao usuário que pediu.
    let owner = rk_block::Owner::of_elevated_process(peer);
    let elevated = owner.is_some();
    let engine = Engine::new(owner);
    let out = Arc::new(Mutex::new(output));
    let send = {
        let out = Arc::clone(&out);
        move |mut v: Value| {
            // Mensagens no idioma escolhido pela interface (comando set_lang).
            rk_core::i18n::localize(&mut v);
            let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(o, "{v}");
            let _ = o.flush();
        }
    };
    send(json!({ "event": "ready", "version": env!("CARGO_PKG_VERSION"), "elevated": elevated }));

    let mut reader = std::io::BufReader::new(input);
    let mut line = Vec::new();
    loop {
        line.clear();
        // Lê no máximo MAX_LINE bytes por linha.
        let n = match Read::by_ref(&mut reader).take(u64::try_from(MAX_LINE).unwrap_or(u64::MAX)).read_until(b'\n', &mut line) {
            Ok(0) => break, // interface fechou: encerra
            Ok(n) => n,
            Err(_) => break,
        };
        if n >= MAX_LINE && line.last() != Some(&b'\n') {
            send(json!({ "ok": false, "error": "pedido grande demais" }));
            // descarta o resto da linha
            let mut sink = Vec::new();
            let _ = reader.read_until(b'\n', &mut sink);
            continue;
        }
        let req: Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => {
                send(json!({ "ok": false, "error": "JSON inválido" }));
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        if req.get("cmd").and_then(Value::as_str) == Some("scan") {
            if engine.lock().scanning {
                send(json!({ "id": id, "ok": false, "error": "varredura já em andamento" }));
                continue;
            }
            let deep = req.get("deep").and_then(Value::as_bool).unwrap_or(true);
            let eng = Arc::clone(&engine);
            let snd = send.clone();
            send(json!({ "id": id, "ok": true, "started": true }));
            std::thread::spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rk_engine::run_scan(&eng, deep, &snd)));
                if r.is_err() {
                    eng.lock().scanning = false;
                    snd(json!({ "event": "scan_error", "error": "erro interno durante a varredura" }));
                }
            });
            continue;
        }
        if req.get("cmd").and_then(Value::as_str) == Some("image") {
            if engine.lock().scanning {
                send(json!({ "id": id, "ok": false, "error": "há uma varredura ou cópia em andamento" }));
                continue;
            }
            let eng = Arc::clone(&engine);
            let snd = send.clone();
            send(json!({ "id": id, "ok": true, "started": true }));
            std::thread::spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rk_engine::run_image(&eng, &req, &snd)));
                if r.is_err() {
                    eng.lock().scanning = false;
                    snd(json!({ "event": "image_error", "error": "erro interno durante a cópia" }));
                }
            });
            continue;
        }
        if req.get("cmd").and_then(Value::as_str) == Some("hash") {
            if engine.lock().scanning {
                send(json!({ "id": id, "ok": false, "error": "há uma varredura ou cópia em andamento" }));
                continue;
            }
            let eng = Arc::clone(&engine);
            let snd = send.clone();
            send(json!({ "id": id, "ok": true, "started": true }));
            std::thread::spawn(move || {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rk_engine::case::run_hash(&eng, &snd)));
                if r.is_err() {
                    eng.lock().scanning = false;
                    snd(json!({ "event": "hash_error", "error": "erro interno durante o cálculo do hash" }));
                }
            });
            continue;
        }
        let mut resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.handle(&req)))
            .unwrap_or_else(|_| json!({ "ok": false, "error": "erro interno" }));
        if let Some(o) = resp.as_object_mut() {
            o.insert("id".into(), id);
        }
        send(resp);
    }
}

#[cfg(test)]
mod tests {
    use super::valid_pipe_name;

    #[test]
    fn pipe_names_are_strict() {
        assert!(valid_pipe_name("rk-0123456789abcdef0123456789ABCDEF"));
        for n in [
            "",
            "rk-",
            "rk-123",
            "x-0123456789abcdef0123456789abcdef",
            "rk-0123456789abcdef0123456789abcdeg",
            r"rk-..\\..\\x",
            "rk-0123456789abcdef0123456789abcdef0",
        ] {
            assert!(!valid_pipe_name(n), "{n}");
        }
    }
}
