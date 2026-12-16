//! Pedidos hostis ao motor (o que chega pela IPC): tipos errados, números enormes ou
//! negativos, ids inválidos, caminhos estranhos e campos faltando, para todos os comandos,
//! antes e depois de abrir e varrer uma imagem. Exige: nenhum pânico e resposta com "ok".
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, clippy::cast_possible_truncation)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_engine::Engine;
use serde_json::{json, Value};

static PANICS: AtomicUsize = AtomicUsize::new(0);

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next() % v.len() as u64) as usize]
    }
}

fn junk(rng: &mut Rng, tmp: &str) -> Value {
    let strings = [
        "",
        "v0:0",
        "v0:3",
        "v9999:1",
        "c:0",
        "c:99999999",
        "v-1:2",
        "v0:-1",
        "v18446744073709551615:0",
        "../../etc/passwd",
        "/",
        "\u{0}",
        "en",
        "es",
        "pt-BR",
        "xx",
        "csv",
        "html",
        "\\\\?\\C:\\",
        "CON",
        tmp,
    ];
    match rng.next() % 9 {
        0 => Value::Null,
        1 => json!(rng.next()),
        2 => json!(-(rng.next() as i64).abs()),
        3 => json!(f64::MAX),
        4 => json!(rng.pick(&strings)),
        5 => json!([rng.pick(&strings), rng.next(), null]),
        6 => json!({ "x": 1 }),
        7 => json!(true),
        _ => json!("x".repeat((rng.next() % 5000) as usize)),
    }
}

#[test]
fn hostile_requests_never_panic() {
    let img = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/ext4_delete.img");
    if !img.exists() {
        eprintln!("ausente: {}", img.display());
        return;
    }
    let tmp = std::env::temp_dir().join(format!("rk-ipc-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let tmp_s = tmp.to_string_lossy().into_owned();
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    let cmds = [
        "set_lang",
        "list_disks",
        "open",
        "status",
        "children",
        "query",
        "preview",
        "export",
        "report",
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
        "nada",
        "",
    ];
    let fields = [
        "path",
        "entry",
        "node",
        "ids",
        "dest",
        "format",
        "text",
        "category",
        "deleted",
        "min_confidence",
        "offset",
        "limit",
        "max",
        "lang",
        "all",
        "name",
        "length",
        "cells",
        "sample",
        "key",
        "unlock_at",
        "paths",
        "raid",
        "lv",
        "case_id",
        "examiner",
        "notes",
    ];
    let mut rng = Rng(0xC0FFEE);
    let engine = Engine::new(None);
    let iters: usize = std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150) * 20;
    for round in 0..2 {
        if round == 1 {
            // Agora com uma fonte aberta e varrida.
            let r = engine.handle(&json!({ "cmd": "open", "path": img.to_string_lossy() }));
            assert_eq!(r["ok"], true, "{r}");
            rk_engine::run_scan(&engine, false, &|_| {});
        }
        for _ in 0..iters {
            let mut req = serde_json::Map::new();
            let cmd = *rng.pick(&cmds);
            req.insert("cmd".into(), json!(cmd));
            for _ in 0..rng.next() % 5 {
                req.insert((*rng.pick(&fields)).into(), junk(&mut rng, &tmp_s));
            }
            // Nunca abre outra fonte nem lê sessões de verdade fora da pasta temporária.
            if cmd == "open" || cmd == "load_session" {
                req.insert("path".into(), json!(format!("{tmp_s}/nao-existe-{}", rng.next())));
                if req.contains_key("paths") {
                    req.insert("paths".into(), json!([format!("{tmp_s}/nao-existe-{}", rng.next()), null, ""]));
                }
            }
            let r = engine.handle(&Value::Object(req));
            assert!(r.get("ok").and_then(Value::as_bool).is_some(), "resposta sem ok: {r}");
        }
    }
    // Parâmetros de RAID hostis sobre duas cópias da imagem: nunca pânico; quando abre,
    // o volume lê de ponta a ponta sem erro de limites.
    let p = img.to_string_lossy().into_owned();
    for _ in 0..iters / 10 {
        let level = *rng.pick(&["0", "1", "4", "5", "6", "10", "linear", "7", "", "raid5"]);
        let chunk = match rng.next() % 4 {
            0 => json!(rng.next() % (1 << 30)),
            1 => json!(*rng.pick(&["4K", "64k", "1M", "0", "-1", "99999999999999M", "x"])),
            2 => json!(512u64 << (rng.next() % 18)),
            _ => junk(&mut rng, &tmp_s),
        };
        let offsets = match rng.next() % 3 {
            0 => json!([rng.next() % (1 << 26), u64::MAX]),
            1 => json!(*rng.pick(&["1M", "0", "x"])),
            _ => junk(&mut rng, &tmp_s),
        };
        let raid = json!({ "level": level, "chunk": chunk, "layout": *rng.pick(&["ls", "la", "rs", "ra", "p0", "pn", "zr", "nc", "?"]),
                           "copies": rng.next() % 6, "q_last": rng.next().is_multiple_of(2), "offsets": offsets });
        let mut paths = vec![json!(p), json!(p)];
        if rng.next().is_multiple_of(3) {
            paths.push(Value::Null);
        }
        let r = engine.handle(&json!({ "cmd": "open", "paths": paths, "raid": raid, "lv": junk(&mut rng, &tmp_s) }));
        assert!(r.get("ok").and_then(Value::as_bool).is_some(), "resposta sem ok: {r}");
        if r["ok"] == true {
            let size = r["source"]["size"].as_u64().unwrap_or(0);
            for off in [0, size / 2, size.saturating_sub(4096)] {
                let h = engine.handle(&json!({ "cmd": "hex", "offset": off, "length": 65536 }));
                assert_eq!(h["ok"], true, "{h}");
            }
        }
    }
    // Respostas com mensagens traduzidas também não quebram.
    rk_core::i18n::set_lang(rk_core::i18n::Lang::Es);
    let mut v = engine.handle(&json!({ "cmd": "preview", "entry": "v0:999999" }));
    rk_core::i18n::localize(&mut v);
    rk_core::i18n::set_lang(rk_core::i18n::Lang::Pt);
    assert_eq!(v["error"], "elemento no encontrado");
    std::panic::set_hook(prev);
    std::fs::remove_dir_all(&tmp).ok();
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "houve pânico");
}
