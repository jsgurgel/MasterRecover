//! Fluxo do app com volume LUKS: abrir sem senha avisa; com senha, a varredura acha os
//! arquivos; a sessão salva não guarda a senha e pede a senha para reabrir.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

use serde_json::{json, Value};

#[test]
fn luks_open_scan_and_session() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out");
    let img = out.join("luks_gpt.img");
    let Ok(key) = std::fs::read_to_string(out.join("luks.key")) else { return };
    if !img.exists() {
        return;
    }
    let e = rk_engine::Engine::new(None);
    let path = img.to_string_lossy().to_string();
    let r = e.handle(&json!({ "cmd": "open", "path": path }));
    assert_eq!(r["ok"], true);
    assert_eq!(r["encrypted"][0]["kind"], "LUKS2");
    assert_eq!(r["encrypted"][0]["start"], 1_048_576);
    let bad = e.handle(&json!({ "cmd": "open", "path": path, "key": "x" }));
    assert_eq!(bad["ok"], false);
    let r = e.handle(&json!({ "cmd": "open", "path": path, "key": key, "unlock_at": 1_048_576 }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["unlocked"], 1_048_576);
    rk_engine::run_scan(&e, false, &|_: Value| {});
    let st = e.handle(&json!({ "cmd": "status" }));
    assert!(st["total"].as_u64().unwrap() >= 11, "{st}");
    assert_eq!(st["volumes"][0]["fs"], "ext4");

    let dir = std::env::temp_dir().join(format!("rk-luks-sess-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sess = dir.join("s.json");
    let r = e.handle(&json!({ "cmd": "save_session", "path": sess.to_string_lossy() }));
    assert_eq!(r["ok"], true, "{r}");
    let text = std::fs::read_to_string(&sess).unwrap();
    assert!(!text.contains(key.trim()), "a senha foi gravada na sessão");

    let e2 = rk_engine::Engine::new(None);
    let r = e2.handle(&json!({ "cmd": "load_session", "path": sess.to_string_lossy() }));
    assert_eq!(r["code"], "needs_key", "{r}");
    let r = e2.handle(&json!({ "cmd": "load_session", "path": sess.to_string_lossy(), "key": key }));
    assert_eq!(r["ok"], true, "{r}");
    assert!(r["total"].as_u64().unwrap() >= 11);
    std::fs::remove_dir_all(&dir).ok();
}
