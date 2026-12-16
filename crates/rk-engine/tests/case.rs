//! Modo pericial de ponta a ponta: caso, hash, varredura, exportação, cópia, relatório.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rk_engine::{case, Engine};
use serde_json::{json, Value};

fn img() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/fat32_delete.img")
}

fn sha(p: &Path) -> String {
    use sha2::{Digest, Sha256};
    rk_core::custody::hex(&Sha256::digest(std::fs::read(p).unwrap()))
}

#[test]
fn every_action_is_logged_and_checks_out() {
    if !img().exists() {
        eprintln!("ausente: {}", img().display());
        return;
    }
    let tmp = std::env::temp_dir().join(format!("rk-case-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let (dir, out) = (tmp.join("caso"), tmp.join("saida"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    let before = sha(&img());

    let e = Engine::new(None);
    let open = json!({ "cmd": "open", "path": img().to_string_lossy() });
    let req =
        json!({ "cmd": "case_open", "dest": dir.to_string_lossy(), "case_id": "2026/15", "examiner": "Perito", "evidence": "pendrive" });
    assert_eq!(e.handle(&req)["ok"], false, "sem fonte aberta não há caso");
    assert_eq!(e.handle(&open)["ok"], true);
    assert_eq!(e.handle(&json!({ "cmd": "case_report" }))["ok"], false);
    assert_eq!(e.handle(&json!({ "cmd": "case_open", "dest": dir.to_string_lossy(), "case_id": "1" }))["ok"], false, "sem responsável");
    let r = e.handle(&req);
    assert_eq!(r["ok"], true, "{r}");

    let last = Mutex::new(Value::Null);
    let emit = |v: Value| *last.lock().unwrap() = v;
    case::run_hash(&e, &emit);
    assert_eq!(last.lock().unwrap()["sha256"], before);
    rk_engine::run_scan(&e, false, &emit);
    assert!(last.lock().unwrap()["case_error"].is_null());
    let q = e.handle(&json!({ "cmd": "query", "limit": 2000 }));
    let ids: Vec<Value> = q["items"].as_array().unwrap().iter().map(|i| i["id"].clone()).collect();
    let r = e.handle(&json!({ "cmd": "export", "ids": ids, "dest": out.to_string_lossy() }));
    assert_eq!(r["ok"], true, "{r}");
    assert!(r.get("case_error").is_none(), "{r}");
    let n = r["exported"].as_u64().unwrap();
    assert!(n > 0);
    rk_engine::run_image(&e, &json!({ "dest": out.to_string_lossy(), "name": "copia" }), &emit);
    assert_eq!(last.lock().unwrap()["sha256"], before, "imagem igual à fonte");
    let r = e.handle(&json!({ "cmd": "case_report" }));
    assert_eq!(r["ok"], true, "{r}");
    let html = std::fs::read_to_string(r["path"].as_str().unwrap()).unwrap();
    assert!(html.contains("2026/15") && html.contains(&before));

    let c = case::check(&dir, true).unwrap();
    assert!(c.problems.is_empty(), "{c:?}");
    assert_eq!(c.files_ok as u64, n);
    assert_eq!(c.last_hash, r["last_hash"]);
    let text = std::fs::read_to_string(dir.join(rk_core::custody::LOG_NAME)).unwrap();
    let mut at = 0;
    for ev in [
        "case_open",
        "source_open",
        "hash_start",
        "source_hash",
        "scan_start",
        "scan_end",
        "export_start",
        "export_end",
        "image_start",
        "image_end",
        "image_hash",
        "case_report",
    ] {
        let k = text[at..].find(&format!("\"event\":\"{ev}\"")).expect(ev);
        at += k;
    }
    assert!(text.contains("\"matches_source\":true"));

    // Outra fonte encerra o caso; a mesma pasta o retoma, com a corrente intacta.
    assert_eq!(e.handle(&open)["ok"], true);
    assert!(e.handle(&json!({ "cmd": "status" }))["case"].is_null());
    let mut other = req.clone();
    other["case_id"] = json!("outro");
    assert_eq!(e.handle(&other)["ok"], false, "pasta de outro caso");
    assert_eq!(e.handle(&req)["resumed"], true);

    // Registro adulterado com o caso aberto: nenhuma ação começa.
    std::fs::write(dir.join(rk_core::custody::LOG_NAME), text.replace("pendrive", "outro")).unwrap();
    let r = e.handle(&json!({ "cmd": "export", "ids": ids, "dest": out.to_string_lossy() }));
    assert_eq!(r["ok"], false, "{r}");
    rk_engine::run_scan(&e, false, &emit);
    assert_eq!(last.lock().unwrap()["event"], "scan_error");
    assert!(case::check(&dir, false).is_err());
    assert_eq!(sha(&img()), before, "a fonte não mudou");
    std::fs::remove_dir_all(&tmp).ok();
}
