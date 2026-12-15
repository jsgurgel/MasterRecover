//! Fluxo do app com vários discos (testdata/gen_raid.py): RAID 5 degradado pelo md, RAID
//! sem metadados deduzido, LVM pedindo o volume lógico; sessões reabrem igual.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

fn raid() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/raid")
}

fn p(set: &str, f: &str) -> String {
    raid().join(set).join(f).to_string_lossy().into_owned()
}

fn roundtrip(e: &rk_engine::Engine, tag: &str) -> Value {
    rk_engine::run_scan(e, false, &|_: Value| {});
    let st = e.handle(&json!({ "cmd": "status" }));
    let dir = std::env::temp_dir().join(format!("rk-raid-sess-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sess = dir.join("s.json");
    let r = e.handle(&json!({ "cmd": "save_session", "path": sess.to_string_lossy() }));
    assert_eq!(r["ok"], true, "{r}");
    let e2 = rk_engine::Engine::new(None);
    let r = e2.handle(&json!({ "cmd": "load_session", "path": sess.to_string_lossy() }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["total"], st["total"], "{tag}");
    std::fs::remove_dir_all(&dir).ok();
    st
}

#[test]
fn raid_and_lvm_open_scan_and_session() {
    if !raid().join("md_r5_degr").exists() {
        eprintln!("conjuntos RAID ausentes (testdata/gen_raid.py): pulando");
        return;
    }
    // md: RAID 5 sem um membro, membros em qualquer ordem.
    let e = rk_engine::Engine::new(None);
    let r = e.handle(&json!({ "cmd": "open", "paths": [p("md_r5_degr", "d3.img"), p("md_r5_degr", "d0.img"), p("md_r5_degr", "d1.img")] }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["raid"]["method"], "md");
    assert!(r["warnings"].to_string().contains("membro 3 ausente"), "{r}");
    let st = roundtrip(&e, "md");
    assert!(st["deleted"].as_u64().unwrap() >= 11, "{st}");

    // Sem metadados: parâmetros deduzidos; a sessão guarda a ordem e os parâmetros.
    let e = rk_engine::Engine::new(None);
    let r = e.handle(&json!({ "cmd": "open", "paths": [p("raw_r5_rs", "d2.img"), p("raw_r5_rs", "d0.img"), p("raw_r5_rs", "d1.img")] }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["raid"]["method"], "detectado");
    assert_eq!(r["raid"]["params"]["layout"], "right-symmetric");
    assert_eq!(r["members"][0], p("raw_r5_rs", "d0.img"));
    roundtrip(&e, "raw");

    // LVM com vários LVs: pede a escolha; com ela, abre o LV.
    let pvs = [p("lvm", "pv1.img"), p("lvm", "pv0.img"), p("lvm", "pv2.img")];
    let e = rk_engine::Engine::new(None);
    let r = e.handle(&json!({ "cmd": "open", "paths": pvs }));
    assert_eq!(r["code"], "needs_lv", "{r}");
    let ids: Vec<&str> = r["lvs"].as_array().unwrap().iter().map(|l| l["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["mrvg/dados", "mrvg/faixas", "mrvg/r5"]);
    let r = e.handle(&json!({ "cmd": "open", "paths": pvs, "lv": "mrvg/r5" }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["lv"], "mrvg/r5");
    let st = roundtrip(&e, "lvm");
    assert!(st["deleted"].as_u64().unwrap() >= 11, "{st}");

    // Parâmetros informados inválidos são recusados com mensagem, sem pânico.
    let r = e.handle(&json!({ "cmd": "open", "paths": [p("raw_r0_fat", "d0.img"), null], "raid": { "level": "0", "chunk": "1000" } }));
    assert_eq!(r["ok"], false);
}
