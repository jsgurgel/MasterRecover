//! Modo avançado: marcações no hexadecimal, mapa do disco e volume num offset manual.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

use serde_json::{json, Value};

#[test]
fn hex_marks_map_and_manual_volume() {
    let img = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/disk_gpt.img");
    if !img.exists() {
        return;
    }
    let e = rk_engine::Engine::new(None);
    let r = e.handle(&json!({ "cmd": "open", "path": img.to_string_lossy() }));
    assert_eq!(r["ok"], true, "{r}");
    rk_engine::run_scan(&e, false, &|_: Value| {});

    // Setor 0 a 2: MBR protetora e cabeçalho GPT marcados.
    let h = e.handle(&json!({ "cmd": "hex", "offset": 0, "length": 2048 }));
    assert_eq!(h["ok"], true);
    let labels: Vec<String> = h["marks"].as_array().unwrap().iter().map(|m| m["label"].as_str().unwrap().to_string()).collect();
    assert!(labels.iter().any(|l| l.starts_with("MBR: partição 1")), "{labels:?}");
    assert!(labels.iter().any(|l| l.contains("EFI PART")), "{labels:?}");
    assert!(labels.iter().any(|l| l.starts_with("GPT: entrada 1")), "{labels:?}");
    // Limites: comprimento cortado em 64 KiB; offset além do fim é erro.
    let big = e.handle(&json!({ "cmd": "hex", "offset": 0, "length": 10_000_000 }));
    assert!(big["data"].as_str().unwrap().len() <= 64 * 1024 * 4 / 3 + 4);
    assert_eq!(e.handle(&json!({ "cmd": "hex", "offset": u64::MAX }))["ok"], false);

    // Início da 1ª partição: estruturas do volume e um arquivo marcado em algum ponto.
    let st = e.handle(&json!({ "cmd": "status" }));
    assert!(st["volumes"].as_array().unwrap().len() >= 2);
    let m = e.handle(&json!({ "cmd": "sector_map", "cells": 512 }));
    assert_eq!(m["ok"], true);
    let owner: Vec<u64> = m["owner"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    // Estruturas e arquivos (este disco só tem excluídos).
    assert!(owner.contains(&1) && (owner.contains(&2) || owner.contains(&3)), "{owner:?}");
    assert!(m["content"].as_array().unwrap().is_empty());
    let ms = e.handle(&json!({ "cmd": "sector_map", "cells": 100_000, "sample": true }));
    assert!(ms["owner"].as_array().unwrap().len() <= 4096);
    assert_eq!(ms["content"].as_array().unwrap().len(), ms["owner"].as_array().unwrap().len());

    // Volume manual no início da partição 1 (offset lido da GPT).
    let gpt = e.handle(&json!({ "cmd": "hex", "offset": 1024, "length": 128 }));
    let ent = base64_decode(gpt["data"].as_str().unwrap());
    let first_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
    let before = st["volumes"].as_array().unwrap().len();
    let r = e.handle(&json!({ "cmd": "scan_at", "offset": first_lba * 512 }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["fs"], "FAT32");
    let st2 = e.handle(&json!({ "cmd": "status" }));
    assert_eq!(st2["volumes"].as_array().unwrap().len(), before + 1);
    let bad = e.handle(&json!({ "cmd": "scan_at", "offset": 7 }));
    assert_eq!(bad["ok"], false);
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}
