//! Carving dos formatos de texto e do PST: tamanho exato pelo fim do texto (resto do
//! cluster zerado), fechamentos tortos e lixo entre os arquivos.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use rk_block::FileSource;
use rk_carve::{carve, CarveOptions};

const CL: usize = 4096;

fn rand_block(seed: &mut u64) -> Vec<u8> {
    (0..CL)
        .map(|_| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed as u8
        })
        .collect()
}

/// Monta a imagem e devolve (nome, extensão esperada, tamanho) do que foi achado em cada offset.
fn run(files: &[(&str, Vec<u8>)]) -> Vec<(u64, String, u64)> {
    let mut seed = 99u64;
    let mut img = Vec::new();
    for (_, data) in files {
        img.extend(rand_block(&mut seed));
        img.extend(data);
        img.resize(img.len().div_ceil(CL) * CL, 0);
    }
    img.extend(rand_block(&mut seed));
    let path = std::env::temp_dir().join(format!("rk-text-{}-{}.img", std::process::id(), files.len()));
    std::fs::write(&path, &img).unwrap();
    let src = FileSource::open(&path).unwrap();
    let res = carve(&src, &CarveOptions::default(), |_, _| true);
    std::fs::remove_file(&path).ok();
    res.entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| {
            let off = match &e.content {
                rk_core::Content::Runs(r) => match r.first() {
                    Some(rk_core::Run::Data { offset, .. }) => *offset,
                    _ => 0,
                },
                _ => 0,
            };
            (off, e.name.rsplit('.').next().unwrap_or("").to_string(), e.size)
        })
        .collect()
}

#[test]
fn text_formats_exact_size() {
    let html = b"<!DOCTYPE HTML>\n<HTML><HEAD><TITLE>x</TITLE></HEAD>\n<BODY>ol\xC3\xA1</BODY\n></HTML\n>".to_vec();
    let no_close = b"<html><head><title>sem fim</title></head><body><p>texto".to_vec();
    let xml = b"<?xml version=\"1.0\"?>\n<?pi x?>\n<raiz><a>1</a></raiz>\n\n\n".to_vec();
    let eml = b"Return-Path: <a@b.c>\r\nFrom: A <a@b.c>\r\nSubject: oi\r\nDate: Mon, 14 Dec 2026 10:00:00 -0300\r\n\r\ncorpo\r\n".to_vec();
    let mbox = b"From a@b.c Mon Dec 14 10:00:00 2026\nFrom: a@b.c\nSubject: x\n\ncorpo\n\nFrom c@d.e Mon Dec 14 11:00:00 2026\nFrom: c@d.e\nDate: x\n\nmais\n".to_vec();
    let vcf = b"BEGIN:VCARD\r\nFN:A\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:B\r\nEND:VCARD\r\n".to_vec();
    let ics = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec();
    let files = vec![
        ("a", html.clone()),
        ("b", no_close.clone()),
        ("c", xml.clone()),
        ("d", eml.clone()),
        ("e", mbox.clone()),
        ("f", vcf.clone()),
        ("g", ics.clone()),
    ];
    let got = run(&files);
    let want = [
        ("html", html.len()),
        ("html", no_close.len()),
        ("xml", xml.len()),
        ("eml", eml.len()),
        ("mbox", mbox.len()),
        ("vcf", vcf.len()),
        ("ics", ics.len()),
    ];
    assert_eq!(got.len(), want.len(), "{got:?}");
    for ((_, ext, size), (wext, wlen)) in got.iter().zip(want) {
        assert_eq!((ext.as_str(), *size), (wext, wlen as u64), "{got:?}");
    }
}

#[test]
fn not_text_enough_is_ignored() {
    // Começam com a assinatura, mas não fecham a estrutura.
    let files = vec![
        ("a", b"<html> so isso".to_vec()),
        ("b", b"From: alguem\r\nsem linha em branco".to_vec()),
        ("c", b"<?xml version=\"1.0\"?> sem raiz".to_vec()),
        ("d", b"BEGIN:VCARD\r\nFN:A\r\n".to_vec()),
    ];
    assert_eq!(run(&files), vec![]);
}

#[test]
fn pst_header_size_and_crc() {
    // Cabeçalho Unicode (wVer 23) com ibFileEof = 0x8000 e o CRC parcial correto.
    let mut f = vec![0u8; 0x8000];
    f[..4].copy_from_slice(b"!BDN");
    f[8..10].copy_from_slice(b"SM");
    f[10..12].copy_from_slice(&23u16.to_le_bytes());
    f[12..14].copy_from_slice(&19u16.to_le_bytes());
    f[14] = 1;
    f[15] = 1;
    f[0xB8..0xC0].copy_from_slice(&0x8000u64.to_le_bytes());
    let mut c = 0u32;
    for &b in &f[8..8 + 471] {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    f[4..8].copy_from_slice(&c.to_le_bytes());
    let got = run(&[("p", f)]);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].1.as_str(), got[0].2), ("pst", 0x8000));
}

#[test]
fn huge_text_with_signatures_everywhere_is_linear() {
    // 32 MiB de texto em que todo setor começa com uma assinatura de texto que não fecha
    // a estrutura: cada candidato precisa custar pouco (sem reler o texto até o fim).
    let sigs: [&[u8]; 5] = [b"From: x\n", b"<html>\n", b"<?xml version=\"1\"?><a>", b"BEGIN:VCARD\n", b"Received: y\n"];
    let mut img = Vec::with_capacity(32 << 20);
    let mut k = 0;
    while img.len() < 32 << 20 {
        let s = sigs[k % sigs.len()];
        img.extend_from_slice(s);
        img.resize(img.len() + 512 - s.len(), b'a');
        k += 1;
    }
    let path = std::env::temp_dir().join(format!("rk-text-dense-{}.img", std::process::id()));
    std::fs::write(&path, &img).unwrap();
    let src = FileSource::open(&path).unwrap();
    let t = std::time::Instant::now();
    let _ = carve(&src, &CarveOptions::default(), |_, _| true);
    std::fs::remove_file(&path).ok();
    assert!(t.elapsed() < std::time::Duration::from_secs(60), "{:?}", t.elapsed());
}
