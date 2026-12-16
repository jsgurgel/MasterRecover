//! Fuzzing por mutação dos parsers da Fase 2: contêineres VHDX e E01, texto de documentos
//! do Office, mapa da cópia tolerante a erros, $UsnJrnl, SMART, busca, tradução de
//! mensagens e relatório. Exige: nenhum pânico, nenhum travamento.
//! Iterações: RK_FUZZ_ITERS (padrão 150 por alvo).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rk_block::{AnySource, BlockSource};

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
    /// Até `max` bytes aleatórios.
    fn bytes(&mut self, max: u64) -> Vec<u8> {
        let n = self.next() % max;
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn iters() -> usize {
    std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150)
}

fn with_hook(f: impl FnOnce()) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    f();
    std::panic::set_hook(prev);
}

fn out_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out")
}

/// Copia os segmentos de um contêiner para uma pasta temporária e, a cada iteração,
/// corrompe bytes do primeiro segmento no lugar (e desfaz depois), abre e lê. `hot` é o
/// tamanho do começo mais visado; 0 = os últimos 64 KiB.
fn fuzz_container(first: &str, extra: &[&str], hot: u64, rng: &mut Rng) -> usize {
    let dir = out_dir();
    if !dir.join(first).exists() {
        eprintln!("ausente: {first}");
        return 0;
    }
    let tmp = std::env::temp_dir().join(format!("rk-fuzz2-{}-{}", std::process::id(), first.replace('/', "-")));
    std::fs::create_dir_all(&tmp).unwrap();
    for name in std::iter::once(&first).chain(extra) {
        std::fs::copy(dir.join(name), tmp.join(name.rsplit('/').next().unwrap())).unwrap();
    }
    let path = tmp.join(first.rsplit('/').next().unwrap());
    let original = std::fs::read(&path).unwrap();
    let len = original.len() as u64;
    let (base, hot) = if hot == 0 { (len.saturating_sub(64 << 10), len.min(64 << 10)) } else { (0, hot.min(len)) };
    let mut ran = 0;
    let mut slowest = Duration::ZERO;
    for it in 0..iters() {
        let n = 1 + (rng.next() % 32) as usize;
        let offs: Vec<u64> = (0..n).map(|_| if it % 3 == 0 { rng.next() % len } else { base + rng.next() % hot }).collect();
        {
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            for &o in &offs {
                f.seek(SeekFrom::Start(o)).unwrap();
                f.write_all(&[rng.next() as u8]).unwrap();
            }
        }
        let t = Instant::now();
        if let Ok(src) = AnySource::open(&path) {
            let size = src.len_bytes();
            let mut buf = vec![0u8; 64 * 1024];
            // Começo do disco virtual (tabela de partições, boot) e trechos aleatórios.
            for k in 0..64u64 {
                let at = if k < 16 { k * buf.len() as u64 } else { rng.next() % size.max(1) };
                let _ = src.read_at(at, &mut buf);
            }
            let _ = rk_part::read_table(&src);
        }
        let took = t.elapsed();
        slowest = slowest.max(took);
        assert!(took < Duration::from_secs(20), "lento demais em {first}, iteração {it}: {took:?}");
        // Desfaz a mutação.
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        for &o in &offs {
            f.seek(SeekFrom::Start(o)).unwrap();
            f.write_all(&original[o as usize..o as usize + 1]).unwrap();
        }
        ran += 1;
    }
    std::fs::remove_dir_all(&tmp).ok();
    eprintln!("{first}: {ran} execuções, mais lenta {slowest:?}");
    ran
}

#[test]
fn containers_never_panic_or_hang() {
    let mut rng = Rng(0x5EED_0001);
    let mut ran = 0;
    with_hook(|| {
        ran += fuzz_container("cont_dyn.vhdx", &[], 4 << 20, &mut rng);
        ran += fuzz_container("cont_fixed.vhdx", &[], 1 << 20, &mut rng);
        ran += fuzz_container("cont_z.E01", &[], 1 << 20, &mut rng);
        ran += fuzz_container("cont_raw.E01", &["cont_raw.E02", "cont_raw.E03", "cont_raw.E04"], 64 << 10, &mut rng);
        // No AFF4 o índice do ZIP e o mapa ficam no fim.
        for n in ["Base-Linear.aff4", "Base-Allocated.aff4", "Base-ExabyteSparse.aff4"] {
            ran += fuzz_container(&format!("aff4/{n}"), &[], 0, &mut rng);
        }
        ran += fuzz_container("aff4/Base-Linear_1.aff4", &["aff4/Base-Linear_2.aff4"], 0, &mut rng);
    });
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "houve pânico");
    eprintln!("contêineres: {ran} execuções sem pânico");
}

/// ZIP mínimo (armazenado) para os documentos do Office.
fn zip(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = Vec::new();
    let mut central = Vec::new();
    for (name, data) in parts {
        let off = z.len() as u32;
        z.extend(b"PK\x03\x04");
        z.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend((data.len() as u32).to_le_bytes());
        z.extend((data.len() as u32).to_le_bytes());
        z.extend((name.len() as u16).to_le_bytes());
        z.extend([0, 0]);
        z.extend(name.as_bytes());
        z.extend(*data);
        central.extend(b"PK\x01\x02");
        central.extend([20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        central.extend((data.len() as u32).to_le_bytes());
        central.extend((data.len() as u32).to_le_bytes());
        central.extend((name.len() as u16).to_le_bytes());
        central.extend([0u8; 12]);
        central.extend(off.to_le_bytes());
        central.extend(name.as_bytes());
    }
    let cd = z.len() as u32;
    z.extend(&central);
    z.extend(b"PK\x05\x06\0\0\0\0");
    z.extend((parts.len() as u16).to_le_bytes());
    z.extend((parts.len() as u16).to_le_bytes());
    z.extend((central.len() as u32).to_le_bytes());
    z.extend(cd.to_le_bytes());
    z.extend([0, 0]);
    z
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut d = base.to_vec();
    match rng.next() % 4 {
        // Troca bytes.
        0 | 1 => {
            for _ in 0..1 + rng.next() % 16 {
                if !d.is_empty() {
                    let i = (rng.next() % d.len() as u64) as usize;
                    d[i] = rng.next() as u8;
                }
            }
        }
        // Corta.
        2 => d.truncate((rng.next() % (d.len() as u64 + 1)) as usize),
        // Insere lixo.
        _ => {
            let i = (rng.next() % (d.len() as u64 + 1)) as usize;
            let junk = rng.bytes(64);
            d.splice(i..i, junk);
        }
    }
    d
}

#[test]
fn small_parsers_never_panic_or_hang() {
    let n = iters() * 20;
    let mut rng = Rng(0x5EED_0002);
    let docx = zip(&[("word/document.xml", b"<w:p><w:r><w:t>Ol&#225; &amp; mundo</w:t></w:r><w:tab/></w:p>")]);
    let xlsx = zip(&[
        ("xl/sharedStrings.xml", b"<sst><si><t>a</t></si></sst>"),
        ("xl/worksheets/sheet1.xml", b"<row><c t=\"s\"><v>0</v></c><c><v>4</v></c></row>"),
    ]);
    let pptx = zip(&[("ppt/slides/slide1.xml", b"<a:p><a:t>x</a:t></a:p>")]);
    let odt = zip(&[("content.xml", b"<text:p>x&#x41;</text:p><table:table-row><table:table-cell/></table:table-row>")]);
    let mut doc = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    doc.extend(b"texto \x97 ANSI");
    let map =
        "# Mapfile\n0x00000000     +               1\n0x00000000  0x00100000  +\n0x00100000  0x00010000  -\n0x00110000  0x000F0000  ?\n";
    let mut usn = vec![0u8; 96];
    usn[0..4].copy_from_slice(&96u32.to_le_bytes());
    usn[4..6].copy_from_slice(&2u16.to_le_bytes());
    usn[56..58].copy_from_slice(&8u16.to_le_bytes());
    usn[58..60].copy_from_slice(&60u16.to_le_bytes());
    usn[60..68].copy_from_slice(&[b'a', 0, b'.', 0, b't', 0, b'x', 0]);
    let mut ata = vec![0u8; 512];
    ata[2] = 5;
    ata[3 + 5] = 100;
    let nvme = vec![0u8; 512];
    let msgs = ["não foi possível abrir: leitura: erro de E/S no offset 1: x", "Partição 1 — a (b)", "[Órfãos]", "{}{}{}", ""];
    let mut slowest = Duration::ZERO;
    with_hook(|| {
        for it in 0..n {
            let t = Instant::now();
            let (name, base): (&str, &[u8]) = match it % 5 {
                0 => ("a.docx", &docx),
                1 => ("a.xlsx", &xlsx),
                2 => ("a.pptx", &pptx),
                3 => ("a.odt", &odt),
                _ => ("a.doc", &doc),
            };
            let _ = rk_core::office::extract_text(name, &mutate(&mut rng, base));
            let m = mutate(&mut rng, map.as_bytes());
            let _ = rk_core::imaging::Map::parse(&String::from_utf8_lossy(&m), 1 << 21);
            let mut ev = Vec::new();
            rk_fs::ntfs::parse_usn(&mutate(&mut rng, &usn), &mut ev);
            let _ = rk_block::smart::parse_ata(&mutate(&mut rng, &ata), None);
            let _ = rk_block::smart::parse_nvme(&mutate(&mut rng, &nvme));
            // Busca e tradução com texto qualquer (inclusive UTF-8 inválido convertido).
            let junk = String::from_utf8_lossy(&rng.bytes(80)).into_owned();
            let q = rk_core::search::Query::parse(&junk);
            let base_msg = msgs[it % msgs.len()];
            for l in [rk_core::i18n::Lang::En, rk_core::i18n::Lang::Es] {
                let _ = rk_core::i18n::tr_in(&format!("{base_msg}{junk}"), l);
                let _ = rk_core::i18n::tr_in(&junk, l);
            }
            let mut res = rk_core::ScanResult::default();
            for k in 0..20usize {
                res.entries.push(rk_core::Entry {
                    id: k,
                    parent: if k == 0 { None } else { Some((rng.next() % 20) as usize) },
                    name: String::from_utf8_lossy(&rng.bytes(12)).into_owned(),
                    is_dir: rng.next().is_multiple_of(3),
                    size: rng.next(),
                    mtime: Some(rng.next() as i64),
                    origin: rk_core::Origin::Deleted,
                    confidence: rk_core::Confidence::Low,
                    content: rk_core::Content::None,
                    source: "f".into(),
                });
            }
            let _ = res.search_index().search(&q);
            let rows: Vec<_> = res
                .entries
                .iter()
                .map(|e| rk_core::report::Row {
                    path: res.path_of(e.id).join("/"),
                    size: e.size,
                    mtime: e.mtime,
                    origin: junk.clone(),
                    confidence: e.name.clone(),
                    category: "outros".into(),
                })
                .collect();
            let h = rk_core::report::html(&rk_core::report::Meta::default(), &rows);
            assert!(!h.contains("<script"), "HTML do relatório deixou passar tag");
            let _ = rk_core::report::csv(&rows);
            let took = t.elapsed();
            slowest = slowest.max(took);
            assert!(took < Duration::from_secs(5), "lento demais na iteração {it}: {took:?}");
        }
    });
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "houve pânico");
    eprintln!("parsers pequenos: {n} execuções sem pânico, mais lenta {slowest:?}");
}
