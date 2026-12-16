//! Fuzzing por mutação do reparo: vídeos (arquivo danificado e referência), documentos ZIP
//! e PDF. Exige: nenhum pânico, nenhum travamento, saída de tamanho limitado. Usa
//! testdata/gen_repair.sh (pula o que faltar). Iterações: RK_FUZZ_ITERS (padrão 40).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::io::{self, Cursor, Write};
use std::path::Path;
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Só conta os bytes.
struct Count(u64);
impl Write for Count {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const LIMIT: Duration = Duration::from_secs(30);

fn iters() -> usize {
    std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(40)
}

fn load(name: &str) -> Option<Vec<u8>> {
    let r = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/repair").join(name)).ok();
    if r.is_none() {
        eprintln!("ausente: {name}");
    }
    r
}

/// Troca, corta, repete ou insere valores extremos entre `lo` e `hi`.
fn mutate(d: &mut Vec<u8>, lo: usize, hi: usize, rng: &mut Rng) {
    const BIG: [u32; 8] = [0, 1, 7, 8, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFE, 0xFFFF_FFFF];
    for _ in 0..1 + rng.below(6) {
        let at = lo + rng.below(hi.min(d.len()).saturating_sub(lo));
        match rng.below(5) {
            0 | 1 => {
                if let Some(b) = d.get_mut(at) {
                    *b = rng.next() as u8;
                }
            }
            2 | 3 => {
                let v = BIG[rng.below(8)];
                let v = if rng.below(2) == 0 { v.to_be_bytes() } else { v.to_le_bytes() };
                if let Some(s) = d.get_mut(at..at + 4) {
                    s.copy_from_slice(&v);
                }
            }
            _ => {
                let n = rng.below(64).min(d.len() - at.min(d.len()));
                let piece = d[at..at + n].to_vec();
                let to = lo + rng.below(hi.min(d.len()).saturating_sub(lo));
                d.splice(to..to, piece);
            }
        }
    }
    if rng.below(8) == 0 {
        d.truncate(rng.below(d.len()));
    }
}

#[test]
fn videos() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let mut ok = 0;
    for (bad, reference) in [
        ("h264_b.bad.mp4", "h264_b.ref.mp4"),
        ("h264_mov.bad.mov", "h264_mov.ref.mov"),
        ("hevc.bad.mp4", "hevc.ref.mp4"),
        ("prores.bad.mov", "prores.ref.mov"),
        ("mjpeg.bad.mov", "mjpeg.ref.mov"),
    ] {
        let (Some(mut bad), Some(reference)) = (load(bad), load(reference)) else { continue };
        bad.truncate(300_000);
        // Da referência só o índice importa: tira os dados para repetir rápido.
        let moov = reference.windows(4).rposition(|w| w == b"moov").unwrap() - 4;
        let reference = reference[moov..].to_vec();
        for it in 0..iters() {
            let (mut b, mut r) = (bad.clone(), reference.clone());
            if it % 2 == 0 {
                let n = r.len();
                mutate(&mut r, 8, n, &mut rng);
            } else {
                let n = b.len();
                mutate(&mut b, 0, if it % 4 == 1 { 64 } else { n }, &mut rng);
            }
            let t = Instant::now();
            let mut out = Count(0);
            if rk_repair::mp4::repair(Cursor::new(&b), Cursor::new(&r), &mut out, &mut |_, _| true).is_ok() {
                ok += 1;
                assert!(out.0 < 200 << 20, "saída de {} bytes", out.0);
            }
            assert!(t.elapsed() < LIMIT, "iteração {it}: {:?}", t.elapsed());
        }
    }
    eprintln!("vídeo: {ok} reparos concluídos com entrada mutada");
}

#[test]
fn documents_and_pdfs() {
    let mut rng = Rng(0x0F1E_2D3C_4B5A_6978);
    let mut ok = 0;
    for name in ["doc.docx", "cut.xlsx", "nodir.odt", "doc.pdf", "objstm.pdf"] {
        let Some(d) = load(name) else { continue };
        for it in 0..iters() {
            let mut b = d.clone();
            let n = b.len();
            mutate(&mut b, 0, if it % 3 == 0 { 4096 } else { n }, &mut rng);
            let t = Instant::now();
            let mut out = Count(0);
            let r = if name.ends_with("pdf") { rk_repair::pdf::repair(&b, &mut out) } else { rk_repair::doc::repair(&b, &mut out) };
            ok += usize::from(r.is_ok());
            assert!(t.elapsed() < LIMIT, "{name} iteração {it}: {:?}", t.elapsed());
        }
    }
    eprintln!("documentos: {ok} reparos concluídos com entrada mutada");
}

/// Entradas feitas para custar caro: muitos objetos sem fim, muitos cabeçalhos ZIP e
/// vídeo que nunca sincroniza.
#[test]
fn expensive_inputs_are_bounded() {
    let t = Instant::now();
    let pdf = b"1 0 obj ".repeat(1 << 20);
    let _ = rk_repair::pdf::repair(&pdf, &mut Count(0));
    let mut pdf = b"1 0 obj <</Length 9>>stream ".repeat(1 << 18);
    pdf.extend(b"endobj");
    let _ = rk_repair::pdf::repair(&pdf, &mut Count(0));
    let mut pdf = b"1 0 obj ".repeat(1 << 18);
    pdf.extend(b"endobj");
    let _ = rk_repair::pdf::repair(&pdf, &mut Count(0));
    assert!(t.elapsed() < LIMIT, "PDF: {:?}", t.elapsed());

    let t = Instant::now();
    let mut zip = Vec::new();
    for i in 0..60_000u32 {
        zip.extend(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0");
        zip.extend([0xFF; 8]);
        zip.extend([5, 0, 0, 0]);
        zip.extend(format!("{i:05}").as_bytes());
    }
    let _ = rk_repair::doc::repair(&zip, &mut Count(0));
    assert!(t.elapsed() < LIMIT, "ZIP: {:?}", t.elapsed());

    let Some(reference) = load("h264_b.ref.mp4") else { return };
    for fill in [0u8, 1, 0x21, 0xFF] {
        let t = Instant::now();
        let _ = rk_repair::mp4::repair(Cursor::new(vec![fill; 8 << 20]), Cursor::new(&reference), &mut Count(0), &mut |_, _| true);
        assert!(t.elapsed() < LIMIT, "vídeo {fill}: {:?}", t.elapsed());
    }
}
