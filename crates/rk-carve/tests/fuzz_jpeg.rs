//! Fuzzing por mutação do validador e do reparo de JPEG partido (carving). Recorta
//! janelas de testdata/out/carve_frag.img em volta dos JPEGs partidos, corrompe bytes,
//! insere marcadores e sequências de zeros, e roda o carving. Exige: nenhum pânico e
//! nenhum travamento. Iterações: RK_FUZZ_ITERS (padrão 150).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::print_stderr
)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rk_block::{BlockSource, ReadError, SourceInfo, SourceKind};

static PANICS: AtomicUsize = AtomicUsize::new(0);

struct Mem(Vec<u8>);
impl BlockSource for Mem {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let o = usize::try_from(off).unwrap_or(usize::MAX).min(self.0.len());
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        SourceInfo {
            path: "mem".into(),
            kind: SourceKind::ImageFile,
            len_bytes: self.0.len() as u64,
            logical_sector_size: 512,
            model: None,
            serial: None,
            rotational: None,
        }
    }
}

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
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, d: &mut [u8]) {
    for _ in 0..1 + rng.below(8) {
        let i = rng.below(d.len());
        match rng.next() % 5 {
            0 | 1 => d[i] = rng.next() as u8,
            // Marcador no meio dos dados (RSTn, EOI, SOI, SOF...).
            2 => {
                if i + 1 < d.len() {
                    d[i] = 0xFF;
                    d[i + 1] = [0xD0, 0xD7, 0xD9, 0xD8, 0xC0, 0xC4, 0xDA, 0xDD][rng.below(8)];
                }
            }
            // Sequência de zeros.
            3 => {
                let n = rng.below(9000).min(d.len() - i);
                d[i..i + n].fill(0);
            }
            // Cabeçalho mexido: altera um byte dos primeiros 700 de um JPEG.
            _ => {
                if let Some(p) = d.windows(3).position(|w| w == [0xFF, 0xD8, 0xFF]) {
                    let j = (p + rng.below(700)).min(d.len() - 1);
                    d[j] = rng.next() as u8;
                }
            }
        }
    }
}

#[test]
fn jpeg_repair_never_panics_or_hangs() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out");
    let (Ok(img), Ok(truth)) = (std::fs::read(dir.join("carve_frag.img")), std::fs::read_to_string(dir.join("carve_frag.truth"))) else {
        eprintln!("testdata/out/carve_frag.img ausente (gen_carve_frag.py): pulando");
        return;
    };
    let starts: Vec<usize> =
        truth.lines().filter(|l| l.contains("partido/")).filter_map(|l| l.split_whitespace().nth(3)?.parse().ok()).collect();
    assert!(!starts.is_empty());
    let n = std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150usize);
    let mut rng = Rng(0x5EED_0F2A);
    let mut slowest = Duration::ZERO;
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    for _ in 0..n {
        let s = starts[rng.below(starts.len())];
        let len = (512 * 1024).min(img.len() - s);
        let mut w = img[s..s + len].to_vec();
        mutate(&mut rng, &mut w);
        let src = Mem(w);
        let t = Instant::now();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rk_carve::carve(&src, &rk_carve::CarveOptions::default(), |_, _| true)
        }));
        slowest = slowest.max(t.elapsed());
    }
    std::panic::set_hook(prev);
    eprintln!("fuzz JPEG: {n} execuções; mais lenta {slowest:?}");
    assert_eq!(PANICS.load(Ordering::SeqCst), 0);
    assert!(slowest < Duration::from_secs(5), "execução lenta demais: {slowest:?}");
}
