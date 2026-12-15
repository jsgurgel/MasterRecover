//! Volumes LUKS gerados pelo cryptsetup (testdata/gen_luks.sh): abrem com a senha,
//! recusam a senha errada e decifram igual à imagem original. Fuzzing do cabeçalho:
//! LUKS1 com bytes trocados e LUKS2 com o JSON mexido (e o checksum refeito, para o
//! JSON hostil chegar ao interpretador). Exige: nenhum pânico, nenhum travamento.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::print_stderr
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_block::{BlockSource, FileSource, ReadError, SourceInfo, SourceKind};
use sha2::Digest;

fn out() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out")
}

fn key() -> Option<Vec<u8>> {
    std::fs::read(out().join("luks.key")).ok()
}

/// (imagem LUKS, imagem original em claro, início do volume)
const CASES: &[(&str, &str, u64)] = &[
    ("luks_l2_pbkdf2", "ext4_delete", 0),
    ("luks_l2_argon", "btrfs_delete", 0),
    ("luks_l2_aes128", "ntfs_delete", 0),
    ("luks_l1_xts", "exfat_delete", 0),
    ("luks_l1_essiv", "fat32_delete", 0),
];

struct Mem(Vec<u8>);
impl BlockSource for Mem {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let o = usize::try_from(off).unwrap_or(usize::MAX);
        if o > self.0.len() {
            return Err(ReadError::OutOfRange { offset: off, len: self.0.len() as u64 });
        }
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

#[test]
fn cryptsetup_images_open_and_match_plaintext() {
    let Some(k) = key() else {
        eprintln!("testdata/out/luks.key ausente (gen_luks.sh): pulando");
        return;
    };
    for (luks, plain, _) in CASES {
        let Ok(f) = FileSource::open(&out().join(format!("{luks}.img"))) else { continue };
        let src: Arc<dyn BlockSource> = Arc::new(f);
        assert!(rk_crypt::detect(src.as_ref()).is_some(), "{luks}");
        assert!(matches!(rk_crypt::unlock(Arc::clone(&src), b"errada"), Err(rk_crypt::UnlockError::WrongKey)), "{luks}");
        let l = rk_crypt::unlock(Arc::clone(&src), &k).unwrap_or_else(|e| panic!("{luks}: {e}"));
        let p = FileSource::open(&out().join(format!("{plain}.img"))).unwrap();
        // Começo, meio e um pedaço desalinhado.
        for (at, n) in [(0u64, 1 << 20), (p.len_bytes() / 2 + 123, 70_001), (p.len_bytes() - 4096, 4096)] {
            let mut a = vec![0u8; n];
            let mut b = vec![0u8; n];
            l.read_exact_at(at, &mut a).unwrap();
            p.read_exact_at(at, &mut b).unwrap();
            assert!(a == b, "{luks}: difere em {at}");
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

/// Refaz o checksum do cabeçalho LUKS2 primário.
fn fix_luks2_csum(d: &mut [u8]) {
    let size = u64::from_be_bytes(d[8..16].try_into().unwrap()) as usize;
    if size > d.len() || size < 4096 {
        return;
    }
    d[448..512].fill(0);
    let h = sha2::Sha256::digest(&d[..size]);
    d[448..480].copy_from_slice(&h);
}

static PANICS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn hostile_headers_never_panic_or_hang() {
    let Some(k) = key() else { return };
    let n = std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150usize);
    let mut bases = Vec::new();
    for (luks, _, _) in CASES {
        // Só o cabeçalho e as áreas de chave (8 MiB no máximo) e um pouco de dados.
        if let Ok(f) = FileSource::open(&out().join(format!("{luks}.img"))) {
            let mut v = vec![0u8; (16 << 20).min(f.len_bytes() as usize)];
            f.read_exact_at(0, &mut v).unwrap();
            bases.push(v);
        }
    }
    if bases.is_empty() {
        return;
    }
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    let mut rng = Rng(0x5EED_0105);
    let mut slowest = Duration::ZERO;
    for it in 0..n {
        let mut d = bases[it % bases.len()].clone();
        let luks2 = d[7] == 2;
        for _ in 0..1 + rng.below(6) {
            let i = if luks2 && rng.below(3) > 0 {
                // No JSON (onde moram os parâmetros).
                let json_end = 4096 + d[4096..16384].iter().position(|&c| c == 0).unwrap_or(0);
                4096 + rng.below(json_end.saturating_sub(4096))
            } else {
                let span = if rng.below(2) == 0 { 600 } else { d.len() };
                rng.below(span)
            };
            let v = rng.next() as u8;
            // No JSON, troca dígitos por dígitos e aspas/chaves de vez em quando.
            d[i] = if luks2 && i >= 4096 && d[i].is_ascii_digit() && !v.is_multiple_of(4) { b'0' + v % 10 } else { v };
        }
        if luks2 && rng.below(4) > 0 {
            fix_luks2_csum(&mut d);
        }
        let t = Instant::now();
        let src: Arc<dyn BlockSource> = Arc::new(Mem(d));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(l) = rk_crypt::unlock(Arc::clone(&src), &k) {
                let mut b = vec![0u8; 8192];
                let _ = l.read_at(0, &mut b);
                let _ = l.read_at(l.len_bytes().saturating_sub(100), &mut b);
            }
        }));
        slowest = slowest.max(t.elapsed());
    }
    std::panic::set_hook(prev);
    eprintln!("fuzz LUKS: {n} execuções; mais lenta {slowest:?}");
    assert_eq!(PANICS.load(Ordering::SeqCst), 0);
    assert!(slowest < Duration::from_secs(20), "lenta demais: {slowest:?}");
}
