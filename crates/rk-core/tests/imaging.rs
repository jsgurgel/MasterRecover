//! Cópia tolerante a erros: setores ruins viram zeros e "-" no mapa, o resto é idêntico;
//! a cópia pode ser interrompida e retomada; links no destino são recusados.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_block::{BlockSource, ReadError, SourceInfo, SourceKind};
use rk_core::imaging::{create_image, ImageOptions, Map, Status};

struct Faulty {
    data: Vec<u8>,
    bad: Vec<(u64, u64)>,
    reads: AtomicUsize,
}
impl BlockSource for Faulty {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let end = off + buf.len() as u64;
        if self.bad.iter().any(|&(a, b)| off < b && end > a) {
            return Err(ReadError::Io { offset: off, source: std::io::Error::other("setor ilegível") });
        }
        let n = buf.len().min(self.data.len().saturating_sub(off as usize));
        buf[..n].copy_from_slice(&self.data[off as usize..off as usize + n]);
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        SourceInfo {
            path: "mem".into(),
            kind: SourceKind::ImageFile,
            len_bytes: self.data.len() as u64,
            logical_sector_size: 512,
            model: None,
            serial: None,
            rotational: None,
        }
    }
}

fn faulty() -> Faulty {
    let mut x: u64 = 42;
    let data: Vec<u8> = (0..(8 << 20) + 3 * 512)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    // Dois setores isolados e uma área ruim de 300 KiB que cruza um bloco de 1 MiB.
    let bad = vec![(4096, 4608), (3 << 20, (3 << 20) + 512), ((5 << 20) - 100 * 1024, (5 << 20) + 200 * 1024)];
    Faulty { data, bad, reads: AtomicUsize::new(0) }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("rk-img-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn check(src: &Faulty, dir: &std::path::Path) {
    let img = fs::read(dir.join("disco.img")).unwrap();
    assert_eq!(img.len(), src.data.len());
    let bad_bytes: u64 = src.bad.iter().map(|(a, b)| b - a).sum();
    for (i, (&got, &want)) in img.iter().zip(&src.data).enumerate() {
        let i = i as u64;
        if src.bad.iter().any(|&(a, b)| i >= a && i < b) {
            assert_eq!(got, 0, "setor ruim deve ficar zerado ({i})");
        } else {
            assert_eq!(got, want, "byte {i} diferente");
        }
    }
    let map = Map::parse(&fs::read_to_string(dir.join("disco.map")).unwrap(), src.data.len() as u64).unwrap();
    assert_eq!(map.bytes(Status::Bad), bad_bytes);
    assert_eq!(map.bytes(Status::Finished), src.data.len() as u64 - bad_bytes);
}

#[test]
fn bad_sectors_are_isolated_and_the_rest_is_identical() {
    let src = faulty();
    let dir = tmpdir("full");
    let rep = create_image(&src, &src.info(), &dir, "disco", &ImageOptions::default(), |_| true).unwrap();
    assert!(!rep.stopped && !rep.resumed);
    check(&src, &dir);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_copy_resumes() {
    let src = faulty();
    let dir = tmpdir("resume");
    let mut calls = 0;
    let rep = create_image(&src, &src.info(), &dir, "disco", &ImageOptions::default(), |_| {
        calls += 1;
        calls < 5
    })
    .unwrap();
    assert!(rep.stopped);
    assert!(rep.finished > 0 && rep.finished < src.data.len() as u64);
    let rep2 = create_image(&src, &src.info(), &dir, "disco", &ImageOptions::default(), |_| true).unwrap();
    assert!(rep2.resumed && !rep2.stopped);
    check(&src, &dir);
    // Já completa: uma nova retomada não relê nada.
    let before = src.reads.load(Ordering::Relaxed);
    create_image(&src, &src.info(), &dir, "disco", &ImageOptions::default(), |_| true).unwrap();
    assert_eq!(src.reads.load(Ordering::Relaxed), before);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn resume_refuses_links() {
    let src = faulty();
    let dir = tmpdir("link");
    let victim = dir.join("vitima");
    fs::write(&victim, b"nao mexa").unwrap();
    fs::write(dir.join("disco.map"), Map::new(src.data.len() as u64).render(0, 1)).unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("disco.img")).unwrap();
    assert!(create_image(&src, &src.info(), &dir, "disco", &ImageOptions::default(), |_| true).is_err());
    assert_eq!(fs::read(&victim).unwrap(), b"nao mexa");
    let _ = fs::remove_dir_all(&dir);
}
