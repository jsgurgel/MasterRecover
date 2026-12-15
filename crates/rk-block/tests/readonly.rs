//! Testes de integração: leitura correta, limites e garantia de somente leitura.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::panic
)]

use std::fs;
use std::path::PathBuf;

use rk_block::{BlockSource, CachedSource, FileSource, OpenError, ReadError};

/// PRNG determinístico (xorshift) para não depender de crates externas.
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
}

fn temp_image(name: &str, len: usize) -> (PathBuf, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("rk-test-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join("img.raw");
    let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ len as u64);
    let data: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
    fs::write(&p, &data).unwrap();
    (p, data)
}

#[cfg(unix)]
fn make_readonly(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o444)).unwrap();
}
#[cfg(not(unix))]
fn make_readonly(p: &std::path::Path) {
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(p, perm).unwrap();
}

#[test]
fn random_reads_match_and_image_unchanged() {
    let len = 3 * 1024 * 1024 + 777; // tamanho não alinhado de propósito
    let (p, data) = temp_image("random", len);
    make_readonly(&p); // abrir um arquivo 0444 só funciona se abrirmos sem escrita
    let before = fs::read(&p).unwrap();

    let raw = FileSource::open(&p).unwrap();
    assert_eq!(raw.len_bytes(), len as u64);
    let cached = CachedSource::new(FileSource::open(&p).unwrap(), 64 * 1024, 8);

    let mut r = Rng(42);
    for _ in 0..2000 {
        let off = r.next() % (len as u64 + 10);
        let want = (r.next() % 200_000) as usize;
        let mut a = vec![0u8; want];
        let mut b = vec![0u8; want];
        let ra = raw.read_at(off, &mut a);
        let rb = cached.read_at(off, &mut b);
        if off > len as u64 {
            assert!(matches!(ra, Err(ReadError::OutOfRange { .. })));
            assert!(matches!(rb, Err(ReadError::OutOfRange { .. })));
            continue;
        }
        let na = ra.unwrap();
        let nb = rb.unwrap();
        let expect = want.min(len - off as usize);
        assert_eq!(na, expect);
        assert_eq!(nb, expect);
        assert_eq!(&a[..na], &data[off as usize..off as usize + na]);
        assert_eq!(&b[..nb], &data[off as usize..off as usize + nb]);
    }
    assert_eq!(before, fs::read(&p).unwrap(), "a imagem foi modificada!");
}

#[test]
fn huge_offsets_do_not_overflow() {
    let (p, _) = temp_image("overflow", 4096);
    let s = FileSource::open(&p).unwrap();
    let mut buf = vec![0u8; 16];
    assert!(s.read_at(u64::MAX, &mut buf).is_err());
    assert!(s.read_at(u64::MAX - 1, &mut buf).is_err());
    assert_eq!(s.read_at(4096, &mut buf).unwrap(), 0);
    let mut big = vec![0u8; 10];
    assert!(matches!(s.read_exact_at(4090, &mut big), Err(ReadError::ShortRead { got: 6, .. })));
}

#[test]
fn rejects_directories_and_empty_files() {
    let dir = std::env::temp_dir().join(format!("rk-test-{}-dir", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    assert!(matches!(FileSource::open(&dir), Err(OpenError::UnsupportedFileType(_))));
    let empty = dir.join("empty.raw");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(FileSource::open(&empty), Err(OpenError::Empty)));
}

#[cfg(unix)]
#[test]
fn rejects_fifo_without_blocking() {
    let dir = std::env::temp_dir().join(format!("rk-test-{}-fifo", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let f = dir.join("pipe");
    let _ = fs::remove_file(&f);
    let st = std::process::Command::new("mkfifo").arg(&f).status().unwrap();
    assert!(st.success());
    assert!(matches!(FileSource::open(&f), Err(OpenError::UnsupportedFileType(_))));
}

#[test]
fn cache_with_tiny_capacity_is_still_correct() {
    let (p, data) = temp_image("tiny", 100_000);
    let c = CachedSource::new(FileSource::open(&p).unwrap(), 1, 1); // chunk vira 1 setor
    let mut buf = vec![0u8; 100_000];
    assert_eq!(c.read_at(0, &mut buf).unwrap(), 100_000);
    assert_eq!(buf, data);
}
