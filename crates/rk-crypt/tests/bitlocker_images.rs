//! Imagens BitLocker reais (Windows 7, 8 e 10; testdata/get_bitlocker.sh): abrem com a
//! senha e com a chave de recuperação, recusam a errada, e o volume decifrado é um
//! sistema de arquivos válido. Fuzzing dos metadados FVE. Pula se as imagens não
//! estiverem baixadas.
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

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/bde")
}

/// (imagem, início do volume, senha, sistema de arquivos esperado)
const CASES: &[(&str, u64, &str, &str)] = &[
    ("imgWin7", 0, "paperinopaperino", "FAT32"), // AES-128-CBC com difusor (Windows 7)
    ("imgWin8", 0, "paperino", "FAT32"),         // AES-128-CBC
    ("imgWin10Compat.vhd", 65536, "p!q=r+s?8904v9Z-0=p'2\"4abc", "NTFS"),
    ("imgWin10NotCompat.vhd", 65536, "p!q=r+s?t&4v9Z-0=p'2\"4abc", "NTFS"), // AES-128-XTS
    ("imgWin10NotCompatLongPsw.vhd", 65536, "longpasswordlongpassword123456789012345678901234567890!", "NTFS"),
];
const RECOVERY: &str = "111683-110022-683298-209352-468105-648483-571252-334455";

struct Window(Arc<dyn BlockSource>, u64);
impl BlockSource for Window {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.0.len_bytes() - self.1
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        self.0.read_at(off + self.1, buf)
    }
    fn info(&self) -> SourceInfo {
        self.0.info()
    }
}

fn volume(name: &str, start: u64) -> Option<Arc<dyn BlockSource>> {
    let f = FileSource::open(&dir().join(name)).ok()?;
    Some(Arc::new(Window(Arc::new(f), start)))
}

fn fs_of(boot: &[u8]) -> &'static str {
    if &boot[3..11] == b"NTFS    " {
        "NTFS"
    } else if &boot[0x52..0x5A] == b"FAT32   " {
        "FAT32"
    } else {
        "?"
    }
}

#[test]
fn windows_images_unlock() {
    let mut n = 0;
    for (name, start, pw, fs) in CASES {
        let Some(v) = volume(name, *start) else { continue };
        n += 1;
        assert_eq!(rk_crypt::detect(v.as_ref()), Some(rk_crypt::Kind::BitLocker), "{name}");
        assert!(matches!(rk_crypt::unlock(Arc::clone(&v), b"errada"), Err(rk_crypt::UnlockError::WrongKey)), "{name}");
        let u = rk_crypt::unlock(Arc::clone(&v), pw.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut boot = vec![0u8; 512];
        u.read_exact_at(0, &mut boot).unwrap();
        assert_eq!(fs_of(&boot), *fs, "{name}: setor 0 decifrado");
        assert_eq!(&boot[510..], &[0x55, 0xAA]);
        // Leitura grande e desalinhada atravessando metadados não falha.
        let mut big = vec![0u8; 3 << 20];
        u.read_at(u.len_bytes() / 3 + 7, &mut big).unwrap();
        // A leitura em lote (alinhada, vários setores) dá o mesmo que a setor
        // a setor, em todo o volume, inclusive cabeçalho, metadados e zeros.
        let len = u.len_bytes();
        let mut whole = vec![0u8; len as usize];
        u.read_exact_at(0, &mut whole).unwrap();
        let mut piece = vec![0u8; 512];
        let mut off = 0u64;
        while off < len {
            let k = u.read_at(off, &mut piece).unwrap();
            assert_eq!(&piece[..k], &whole[off as usize..off as usize + k], "{name}: offset {off}");
            off += k as u64;
        }
        let mut odd = vec![0u8; 777];
        let o = len / 2 + 13;
        let k = u.read_at(o, &mut odd).unwrap();
        assert_eq!(&odd[..k], &whole[o as usize..o as usize + k], "{name}");
    }
    if n == 0 {
        eprintln!("imagens BitLocker ausentes (testdata/get_bitlocker.sh): pulando");
        return;
    }
    // Chave de recuperação (48 dígitos).
    if let Some(v) = volume("imgWin10Compat.vhd", 65536) {
        let u = rk_crypt::unlock(v, RECOVERY.as_bytes()).unwrap();
        let mut boot = vec![0u8; 512];
        u.read_exact_at(0, &mut boot).unwrap();
        assert_eq!(fs_of(&boot), "NTFS");
    }
}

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

static PANICS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn hostile_fve_metadata_never_panics() {
    let Some(v) = volume("imgWin10NotCompat.vhd", 65536) else { return };
    let mut img = vec![0u8; v.len_bytes() as usize];
    v.read_exact_at(0, &mut img).unwrap();
    let meta: Vec<usize> = (0..3).map(|i| u64::from_le_bytes(img[0xB0 + i * 8..0xB8 + i * 8].try_into().unwrap()) as usize).collect();
    let n = std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150usize) / 3;
    let mut x = 0x5EED_0B17u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    let mut slowest = Duration::ZERO;
    for it in 0..n {
        let mut d = img.clone();
        for _ in 0..1 + rnd() % 8 {
            // Boot sector ou um dos blocos de metadados (cabeçalho e entradas).
            let r = rnd();
            let at = if r % 5 == 0 { (rnd() % 512) as usize } else { meta[(r % 3) as usize] + (rnd() % 1024) as usize };
            d[at] = rnd() as u8;
        }
        // Metade sem senha em texto (não passa pelo stretch, mais rápido).
        let key: &[u8] = if it % 2 == 0 { b"p!q=r+s?t&4v9Z-0=p'2\"4abc" } else { &[0xFF, 0xFE] };
        let t = Instant::now();
        let src: Arc<dyn BlockSource> = Arc::new(Mem(d));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(u) = rk_crypt::unlock(Arc::clone(&src), key) {
                let mut b = vec![0u8; 70_000];
                let _ = u.read_at(0, &mut b);
                let _ = u.read_at(u.len_bytes().saturating_sub(1000), &mut b);
            }
        }));
        slowest = slowest.max(t.elapsed());
    }
    std::panic::set_hook(prev);
    eprintln!("fuzz BitLocker: {n} execuções; mais lenta {slowest:?}");
    assert_eq!(PANICS.load(Ordering::SeqCst), 0);
    assert!(slowest < Duration::from_secs(30));
}
