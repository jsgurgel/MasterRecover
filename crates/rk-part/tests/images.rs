#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::cast_possible_truncation)]
//! Testa contra as imagens de testdata/out (gere com testdata/gen_images.sh).
use std::path::{Path, PathBuf};

use rk_block::{BlockSource, FileSource, ReadError, SourceInfo};
use rk_part::{read_table, Scheme};

fn img(name: &str) -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out").join(name);
    p.exists().then_some(p)
}

/// Fonte em memória com possibilidade de corromper bytes.
struct Mem(Vec<u8>);
impl BlockSource for Mem {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let off = off as usize;
        if off > self.0.len() {
            return Err(ReadError::OutOfRange { offset: off as u64, len: self.0.len() as u64 });
        }
        let n = buf.len().min(self.0.len() - off);
        buf[..n].copy_from_slice(&self.0[off..off + n]);
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        unimplemented!()
    }
}

#[test]
fn mbr_and_gpt_images() {
    let (Some(dos), Some(gpt)) = (img("disk_dos.img"), img("disk_gpt.img")) else {
        eprintln!("imagens ausentes; rode testdata/gen_images.sh");
        return;
    };
    let t = read_table(&FileSource::open(&dos).unwrap());
    assert_eq!(t.scheme, Scheme::Mbr);
    assert_eq!(t.partitions.len(), 3);
    assert_eq!(t.partitions[0].start, 2048 * 512);
    assert_eq!(t.partitions[0].len, 64 * 1024 * 1024);

    let data = std::fs::read(&gpt).unwrap();
    let t = read_table(&Mem(data.clone()));
    assert_eq!(t.scheme, Scheme::Gpt);
    assert_eq!(t.partitions.len(), 3);
    assert!(t.warnings.is_empty(), "{:?}", t.warnings);

    // Corrompe o cabeçalho GPT primário: deve usar o reserva e avisar.
    let mut bad = data;
    for b in &mut bad[512..1024] {
        *b = 0;
    }
    let t = read_table(&Mem(bad));
    assert_eq!(t.scheme, Scheme::Gpt);
    assert_eq!(t.partitions.len(), 3);
    assert!(t.warnings.iter().any(|w| w.contains("reserva")));
}

#[test]
fn volume_without_table_and_garbage() {
    if let Some(v) = img("ntfs.img") {
        assert_eq!(read_table(&FileSource::open(&v).unwrap()).scheme, Scheme::None);
    }
    // Lixo determinístico não pode causar pânico.
    let mut x: u64 = 7;
    for _ in 0..300 {
        let mut d = vec![0u8; 64 * 1024];
        for b in d.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        d[510] = 0x55;
        d[511] = 0xAA;
        d[446 + 4] = (x % 3) as u8 * 0x77; // às vezes 0xEE (GPT protetora)
        let _ = read_table(&Mem(d));
    }
}

#[test]
fn ebr_cycle_terminates() {
    let mut d = vec![0u8; 1 << 20];
    d[510] = 0x55;
    d[511] = 0xAA;
    // estendida em LBA 100
    d[446 + 4] = 0x05;
    d[446 + 8..446 + 12].copy_from_slice(&100u32.to_le_bytes());
    d[446 + 12..446 + 16].copy_from_slice(&1000u32.to_le_bytes());
    // EBR em LBA 100: 1 lógica e "próxima" apontando para si mesma (ciclo)
    let e = 100 * 512;
    d[e + 510] = 0x55;
    d[e + 511] = 0xAA;
    d[e + 446 + 4] = 0x83;
    d[e + 446 + 8..e + 446 + 12].copy_from_slice(&1u32.to_le_bytes());
    d[e + 446 + 12..e + 446 + 16].copy_from_slice(&10u32.to_le_bytes());
    d[e + 462 + 4] = 0x05;
    d[e + 462 + 8..e + 462 + 12].copy_from_slice(&0u32.to_le_bytes()); // nrel 0 → fim
    let t = read_table(&Mem(d.clone()));
    assert_eq!(t.partitions.len(), 1);
    // agora um ciclo real de 2 EBRs
    d[e + 462 + 8..e + 462 + 12].copy_from_slice(&50u32.to_le_bytes()); // aponta para LBA 150
    let e2 = 150 * 512;
    d[e2 + 510] = 0x55;
    d[e2 + 511] = 0xAA;
    // e2 aponta de novo para LBA 150 (ele mesmo): ciclo real, tem que parar.
    d[e2 + 462 + 4] = 0x05;
    d[e2 + 462 + 8..e2 + 462 + 12].copy_from_slice(&50u32.to_le_bytes());
    let t = read_table(&Mem(d));
    assert!(t.partitions.len() <= 2);
}
