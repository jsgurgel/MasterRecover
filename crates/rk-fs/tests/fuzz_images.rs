//! Fuzzing por mutação: corrompe bytes aleatórios das áreas de metadados das imagens
//! reais de teste e roda TODOS os analisadores. Exige: nenhum pânico, nenhum travamento.
//! Iterações: RK_FUZZ_ITERS (padrão 150 por imagem).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::cast_possible_truncation)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_block::{BlockSource, ReadError, SourceInfo, SourceKind};

static PANICS: AtomicUsize = AtomicUsize::new(0);

struct Mutated {
    base: Arc<Vec<u8>>,
    patch: HashMap<u64, u8>,
    len: u64,
}
impl BlockSource for Mutated {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.len
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        if off > self.len {
            return Err(ReadError::OutOfRange { offset: off, len: self.len });
        }
        let n = buf.len().min((self.len - off) as usize);
        buf[..n].copy_from_slice(&self.base[off as usize..off as usize + n]);
        // Percorre o patch (até 64 itens), não cada byte lido: senão o teste mede a si mesmo.
        for (&at, &v) in &self.patch {
            if at >= off && at - off < n as u64 {
                buf[(at - off) as usize] = v;
            }
        }
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        SourceInfo {
            path: "mem".into(),
            kind: SourceKind::ImageFile,
            len_bytes: self.len,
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
}

#[test]
fn mutated_images_never_panic_or_hang() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out");
    let iters: usize = std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(150);
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|i| {
        PANICS.fetch_add(1, Ordering::SeqCst);
        eprintln!("PÂNICO: {i}");
    }));
    let mut rng = Rng(0xDEADBEEF);
    let mut ran = 0;
    for name in [
        "ntfs_delete.img",
        "fat32_delete.img",
        "exfat_delete.img",
        "fat16_delete.img",
        "fat12_delete.img",
        "ext2_delete.img",
        "ext3_delete.img",
        "ext4_delete.img",
        "disk_gpt.img",
        "carve.img",
        "carve2.img",
        "carve_text.img",
        "fmt_ntfs_ntfs.img",
        "fmt_fat32_fat32.img",
        "fmt_exfat_exfat.img",
        "fmt_fat32_exfat.img",
        "lost_gpt.img",
        "xfs_delete.img",
        "xfshard_v5.img",
        "xfshard_v4.img",
        "btrfs_delete.img",
        "btrfshard_zstd.img",
        "btrfshard_lzo.img",
        "hfsplus_delete.img",
        "hfsplus_hard.img",
    ] {
        let p = dir.join(name);
        let Ok(data) = std::fs::read(&p) else {
            eprintln!("ausente: {name}");
            continue;
        };
        // Registros/pastas de formatações anteriores, achados uma vez na imagem intacta.
        let (mut mft_hits, mut dir_hits) = (Vec::new(), Vec::new());
        if name.starts_with("fmt_") {
            rk_fs::ntfs::find_records(&data, 0, &mut mft_hits);
            rk_fs::fat::find_dirs(&data, 0, &mut dir_hits);
        }
        // Btrfs: posições dos nós de metadados (fsid do superbloco no cabeçalho).
        let mut btrfs_nodes: Vec<u64> = Vec::new();
        if name.starts_with("btrfs") && data.len() > 0x11000 {
            let fsid = data[0x10020..0x10030].to_vec();
            btrfs_nodes = (0..data.len() / 16384)
                .map(|i| (i * 16384) as u64)
                .filter(|&o| data.get(o as usize + 32..o as usize + 48) == Some(&fsid[..]))
                .collect();
        }
        let base = Arc::new(data);
        let len = base.len() as u64;
        // Metadados ficam no começo (boot, FAT, MFT, diretórios): mira os primeiros 8 MiB.
        let hot = len.min(8 << 20);
        // XFS: metadados em cada grupo de alocação, inodes espalhados e o log no meio.
        let xfs_log = (name.starts_with("xfs") && base.len() > 128).then(|| {
            let be32 = |o: usize| u32::from_be_bytes(base[o..o + 4].try_into().unwrap()) as u64;
            let bs = be32(4);
            let logstart = u64::from_be_bytes(base[48..56].try_into().unwrap());
            let (agblocks, agblklog) = (be32(84), u32::from(base[124]));
            let fsb = ((logstart >> agblklog) * agblocks + (logstart & ((1 << agblklog) - 1))) * bs;
            (fsb, (be32(96) * bs).min(len - fsb.min(len)).max(1))
        });
        let mut slowest = (Duration::ZERO, 0usize);
        for it in 0..iters {
            let mut patch = HashMap::new();
            let n = 1 + (rng.next() % 64) as usize;
            for _ in 0..n {
                // ext: o journal e as tabelas ficam espalhados; metade das vezes mira o volume todo.
                let off = if it % 4 == 0 {
                    rng.next() % 4096
                } else if let (Some((at, n)), 1) = (xfs_log, it % 4) {
                    at + rng.next() % n
                } else if !btrfs_nodes.is_empty() && it % 4 != 3 {
                    btrfs_nodes[(rng.next() % btrfs_nodes.len() as u64) as usize] + rng.next() % 16384
                } else if (name.starts_with("ext") || name.starts_with("xfs") || name.starts_with("btrfs")) && it % 2 == 1 {
                    rng.next() % len
                } else {
                    rng.next() % hot
                };
                patch.insert(off, rng.next() as u8);
            }
            let src = Mutated { base: Arc::clone(&base), patch, len };
            let t = Instant::now();
            let _ = rk_part::read_table(&src);
            let (_, res) = rk_fs::scan(&src);
            if let Some(r) = &res {
                assert!(!r.warnings.iter().any(|w| w.contains("erro interno")), "pânico contido em {name}: {:?}", r.warnings);
                // O conteúdo de cada entrada deve ser legível sem pânico (até 1 MiB).
                for e in r.entries.iter().take(200) {
                    let _ = rk_core::read_to_vec(&src, e, 1 << 20);
                }
            }
            if name.starts_with("fmt_") {
                let none = |_: u64, _: u64| None;
                let rebuilt = rk_fs::ntfs::rebuild(&src, &mft_hits, &[(0, len)], &[], &none);
                let mut b0 = vec![0u8; 512];
                let _ = src.read_at(0, &mut b0);
                let boots: Vec<_> = rk_fs::fat::boot_geometry(&b0).into_iter().collect();
                let fat = rk_fs::fat::rebuild(&src, &dir_hits, &boots, &[], &[], &Default::default());
                let results = rebuilt.iter().map(|r| &r.result).chain(fat.iter().map(|f| &f.1));
                for r in results {
                    for e in r.entries.iter().take(200) {
                        let _ = rk_core::read_to_vec(&src, e, 1 << 20);
                    }
                }
            }
            // Partições perdidas: inícios de volume nos primeiros MiB, com bytes corrompidos.
            if it % 10 == 0 {
                let mut buf = vec![0u8; hot as usize];
                if let Ok(n) = src.read_at(0, &mut buf) {
                    let mut vols = Vec::new();
                    rk_fs::find_volumes(&buf[..n], 0, &mut vols);
                    let _ = rk_fs::lost_volumes(&src, &vols, &[]);
                }
            }
            // Carving do ext2 (64 MiB) custa ~1 s: uma em cada 5 iterações basta.
            if name.starts_with("carve") || (name == "ext2_delete.img" && it % 5 == 0) {
                let _ = rk_carve::carve(&src, &rk_carve::CarveOptions::default(), |_, _| true);
            }
            let took = t.elapsed();
            if took > slowest.0 {
                slowest = (took, it);
            }
            assert!(took < Duration::from_secs(20), "lento demais em {name}, iteração {it}: {took:?} (possível laço)");
            ran += 1;
        }
        eprintln!("{name}: iteração mais lenta = {} ({:?})", slowest.1, slowest.0);
    }
    std::panic::set_hook(prev);
    assert_eq!(PANICS.load(Ordering::SeqCst), 0, "houve pânico em algum analisador");
    eprintln!("{ran} execuções sem pânico");
}
