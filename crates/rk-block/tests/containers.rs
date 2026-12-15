//! VHDX e E01 (gerados por testdata/gen_containers.sh com qemu-img e ewfacquire): o disco
//! virtual lido tem de ser idêntico, byte a byte, à imagem crua de origem. Leituras em
//! tamanhos e posições "tortos" cruzam blocos/chunks. Sem as imagens, o teste é pulado.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use rk_block::{AnySource, BlockSource};

#[test]
fn containers_read_back_the_raw_image() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out");
    let Ok(raw) = std::fs::read(dir.join("fat32_delete.img")) else {
        eprintln!("ausente: fat32_delete.img");
        return;
    };
    let mut tested = 0;
    for name in ["cont_dyn.vhdx", "cont_fixed.vhdx", "cont_z.E01", "cont_raw.E01"] {
        let p = dir.join(name);
        if !p.exists() {
            eprintln!("ausente: {name}");
            continue;
        }
        let src = AnySource::open(&p).map_err(|e| format!("{name}: {e}")).unwrap();
        assert!(!matches!(src, AnySource::Raw(_)), "{name} não foi reconhecido");
        assert_eq!(src.len_bytes(), raw.len() as u64, "{name}: tamanho");
        let mut pos = 0u64;
        let mut step = 1usize;
        while pos < raw.len() as u64 {
            // Tamanhos variados (de 1 byte a ~3 MiB), cruzando fronteiras de bloco/chunk.
            step = (step * 7 + 4093) % (3 << 20) + 1;
            let mut buf = vec![0u8; step];
            let n = src.read_at(pos, &mut buf).unwrap();
            assert!(n > 0);
            assert_eq!(&buf[..n], &raw[pos as usize..pos as usize + n], "{name}: diferença em {pos}");
            pos += n as u64;
        }
        assert!(src.read_at(raw.len() as u64 + 1, &mut [0u8; 4]).is_err());
        tested += 1;
    }
    eprintln!("contêineres testados: {tested}");
}

#[test]
fn truncated_or_corrupt_containers_are_refused_without_panic() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out");
    let tmp = std::env::temp_dir().join(format!("rk-cont-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    for name in ["cont_dyn.vhdx", "cont_z.E01"] {
        let Ok(data) = std::fs::read(dir.join(name)) else { continue };
        let mut x: u64 = 99;
        for it in 0..300 {
            let mut d = data.clone();
            if it % 3 == 0 {
                d.truncate((x % data.len() as u64) as usize);
            }
            for _ in 0..16 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                // Metadados ficam no começo: mira os primeiros 1 MiB.
                let at = (x % (data.len().min(1 << 20) as u64)) as usize;
                if at < d.len() {
                    d[at] = x as u8;
                }
            }
            let p = tmp.join(name);
            std::fs::write(&p, &d).unwrap();
            if let Ok(s) = AnySource::open(&p) {
                let mut buf = vec![0u8; 1 << 20];
                let mut pos = 0;
                while pos < s.len_bytes() {
                    match s.read_at(pos, &mut buf) {
                        Ok(n) if n > 0 => pos += n as u64,
                        _ => break,
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
