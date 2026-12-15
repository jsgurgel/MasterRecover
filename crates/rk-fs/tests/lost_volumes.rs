//! Partições perdidas: na imagem com a tabela apagada (testdata/gen_lostparts.sh), a
//! busca por inícios de volume acha as quatro partições, e só elas (sem cópias de
//! segurança do boot nem superblocos reserva). Sem a imagem, o teste é pulado.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

use rk_block::{BlockSource, FileSource};
use rk_fs::FsKind;

#[test]
fn finds_the_four_lost_partitions() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/lost_gpt.img");
    let Ok(src) = FileSource::open(&p) else {
        eprintln!("ausente: {}", p.display());
        return;
    };
    let mut hits = Vec::new();
    let mut buf = vec![0u8; 4 << 20];
    let mut pos = 0u64;
    while pos < src.len_bytes() {
        let n = src.read_at(pos, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        rk_fs::find_volumes(&buf[..n], pos, &mut hits);
        pos += n as u64;
    }
    let found: Vec<(u64, FsKind)> = rk_fs::lost_volumes(&src, &hits, &[]).iter().map(|v| (v.start >> 20, v.kind)).collect();
    assert_eq!(found, vec![(1, FsKind::Ntfs), (65, FsKind::Fat32), (129, FsKind::Exfat), (193, FsKind::Ext4)]);
    // Um volume reconhecido esconde o que está dentro dele.
    let inside = rk_fs::lost_volumes(&src, &hits, &[(64 << 20, 128 << 20)]);
    assert_eq!(inside.len(), 2);
}
