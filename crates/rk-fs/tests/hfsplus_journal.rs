#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::cast_possible_truncation)]
//! HFS+ com journal (como os volumes do macOS): um registro de arquivo que só existe numa
//! cópia antiga de nó dentro do journal precisa voltar como excluído, com o conteúdo.
//! Parte de testdata/out/hfsplus_delete.img (gere com testdata/gen_fs3.sh).
use std::path::Path;

use rk_block::{BlockSource, ReadError, SourceInfo};
use rk_core::Origin;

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

fn file_record(parent: u32, name: &str, id: u32, size: u64, start: u32, blocks: u32) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut b = Vec::new();
    b.extend(((6 + units.len() * 2) as u16).to_be_bytes());
    b.extend(parent.to_be_bytes());
    b.extend((units.len() as u16).to_be_bytes());
    for u in units {
        b.extend(u.to_be_bytes());
    }
    let mut d = vec![0u8; 248];
    d[0..2].copy_from_slice(&2u16.to_be_bytes());
    d[8..12].copy_from_slice(&id.to_be_bytes());
    d[88..96].copy_from_slice(&size.to_be_bytes());
    d[104..108].copy_from_slice(&start.to_be_bytes());
    d[108..112].copy_from_slice(&blocks.to_be_bytes());
    b.extend(d);
    b
}

#[test]
fn record_only_in_journal_comes_back() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/hfsplus_delete.img");
    let Ok(mut img) = std::fs::read(&p) else {
        eprintln!("imagem ausente; rode testdata/gen_fs3.sh");
        return;
    };
    const BS: usize = 4096;
    let (jib, jnl, data) = (15_000usize, 15_001usize, 15_100usize);
    // Marca o volume como "com journal" e aponta o bloco de informações.
    let attrs = u32::from_be_bytes(img[1028..1032].try_into().unwrap()) | 0x2000;
    img[1028..1032].copy_from_slice(&attrs.to_be_bytes());
    img[1036..1040].copy_from_slice(&(jib as u32).to_be_bytes());
    img[jib * BS + 36..jib * BS + 44].copy_from_slice(&((jnl * BS) as u64).to_be_bytes());
    img[jib * BS + 44..jib * BS + 52].copy_from_slice(&(BS as u64).to_be_bytes());
    // Cópia antiga de nó no journal: lixo, depois o registro.
    let rec = file_record(2, "jornal.txt", 900, 5, data as u32, 1);
    img[jnl * BS + 100..jnl * BS + 100 + rec.len()].copy_from_slice(&rec);
    img[data * BS..data * BS + 5].copy_from_slice(b"hello");

    let src = Mem(img);
    let (_, res) = rk_fs::scan(&src);
    let res = res.expect("varredura");
    let e = res.entries.iter().find(|e| e.name == "jornal.txt").expect("registro do journal");
    assert_eq!(e.origin, Origin::Deleted);
    assert_eq!(rk_core::read_to_vec(&src, e, 1 << 20).unwrap(), b"hello");
}
