//! Mede a busca por nome com muitos itens: `cargo run --release -p rk-core --example search_bench`.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
use rk_core::search::Query;
use rk_core::{Confidence, Content, Entry, Origin, ScanResult};
use std::time::Instant;

fn main() {
    let n = 2_000_000usize;
    let mut r = ScanResult::default();
    for i in 0..n {
        let is_dir = i % 50 == 0;
        let parent = if i == 0 { None } else { Some((i / 50) * 50 % i.max(1)) };
        let name = if is_dir { format!("Pasta Ação {i}") } else { format!("IMG_{i:07}.jpg") };
        r.entries.push(Entry {
            id: i,
            parent,
            name,
            is_dir,
            size: 0,
            mtime: None,
            origin: Origin::Live,
            confidence: Confidence::High,
            content: Content::None,
            source: "b".into(),
        });
    }
    let t = Instant::now();
    let ix = r.search_index();
    println!("índice de {n} itens: {:?}", t.elapsed());
    for q in ["img_00123", "acao 1999950", "*.jpg -img_1", "naoexiste"] {
        let q2 = Query::parse(q);
        let t = Instant::now();
        let hits = ix.search(&q2).iter().filter(|&&h| h).count();
        println!("{q:>16}: {hits:>8} resultados em {:?}", t.elapsed());
    }
    let t = Instant::now();
    let old = r.entries.iter().filter(|e| e.name.to_lowercase().contains("img_00123")).count();
    println!("busca antiga (to_lowercase+contains): {old} em {:?}", t.elapsed());
}
