//! Dedução de parâmetros nos conjuntos sem metadados de testdata/gen_raid.py: a melhor
//! montagem tem de ser a usada para gerar (nível, chunk, layout e ordem). Pula se os
//! conjuntos não foram gerados.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::print_stderr, clippy::panic)]

use std::path::Path;
use std::sync::Arc;

use rk_block::{BlockSource, FileSource};

#[test]
fn raw_sets_are_detected() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/raid");
    let mut seen = 0;
    for set in ["raw_r0_gpt", "raw_r0_fat", "raw_r5_la", "raw_r5_rs", "raw_r6_ls", "raw_r10"] {
        let d = root.join(set);
        let Ok(params) = std::fs::read_to_string(d.join("params")) else { continue };
        seen += 1;
        let p: Vec<&str> = params.split_whitespace().collect();
        let (level, layout, chunk): (&str, &str, u64) = (p[0], p[1], p[2].parse().unwrap());
        let mut files: Vec<_> =
            std::fs::read_dir(&d).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "img")).collect();
        files.sort();
        let m: Vec<Arc<dyn BlockSource>> = files.iter().map(|f| Arc::new(FileSource::open(f).unwrap()) as Arc<dyn BlockSource>).collect();
        let t = std::time::Instant::now();
        let det = rk_raid::detect::detect(&m).unwrap();
        eprintln!("{set}: amostras {} em {:?}", det.kind, t.elapsed());
        for g in &det.guesses {
            eprintln!("   {:>4} {:>4} {:>6}  {} ordem {:?}", g.score, g.parity, g.continuity, g.params.describe(m.len()), g.order);
        }
        let best = &det.guesses[0];
        let want_level = rk_raid::Level::parse(level).unwrap();
        assert_eq!(best.params.level, want_level, "{set}");
        assert_eq!(best.params.chunk, chunk, "{set}");
        if matches!(want_level, rk_raid::Level::Raid5 | rk_raid::Level::Raid6) {
            assert_eq!(best.params.layout, rk_raid::Layout::parse(layout).unwrap(), "{set}");
        }
        assert_eq!(best.order, (0..m.len()).collect::<Vec<_>>(), "{set}");
        assert!(
            det.guesses.get(1).is_none_or(|g| (g.score, g.parity, g.continuity) < (best.score, best.parity, best.continuity)),
            "{set}: empate"
        );
    }
    if seen == 0 {
        eprintln!("conjuntos RAID ausentes (testdata/gen_raid.py): pulando");
    }
}
