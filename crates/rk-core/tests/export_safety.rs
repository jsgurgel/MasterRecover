//! A exportação nunca escreve fora da pasta de destino, nem segue links simbólicos.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]

use std::fs;

use rk_block::{BlockSource, ReadError, SourceInfo, SourceKind};
use rk_core::export::export;
use rk_core::{Confidence, Content, Entry, Origin, ScanResult};

struct Mem(Vec<u8>);
impl BlockSource for Mem {
    fn sector_size(&self) -> u32 {
        512
    }
    fn len_bytes(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let o = off as usize;
        let n = buf.len().min(self.0.len().saturating_sub(o));
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        info()
    }
}
fn info() -> SourceInfo {
    SourceInfo {
        path: "mem".into(),
        kind: SourceKind::ImageFile,
        len_bytes: 0,
        logical_sector_size: 512,
        model: None,
        serial: None,
        rotational: None,
    }
}

fn entry(id: usize, parent: Option<usize>, name: &str, dir: bool) -> Entry {
    Entry {
        id,
        parent,
        name: name.into(),
        is_dir: dir,
        size: if dir { 0 } else { 3 },
        mtime: None,
        origin: Origin::Deleted,
        confidence: Confidence::High,
        content: if dir { Content::None } else { Content::Inline(b"abc".to_vec()) },
        source: "test".into(),
    }
}

#[test]
fn hostile_names_stay_inside_destination() {
    let base = std::env::temp_dir().join(format!("rk-export-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dest = base.join("dest");
    fs::create_dir_all(&dest).unwrap();
    let res = ScanResult {
        entries: vec![
            entry(0, None, "..", true),
            entry(1, Some(0), "../../fora", true),
            entry(2, Some(1), "../../../../tmp/pwned.txt", false),
            entry(3, Some(0), "/etc/passwd", false),
            entry(4, Some(0), "CON", false),
            entry(5, Some(0), "a\u{0}b\u{1b}c", false),
            entry(6, Some(0), "dup.txt", false),
            entry(7, Some(0), "dup.txt", false),
        ],
        warnings: vec![],
        stopped_at: None,
        ..Default::default()
    };
    let rep = export(&Mem(vec![]), &info(), &res, &[2, 3, 4, 5, 6, 7], &dest).unwrap();
    assert_eq!(rep.failed.len(), 0, "{:?}", rep.failed);
    assert_eq!(rep.exported.len(), 6);
    let canon = fs::canonicalize(&dest).unwrap();
    for (_, p, _) in &rep.exported {
        let c = fs::canonicalize(p).unwrap();
        assert!(c.starts_with(&canon), "escapou do destino: {}", c.display());
        assert_eq!(fs::read(p).unwrap(), b"abc");
    }
    // nada criado fora
    let outside: Vec<_> = fs::read_dir(&base).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(outside.len(), 1, "{outside:?}");
}

#[cfg(unix)]
#[test]
fn symlinks_in_destination_are_not_followed() {
    let base = std::env::temp_dir().join(format!("rk-export-ln-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dest = base.join("dest");
    let victim = base.join("victim");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&victim).unwrap();
    // pasta "docs" no destino é um link para outro lugar: não pode ser usada
    std::os::unix::fs::symlink(&victim, dest.join("docs")).unwrap();
    // e "x.txt" na raiz já é um link para um arquivo da vítima
    fs::write(victim.join("alvo"), b"original").unwrap();
    std::os::unix::fs::symlink(victim.join("alvo"), dest.join("x.txt")).unwrap();
    let res = ScanResult {
        entries: vec![
            entry(0, None, "[NTFS]", true),
            entry(1, Some(0), "docs", true),
            entry(2, Some(1), "a.txt", false),
            entry(3, None, "x.txt", false),
        ],
        warnings: vec![],
        stopped_at: None,
        ..Default::default()
    };
    // Raiz "[NTFS]" real; depois "docs" dentro dela é criado normalmente (não é o link).
    let rep = export(&Mem(vec![]), &info(), &res, &[2, 3], &dest).unwrap();
    assert!(fs::read_dir(&victim).unwrap().count() == 1, "algo foi escrito na pasta da vítima");
    assert_eq!(fs::read(victim.join("alvo")).unwrap(), b"original");
    // x.txt foi gravado com outro nome, sem tocar no link
    assert!(rep.exported.iter().any(|(_, p, _)| p.file_name().unwrap() == "x (1).txt"));
    // agora um link no caminho de pasta: [NTFS] vira link → recusado
    fs::remove_dir_all(dest.join("[NTFS]")).unwrap();
    std::os::unix::fs::symlink(&victim, dest.join("[NTFS]")).unwrap();
    let rep = export(&Mem(vec![]), &info(), &res, &[2], &dest).unwrap();
    assert_eq!(rep.exported.len(), 0);
    assert_eq!(rep.failed.len(), 1);
    assert!(fs::read_dir(&victim).unwrap().count() == 1);
}

/// Regressão: um arquivo cujo conteúdo não se sabe onde está (NTFS comprimido, ou só
/// no histórico $UsnJrnl) era exportado como arquivo vazio, sem falha. Agora falha.
#[test]
fn file_without_content_is_a_failure_not_an_empty_file() {
    let base = std::env::temp_dir().join(format!("rk-export-none-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let mut gone = entry(1, Some(0), "sumiu.docx", false);
    gone.content = Content::None;
    gone.size = 1234;
    let res = ScanResult { entries: vec![entry(0, None, "raiz", true), gone], warnings: vec![], stopped_at: None, ..Default::default() };
    let rep = export(&Mem(vec![]), &info(), &res, &[1], &base).unwrap();
    assert_eq!(rep.exported.len(), 0);
    assert_eq!(rep.failed.len(), 1);
    assert!(rep.failed[0].1.contains("não localizado"), "{:?}", rep.failed);
    assert!(!base.join("raiz").join("sumiu.docx").exists());
    let _ = fs::remove_dir_all(&base);
}
