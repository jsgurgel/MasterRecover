//! Exportação segura dos arquivos recuperados (guia, seções 4.3 e 18.4).
//!
//! - Nomes vindos do disco são saneados: nunca contêm separadores, `..`, caracteres
//!   de controle ou nomes reservados do Windows.
//! - O caminho final é montado só com componentes saneados dentro da pasta de destino.
//! - Nenhum link simbólico é seguido dentro do destino; arquivos são criados com
//!   `create_new` (falha se algo já existir ali, inclusive um link).
//! - Se a fonte é um disco, o destino não pode estar no mesmo disco físico.

use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use rk_block::{BlockSource, SourceInfo, SourceKind};

use crate::content::{copy_content, ContentError};
use crate::model::ScanResult;

const RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4",
    "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];
const MAX_NAME_BYTES: usize = 200;

/// Transforma um nome lido do disco (não confiável) em um componente de caminho seguro
/// em Windows e Linux.
pub fn sanitize_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // Windows remove pontos e espaços finais, o que mudaria o nome efetivo.
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    // Limita o tamanho respeitando fronteiras de caractere.
    if s.len() > MAX_NAME_BYTES {
        let mut cut = MAX_NAME_BYTES;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        s.truncate(cut);
    }
    if s.is_empty() || s == "." || s == ".." {
        return "_sem_nome".into();
    }
    let stem = s.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        s.insert(0, '_');
    }
    s
}

#[derive(Debug)]
pub enum ExportError {
    /// O destino fica no mesmo disco físico da fonte.
    SameDiskAsSource,
    /// Não foi possível confirmar que o destino é outro disco: por segurança, recusamos.
    CannotVerifyDestination(String),
    /// Um componente do destino é link simbólico ou não é diretório.
    UnsafeDestination(PathBuf),
    Io(io::Error),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExportError::SameDiskAsSource => {
                write!(f, "o destino está no MESMO disco que você quer recuperar; escolha outro disco para não sobrescrever os dados")
            }
            ExportError::CannotVerifyDestination(m) => {
                write!(f, "não foi possível confirmar que o destino é outro disco ({m})")
            }
            ExportError::UnsafeDestination(p) => {
                write!(f, "destino inseguro (link simbólico ou não é pasta): {}", p.display())
            }
            ExportError::Io(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for ExportError {}
impl From<io::Error> for ExportError {
    fn from(e: io::Error) -> Self {
        ExportError::Io(e)
    }
}

/// Confere que `dest` pode receber arquivos recuperados de `source`.
pub fn check_destination(source: &SourceInfo, dest: &Path) -> Result<(), ExportError> {
    let md = fs::symlink_metadata(dest)?;
    if !md.is_dir() {
        return Err(ExportError::UnsafeDestination(dest.to_path_buf()));
    }
    if source.kind == SourceKind::ImageFile {
        return Ok(()); // imagem é cópia; gravar ao lado dela não destrói a mídia original
    }
    platform::check_not_same_disk(source, dest)
}

/// Confere o destino contra as fontes físicas (`sources`) ou, sem elas, contra `source`.
pub fn check_destinations(source: &SourceInfo, sources: &[SourceInfo], dest: &Path) -> Result<(), ExportError> {
    if sources.is_empty() {
        return check_destination(source, dest);
    }
    for s in sources {
        check_destination(s, dest)?;
    }
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt;

    /// Discos físicos (nomes em /sys/block) por trás de um dispositivo MAJ:MIN,
    /// atravessando partições e dispositivos empilhados (dm/LVM/md/LUKS) via `slaves/`.
    fn physical_disks(maj: u32, min: u32) -> Result<BTreeSet<String>, ExportError> {
        let start = fs::canonicalize(format!("/sys/dev/block/{maj}:{min}"))
            .map_err(|e| ExportError::CannotVerifyDestination(format!("sysfs: {e}")))?;
        let mut out = BTreeSet::new();
        let mut stack = vec![start];
        let mut steps = 0u32;
        while let Some(dir) = stack.pop() {
            steps = steps.saturating_add(1);
            if steps > 256 {
                return Err(ExportError::CannotVerifyDestination("hierarquia de dispositivos muito profunda".into()));
            }
            let disk =
                if dir.join("partition").exists() { dir.parent().map(Path::to_path_buf).unwrap_or(dir.clone()) } else { dir.clone() };
            let slaves = disk.join("slaves");
            let mut had_slave = false;
            if let Ok(rd) = fs::read_dir(&slaves) {
                for s in rd.flatten() {
                    if let Ok(p) = fs::canonicalize(s.path()) {
                        stack.push(p);
                        had_slave = true;
                    }
                }
            }
            if !had_slave {
                if let Some(n) = disk.file_name() {
                    out.insert(n.to_string_lossy().into_owned());
                }
            }
        }
        Ok(out)
    }

    pub fn check_not_same_disk(source: &SourceInfo, dest: &Path) -> Result<(), ExportError> {
        let src_md = fs::metadata(&source.path).map_err(|e| ExportError::CannotVerifyDestination(format!("fonte: {e}")))?;
        let dst_md = fs::metadata(dest)?;
        let src_disks = physical_disks(libc::major(src_md.rdev()), libc::minor(src_md.rdev()))?;
        let dev = dst_md.dev();
        let (maj, min) = (libc::major(dev), libc::minor(dev));
        // Sistemas sem dispositivo de bloco (tmpfs, rede, FUSE) têm major 0: não estão
        // em nenhum disco local, então não podem ser o disco de origem.
        if maj == 0 {
            return Ok(());
        }
        let dst_disks = physical_disks(maj, min)?;
        if src_disks.intersection(&dst_disks).next().is_some() {
            return Err(ExportError::SameDiskAsSource);
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    /// Compara os discos físicos da fonte e do destino. Qualquer dúvida (rede, disco
    /// virtual, consulta que falha) vira recusa: ver `rk_block::disks_of_dir`.
    pub fn check_not_same_disk(source: &SourceInfo, dest: &Path) -> Result<(), ExportError> {
        let refuse = |what: &str, e: io::Error| ExportError::CannotVerifyDestination(format!("{what}: {e}"));
        let src = rk_block::disks_of_source(&source.path).map_err(|e| refuse("fonte", e))?;
        let dst = rk_block::disks_of_dir(dest).map_err(|e| refuse("destino", e))?;
        if src.is_empty() || dst.is_empty() {
            return Err(ExportError::CannotVerifyDestination("disco não identificado".into()));
        }
        if !src.is_disjoint(&dst) {
            return Err(ExportError::SameDiskAsSource);
        }
        Ok(())
    }
}

/// Opções de exportação.
#[derive(Debug, Clone, Default)]
pub struct ExportOptions {
    /// Se o processo roda elevado em nome de um usuário (pkexec/sudo no Linux, UAC no
    /// Windows), os arquivos e pastas criados passam a pertencer a ele (sem seguir links).
    pub owner: Option<rk_block::Owner>,
    /// Fontes físicas por trás de um volume virtual (membros de RAID, PVs do LVM, o disco
    /// de um volume decifrado). Com a lista preenchida, o destino é conferido contra cada
    /// uma delas, e não contra a descrição do volume virtual.
    pub sources: Vec<SourceInfo>,
    /// Calcula o SHA-256 de cada arquivo enquanto grava (modo pericial).
    pub hash: bool,
}

pub(crate) fn give_to_owner(p: &Path, opts: &ExportOptions) -> Result<(), ExportError> {
    if let Some(o) = &opts.owner {
        o.give(p)?;
    }
    Ok(())
}

/// Cria (ou reaproveita) uma pasta dentro de `parent`, recusando links simbólicos.
fn ensure_dir(parent: &Path, name: &str, opts: &ExportOptions) -> Result<PathBuf, ExportError> {
    let p = parent.join(name);
    match fs::create_dir(&p) {
        Ok(()) => give_to_owner(&p, opts)?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let md = fs::symlink_metadata(&p)?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(ExportError::UnsafeDestination(p));
    }
    Ok(p)
}

/// Cria um arquivo novo (nunca sobrescreve nem segue links), escolhendo um nome livre.
pub(crate) fn create_unique(dir: &Path, name: &str) -> Result<(PathBuf, fs::File), ExportError> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (name.get(..i).unwrap_or(name), name.get(i..).unwrap_or("")),
        _ => (name, ""),
    };
    for n in 0u32..10_000 {
        let candidate = if n == 0 { name.to_string() } else { format!("{stem} ({n}){ext}") };
        let p = dir.join(&candidate);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        match opts.open(&p) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ExportError::Io(io::Error::other("nomes esgotados no destino")))
}

/// Relatório de uma exportação.
#[derive(Debug, Default)]
pub struct ExportReport {
    pub exported: Vec<(usize, PathBuf, u64)>,
    pub failed: Vec<(usize, String)>,
    /// SHA-256 de cada item de `exported`, na mesma ordem (só com `ExportOptions::hash`).
    pub sha256: Vec<String>,
}

/// Exporta as entradas `ids` (arquivos) recriando a árvore de pastas virtual.
/// `src` deve ser a mesma fonte (ou janela de partição) usada na varredura.
pub fn export(
    src: &dyn BlockSource,
    source_info: &SourceInfo,
    result: &ScanResult,
    ids: &[usize],
    dest_root: &Path,
) -> Result<ExportReport, ExportError> {
    export_with(src, source_info, result, ids, dest_root, &ExportOptions::default())
}

/// Igual a [`export`], com opções.
pub fn export_with(
    src: &dyn BlockSource,
    source_info: &SourceInfo,
    result: &ScanResult,
    ids: &[usize],
    dest_root: &Path,
    opts: &ExportOptions,
) -> Result<ExportReport, ExportError> {
    check_destinations(source_info, &opts.sources, dest_root)?;
    let mut report = ExportReport::default();
    for &id in ids {
        let Some(entry) = result.entries.get(id) else { continue };
        if entry.is_dir {
            continue;
        }
        let parts = result.path_of(id);
        let (file_name, dirs) = match parts.split_last() {
            Some((f, d)) => (sanitize_component(f), d),
            None => continue,
        };
        let mut dir = dest_root.to_path_buf();
        let mut ok = true;
        for d in dirs {
            match ensure_dir(&dir, &sanitize_component(d), opts) {
                Ok(p) => dir = p,
                Err(e) => {
                    report.failed.push((id, e.to_string()));
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        // Sem conteúdo localizável: falha explícita, sem criar um arquivo vazio enganoso.
        if !entry.is_dir && matches!(entry.content, crate::model::Content::None) {
            report.failed.push((id, ContentError::Missing.to_string()));
            continue;
        }
        let (path, file) = match create_unique(&dir, &file_name).and_then(|(p, f)| {
            give_to_owner(&p, opts)?;
            Ok((p, f))
        }) {
            Ok(x) => x,
            Err(e) => {
                report.failed.push((id, e.to_string()));
                continue;
            }
        };
        let mut w = BufWriter::new(file);
        let res = if opts.hash {
            let mut h = crate::custody::HashWriter::new(&mut w);
            copy_content(src, entry, &mut h, u64::MAX).map(|n| (n, Some(h.finish().1)))
        } else {
            copy_content(src, entry, &mut w, u64::MAX).map(|n| (n, None))
        }
        .and_then(|r| {
            w.flush().map_err(ContentError::Write)?;
            Ok(r)
        });
        match res {
            Ok((n, sum)) => {
                report.exported.push((id, path, n));
                report.sha256.extend(sum);
            }
            Err(e) => report.failed.push((id, e.to_string())),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::sanitize_component as s;

    #[test]
    fn names_cannot_escape_or_be_reserved() {
        assert_eq!(s("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(s(".."), "_sem_nome");
        assert_eq!(s("."), "_sem_nome");
        assert_eq!(s(""), "_sem_nome");
        assert_eq!(s("a\\b:c"), "a_b_c");
        assert_eq!(s("con.txt"), "_con.txt");
        assert_eq!(s("LPT1"), "_LPT1");
        assert_eq!(s("foto. . "), "foto");
        assert_eq!(s("x\u{1b}[2Jy"), "x_[2Jy");
        assert_eq!(s("relatório.pdf"), "relatório.pdf");
        let long = "é".repeat(300);
        let r = s(&long);
        assert!(r.len() <= 200 && r.chars().all(|c| c == 'é'));
    }
}
