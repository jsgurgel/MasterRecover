//! Cópia do disco para um arquivo de imagem, tolerante a setores ruins (guia, seção 11).
//!
//! Como o GNU ddrescue: primeiro copia tudo o que lê sem esforço, pulando áreas com
//! erro; depois volta às áreas puladas; por fim lê setor a setor o que falhou. Um mapa
//! (mapfile, no formato do ddrescue) guarda o estado: a cópia pode ser interrompida e
//! retomada, e o mapa pode ser usado pelo próprio ddrescue.
//!
//! A origem só é lida (`BlockSource` não tem escrita). O destino passa pelas mesmas
//! verificações da exportação: pasta comum, nunca no mesmo disco da origem.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rk_block::{BlockSource, SourceInfo};

use crate::export::{check_destination, sanitize_component, ExportError};

/// Tamanho de leitura na primeira passada.
const CHUNK: u64 = 1 << 20;
/// Maior salto depois de um erro na primeira passada.
const MAX_SKIP: u64 = 64 << 20;
/// Intervalo entre gravações do mapa.
const MAP_EVERY: Duration = Duration::from_secs(2);
/// Teto de linhas do mapa (protege memória contra um mapa forjado ou um disco em pedaços).
const MAX_BLOCKS: usize = 1_000_000;

/// Estado de cada trecho, com as letras do ddrescue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `?` ainda não lido.
    NonTried,
    /// `*` falhou na leitura em bloco; falta ler setor a setor.
    NonTrimmed,
    /// `-` setor ilegível.
    Bad,
    /// `+` copiado.
    Finished,
}

impl Status {
    fn ch(self) -> char {
        match self {
            Status::NonTried => '?',
            Status::NonTrimmed => '*',
            Status::Bad => '-',
            Status::Finished => '+',
        }
    }
    fn parse(s: &str) -> Option<Status> {
        Some(match s {
            "?" => Status::NonTried,
            // "/" (não raspado) do ddrescue: tratamos como "falta ler setor a setor".
            "*" | "/" => Status::NonTrimmed,
            "-" => Status::Bad,
            "+" => Status::Finished,
            _ => return None,
        })
    }
}

/// Mapa: trechos contíguos [pos, pos+size) que cobrem a fonte inteira.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    pub total: u64,
    blocks: Vec<(u64, u64, Status)>,
}

impl Map {
    pub fn new(total: u64) -> Self {
        Map { total, blocks: if total == 0 { vec![] } else { vec![(0, total, Status::NonTried)] } }
    }

    /// Lê um mapa do ddrescue. Recusa mapas que não cobrem `total` exatamente.
    pub fn parse(text: &str, total: u64) -> Result<Self, String> {
        let num = |s: &str| -> Option<u64> {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            }
        };
        let mut blocks: Vec<(u64, u64, Status)> = Vec::new();
        let mut seen_status_line = false;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if !seen_status_line {
                seen_status_line = true; // posição atual / fase: não precisamos
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let (Some(p), Some(z), Some(st)) = (f.first().and_then(|x| num(x)), f.get(1).and_then(|x| num(x)), f.get(2)) else {
                return Err(format!("linha inválida: {line}"));
            };
            let st = Status::parse(st).ok_or_else(|| format!("estado inválido: {st}"))?;
            let expect = blocks.last().map_or(0, |b| b.0.saturating_add(b.1));
            if p != expect || z == 0 {
                return Err("trechos fora de ordem ou com buracos".into());
            }
            if blocks.len() >= MAX_BLOCKS {
                return Err("mapa grande demais".into());
            }
            blocks.push((p, z, st));
        }
        let end = blocks.last().map_or(0, |b| b.0.saturating_add(b.1));
        if end != total {
            return Err(format!("o mapa cobre {end} bytes, mas a fonte tem {total}"));
        }
        let mut m = Map { total, blocks };
        m.merge();
        Ok(m)
    }

    /// Texto no formato do ddrescue.
    pub fn render(&self, current: u64, pass: u8) -> String {
        let mut s = String::from("# Mapfile. Created by MasterRecover\n# current_pos  current_status  current_pass\n");
        s.push_str(&format!("0x{current:08X}     ?               {pass}\n"));
        s.push_str("#      pos        size  status\n");
        for (p, z, st) in &self.blocks {
            s.push_str(&format!("0x{p:08X}  0x{z:08X}  {}\n", st.ch()));
        }
        s
    }

    /// Marca [pos, pos+len) com `st`.
    pub fn set(&mut self, pos: u64, len: u64, st: Status) {
        let end = pos.saturating_add(len).min(self.total);
        if pos >= end {
            return;
        }
        let mut out: Vec<(u64, u64, Status)> = Vec::with_capacity(self.blocks.len() + 2);
        for &(p, z, s) in &self.blocks {
            let e = p.saturating_add(z);
            if e <= pos || p >= end {
                out.push((p, z, s));
                continue;
            }
            if p < pos {
                out.push((p, pos - p, s));
            }
            if out.last().is_none_or(|l| l.0.saturating_add(l.1) <= pos) {
                out.push((pos, end - pos, st));
            }
            if e > end {
                out.push((end, e - end, s));
            }
        }
        self.blocks = out;
        self.merge();
    }

    fn merge(&mut self) {
        let mut out: Vec<(u64, u64, Status)> = Vec::with_capacity(self.blocks.len());
        for b in self.blocks.drain(..) {
            match out.last_mut() {
                Some(l) if l.2 == b.2 && l.0.saturating_add(l.1) == b.0 => l.1 = l.1.saturating_add(b.1),
                _ => out.push(b),
            }
        }
        self.blocks = out;
    }

    /// Trechos com o estado `st`.
    pub fn regions(&self, st: Status) -> Vec<(u64, u64)> {
        self.blocks.iter().filter(|b| b.2 == st).map(|b| (b.0, b.1)).collect()
    }

    /// Bytes em cada estado.
    pub fn bytes(&self, st: Status) -> u64 {
        self.blocks.iter().filter(|b| b.2 == st).map(|b| b.1).sum()
    }
}

/// Andamento, entregue a `progress`.
#[derive(Debug, Clone, Copy)]
pub struct Progress {
    /// 1: leitura rápida; 2: áreas puladas; 3: setor a setor.
    pub pass: u8,
    pub pos: u64,
    pub total: u64,
    pub finished: u64,
    pub bad: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ImageOptions {
    /// Se elevado em nome de um usuário: os arquivos criados passam a ele, e na retomada
    /// só são aceitos arquivos dele (sem links).
    pub owner: Option<rk_block::Owner>,
}

#[derive(Debug)]
pub struct ImageReport {
    pub image: PathBuf,
    pub map: PathBuf,
    pub total: u64,
    pub finished: u64,
    pub bad: u64,
    /// Interrompida (pode ser retomada chamando de novo com o mesmo nome).
    pub stopped: bool,
    /// Retomou uma cópia anterior.
    pub resumed: bool,
}

pub(crate) fn open_new(p: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    o.open(p)
}

/// Abre um arquivo existente da cópia anterior, sem seguir links, e confere pelo
/// próprio handle que é um arquivo comum, com um único nome, do usuário dono.
pub(crate) fn open_existing(p: &Path, opts: &ImageOptions) -> Result<File, ExportError> {
    let mut o = OpenOptions::new();
    o.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT: não segue links
    }
    let f = o.open(p)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(ExportError::UnsafeDestination(p.to_path_buf()));
    }
    if let Some(owner) = &opts.owner {
        if !owner.owns_file(&f)? {
            return Err(ExportError::UnsafeDestination(p.to_path_buf()));
        }
    }
    Ok(f)
}

fn give(p: &Path, opts: &ImageOptions) -> io::Result<()> {
    match &opts.owner {
        Some(o) => o.give(p),
        None => Ok(()),
    }
}

/// Grava o mapa de forma atômica (arquivo temporário + rename).
fn save_map(map_path: &Path, map: &Map, current: u64, pass: u8, opts: &ImageOptions) -> io::Result<()> {
    let mut tmp = map_path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match fs::symlink_metadata(&tmp) {
        Ok(_) => fs::remove_file(&tmp)?, // sobra de uma queda: remove (não segue link)
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = open_new(&tmp)?;
    give(&tmp, opts)?;
    f.write_all(map.render(current, pass).as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, map_path)
}

fn write_at(f: &File, off: u64, buf: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.write_all_at(buf, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = f.seek_write(buf.get(done..).unwrap_or_default(), off.saturating_add(done as u64))?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "gravação parou"));
            }
            done += n;
        }
        Ok(())
    }
}

/// Copia `src` para `<dest_dir>/<name>.img`, com o mapa em `<name>.map`.
/// Se os dois já existem, retoma de onde parou. `progress` devolve `false` para parar.
pub fn create_image(
    src: &dyn BlockSource,
    info: &SourceInfo,
    dest_dir: &Path,
    name: &str,
    opts: &ImageOptions,
    mut progress: impl FnMut(&Progress) -> bool,
) -> Result<ImageReport, ExportError> {
    check_destination(info, dest_dir)?;
    let base = sanitize_component(name);
    let image = dest_dir.join(format!("{base}.img"));
    let map_path = dest_dir.join(format!("{base}.map"));
    let total = src.len_bytes();
    let sector = u64::from(src.sector_size()).clamp(512, 65536);

    let (file, mut map, resumed) = if fs::symlink_metadata(&map_path).is_ok() {
        let f = open_existing(&image, opts)?;
        let mut text = String::new();
        let mut mf = open_existing(&map_path, opts)?;
        io::Read::read_to_string(&mut io::Read::take(&mut mf, 64 << 20), &mut text)?;
        let map =
            Map::parse(&text, total).map_err(|e| ExportError::Io(io::Error::new(io::ErrorKind::InvalidData, format!("mapa: {e}"))))?;
        if f.metadata()?.len() > total {
            return Err(ExportError::Io(io::Error::new(io::ErrorKind::InvalidData, "a imagem existente é maior que a fonte")));
        }
        (f, map, true)
    } else {
        let f = open_new(&image)?;
        give(&image, opts)?;
        f.set_len(total)?; // trechos não lidos ficam zerados (esparsos)
        (f, Map::new(total), false)
    };
    if !resumed {
        save_map(&map_path, &map, 0, 1, opts)?;
    }

    let mut buf = vec![0u8; usize::try_from(CHUNK).unwrap_or(1 << 20)];
    let mut last_save = Instant::now();
    let mut stopped = false;
    let mut cur = Progress { pass: 1, pos: 0, total, finished: map.bytes(Status::Finished), bad: map.bytes(Status::Bad) };

    // Lê [pos, pos+len) inteiro; Ok(true) copiado, Ok(false) erro de leitura.
    let copy = |pos: u64, len: u64, buf: &mut [u8]| -> io::Result<bool> {
        let n = usize::try_from(len).unwrap_or(0).min(buf.len());
        let dst = buf.get_mut(..n).unwrap_or_default();
        match src.read_exact_at(pos, dst) {
            Ok(()) => {
                write_at(&file, pos, dst)?;
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    };

    'passes: for pass in 1..=3u8 {
        cur.pass = pass;
        let regions = match pass {
            1 | 2 => map.regions(Status::NonTried),
            _ => map.regions(Status::NonTrimmed),
        };
        for (rpos, rlen) in regions {
            let rend = rpos.saturating_add(rlen);
            let mut pos = rpos;
            let mut skip = CHUNK;
            while pos < rend {
                cur.pos = pos;
                if !progress(&cur) {
                    stopped = true;
                    break 'passes;
                }
                let step = if pass == 3 { sector } else { CHUNK - pos % CHUNK };
                let len = step.min(rend - pos);
                if copy(pos, len, &mut buf)? {
                    map.set(pos, len, Status::Finished);
                    cur.finished = cur.finished.saturating_add(len);
                    pos += len;
                    skip = CHUNK;
                } else if pass == 3 {
                    map.set(pos, len, Status::Bad);
                    cur.bad = cur.bad.saturating_add(len);
                    pos += len;
                } else {
                    map.set(pos, len, Status::NonTrimmed);
                    pos += len;
                    if pass == 1 {
                        // Área ruim: salta adiante (o salto fica "?" para a 2ª passada).
                        pos = pos.saturating_add(skip).min(rend);
                        skip = skip.saturating_mul(2).min(MAX_SKIP);
                    }
                }
                if last_save.elapsed() >= MAP_EVERY {
                    save_map(&map_path, &map, pos, pass, opts)?;
                    last_save = Instant::now();
                }
            }
        }
    }
    file.sync_all()?;
    save_map(&map_path, &map, cur.pos, cur.pass, opts)?;
    Ok(ImageReport { image, map: map_path, total, finished: map.bytes(Status::Finished), bad: map.bytes(Status::Bad), stopped, resumed })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn map_set_splits_and_merges() {
        let mut m = Map::new(100);
        m.set(10, 20, Status::Finished);
        m.set(50, 10, Status::Bad);
        m.set(30, 20, Status::Finished);
        assert_eq!(m.regions(Status::Finished), vec![(10, 40)]);
        assert_eq!(m.regions(Status::NonTried), vec![(0, 10), (60, 40)]);
        assert_eq!(m.bytes(Status::Bad), 10);
        m.set(0, 1000, Status::Finished); // além do fim: cortado
        assert_eq!(m.regions(Status::Finished), vec![(0, 100)]);
    }

    #[test]
    fn map_roundtrip_and_rejects_bad_maps() {
        let mut m = Map::new(4096);
        m.set(512, 512, Status::Bad);
        m.set(1024, 1024, Status::NonTrimmed);
        let t = m.render(0, 2);
        assert_eq!(Map::parse(&t, 4096).unwrap(), m);
        assert!(Map::parse(&t, 8192).is_err(), "tamanho diferente");
        let holes = "# x\n0x0 ? 1\n0x0 0x100 +\n0x200 0x100 +\n";
        assert!(Map::parse(holes, 0x300).is_err());
        assert!(Map::parse("0x0 ? 1\n0x0 0x100 X\n", 0x100).is_err());
        assert!(Map::parse("0x0 ? 1\n0x0 0x0 +\n", 0).is_err(), "trecho vazio");
        // Mapa do ddrescue com "/" (não raspado).
        let d = Map::parse("0x00000000 + 3\n0x00000000 0x00000200 +\n0x00000200 0x00000200 /\n", 0x400).unwrap();
        assert_eq!(d.regions(Status::NonTrimmed), vec![(0x200, 0x200)]);
    }
}
