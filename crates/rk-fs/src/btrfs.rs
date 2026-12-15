//! Btrfs (volume de um dispositivo): árvore viva, subvolumes e arquivos excluídos.
//!
//! O Btrfs nunca grava por cima de um bloco de metadados em uso (cópia na escrita): ao
//! excluir, a folha nova da árvore sai sem o arquivo, mas a folha antiga continua no disco
//! até o espaço ser reaproveitado. Os excluídos vêm dessas folhas antigas, achadas varrendo
//! os chunks de metadados: vale a versão mais nova de cada item de um inode que não está
//! mais na árvore viva.
//!
//! Tudo o que vem do disco é hostil: todo acesso usa `get`, toda conta é verificada e há
//! tetos de nós lidos, itens guardados, profundidade e bytes varridos.

use std::collections::{HashMap, HashSet};

use rk_block::BlockSource;
use rk_core::{Codec, Confidence, Content, Entry, Origin, Run, ScanResult};

const SB_OFF: u64 = 0x10000;
const HDR: usize = 101;
const ITEM: usize = 25;
const KEY_PTR: usize = 33;

const INODE_ITEM: u8 = 1;
const INODE_REF: u8 = 12;
const INODE_EXTREF: u8 = 13;
const DIR_INDEX: u8 = 96;
const EXTENT_DATA: u8 = 108;
const ROOT_ITEM: u8 = 132;
const CHUNK_ITEM: u8 = 228;

const FS_TREE: u64 = 5;
const FIRST_FREE: u64 = 256;
const LAST_FREE: u64 = 0xFFFF_FFFF_FFFF_FF00;

const BG_SYSTEM: u64 = 0x2;
const BG_METADATA: u64 = 0x4;
const BG_STRIPED: u64 = 0x8 | 0x40 | 0x80 | 0x100; // RAID0, RAID10, RAID5, RAID6

const MAX_ENTRIES: usize = 5_000_000;
const MAX_NODES: usize = 4_000_000;
const MAX_ITEMS: usize = 20_000_000;
const MAX_INLINE_BYTES: usize = 256 << 20;
const MAX_META_SCAN: u64 = 2 << 30;
const MAX_DEPTH: usize = 4096;

const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;

fn le<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    le(b, off).map(u16::from_le_bytes)
}
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    le(b, off).map(u32::from_le_bytes)
}
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    le(b, off).map(u64::from_le_bytes)
}

fn read(src: &dyn BlockSource, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    obj: u64,
    kind: u8,
    off: u64,
}

fn key_at(b: &[u8], at: usize) -> Option<Key> {
    Some(Key { obj: u64_at(b, at)?, kind: *b.get(at.checked_add(8)?)?, off: u64_at(b, at.checked_add(9)?)? })
}

// ---------------------------------------------------------------------- superbloco e chunks

#[derive(Debug, Clone)]
struct Chunk {
    logical: u64,
    len: u64,
    phys: Option<u64>,
    kind: u64,
}

#[derive(Debug, Clone)]
struct Super {
    nodesize: u64,
    root: u64,
    chunk_root: u64,
    fsid: [u8; 16],
    devid: u64,
    total: u64,
    label: String,
    sys_chunks: Vec<u8>,
}

impl Super {
    fn parse(b: &[u8]) -> Option<Super> {
        if b.get(0x40..0x48)? != b"_BHRfS_M" || u64_at(b, 0x30)? != SB_OFF {
            return None;
        }
        let sectorsize = u64::from(u32_at(b, 0x90)?);
        let nodesize = u64::from(u32_at(b, 0x94)?);
        if !sectorsize.is_power_of_two()
            || !(512..=65536).contains(&sectorsize)
            || !nodesize.is_power_of_two()
            || !(4096..=65536).contains(&nodesize)
        {
            return None;
        }
        let incompat = u64_at(b, 0xBC)?;
        // Com METADATA_UUID os nós levam o "metadata_uuid", não o fsid.
        let fsid: [u8; 16] = if incompat & 0x400 != 0 { le(b, 0x23B)? } else { le(b, 0x20)? };
        let n = usize::try_from(u32_at(b, 0xA0)?).ok()?.min(2048);
        Some(Super {
            nodesize,
            root: u64_at(b, 0x50)?,
            chunk_root: u64_at(b, 0x58)?,
            fsid,
            devid: u64_at(b, 0xC9)?,
            total: u64_at(b, 0x70)?,
            label: String::from_utf8_lossy(b.get(0x12B..0x22B)?).trim_end_matches('\0').to_string(),
            sys_chunks: b.get(0x32B..0x32B + n)?.to_vec(),
        })
    }
}

/// Tamanho do volume Btrfs cujo início está em `b` (precisa de 0x10000 + 4 KiB).
pub fn volume_len(b: &[u8]) -> Option<u64> {
    let s = Super::parse(b.get(0x10000..0x11000)?)?;
    (s.total > 0).then_some(s.total)
}

pub fn detect(src: &dyn BlockSource) -> bool {
    read(src, SB_OFF, 4096).and_then(|b| Super::parse(&b)).is_some()
}

/// Item de chunk: lógico -> físico neste dispositivo (só perfis sem distribuição).
fn parse_chunk(logical: u64, d: &[u8], devid: u64) -> Option<(Chunk, usize)> {
    let len = u64_at(d, 0)?;
    let kind = u64_at(d, 24)?;
    let n = usize::from(u16_at(d, 44)?);
    if n == 0 || n > 64 || len == 0 {
        return None;
    }
    let size = 48usize.checked_add(n.checked_mul(32)?)?;
    let striped = kind & BG_STRIPED != 0 && n > 1;
    let phys = if striped {
        None
    } else {
        (0..n).find_map(|i| {
            let at = 48 + i * 32;
            (u64_at(d, at)? == devid).then(|| u64_at(d, at + 8)).flatten()
        })
    };
    Some((Chunk { logical, len, phys, kind }, size))
}

// ---------------------------------------------------------------------- itens

#[derive(Debug, Clone)]
struct InodeItem {
    /// Ordem das versões: transação da última mudança e contador de mudanças.
    transid: u64,
    sequence: u64,
    size: u64,
    nlink: u32,
    mode: u32,
    mtime: Option<i64>,
}

impl InodeItem {
    fn parse(d: &[u8]) -> Option<InodeItem> {
        let mtime = u64_at(d, 136).map(|v| v.cast_signed()).filter(|&t| t > 0);
        Some(InodeItem {
            transid: u64_at(d, 8)?,
            sequence: u64_at(d, 72)?,
            size: u64_at(d, 16)?,
            nlink: u32_at(d, 40)?,
            mode: u32_at(d, 52)?,
            mtime,
        })
    }
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
}

fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= 255 && !n.contains(&0) && !n.contains(&b'/')
}

/// Itens de uma árvore de arquivos (viva ou do histórico), por inode.
#[derive(Default)]
struct TreeData {
    /// inode -> (geração da folha, item).
    inodes: HashMap<u64, (u64, InodeItem)>,
    /// inode -> (geração, pasta-pai, nome).
    refs: HashMap<u64, (u64, u64, String)>,
    /// pasta -> entradas (nome, inode ou subvolume, tipo da chave de destino).
    dirents: HashMap<u64, Vec<(String, u64, u8)>>,
    /// inode -> versões dos extents (geração, offset no arquivo, item).
    extents: HashMap<u64, Vec<(u64, u64, Vec<u8>)>>,
    items: usize,
    inline_bytes: usize,
}

impl TreeData {
    fn add(&mut self, gen: u64, k: Key, d: &[u8], with_dirents: bool) {
        if self.items >= MAX_ITEMS {
            return;
        }
        self.items += 1;
        match k.kind {
            INODE_ITEM => {
                let Some(i) = InodeItem::parse(d) else { return };
                // Vale a versão mais nova; entre as do histórico, a que ainda tinha links.
                let better = match self.inodes.get(&k.obj) {
                    None => true,
                    // Na mesma transação a folha pode ser reescrita várias vezes: desempata
                    // pela transação e pelo contador de mudanças do próprio inode.
                    Some((g, old)) => (i.nlink > 0, gen, i.transid, i.sequence) > (old.nlink > 0, *g, old.transid, old.sequence),
                };
                if better {
                    self.inodes.insert(k.obj, (gen, i));
                }
            }
            INODE_REF | INODE_EXTREF => {
                // REF: (índice u64, tamanho u16, nome); EXTREF: (pai u64, índice u64, tamanho u16, nome).
                let (parent, at) = if k.kind == INODE_REF { (k.off, 8usize) } else { (u64_at(d, 0).unwrap_or(0), 16) };
                let Some(n) = u16_at(d, at).map(usize::from) else { return };
                let Some(name) = d.get(at + 2..at + 2 + n).filter(|n| valid_name(n)) else { return };
                if self.refs.get(&k.obj).is_none_or(|(g, _, _)| gen > *g) {
                    self.refs.insert(k.obj, (gen, parent, String::from_utf8_lossy(name).into_owned()));
                }
            }
            DIR_INDEX if with_dirents => {
                let (Some(child), Some(kind), Some(n)) = (u64_at(d, 0), d.get(8), u16_at(d, 27)) else { return };
                let Some(name) = d.get(30..30 + usize::from(n)).filter(|n| valid_name(n)) else { return };
                self.dirents.entry(k.obj).or_default().push((String::from_utf8_lossy(name).into_owned(), child, *kind));
            }
            EXTENT_DATA => {
                if d.get(20) == Some(&0) {
                    if self.inline_bytes > MAX_INLINE_BYTES {
                        return;
                    }
                    self.inline_bytes += d.len();
                }
                self.extents.entry(k.obj).or_default().push((gen, k.off, d.to_vec()));
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------- leitura

struct Fs<'a> {
    src: &'a dyn BlockSource,
    sb: Super,
    chunks: Vec<Chunk>,
    nodes_read: usize,
    res: ScanResult,
    used: Vec<(u64, u64)>,
    compressed_unsupported: usize,
}

impl Fs<'_> {
    fn map(&self, logical: u64) -> Option<u64> {
        let i = self.chunks.partition_point(|c| c.logical <= logical).checked_sub(1)?;
        let c = self.chunks.get(i)?;
        let rel = logical.checked_sub(c.logical)?;
        if rel >= c.len {
            return None;
        }
        c.phys?.checked_add(rel)
    }

    /// Mapeia uma faixa inteira (precisa caber num só chunk).
    fn map_range(&self, logical: u64, len: u64) -> Option<u64> {
        let p = self.map(logical)?;
        let last = logical.checked_add(len.max(1) - 1)?;
        (self.map(last)? == p.checked_add(len.max(1) - 1)?).then_some(p)
    }

    fn node(&mut self, logical: u64) -> Option<Vec<u8>> {
        if self.nodes_read >= MAX_NODES {
            return None;
        }
        self.nodes_read += 1;
        let b = read(self.src, self.map(logical)?, self.sb.nodesize)?;
        (b.get(32..48)? == self.sb.fsid && u64_at(&b, 48)? == logical).then_some(b)
    }

    /// Percorre uma árvore e entrega (geração da folha, chave, dados) de cada item.
    fn walk(&mut self, root: u64, leaves: &mut HashSet<u64>, f: &mut dyn FnMut(u64, Key, &[u8])) {
        let mut stack: Vec<(u64, Option<u8>, usize)> = vec![(root, None, 0)];
        let mut seen = HashSet::new();
        while let Some((at, want, depth)) = stack.pop() {
            if depth > 8 || !seen.insert(at) {
                continue;
            }
            let Some(b) = self.node(at) else { continue };
            let level = b.get(100).copied().unwrap_or(0);
            if want.is_some_and(|w| w != level) {
                continue;
            }
            let n = usize::try_from(u32_at(&b, 96).unwrap_or(0)).unwrap_or(0);
            let gen = u64_at(&b, 80).unwrap_or(0);
            if level == 0 {
                leaves.insert(at);
                for_items(&b, n, |k, d| f(gen, k, d));
            } else {
                for i in (0..n.min((b.len() - HDR) / KEY_PTR)).rev() {
                    if let Some(p) = u64_at(&b, HDR + i * KEY_PTR + 17) {
                        stack.push((p, Some(level - 1), depth + 1));
                    }
                }
            }
        }
    }

    fn load_chunks(&mut self) {
        let sys = self.sb.sys_chunks.clone();
        let mut at = 0usize;
        while let Some(k) = key_at(&sys, at) {
            let Some((c, size)) = sys.get(at + 17..).and_then(|d| parse_chunk(k.off, d, self.sb.devid)) else { break };
            self.chunks.push(c);
            at += 17 + size;
        }
        self.sort_chunks();
        let mut found = Vec::new();
        let devid = self.sb.devid;
        let mut leaves = HashSet::new();
        self.walk(self.sb.chunk_root, &mut leaves, &mut |_, k, d| {
            if k.kind == CHUNK_ITEM && found.len() < 1_000_000 {
                if let Some((c, _)) = parse_chunk(k.off, d, devid) {
                    found.push(c);
                }
            }
        });
        self.chunks.extend(found);
        self.sort_chunks();
    }

    fn sort_chunks(&mut self) {
        self.chunks.sort_by_key(|c| c.logical);
        self.chunks.dedup_by_key(|c| c.logical);
    }

    /// Conteúdo de um arquivo a partir dos seus itens de extent.
    fn content(&mut self, size: u64, exts: Option<&Vec<(u64, u64, Vec<u8>)>>) -> Content {
        let Some(exts) = exts else {
            return if size == 0 { Content::Runs(Vec::new()) } else { Content::None };
        };
        // A versão mais nova de cada offset; depois, em ordem de offset.
        // Ordem: geração da folha, geração gravada no item e, no empate, o maior trecho.
        let rank = |e: &(u64, u64, Vec<u8>)| (e.0, u64_at(&e.2, 0).unwrap_or(0), u64_at(&e.2, 45).or_else(|| u64_at(&e.2, 8)).unwrap_or(0));
        let mut best: HashMap<u64, &(u64, u64, Vec<u8>)> = HashMap::new();
        for e in exts {
            if best.get(&e.1).is_none_or(|b| rank(e) > rank(b)) {
                best.insert(e.1, e);
            }
        }
        let mut list: Vec<&(u64, u64, Vec<u8>)> = best.into_values().collect();
        list.sort_by_key(|e| e.1);
        let mut runs = Vec::new();
        let mut pos = 0u64;
        for (_, off, d) in list {
            if pos >= size {
                break;
            }
            let (Some(ram), Some(&comp), Some(&kind)) = (u64_at(d, 8), d.get(16), d.get(20)) else { continue };
            let codec = match comp {
                0 => None,
                1 => Some(Codec::Zlib),
                2 => Some(Codec::Lzo),
                3 => Some(Codec::Zstd),
                _ => {
                    self.compressed_unsupported += 1;
                    return Content::None;
                }
            };
            if kind == 0 {
                // Embutido: o arquivo inteiro está no item (só no offset 0).
                if *off != 0 || !runs.is_empty() {
                    continue;
                }
                let raw = d.get(21..).unwrap_or_default();
                let want = usize::try_from(size.min(ram).min(1 << 20)).unwrap_or(0);
                let data = match codec {
                    None => raw.get(..want.min(raw.len())).unwrap_or_default().to_vec(),
                    Some(c) => match rk_core::decompress::decompress(c, raw, want) {
                        Some(v) => v,
                        None => return Content::None,
                    },
                };
                return Content::Inline(data);
            }
            let (Some(bytenr), Some(disk_len), Some(skip), Some(num)) = (u64_at(d, 21), u64_at(d, 29), u64_at(d, 37), u64_at(d, 45)) else {
                continue;
            };
            if *off < pos || num == 0 {
                continue; // sobreposição (versões misturadas ou hostil)
            }
            if *off > pos {
                runs.push(Run::Zero { len: (*off - pos).min(size - pos) });
                pos = (*off).min(size);
                if pos >= size {
                    break;
                }
            }
            let len = num.min(size - pos);
            if bytenr == 0 || kind == 2 {
                runs.push(Run::Zero { len }); // buraco ou espaço pré-alocado
            } else if let Some(codec) = codec {
                let Some(p) = self.map_range(bytenr, disk_len) else { return Content::None };
                runs.push(Run::Compressed { offset: p, disk_len, codec, skip, len });
            } else {
                let Some(p) = bytenr.checked_add(skip).and_then(|l| self.map_range(l, len)) else { return Content::None };
                runs.push(Run::Data { offset: p, len });
            }
            pos += len;
        }
        if pos < size {
            runs.push(Run::Zero { len: size - pos });
        }
        Content::Runs(runs)
    }

    fn push(&mut self, mut e: Entry) -> Option<usize> {
        if self.res.entries.len() >= MAX_ENTRIES {
            return None;
        }
        e.id = self.res.entries.len();
        let id = e.id;
        self.res.entries.push(e);
        Some(id)
    }

    fn overlaps_live(&self, c: &Content) -> bool {
        let Content::Runs(runs) = c else { return false };
        runs.iter().filter_map(Run::disk_range).any(|(s, end)| {
            let i = self.used.partition_point(|r| r.1 <= s);
            self.used.get(i).is_some_and(|r| r.0 < end)
        })
    }
}

fn for_items(b: &[u8], n: usize, mut f: impl FnMut(Key, &[u8])) {
    for i in 0..n.min((b.len() - HDR) / ITEM) {
        let at = HDR + i * ITEM;
        let (Some(k), Some(off), Some(size)) = (key_at(b, at), u32_at(b, at + 17), u32_at(b, at + 21)) else { break };
        let (Ok(off), Ok(size)) = (usize::try_from(off), usize::try_from(size)) else { break };
        let Some(d) = HDR.checked_add(off).and_then(|s| b.get(s..s.checked_add(size)?)) else { continue };
        f(k, d);
    }
}

fn entry(name: String, parent: Option<usize>, is_dir: bool, origin: Origin) -> Entry {
    Entry {
        id: 0,
        parent,
        name,
        is_dir,
        size: 0,
        mtime: None,
        origin,
        confidence: Confidence::High,
        content: Content::None,
        source: "btrfs".into(),
    }
}

pub fn scan(src: &dyn BlockSource) -> Option<ScanResult> {
    let sb = Super::parse(&read(src, SB_OFF, 4096)?)?;
    let mut fs = Fs { src, sb, chunks: Vec::new(), nodes_read: 0, res: ScanResult::default(), used: Vec::new(), compressed_unsupported: 0 };
    fs.load_chunks();
    if fs.chunks.iter().any(|c| c.phys.is_none()) {
        fs.res.warnings.push("Btrfs com vários discos (RAID0/10/5/6) ou outro dispositivo: parte dos dados está fora desta fonte".into());
    }
    let label = if fs.sb.label.is_empty() { "[Btrfs]".to_string() } else { format!("[Btrfs] {}", fs.sb.label) };
    let root = fs.push(entry(label, None, true, Origin::Live))?;

    // 1) árvore de raízes: árvore de arquivos principal e subvolumes.
    let mut roots: HashMap<u64, (u64, u64)> = HashMap::new(); // id -> (offset da chave, nó raiz)
    let mut leaves = HashSet::new();
    fs.walk(fs.sb.root, &mut leaves, &mut |_, k, d| {
        let id_ok = k.obj == FS_TREE || (FIRST_FREE..=LAST_FREE).contains(&k.obj);
        if k.kind == ROOT_ITEM && id_ok && roots.len() < 100_000 {
            if let Some(bytenr) = u64_at(d, 176) {
                if roots.get(&k.obj).is_none_or(|(o, _)| k.off >= *o) {
                    roots.insert(k.obj, (k.off, bytenr));
                }
            }
        }
    });
    let Some(&(_, main)) = roots.get(&FS_TREE) else {
        fs.res.warnings.push("árvore de arquivos do Btrfs não encontrada".into());
        return Some(fs.res);
    };

    // 2) árvores vivas (a principal e os subvolumes alcançados por ela).
    let mut live: HashMap<u64, TreeData> = HashMap::new();
    let mut live_leaves: HashSet<u64> = HashSet::new();
    let mut load = |fs: &mut Fs, tree: u64, at: u64, live: &mut HashMap<u64, TreeData>| {
        let mut t = TreeData::default();
        fs.walk(at, &mut live_leaves, &mut |g, k, d| t.add(g, k, d, true));
        live.insert(tree, t);
    };
    load(&mut fs, FS_TREE, main, &mut live);
    // pasta (árvore, inode) -> id da entrada
    let mut dirs: HashMap<(u64, u64), usize> = HashMap::new();
    let mut stack: Vec<(u64, u64, usize, usize)> = vec![(FS_TREE, FIRST_FREE, root, 0)];
    dirs.insert((FS_TREE, FIRST_FREE), root);
    while let Some((tree, dir, id, depth)) = stack.pop() {
        let kids = live.get(&tree).and_then(|t| t.dirents.get(&dir)).cloned().unwrap_or_default();
        for (name, child, kind) in kids {
            if kind == ROOT_ITEM {
                // Subvolume: outra árvore, com a pasta-raiz no inode 256.
                let Some(&(_, at)) = roots.get(&child) else { continue };
                if live.contains_key(&child) || depth >= MAX_DEPTH {
                    continue;
                }
                load(&mut fs, child, at, &mut live);
                let Some(sid) = fs.push(entry(name, Some(id), true, Origin::Live)) else { break };
                dirs.insert((child, FIRST_FREE), sid);
                stack.push((child, FIRST_FREE, sid, depth + 1));
                continue;
            }
            let Some((_, ino)) = live.get(&tree).and_then(|t| t.inodes.get(&child)).cloned() else { continue };
            if ino.is_dir() {
                if dirs.contains_key(&(tree, child)) || depth >= MAX_DEPTH {
                    continue;
                }
                let mut e = entry(name, Some(id), true, Origin::Live);
                e.mtime = ino.mtime;
                let Some(did) = fs.push(e) else { break };
                dirs.insert((tree, child), did);
                stack.push((tree, child, did, depth + 1));
            } else if ino.is_reg() {
                let exts = live.get(&tree).and_then(|t| t.extents.get(&child));
                let content = fs.content(ino.size, exts);
                for r in match &content {
                    Content::Runs(r) => r.as_slice(),
                    _ => &[],
                } {
                    if let Some(range) = r.disk_range() {
                        fs.used.push(range);
                    }
                }
                let mut e = entry(name, Some(id), false, Origin::Live);
                e.size = ino.size;
                e.mtime = ino.mtime;
                e.content = content;
                if fs.push(e).is_none() {
                    break;
                }
            }
        }
    }
    fs.used.sort_unstable();

    // 3) folhas antigas das mesmas árvores, nos chunks de metadados.
    let mut hist: HashMap<u64, TreeData> = HashMap::new();
    let meta: Vec<(u64, u64, u64)> =
        fs.chunks.iter().filter(|c| c.kind & (BG_SYSTEM | BG_METADATA) != 0).filter_map(|c| Some((c.logical, c.phys?, c.len))).collect();
    let ns = fs.sb.nodesize;
    let mut scanned = 0u64;
    'meta: for (logical, phys, len) in meta {
        const CHUNK: u64 = 4 << 20;
        let mut at = 0u64;
        while at < len {
            if scanned >= MAX_META_SCAN {
                fs.res.warnings.push("Btrfs: metadados grandes demais; a busca de excluídos parou em 2 GiB".into());
                break 'meta;
            }
            let n = CHUNK.min(len - at) / ns * ns;
            if n == 0 {
                break;
            }
            scanned += n;
            let Some(buf) = phys.checked_add(at).and_then(|p| read(src, p, n)) else {
                at += n;
                continue;
            };
            for (i, b) in buf.chunks_exact(usize::try_from(ns).unwrap_or(4096)).enumerate() {
                let l = logical + at + (i as u64) * ns;
                if b.get(32..48) != Some(&fs.sb.fsid[..]) || u64_at(b, 48) != Some(l) || b.get(100) != Some(&0) {
                    continue;
                }
                let owner = u64_at(b, 88).unwrap_or(0);
                if live_leaves.contains(&l) || !live.contains_key(&owner) {
                    continue;
                }
                let gen = u64_at(b, 80).unwrap_or(0);
                let n = usize::try_from(u32_at(b, 96).unwrap_or(0)).unwrap_or(0);
                let t = hist.entry(owner).or_default();
                for_items(b, n, |k, d| t.add(gen, k, d, true));
            }
            at += n;
        }
    }

    // 4) excluídos: inodes do histórico que não estão na árvore viva.
    let orphans = fs.push(entry("[Órfãos]".into(), Some(root), true, Origin::Orphan))?;
    let mut trees: Vec<u64> = hist.keys().copied().collect();
    trees.sort_unstable();
    for tree in trees {
        let (Some(h), Some(l)) = (hist.get(&tree), live.get(&tree)) else { continue };
        let mut gone: Vec<(u64, InodeItem)> =
            h.inodes.iter().filter(|(ino, _)| !l.inodes.contains_key(ino)).map(|(i, (_, n))| (*i, n.clone())).collect();
        gone.sort_by_key(|g| g.0);
        // Nome e pai: INODE_REF mais novo; senão uma entrada de pasta antiga.
        let mut from_dirents: HashMap<u64, (u64, String)> = HashMap::new();
        for (dir, list) in &h.dirents {
            for (name, child, kind) in list {
                if *kind == INODE_ITEM {
                    from_dirents.entry(*child).or_insert((*dir, name.clone()));
                }
            }
        }
        let name_of = |ino: u64| -> Option<(u64, String)> {
            h.refs.get(&ino).map(|(_, p, n)| (*p, n.clone())).or_else(|| from_dirents.get(&ino).cloned())
        };
        // Pastas primeiro, pais antes dos filhos.
        let mut pending: Vec<u64> = gone.iter().filter(|(_, i)| i.is_dir()).map(|(i, _)| *i).collect();
        let gone_dirs: HashSet<u64> = pending.iter().copied().collect();
        let mut guard = 0usize;
        while !pending.is_empty() && guard < 64 {
            guard += 1;
            let mut rest = Vec::new();
            for ino in pending {
                let named = name_of(ino);
                let parent = named.as_ref().and_then(|(p, _)| dirs.get(&(tree, *p)).copied());
                let waits = parent.is_none() && named.as_ref().is_some_and(|(p, _)| gone_dirs.contains(p)) && guard < 63;
                if waits {
                    rest.push(ino);
                    continue;
                }
                let name = named.map_or_else(|| format!("inode_{ino}"), |(_, n)| n);
                let origin = if parent.is_some() { Origin::Deleted } else { Origin::Orphan };
                let mut e = entry(name, Some(parent.unwrap_or(orphans)), true, origin);
                e.mtime = h.inodes.get(&ino).and_then(|(_, i)| i.mtime);
                let Some(id) = fs.push(e) else { break };
                dirs.insert((tree, ino), id);
            }
            pending = rest;
        }
        for (ino, item) in gone {
            if !item.is_reg() {
                continue;
            }
            let named = name_of(ino);
            let parent = named.as_ref().and_then(|(p, _)| dirs.get(&(tree, *p)).copied());
            let name = named.map_or_else(|| format!("inode_{ino}"), |(_, n)| n);
            let origin = if parent.is_some() { Origin::Deleted } else { Origin::Orphan };
            let content = fs.content(item.size, h.extents.get(&ino));
            let mut e = entry(name, Some(parent.unwrap_or(orphans)), false, origin);
            e.size = item.size;
            e.mtime = item.mtime;
            e.confidence = if matches!(content, Content::None) || fs.overlaps_live(&content) { Confidence::Low } else { Confidence::High };
            e.content = content;
            if fs.push(e).is_none() {
                break;
            }
        }
    }
    if fs.compressed_unsupported > 0 {
        fs.res.warnings.push(format!("{} arquivo(s) do Btrfs com compressão desconhecida: sem conteúdo", fs.compressed_unsupported));
    }
    Some(fs.res)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_superblock() {
        let mut b = vec![0u8; 4096];
        b[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        assert!(Super::parse(&b).is_none());
        b[0x30..0x38].copy_from_slice(&SB_OFF.to_le_bytes());
        b[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
        b[0x94..0x98].copy_from_slice(&3000u32.to_le_bytes()); // nó que não é potência de 2
        assert!(Super::parse(&b).is_none());
    }

    #[test]
    fn striped_chunk_is_not_mapped() {
        let mut d = vec![0u8; 48 + 64];
        d[0..8].copy_from_slice(&(1u64 << 20).to_le_bytes());
        d[24..32].copy_from_slice(&(0x8u64 | 1).to_le_bytes()); // DATA|RAID0
        d[44..46].copy_from_slice(&2u16.to_le_bytes());
        d[48..56].copy_from_slice(&1u64.to_le_bytes());
        d[80..88].copy_from_slice(&2u64.to_le_bytes());
        let (c, size) = parse_chunk(0, &d, 1).unwrap();
        assert_eq!(size, 112);
        assert!(c.phys.is_none());
    }
}
