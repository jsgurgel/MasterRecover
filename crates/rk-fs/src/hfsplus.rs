//! HFS+ e HFSX (também dentro de um invólucro HFS): árvore viva e arquivos excluídos.
//!
//! Ao remover um registro do catálogo, o driver desloca os registros seguintes do nó e
//! não apaga o fim: cópias antigas de registros (com nome, pasta-pai e os extents do
//! arquivo) ficam na sobra dos nós e nos nós livres. Em volumes com journal (macOS), a
//! área do journal guarda cópias de nós do catálogo de antes da exclusão. A varredura
//! procura registros válidos nesses três lugares; vale a cópia com o maior tamanho.
//!
//! Tudo o que vem do disco é hostil: todo acesso usa `get`, toda conta é verificada e há
//! tetos de nós, registros, extents e bytes lidos.

use std::collections::{HashMap, HashSet};

use rk_block::BlockSource;
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

const VH_OFF: u64 = 1024;
const ROOT_ID: u32 = 2;
const FIRST_USER_ID: u32 = 16;
const MAX_ENTRIES: usize = 5_000_000;
const MAX_NODES: u64 = 4_000_000;
const MAX_CANDIDATES: usize = 5_000_000;
const MAX_EXTENTS: usize = 100_000;
const MAX_JOURNAL: u64 = 1 << 30;
const MAX_DEPTH: usize = 4096;
/// Segundos entre 1904-01-01 (época do HFS) e 1970-01-01.
const HFS_EPOCH: i64 = 2_082_844_800;

fn be<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}
fn be16(b: &[u8], off: usize) -> Option<u16> {
    be(b, off).map(u16::from_be_bytes)
}
fn be32(b: &[u8], off: usize) -> Option<u32> {
    be(b, off).map(u32::from_be_bytes)
}
fn be64(b: &[u8], off: usize) -> Option<u64> {
    be(b, off).map(u64::from_be_bytes)
}

fn read(src: &dyn BlockSource, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

// ---------------------------------------------------------------------- cabeçalho

#[derive(Debug, Clone, Default)]
struct Fork {
    size: u64,
    /// (bloco inicial, nº de blocos), na ordem do arquivo.
    extents: Vec<(u32, u32)>,
}

fn parse_fork(b: &[u8]) -> Option<Fork> {
    let size = be64(b, 0)?;
    let mut extents = Vec::new();
    for i in 0..8 {
        let (s, n) = (be32(b, 16 + i * 8)?, be32(b, 20 + i * 8)?);
        if n == 0 {
            break;
        }
        extents.push((s, n));
    }
    Some(Fork { size, extents })
}

#[derive(Debug, Clone)]
struct Volume {
    /// Início do volume HFS+ na fonte (não zero dentro de um invólucro HFS).
    base: u64,
    bs: u64,
    total_blocks: u64,
    journal_block: Option<u32>,
    alloc: Fork,
    extents: Fork,
    catalog: Fork,
}

impl Volume {
    fn parse(vh: &[u8], base: u64) -> Option<Volume> {
        let sig = be16(vh, 0)?;
        let version = be16(vh, 2)?;
        if !matches!((sig, version), (0x482B, 4) | (0x4858, 5)) {
            return None;
        }
        let bs = u64::from(be32(vh, 40)?);
        let total_blocks = u64::from(be32(vh, 44)?);
        if !bs.is_power_of_two() || !(512..=1 << 20).contains(&bs) || total_blocks == 0 {
            return None;
        }
        let attrs = be32(vh, 4)?;
        let jib = be32(vh, 12)?;
        Some(Volume {
            base,
            bs,
            total_blocks,
            journal_block: (attrs & 0x2000 != 0 && jib != 0).then_some(jib),
            alloc: parse_fork(vh.get(112..192)?)?,
            extents: parse_fork(vh.get(192..272)?)?,
            catalog: parse_fork(vh.get(272..352)?)?,
        })
    }

    fn block_off(&self, block: u64) -> Option<u64> {
        if block >= self.total_blocks {
            return None;
        }
        self.base.checked_add(block.checked_mul(self.bs)?)
    }

    fn len_bytes(&self) -> Option<u64> {
        self.total_blocks.checked_mul(self.bs)
    }
}

/// Acha o cabeçalho HFS+ no início do volume (direto ou dentro de um invólucro HFS).
fn find_volume(src: &dyn BlockSource) -> Option<Volume> {
    let b = read(src, VH_OFF, 512)?;
    if let Some(v) = Volume::parse(&b, 0) {
        return Some(v);
    }
    // Invólucro HFS ("BD") com o HFS+ embutido.
    if be16(&b, 0)? != 0x4244 || be16(&b, 0x7C)? != 0x482B {
        return None;
    }
    let al_blk_siz = u64::from(be32(&b, 0x14)?);
    let al_bl_st = u64::from(be16(&b, 0x1C)?);
    let start = u64::from(be16(&b, 0x7E)?);
    let base = al_bl_st.checked_mul(512)?.checked_add(start.checked_mul(al_blk_siz)?)?;
    Volume::parse(&read(src, base.checked_add(VH_OFF)?, 512)?, base)
}

/// Tamanho do volume HFS+/HFSX cujo início está em `b` (precisa de 1536 bytes).
pub fn volume_len(b: &[u8]) -> Option<u64> {
    Volume::parse(b.get(1024..1536)?, 0)?.len_bytes()
}

pub fn detect(src: &dyn BlockSource) -> bool {
    find_volume(src).is_some()
}

// ---------------------------------------------------------------------- registros do catálogo

#[derive(Debug, Clone)]
enum Rec {
    Folder { id: u32, parent: u32, name: String, mtime: Option<i64> },
    File { id: u32, parent: u32, name: String, mtime: Option<i64>, data: Fork, compressed: bool },
}

impl Rec {
    fn id(&self) -> u32 {
        match self {
            Rec::Folder { id, .. } | Rec::File { id, .. } => *id,
        }
    }
}

fn hfs_time(t: u32) -> Option<i64> {
    let s = i64::from(t) - HFS_EPOCH;
    (t != 0 && s > 0).then_some(s)
}

/// Registro de catálogo (chave + dados) em `at`. Devolve o registro e o tamanho ocupado.
/// `strict` exige mais coerência (para registros achados em sobras).
fn parse_record(b: &[u8], at: usize, v: &Volume, strict: bool) -> Option<(Rec, usize)> {
    let klen = usize::from(be16(b, at)?);
    let parent = be32(b, at.checked_add(2)?)?;
    let nlen = usize::from(be16(b, at.checked_add(6)?)?);
    if !(6..=516).contains(&klen) || nlen > 255 || klen != 6 + nlen * 2 || parent == 0 {
        return None;
    }
    let name_b = b.get(at + 8..at + 8 + nlen * 2)?;
    let units: Vec<u16> = name_b.chunks_exact(2).filter_map(|c| be16(c, 0)).collect();
    let name = String::from_utf16_lossy(&units);
    let d = at.checked_add(2)?.checked_add(klen)?;
    let kind = be16(b, d)?;
    let bad_name = name.is_empty() || name.contains('\0') || name.contains('/');
    match kind {
        1 => {
            let id = be32(b, d + 8)?;
            if bad_name || (id < FIRST_USER_ID && id != ROOT_ID) || (strict && b.get(d..d + 88).is_none()) {
                return None;
            }
            let mtime = hfs_time(be32(b, d + 16)?);
            Some((Rec::Folder { id, parent, name, mtime }, 2 + klen + 88))
        }
        2 => {
            let id = be32(b, d + 8)?;
            if bad_name || id < FIRST_USER_ID {
                return None;
            }
            let data = parse_fork(b.get(d + 88..d + 168)?)?;
            let blocks: u64 = data.extents.iter().map(|e| u64::from(e.1)).sum();
            let cover = blocks.checked_mul(v.bs)?;
            let ext_ok = data.extents.iter().all(|&(s, n)| u64::from(s).saturating_add(u64::from(n)) <= v.total_blocks);
            // Sem extents de sobra: os 8 do registro precisam cobrir o tamanho.
            if !ext_ok || data.size > v.len_bytes()? || (strict && data.extents.len() < 8 && cover < data.size) {
                return None;
            }
            let owner_flags = *b.get(d + 41)?;
            let mtime = hfs_time(be32(b, d + 16)?);
            Some((Rec::File { id, parent, name, mtime, data, compressed: owner_flags & 0x20 != 0 }, 2 + klen + 248))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------- leitura

struct Fs<'a> {
    src: &'a dyn BlockSource,
    v: Volume,
    node_size: u64,
    /// Extents extras (além dos 8 do registro), por arquivo.
    overflow: HashMap<u32, Vec<(u32, u64, u32)>>,
    bitmap: Option<Vec<u8>>,
    res: ScanResult,
}

impl Fs<'_> {
    /// Offset na fonte do byte `pos` de um fork.
    fn fork_off(&self, f: &Fork, extra: &[(u32, u32)], pos: u64) -> Option<u64> {
        let mut skip = pos / self.v.bs;
        for &(s, n) in f.extents.iter().chain(extra) {
            let n = u64::from(n);
            if skip < n {
                let off = self.v.block_off(u64::from(s).checked_add(skip)?)?;
                return off.checked_add(pos % self.v.bs);
            }
            skip -= n;
        }
        None
    }

    fn node(&self, f: &Fork, extra: &[(u32, u32)], n: u64) -> Option<Vec<u8>> {
        let ns = self.node_size;
        let pos = n.checked_mul(ns)?;
        if pos.checked_add(ns)? > f.size {
            return None;
        }
        // Um nó pode atravessar extents: lê bloco a bloco quando preciso.
        let mut out = Vec::with_capacity(usize::try_from(ns).ok()?);
        let mut done = 0u64;
        while done < ns {
            let off = self.fork_off(f, extra, pos + done)?;
            let take = (self.v.bs - (pos + done) % self.v.bs).min(ns - done);
            out.extend(read(self.src, off, take)?);
            done += take;
        }
        Some(out)
    }

    fn extra_of(&self, id: u32) -> Vec<(u32, u32)> {
        let mut v: Vec<(u32, u64, u32)> = self.overflow.get(&id).cloned().unwrap_or_default();
        v.sort_by_key(|e| e.1);
        v.into_iter().map(|e| (e.0, e.2)).collect()
    }

    /// Registros (posição) de um nó, pela tabela de offsets no fim dele; o último item é
    /// o início do espaço livre.
    fn records(node: &[u8]) -> Vec<usize> {
        let n = usize::from(be16(node, 10).unwrap_or(0));
        let mut out = Vec::new();
        for i in 0..=n.min(node.len() / 2 - 1) {
            let Some(at) = node.len().checked_sub(2 * (i + 1)).and_then(|p| be16(node, p)) else { break };
            out.push(usize::from(at));
        }
        out
    }

    /// Lê a árvore de extents extras (arquivos com mais de 8 trechos).
    fn load_overflow(&mut self) {
        let f = self.v.extents.clone();
        let Some(h) = self.node(&f, &[], 0) else { return };
        let Some(first) = be32(&h, 14 + 10) else { return };
        let total = u64::from(be32(&h, 14 + 22).unwrap_or(0)).min(MAX_NODES);
        let mut seen = HashSet::new();
        let mut n = u64::from(first);
        let mut count = 0usize;
        while n != 0 && seen.insert(n) && (seen.len() as u64) <= total {
            let Some(node) = self.node(&f, &[], n) else { break };
            if node.get(8) != Some(&0xFF) {
                break;
            }
            let recs = Fs::records(&node);
            for &at in recs.iter().take(recs.len().saturating_sub(1)) {
                // Chave: tamanho(2) tipo(1) pad(1) arquivo(4) bloco inicial(4); dados: 8 extents.
                let (Some(10), Some(0), Some(id), Some(start)) =
                    (be16(&node, at), node.get(at + 2).copied(), be32(&node, at + 4), be32(&node, at + 8))
                else {
                    continue;
                };
                for i in 0..8 {
                    let (Some(s), Some(c)) = (be32(&node, at + 12 + i * 8), be32(&node, at + 16 + i * 8)) else { break };
                    if c == 0 || count >= MAX_EXTENTS {
                        break;
                    }
                    count += 1;
                    self.overflow.entry(id).or_default().push((s, u64::from(start) + i as u64, c));
                }
            }
            n = u64::from(be32(&node, 0).unwrap_or(0));
        }
        // Ordena por posição no arquivo (o bloco inicial da chave + o índice no registro).
        for v in self.overflow.values_mut() {
            v.sort_by_key(|e| e.1);
        }
    }

    fn content(&self, id: u32, f: &Fork) -> Content {
        let extra = self.extra_of(id);
        let mut runs = Vec::new();
        let mut left = f.size;
        for &(s, n) in f.extents.iter().chain(&extra) {
            if left == 0 {
                break;
            }
            let Some(off) = self.v.block_off(u64::from(s)) else { return Content::None };
            let len = (u64::from(n) * self.v.bs).min(left);
            runs.push(Run::Data { offset: off, len });
            left -= len;
        }
        if left > 0 {
            return Content::None; // faltam trechos (extents extras perdidos)
        }
        Content::Runs(runs)
    }

    fn block_used(&self, b: u64) -> bool {
        let Some(bm) = &self.bitmap else { return false };
        bm.get(usize::try_from(b / 8).unwrap_or(usize::MAX)).is_some_and(|x| x & (0x80 >> (b % 8)) != 0)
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
        source: "hfsplus".into(),
    }
}

/// Registros válidos numa área livre (sobra de nó, nó livre, journal).
fn scan_slack(b: &[u8], v: &Volume, out: &mut Vec<Rec>) {
    let mut at = 0usize;
    while at.saturating_add(14) < b.len() && out.len() < MAX_CANDIDATES {
        if let Some((r, size)) = parse_record(b, at, v, true) {
            out.push(r);
            at += size.max(2) & !1;
        } else {
            at += 2;
        }
    }
}

pub fn scan(src: &dyn BlockSource) -> Option<ScanResult> {
    let v = find_volume(src)?;
    let mut fs = Fs { src, v, node_size: 512, overflow: HashMap::new(), bitmap: None, res: ScanResult::default() };
    let cat = fs.v.catalog.clone();
    // Cabeçalho do catálogo: o tamanho do nó está no registro de cabeçalho.
    let first = read(src, fs.v.block_off(u64::from(cat.extents.first()?.0))?, 512)?;
    let ns = u64::from(be16(&first, 14 + 18)?);
    if !ns.is_power_of_two() || !(512..=32768).contains(&ns) {
        fs.res.warnings.push("catálogo do HFS+ com tamanho de nó inválido".into());
        return Some(fs.res);
    }
    fs.node_size = ns;
    fs.load_overflow();
    let cat_extra = fs.extra_of(4); // o próprio catálogo pode ter extents extras (ID 4)
    let alloc = fs.v.alloc.clone();
    let alloc_extra = fs.extra_of(6);
    if alloc.size <= 64 << 20 {
        let mut bm = Vec::new();
        let mut pos = 0;
        while pos < alloc.size {
            let Some(off) = fs.fork_off(&alloc, &alloc_extra, pos) else { break };
            let take = (fs.v.bs - pos % fs.v.bs).min(alloc.size - pos);
            let Some(chunk) = read(src, off, take) else { break };
            bm.extend(chunk);
            pos += take;
        }
        fs.bitmap = Some(bm);
    }

    // 1) todos os nós do catálogo: folhas em uso dão a árvore viva; sobras e nós livres,
    //    os candidatos a excluído.
    let header = fs.node(&cat, &cat_extra, 0);
    // Só os nós que os extents do catálogo cobrem (um tamanho corrompido não vira milhões de tentativas).
    let covered: u64 = cat.extents.iter().chain(&cat_extra).map(|e| u64::from(e.1)).sum::<u64>().saturating_mul(fs.v.bs);
    let total_nodes = (cat.size.min(covered) / ns).min(MAX_NODES);
    let used_map: Vec<u8> =
        header.as_deref().and_then(|h| h.get(248..usize::try_from(ns).ok()?.checked_sub(8)?)).map(<[u8]>::to_vec).unwrap_or_default();
    let in_use = |n: u64| used_map.get(usize::try_from(n / 8).unwrap_or(usize::MAX)).is_some_and(|b| b & (0x80 >> (n % 8)) != 0);
    let mut live: Vec<Rec> = Vec::new();
    let mut cands: Vec<Rec> = Vec::new();
    for n in 1..total_nodes {
        let Some(node) = fs.node(&cat, &cat_extra, n) else { continue };
        let leaf = node.get(8) == Some(&0xFF);
        if in_use(n) && leaf {
            let recs = Fs::records(&node);
            let free = recs.last().copied().unwrap_or(14);
            for &at in recs.iter().take(recs.len().saturating_sub(1)) {
                if let Some((r, _)) = parse_record(&node, at, &fs.v, false) {
                    live.push(r);
                }
            }
            let table = node.len().saturating_sub(2 * recs.len());
            if let Some(slack) = node.get(free..table) {
                scan_slack(slack, &fs.v, &mut cands);
            }
        } else if !in_use(n) {
            scan_slack(&node, &fs.v, &mut cands);
        }
    }
    // 2) journal (macOS): cópias de nós do catálogo de antes da exclusão.
    if let Some(jib) = fs.v.journal_block {
        let jb = fs.v.block_off(u64::from(jib)).and_then(|o| read(src, o, 512));
        let range = jb.and_then(|j| {
            // Sem o "endian" do journal à mão: offset e tamanho vêm em big-endian no bloco de info.
            Some((be64(&j, 36)?, be64(&j, 44)?))
        });
        match range {
            Some((off, len)) if len > 0 => {
                let len = len.min(MAX_JOURNAL);
                let mut pos = 0u64;
                while pos < len {
                    let take = (8u64 << 20).min(len - pos);
                    if let Some(buf) = fs.v.base.checked_add(off).and_then(|o| o.checked_add(pos)).and_then(|o| read(src, o, take)) {
                        scan_slack(&buf, &fs.v, &mut cands);
                    }
                    pos += take;
                }
            }
            _ => fs.res.warnings.push("journal do HFS+ ilegível: excluídos só pelas sobras do catálogo".into()),
        }
    }

    // 3) árvore viva.
    let root = fs.push(entry("[HFS+]".into(), None, true, Origin::Live))?;
    let mut folders: HashMap<u32, (u32, String, Option<i64>)> = HashMap::new();
    let mut files: Vec<Rec> = Vec::new();
    let mut root_name = None;
    for r in live {
        match &r {
            Rec::Folder { id, parent, name, mtime } => {
                if *id == ROOT_ID {
                    root_name = Some(name.clone());
                } else {
                    folders.insert(*id, (*parent, name.clone(), *mtime));
                }
            }
            Rec::File { .. } => files.push(r),
        }
    }
    if let (Some(n), Some(e)) = (root_name, fs.res.entries.get_mut(root)) {
        e.name = format!("[HFS+] {n}");
    }
    let mut dir_ids: HashMap<u32, usize> = HashMap::new();
    dir_ids.insert(ROOT_ID, root);
    // Pastas: pais antes dos filhos (BFS a partir da raiz).
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (id, (parent, _, _)) in &folders {
        children.entry(*parent).or_default().push(*id);
    }
    let mut queue = vec![(ROOT_ID, 0usize)];
    while let Some((p, depth)) = queue.pop() {
        let Some(&pid) = dir_ids.get(&p) else { continue };
        let mut kids = children.get(&p).cloned().unwrap_or_default();
        kids.sort_unstable();
        for k in kids {
            if dir_ids.contains_key(&k) || depth >= MAX_DEPTH {
                continue;
            }
            let Some((_, name, mtime)) = folders.get(&k).cloned() else { continue };
            if name.starts_with('\u{0}') || name.starts_with(".HFS+ Private") {
                continue; // pastas internas (links rígidos)
            }
            let mut e = entry(name, Some(pid), true, Origin::Live);
            e.mtime = mtime;
            let Some(id) = fs.push(e) else { break };
            dir_ids.insert(k, id);
            queue.push((k, depth + 1));
        }
    }
    let live_files: HashSet<u32> = files.iter().map(Rec::id).collect();
    let mut compressed = 0usize;
    for r in files {
        let Rec::File { id, parent, name, mtime, data, compressed: c } = r else { continue };
        let Some(&pid) = dir_ids.get(&parent) else { continue };
        let mut e = entry(name, Some(pid), false, Origin::Live);
        e.size = data.size;
        e.mtime = mtime;
        if c {
            compressed += 1; // compressão do HFS+ (decmpfs): os dados ficam fora do fork
        } else {
            e.content = fs.content(id, &data);
        }
        if fs.push(e).is_none() {
            break;
        }
    }

    // 4) excluídos: a cópia de maior tamanho de cada arquivo que não está mais vivo.
    let orphans = fs.push(entry("[Órfãos]".into(), Some(root), true, Origin::Orphan))?;
    let mut dead_folders: HashMap<u32, (u32, String, Option<i64>)> = HashMap::new();
    let mut dead_files: HashMap<u32, Rec> = HashMap::new();
    for r in cands {
        match &r {
            Rec::Folder { id, parent, name, mtime } if !folders.contains_key(id) && *id != ROOT_ID => {
                dead_folders.entry(*id).or_insert((*parent, name.clone(), *mtime));
            }
            Rec::File { id, data, .. } if !live_files.contains(id) => {
                let bigger = match dead_files.get(id) {
                    Some(Rec::File { data: old, .. }) => data.size > old.size,
                    _ => true,
                };
                if bigger {
                    dead_files.insert(*id, r);
                }
            }
            _ => {}
        }
    }
    let mut pending: Vec<u32> = dead_folders.keys().copied().collect();
    pending.sort_unstable();
    let mut guard = 0;
    while !pending.is_empty() && guard < 64 {
        guard += 1;
        let mut rest = Vec::new();
        for id in pending {
            let Some((parent, name, mtime)) = dead_folders.get(&id).cloned() else { continue };
            let p = dir_ids.get(&parent).copied();
            if p.is_none() && dead_folders.contains_key(&parent) && guard < 63 {
                rest.push(id);
                continue;
            }
            let origin = if p.is_some() { Origin::Deleted } else { Origin::Orphan };
            let mut e = entry(name, Some(p.unwrap_or(orphans)), true, origin);
            e.mtime = mtime;
            let Some(eid) = fs.push(e) else { break };
            dir_ids.insert(id, eid);
        }
        pending = rest;
    }
    let mut ids: Vec<u32> = dead_files.keys().copied().collect();
    ids.sort_unstable();
    for fid in ids {
        let Some(Rec::File { id, parent, name, mtime, data, compressed: c }) = dead_files.remove(&fid) else { continue };
        let p = dir_ids.get(&parent).copied();
        let origin = if p.is_some() { Origin::Deleted } else { Origin::Orphan };
        let mut e = entry(name, Some(p.unwrap_or(orphans)), false, origin);
        e.size = data.size;
        e.mtime = mtime;
        if c {
            compressed += 1;
            e.confidence = Confidence::Low;
        } else {
            e.content = if data.extents.is_empty() {
                Content::None // só sobrou uma cópia de antes de o arquivo receber dados
            } else {
                fs.content(id, &data)
            };
            let mut budget = 1u64 << 16; // blocos conferidos no bitmap por arquivo
            let reused = data.extents.iter().any(|&(s, n)| {
                (0..u64::from(n))
                    .take_while(|_| {
                        budget = budget.saturating_sub(1);
                        budget > 0
                    })
                    .any(|k| fs.block_used(u64::from(s) + k))
            });
            e.confidence = if matches!(e.content, Content::None) || reused { Confidence::Low } else { Confidence::High };
        }
        if fs.push(e).is_none() {
            break;
        }
    }
    if compressed > 0 {
        fs.res.warnings.push(format!("{compressed} arquivo(s) com compressão do HFS+ (decmpfs): sem conteúdo nesta versão"));
    }
    Some(fs.res)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn vol() -> Volume {
        Volume {
            base: 0,
            bs: 4096,
            total_blocks: 1000,
            journal_block: None,
            alloc: Fork::default(),
            extents: Fork::default(),
            catalog: Fork::default(),
        }
    }

    fn file_record(parent: u32, name: &str, id: u32, size: u64, start: u32, blocks: u32) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut b = Vec::new();
        b.extend(u16::try_from(6 + units.len() * 2).unwrap().to_be_bytes());
        b.extend(parent.to_be_bytes());
        b.extend(u16::try_from(units.len()).unwrap().to_be_bytes());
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
    fn finds_record_in_slack() {
        let mut slack = vec![0xAAu8; 10];
        slack.extend(file_record(20, "foto.jpg", 33, 5000, 100, 2));
        slack.extend([0u8; 40]);
        let mut out = Vec::new();
        scan_slack(&slack, &vol(), &mut out);
        assert_eq!(out.len(), 1);
        let Rec::File { id, parent, name, data, .. } = &out[0] else { panic!() };
        assert_eq!((*id, *parent, name.as_str(), data.size), (33, 20, "foto.jpg", 5000));
    }

    #[test]
    fn rejects_record_whose_extents_do_not_cover_the_size() {
        let r = file_record(20, "x.bin", 33, 50_000, 100, 2); // 2 blocos não cobrem 50 KB
        assert!(parse_record(&r, 0, &vol(), true).is_none());
        let r = file_record(20, "x.bin", 33, 5000, 999, 5); // passa do fim do volume
        assert!(parse_record(&r, 0, &vol(), true).is_none());
    }
}
