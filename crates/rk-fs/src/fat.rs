//! FAT32 e exFAT: arquivos vivos e excluídos a partir das entradas de diretório
//! (guia, seções 7.2 e 7.3).

use std::collections::{HashMap, HashSet};

use rk_block::BlockSource;
use rk_core::bytes::{bytes_at, u16_at, u32_at, u64_at, u8_at, utf16le};
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

/// Teto do tamanho da FAT lida (FAT32 de 2 TiB com clusters de 4 KiB ≈ 2 GiB; limitamos).
const MAX_FAT_BYTES: u64 = 512 * 1024 * 1024;
/// Teto de clusters de um diretório.
const MAX_DIR_CLUSTERS: usize = 65_536;
/// Teto de profundidade da árvore.
const MAX_DEPTH: usize = 64;
/// Teto de entradas por volume (protege memória).
const MAX_ENTRIES: usize = 5_000_000;

/// Geometria comum aos dois formatos.
#[derive(Debug, Clone, Copy)]
struct Geo {
    cluster_size: u64,
    heap_offset: u64,
    cluster_count: u64,
}

impl Geo {
    fn cluster_offset(&self, c: u64) -> Option<u64> {
        if c < 2 || c >= self.cluster_count.checked_add(2)? {
            return None;
        }
        self.heap_offset.checked_add(c.checked_sub(2)?.checked_mul(self.cluster_size)?)
    }
}

/// Converte data/hora do DOS em segundos Unix (sem fuso: hora local gravada pelo SO).
fn dos_to_unix(date: u16, time: u16) -> Option<i64> {
    let y = 1980 + i64::from(date >> 9);
    let m = i64::from((date >> 5) & 0x0F);
    let d = i64::from(date & 0x1F);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (hh, mm, ss) = (i64::from(time >> 11), i64::from((time >> 5) & 0x3F), i64::from(time & 0x1F) * 2);
    // days_from_civil (Howard Hinnant).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Junta uma lista de clusters em trechos contíguos.
fn clusters_to_runs(geo: &Geo, clusters: &[u64]) -> Option<Vec<Run>> {
    let mut runs: Vec<Run> = Vec::new();
    for &c in clusters {
        let off = geo.cluster_offset(c)?;
        match runs.last_mut() {
            Some(Run::Data { offset, len }) if offset.checked_add(*len) == Some(off) => {
                *len = len.checked_add(geo.cluster_size)?;
            }
            _ => runs.push(Run::Data { offset: off, len: geo.cluster_size }),
        }
    }
    Some(runs)
}

/// Tabela de alocação (FAT) e, no exFAT, o bitmap de alocação.
struct Alloc {
    fat: Vec<u8>,
    exfat: bool,
    /// Largura das entradas da FAT: 12, 16 ou 32 (exFAT usa 32).
    bits: u8,
    bitmap: Option<Vec<u8>>,
    /// Volume anterior (formatado): a FAT antiga se perdeu; "ocupado" passa a
    /// significar ocupado pelo sistema de arquivos atual (faixas absolutas ordenadas).
    old: Option<(Geo, Vec<(u64, u64)>)>,
}

impl Alloc {
    fn next(&self, c: u64) -> Option<u64> {
        let c = usize::try_from(c).ok()?;
        match self.bits {
            12 => {
                // Duas entradas em 3 bytes.
                let v = u64::from(u16_at(&self.fat, c.checked_add(c / 2)?)?);
                Some(if c % 2 == 1 { v >> 4 } else { v & 0xFFF })
            }
            16 => Some(u64::from(u16_at(&self.fat, c.checked_mul(2)?)?)),
            _ => {
                let v = u64::from(u32_at(&self.fat, c.checked_mul(4)?)?);
                Some(if self.exfat { v } else { v & 0x0FFF_FFFF })
            }
        }
    }
    fn is_end(&self, v: u64) -> bool {
        match self.bits {
            12 => v >= 0xFF8,
            16 => v >= 0xFFF8,
            _ if self.exfat => v >= 0xFFFF_FFF8,
            _ => v >= 0x0FFF_FFF8,
        }
    }
    fn is_allocated(&self, c: u64) -> bool {
        if let Some((geo, used)) = &self.old {
            let Some(a) = geo.cluster_offset(c) else { return true };
            let b = a.saturating_add(geo.cluster_size);
            let i = used.partition_point(|&(_, e)| e <= a);
            return used.get(i).is_some_and(|&(s, _)| s < b);
        }
        if let Some(bm) = &self.bitmap {
            let Some(i) = c.checked_sub(2) else { return true };
            let Ok(byte) = usize::try_from(i / 8) else { return true };
            return bm.get(byte).is_none_or(|b| b & (1u8 << (i % 8)) != 0);
        }
        self.next(c).is_none_or(|v| v != 0)
    }
    /// Segue a cadeia a partir de `start`, com detecção de ciclo e teto.
    fn chain(&self, geo: &Geo, start: u64, max: usize) -> Option<Vec<u64>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut c = start;
        loop {
            geo.cluster_offset(c)?;
            if !seen.insert(c) || out.len() >= max {
                return None; // ciclo ou cadeia absurda
            }
            out.push(c);
            let n = self.next(c)?;
            if self.is_end(n) {
                return Some(out);
            }
            if n < 2 {
                return None; // cadeia interrompida (livre/ruim)
            }
            c = n;
        }
    }
}

fn read_bytes(src: &dyn BlockSource, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// Lê clusters (com teto) e concatena.
fn read_clusters(src: &dyn BlockSource, geo: &Geo, clusters: &[u64]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for &c in clusters.iter().take(MAX_DIR_CLUSTERS) {
        out.extend(read_bytes(src, geo.cluster_offset(c)?, geo.cluster_size)?);
    }
    Some(out)
}

/// Para um arquivo excluído cuja cadeia se perdeu: pega `n` clusters a partir de
/// `start`, pulando os que hoje estão alocados (provavelmente "contornados" na gravação).
/// Retorna (clusters, houve_pulo).
fn guess_deleted_clusters(alloc: &Alloc, geo: &Geo, start: u64, n: u64) -> Option<(Vec<u64>, bool)> {
    let mut out = Vec::new();
    let mut c = start;
    let mut skipped = false;
    let limit = n.checked_mul(4)?.checked_add(64)?; // não varre o disco inteiro
    let mut steps = 0u64;
    while (out.len() as u64) < n {
        geo.cluster_offset(c)?;
        steps = steps.checked_add(1)?;
        if steps > limit {
            return None;
        }
        if c == start || !alloc.is_allocated(c) {
            out.push(c);
        } else {
            skipped = true;
        }
        c = c.checked_add(1)?;
    }
    Some((out, skipped))
}

struct Ctx<'a> {
    src: &'a dyn BlockSource,
    geo: Geo,
    alloc: Alloc,
    res: ScanResult,
    fsname: &'static str,
    visited_dirs: HashSet<u64>,
}

impl Ctx<'_> {
    fn push(&mut self, mut e: Entry) -> Option<usize> {
        if self.res.entries.len() >= MAX_ENTRIES {
            return None;
        }
        e.id = self.res.entries.len();
        let id = e.id;
        self.res.entries.push(e);
        Some(id)
    }

    /// Monta o conteúdo de um arquivo vivo ou excluído.
    fn file_content(&self, start: u64, size: u64, deleted: bool, contiguous: bool) -> (Content, Confidence) {
        if size == 0 {
            return (Content::Runs(vec![]), Confidence::High);
        }
        let Some(n) = size.checked_add(self.geo.cluster_size.saturating_sub(1)).map(|x| x / self.geo.cluster_size) else {
            return (Content::None, Confidence::Low);
        };
        if start < 2 {
            return (Content::None, Confidence::Low);
        }
        let contiguous_list = || (0..n).map(|i| start.saturating_add(i)).collect::<Vec<u64>>();
        // Volume anterior: a FAT antiga sumiu e as ocupações de hoje não dizem nada
        // sobre a ordem antiga; o melhor palpite é a contiguidade.
        let (clusters, conf) = if contiguous || self.alloc.old.is_some() {
            let list = contiguous_list();
            let conf = if deleted && list.iter().any(|&c| self.alloc.is_allocated(c)) { Confidence::Low } else { Confidence::High };
            (list, conf)
        } else if !deleted {
            match self.alloc.chain(&self.geo, start, usize::try_from(n).unwrap_or(usize::MAX).saturating_add(1)) {
                Some(c) if c.len() as u64 >= n => (c, Confidence::High),
                _ => (contiguous_list(), Confidence::Medium),
            }
        } else {
            // exFAT pode manter a cadeia na FAT após excluir; FAT32 zera. Tenta a cadeia,
            // se for coerente; senão, contiguidade com pulo de clusters ocupados.
            match self.alloc.chain(&self.geo, start, usize::try_from(n).unwrap_or(usize::MAX)) {
                Some(c) if c.len() as u64 == n && self.alloc.exfat => {
                    let conf = if c.iter().any(|&x| self.alloc.is_allocated(x)) { Confidence::Low } else { Confidence::High };
                    (c, conf)
                }
                _ => match guess_deleted_clusters(&self.alloc, &self.geo, start, n) {
                    Some((c, skipped)) => {
                        let conf = if self.alloc.is_allocated(start) {
                            Confidence::Low
                        } else if skipped {
                            Confidence::Medium
                        } else {
                            Confidence::High
                        };
                        (c, conf)
                    }
                    None => return (Content::None, Confidence::Low),
                },
            }
        };
        match clusters_to_runs(&self.geo, &clusters) {
            Some(r) => (Content::Runs(r), conf),
            None => (Content::None, Confidence::Low),
        }
    }
}

// --------------------------------------------------------------------------- FAT32

pub fn is_fat32(b: &[u8]) -> bool {
    bytes_at(b, 82, 8) == Some(b"FAT32   ") && u16_at(b, 510) == Some(0xAA55)
}

fn lfn_checksum(sfn: &[u8]) -> u8 {
    sfn.iter().fold(0u8, |sum, &c| ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(c))
}

fn sfn_to_string(sfn: &[u8], first: u8) -> String {
    let mut base: Vec<u8> = sfn.get(..8).unwrap_or_default().to_vec();
    if let Some(b) = base.first_mut() {
        *b = if first == 0x05 { 0xE5 } else { first };
    }
    let base = String::from_utf8_lossy(&base).trim_end().to_string();
    let ext = String::from_utf8_lossy(sfn.get(8..11).unwrap_or_default()).trim_end().to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// Geometria, FAT e cluster da raiz de um FAT32.
fn open_fat32(src: &dyn BlockSource) -> Option<(Geo, Alloc, u64)> {
    let b = read_bytes(src, 0, 512)?;
    if !is_fat32(&b) {
        return None;
    }
    let bps = u64::from(u16_at(&b, 0x0B)?);
    let spc = u64::from(u8_at(&b, 0x0D)?);
    if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let reserved = u64::from(u16_at(&b, 0x0E)?);
    let nfats = u64::from(u8_at(&b, 0x10)?);
    let fatsz = u64::from(u32_at(&b, 0x24)?);
    let total = u64::from(u32_at(&b, 0x20)?);
    let root = u64::from(u32_at(&b, 0x2C)?);
    if reserved == 0 || nfats == 0 || nfats > 4 || fatsz == 0 {
        return None;
    }
    let data_start = reserved.checked_add(nfats.checked_mul(fatsz)?)?;
    let cluster_count = total.checked_sub(data_start)?.checked_div(spc)?;
    let geo = Geo { cluster_size: bps.checked_mul(spc)?, heap_offset: data_start.checked_mul(bps)?, cluster_count };
    let fat_len = fatsz.checked_mul(bps)?.min(MAX_FAT_BYTES).min(cluster_count.checked_add(2)?.checked_mul(4)?);
    let fat = read_bytes(src, reserved.checked_mul(bps)?, fat_len)?;
    Some((geo, Alloc { fat, exfat: false, bits: 32, bitmap: None, old: None }, root))
}

pub fn scan_fat32(src: &dyn BlockSource) -> Option<ScanResult> {
    fat32_ctx(src).map(|c| c.res)
}

fn fat32_ctx(src: &dyn BlockSource) -> Option<Ctx<'_>> {
    let (geo, alloc, root) = open_fat32(src)?;
    let mut ctx = Ctx { src, geo, alloc, res: ScanResult::default(), fsname: "fat32", visited_dirs: HashSet::new() };
    let root_id = ctx.push(dir_entry("[FAT32]", None, Origin::Live, "fat32"))?;
    ctx.push(dir_entry("[Órfãos]", Some(root_id), Origin::Orphan, "fat32"))?;
    walk_fat_dir(&mut ctx, root, root_id, false, 0);
    Some(ctx)
}

fn dir_entry(name: &str, parent: Option<usize>, origin: Origin, source: &'static str) -> Entry {
    Entry {
        id: 0,
        parent,
        name: name.into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin,
        confidence: Confidence::High,
        content: Content::None,
        source: source.into(),
    }
}

fn walk_fat_dir(ctx: &mut Ctx<'_>, start: u64, parent: usize, deleted_dir: bool, depth: usize) {
    if depth > MAX_DEPTH || !ctx.visited_dirs.insert(start) {
        return;
    }
    let clusters = if ctx.alloc.old.is_some() {
        // Volume anterior: clusters seguidos (a leitura para no fim do diretório).
        Some((0..16u64).map(|i| start.saturating_add(i)).filter(|&c| ctx.geo.cluster_offset(c).is_some()).collect())
    } else if deleted_dir {
        // Cadeia perdida: lê clusters contíguos livres até achar o fim do diretório;
        // se nem isso der, ao menos o primeiro.
        guess_deleted_clusters(&ctx.alloc, &ctx.geo, start, 16).map(|(c, _)| c).or_else(|| Some(vec![start]))
    } else {
        ctx.alloc.chain(&ctx.geo, start, MAX_DIR_CLUSTERS)
    };
    let Some(clusters) = clusters else {
        ctx.res.warnings.push(format!("diretório no cluster {start} ilegível ou com cadeia inválida"));
        return;
    };
    let Some(data) = read_clusters(ctx.src, &ctx.geo, &clusters) else { return };
    if deleted_dir && bytes_at(&data, 0, 2) != Some(b". ") {
        return; // não parece um diretório: não inventa entradas
    }
    walk_fat_entries(ctx, &data, parent, deleted_dir, depth);
}

/// Processa as entradas de 32 bytes de um diretório FAT (também a raiz fixa do FAT12/16).
fn walk_fat_entries(ctx: &mut Ctx<'_>, data: &[u8], parent: usize, deleted_dir: bool, depth: usize) {
    let mut lfn: Vec<[u8; 32]> = Vec::new();
    let mut subdirs: Vec<(u64, usize, bool)> = Vec::new();
    for raw in data.chunks_exact(32) {
        let Ok(e): Result<[u8; 32], _> = raw.try_into() else { break };
        let first = e[0];
        if first == 0x00 {
            break; // fim do diretório
        }
        let attr = e[11];
        if attr & 0x3F == 0x0F {
            lfn.push(e);
            continue;
        }
        let pending_lfn = std::mem::take(&mut lfn);
        if attr & 0x08 != 0 || first == b'.' {
            continue; // rótulo de volume, "." e ".."
        }
        let deleted = first == 0xE5 || deleted_dir;
        let sfn = &e[0..11];
        // Nome longo: entradas LFN vêm em ordem reversa antes da SFN; valida o checksum.
        // Em excluídas o 1º byte virou 0xE5: testamos os 256 valores para recuperar o original.
        let mut orig_first = first;
        let mut name = None;
        if !pending_lfn.is_empty() {
            let want = pending_lfn.first().map(|l| l[13]).unwrap_or(0);
            let mut cand = [0u8; 11];
            cand.copy_from_slice(sfn);
            let firsts: Vec<u8> = if first == 0xE5 { (0x20..=0xFFu8).collect() } else { vec![first] };
            for f in firsts {
                cand[0] = f;
                if lfn_checksum(&cand) == want && pending_lfn.iter().all(|l| l[13] == want) {
                    orig_first = f;
                    let mut units = Vec::new();
                    for l in pending_lfn.iter().rev() {
                        units.extend_from_slice(&l[1..11]);
                        units.extend_from_slice(&l[14..26]);
                        units.extend_from_slice(&l[28..32]);
                    }
                    let n = utf16le(&units);
                    let n = n.split('\0').next().unwrap_or("").trim_end_matches('\u{FFFF}').to_string();
                    if !n.is_empty() {
                        name = Some(n);
                    }
                    break;
                }
            }
        }
        let name = name.unwrap_or_else(|| {
            let mut s = sfn_to_string(sfn, if first == 0xE5 { b'_' } else { orig_first });
            if first == 0xE5 && orig_first == 0xE5 {
                s.replace_range(0..1, "_");
            }
            s
        });
        let is_dir = attr & 0x10 != 0;
        // A palavra alta do cluster só existe no FAT32.
        let hi = if ctx.alloc.bits == 32 { u64::from(u16_at(&e, 20).unwrap_or(0)) << 16 } else { 0 };
        let start = hi | u64::from(u16_at(&e, 26).unwrap_or(0));
        let size = u64::from(u32_at(&e, 28).unwrap_or(0));
        let mtime = dos_to_unix(u16_at(&e, 24).unwrap_or(0), u16_at(&e, 22).unwrap_or(0));
        let origin = if deleted { Origin::Deleted } else { Origin::Live };
        if is_dir {
            let Some(id) = ctx.push(Entry {
                id: 0,
                parent: Some(parent),
                name,
                is_dir: true,
                size: 0,
                mtime,
                origin,
                confidence: Confidence::High,
                content: Content::None,
                source: ctx.fsname.into(),
            }) else {
                return;
            };
            if start >= 2 {
                subdirs.push((start, id, deleted));
            }
        } else {
            let (content, confidence) = ctx.file_content(start, size, deleted, false);
            if ctx
                .push(Entry {
                    id: 0,
                    parent: Some(parent),
                    name,
                    is_dir: false,
                    size,
                    mtime,
                    origin,
                    confidence,
                    content,
                    source: ctx.fsname.into(),
                })
                .is_none()
            {
                return;
            }
        }
    }
    for (c, id, del) in subdirs {
        walk_fat_dir(ctx, c, id, del, depth.saturating_add(1));
    }
}

// --------------------------------------------------------------------------- FAT12/16

/// Parâmetros do BPB de um FAT12/16, validados.
struct Bpb1x {
    bps: u64,
    spc: u64,
    reserved: u64,
    nfats: u64,
    root_entries: u64,
    fatsz: u64,
    total: u64,
    bits: u8,
}

fn parse_fat1x(b: &[u8]) -> Option<Bpb1x> {
    if u16_at(b, 510)? != 0xAA55 || !matches!(u8_at(b, 0)?, 0xEB | 0xE9) {
        return None;
    }
    let bps = u64::from(u16_at(b, 0x0B)?);
    let spc = u64::from(u8_at(b, 0x0D)?);
    let reserved = u64::from(u16_at(b, 0x0E)?);
    let nfats = u64::from(u8_at(b, 0x10)?);
    let root_entries = u64::from(u16_at(b, 0x11)?);
    let fatsz = u64::from(u16_at(b, 0x16)?);
    let total16 = u64::from(u16_at(b, 0x13)?);
    let total = if total16 != 0 { total16 } else { u64::from(u32_at(b, 0x20)?) };
    if !(512..=4096).contains(&bps)
        || !bps.is_power_of_two()
        || spc == 0
        || !spc.is_power_of_two()
        || reserved == 0
        || !(1..=4).contains(&nfats)
        || root_entries == 0
        || fatsz == 0
        || total == 0
    {
        return None;
    }
    let root_secs = root_entries.checked_mul(32)?.checked_add(bps - 1)? / bps;
    let data_start = reserved.checked_add(nfats.checked_mul(fatsz)?)?.checked_add(root_secs)?;
    let clusters = total.checked_sub(data_start)? / spc;
    // Regra oficial (Microsoft): o tipo é decidido só pela contagem de clusters.
    let bits = if clusters < 4085 {
        12
    } else if clusters < 65525 {
        16
    } else {
        return None;
    };
    Some(Bpb1x { bps, spc, reserved, nfats, root_entries, fatsz, total, bits })
}

/// Tamanho em bytes de um FAT12/16 pelo setor de boot.
pub fn fat1x_len(b: &[u8]) -> Option<u64> {
    let p = parse_fat1x(b)?;
    p.total.checked_mul(p.bps)
}

/// `Some(12)` ou `Some(16)` se o setor 0 for um FAT12/16 coerente.
pub fn fat1x_kind(b: &[u8]) -> Option<u8> {
    parse_fat1x(b).map(|p| p.bits)
}

/// Geometria, FAT e (offset, tamanho) da raiz fixa de um FAT12/16.
fn open_fat1x(src: &dyn BlockSource) -> Option<(Geo, Alloc, u64, u64)> {
    let b = read_bytes(src, 0, 512)?;
    let p = parse_fat1x(&b)?;
    let root_off = p.reserved.checked_add(p.nfats.checked_mul(p.fatsz)?)?.checked_mul(p.bps)?;
    let root_len = p.root_entries.checked_mul(32)?;
    let root_secs = root_len.checked_add(p.bps - 1)? / p.bps;
    let data_start = p.reserved.checked_add(p.nfats.checked_mul(p.fatsz)?)?.checked_add(root_secs)?;
    let cluster_count = p.total.checked_sub(data_start)? / p.spc;
    let geo = Geo { cluster_size: p.bps.checked_mul(p.spc)?, heap_offset: data_start.checked_mul(p.bps)?, cluster_count };
    let fat = read_bytes(src, p.reserved.checked_mul(p.bps)?, p.fatsz.checked_mul(p.bps)?.min(MAX_FAT_BYTES))?;
    Some((geo, Alloc { fat, exfat: false, bits: p.bits, bitmap: None, old: None }, root_off, root_len))
}

pub fn scan_fat1x(src: &dyn BlockSource) -> Option<ScanResult> {
    fat1x_ctx(src).map(|c| c.res)
}

fn fat1x_ctx(src: &dyn BlockSource) -> Option<Ctx<'_>> {
    let (geo, alloc, root_off, root_len) = open_fat1x(src)?;
    let name: &'static str = if alloc.bits == 12 { "fat12" } else { "fat16" };
    let label = if alloc.bits == 12 { "[FAT12]" } else { "[FAT16]" };
    let mut ctx = Ctx { src, geo, alloc, res: ScanResult::default(), fsname: name, visited_dirs: HashSet::new() };
    let root_id = ctx.push(dir_entry(label, None, Origin::Live, name))?;
    ctx.push(dir_entry("[Órfãos]", Some(root_id), Origin::Orphan, name))?;
    let root = read_bytes(src, root_off, root_len)?;
    walk_fat_entries(&mut ctx, &root, root_id, false, 0);
    Some(ctx)
}

// --------------------------------------------------------------------------- exFAT

pub fn is_exfat(b: &[u8]) -> bool {
    bytes_at(b, 3, 8) == Some(b"EXFAT   ")
}

/// Geometria, FAT (com o bitmap de alocação, se legível) e cluster da raiz de um exFAT.
fn open_exfat(src: &dyn BlockSource) -> Option<(Geo, Alloc, u64)> {
    let b = read_bytes(src, 0, 512)?;
    if !is_exfat(&b) {
        return None;
    }
    let bps_shift = u32::from(u8_at(&b, 108)?);
    let spc_shift = u32::from(u8_at(&b, 109)?);
    if !(9..=12).contains(&bps_shift) || bps_shift.checked_add(spc_shift)? > 25 {
        return None;
    }
    let bps = 1u64 << bps_shift;
    let fat_off = u64::from(u32_at(&b, 80)?).checked_mul(bps)?;
    let fat_len = u64::from(u32_at(&b, 84)?).checked_mul(bps)?;
    let heap = u64::from(u32_at(&b, 88)?).checked_mul(bps)?;
    let count = u64::from(u32_at(&b, 92)?);
    let root = u64::from(u32_at(&b, 96)?);
    let geo = Geo { cluster_size: 1u64 << bps_shift.checked_add(spc_shift)?, heap_offset: heap, cluster_count: count };
    let fat = read_bytes(src, fat_off, fat_len.min(MAX_FAT_BYTES).min(count.checked_add(2)?.checked_mul(4)?))?;
    let mut alloc = Alloc { fat, exfat: true, bits: 32, bitmap: None, old: None };
    // Bitmap de alocação: entrada 0x81 no diretório raiz.
    if let Some(rc) = alloc.chain(&geo, root, MAX_DIR_CLUSTERS) {
        if let Some(rd) = read_clusters(src, &geo, &rc) {
            for e in rd.chunks_exact(32) {
                if u8_at(e, 0) == Some(0x81) {
                    let (c, len) = (u64::from(u32_at(e, 20).unwrap_or(0)), u64_at(e, 24).unwrap_or(0));
                    let need = count.div_ceil(8);
                    if len >= need {
                        if let Some(off) = geo.cluster_offset(c) {
                            alloc.bitmap = read_bytes(src, off, need);
                        }
                    }
                    break;
                }
            }
        }
    }
    Some((geo, alloc, root))
}

pub fn scan_exfat(src: &dyn BlockSource) -> Option<ScanResult> {
    exfat_ctx(src).map(|c| c.res)
}

fn exfat_ctx(src: &dyn BlockSource) -> Option<Ctx<'_>> {
    let (geo, alloc, root) = open_exfat(src)?;
    let mut ctx = Ctx { src, geo, alloc, res: ScanResult::default(), fsname: "exfat", visited_dirs: HashSet::new() };
    if ctx.alloc.bitmap.is_none() {
        ctx.res.warnings.push("bitmap de alocação do exFAT ilegível".into());
    }
    let root_id = ctx.push(dir_entry("[exFAT]", None, Origin::Live, "exfat"))?;
    walk_exfat_dir(&mut ctx, root, None, root_id, false, 0);
    Some(ctx)
}

/// Offsets (relativos ao volume) das pastas que a varredura normal já percorre,
/// vivas ou excluídas: não são de uma formatação anterior.
pub fn known_dir_offsets(src: &dyn BlockSource) -> Vec<u64> {
    let Some(ctx) = exfat_ctx(src).or_else(|| fat32_ctx(src)).or_else(|| fat1x_ctx(src)) else { return Vec::new() };
    ctx.visited_dirs.iter().filter_map(|&c| ctx.geo.cluster_offset(c)).collect()
}

fn entry_set_checksum(set: &[[u8; 32]], deleted: bool) -> u16 {
    let mut sum: u16 = 0;
    for (i, e) in set.iter().enumerate() {
        for (j, &byte) in e.iter().enumerate() {
            if i == 0 && (j == 2 || j == 3) {
                continue;
            }
            // Em conjuntos excluídos o bit "em uso" (0x80) do tipo foi zerado: restaura.
            let v = if j == 0 && deleted { byte | 0x80 } else { byte };
            sum = (if sum & 1 != 0 { 0x8000u16 } else { 0 }).wrapping_add(sum >> 1).wrapping_add(u16::from(v));
        }
    }
    sum
}

/// `size_hint` = tamanho em bytes do diretório (para diretórios contíguos/excluídos).
fn walk_exfat_dir(ctx: &mut Ctx<'_>, start: u64, size_hint: Option<(u64, bool)>, parent: usize, deleted_dir: bool, depth: usize) {
    if depth > MAX_DEPTH || !ctx.visited_dirs.insert(start) {
        return;
    }
    let clusters = match size_hint {
        Some((size, contiguous)) if contiguous || deleted_dir => {
            let n = size.div_ceil(ctx.geo.cluster_size).clamp(1, MAX_DIR_CLUSTERS as u64);
            Some((0..n).map(|i| start.saturating_add(i)).collect::<Vec<_>>())
        }
        _ => ctx.alloc.chain(&ctx.geo, start, MAX_DIR_CLUSTERS),
    };
    let Some(clusters) = clusters else {
        ctx.res.warnings.push(format!("diretório exFAT no cluster {start} com cadeia inválida"));
        return;
    };
    let Some(data) = read_clusters(ctx.src, &ctx.geo, &clusters) else { return };
    let entries: Vec<[u8; 32]> = data.chunks_exact(32).filter_map(|c| c.try_into().ok()).collect();
    let mut i = 0usize;
    let mut subdirs = Vec::new();
    while let Some(e) = entries.get(i) {
        let t = e[0];
        if t == 0x00 {
            break;
        }
        if t != 0x85 && t != 0x05 {
            i = i.saturating_add(1);
            continue;
        }
        let deleted = t == 0x05 || deleted_dir;
        let sec = usize::from(e[1]);
        if !(2..=18).contains(&sec) {
            i = i.saturating_add(1);
            continue;
        }
        let Some(set) = entries.get(i..=i.saturating_add(sec)) else { break };
        let in_use_bit = t & 0x80;
        // Coerência: stream (0xC0/0x40) e nomes (0xC1/0x41) com o mesmo estado e checksum.
        let Some(st) = set.get(1) else { break };
        let ok_types = st[0] == (0x40 | in_use_bit) && set.iter().skip(2).all(|x| x[0] == (0x41 | in_use_bit));
        if !ok_types || entry_set_checksum(set, t == 0x05) != u16::from_le_bytes([e[2], e[3]]) {
            i = i.saturating_add(1);
            continue;
        }
        let attrs = u16::from_le_bytes([e[4], e[5]]);
        let ts = u32_at(e, 12).unwrap_or(0);
        let mtime = dos_to_unix(u16::try_from(ts >> 16).unwrap_or(0), u16::try_from(ts & 0xFFFF).unwrap_or(0));
        let no_fat_chain = st[1] & 0x02 != 0;
        let name_len = usize::from(st[3]);
        let first = u64::from(u32_at(st, 20).unwrap_or(0));
        let size = u64_at(st, 24).unwrap_or(0);
        let mut units = Vec::new();
        for n in set.iter().skip(2) {
            units.extend_from_slice(&n[2..32]);
        }
        let name: String = utf16le(&units).chars().take(name_len).collect();
        let is_dir = attrs & 0x10 != 0;
        let origin = if deleted { Origin::Deleted } else { Origin::Live };
        if is_dir {
            if let Some(id) = ctx.push(Entry {
                id: 0,
                parent: Some(parent),
                name,
                is_dir: true,
                size: 0,
                mtime,
                origin,
                confidence: Confidence::High,
                content: Content::None,
                source: "exfat".into(),
            }) {
                if first >= 2 {
                    subdirs.push((first, size, no_fat_chain, id, deleted));
                }
            }
        } else {
            let (content, confidence) = ctx.file_content(first, size, deleted, no_fat_chain);
            if ctx
                .push(Entry {
                    id: 0,
                    parent: Some(parent),
                    name,
                    is_dir: false,
                    size,
                    mtime,
                    origin,
                    confidence,
                    content,
                    source: "exfat".into(),
                })
                .is_none()
            {
                return;
            }
        }
        i = i.saturating_add(sec).saturating_add(1);
    }
    for (c, size, nfc, id, del) in subdirs {
        walk_exfat_dir(ctx, c, Some((size, nfc)), id, del, depth.saturating_add(1));
    }
}

// ------------------------------------------------------------ formatação rápida

/// Teto de pastas candidatas guardadas durante a varredura profunda.
pub const MAX_DIR_HITS: usize = 1_000_000;

/// Início de um cluster de pasta FAT ("." e ".."): (cluster da própria pasta, da pai).
fn fat_dot(b: &[u8]) -> Option<(u64, u64)> {
    let (e0, e1) = (bytes_at(b, 0, 32)?, bytes_at(b, 32, 32)?);
    if bytes_at(e0, 0, 11)? != b".          " || bytes_at(e1, 0, 11)? != b"..         " {
        return None;
    }
    if u8_at(e0, 11)? & 0x10 == 0 || u8_at(e1, 11)? & 0x10 == 0 {
        return None;
    }
    let cl = |e: &[u8]| -> Option<u64> { Some((u64::from(u16_at(e, 20)?) << 16) | u64::from(u16_at(e, 26)?)) };
    let me = cl(e0)?;
    (me >= 2).then_some(())?;
    Some((me, cl(e1)?))
}

/// Conjunto de entradas exFAT válido no início de `b` (checksum conferido):
/// (é pasta, 1º cluster, tamanho, sem cadeia na FAT, nº de entradas).
fn exfat_set(b: &[u8]) -> Option<(bool, u64, u64, bool, usize)> {
    let t = u8_at(b, 0)?;
    if t != 0x85 && t != 0x05 {
        return None;
    }
    let sec = usize::from(u8_at(b, 1)?);
    if !(2..=18).contains(&sec) {
        return None;
    }
    let mut set: Vec<[u8; 32]> = Vec::with_capacity(sec + 1);
    for k in 0..=sec {
        set.push(bytes_at(b, k.checked_mul(32)?, 32)?.try_into().ok()?);
    }
    let in_use_bit = t & 0x80;
    let st = set.get(1)?;
    if st[0] != (0x40 | in_use_bit) || !set.iter().skip(2).all(|x| x[0] == (0x41 | in_use_bit)) {
        return None;
    }
    if entry_set_checksum(&set, t == 0x05) != u16_at(b, 2)? {
        return None;
    }
    let attrs = u16_at(b, 4)?;
    Some((attrs & 0x10 != 0, u64::from(u32_at(st, 20)?), u64_at(st, 24)?, st[1] & 0x02 != 0, sec + 1))
}

/// Procura começos de pasta FAT (false) e exFAT (true) em `buf`, que começa no
/// offset absoluto `base`, nas posições alinhadas a 512 bytes.
pub fn find_dirs(buf: &[u8], base: u64, out: &mut Vec<(u64, bool)>) {
    let mut i = usize::try_from((512 - base % 512) % 512).unwrap_or(usize::MAX);
    while let Some(b) = buf.get(i..) {
        if b.len() < 64 || out.len() >= MAX_DIR_HITS {
            return;
        }
        let off = base.saturating_add(i as u64);
        match b.first() {
            Some(b'.') if fat_dot(b).is_some() => out.push((off, false)),
            Some(0x85 | 0x05) if exfat_set(b).is_some() => out.push((off, true)),
            _ => {}
        }
        i = i.saturating_add(512);
    }
}

/// Geometria lida só do setor de boot de um FAT12/16/32 ou exFAT:
/// (tamanho do cluster, início da área de dados, nº de clusters, é exFAT).
pub fn boot_geometry(b: &[u8]) -> Option<(u64, u64, u64, bool)> {
    if is_exfat(b) {
        let bps_shift = u32::from(u8_at(b, 108)?);
        let spc_shift = u32::from(u8_at(b, 109)?);
        if !(9..=12).contains(&bps_shift) || bps_shift.checked_add(spc_shift)? > 25 {
            return None;
        }
        let heap = u64::from(u32_at(b, 88)?).checked_mul(1u64 << bps_shift)?;
        return Some((1u64 << (bps_shift + spc_shift), heap, u64::from(u32_at(b, 92)?), true));
    }
    if is_fat32(b) {
        let bps = u64::from(u16_at(b, 0x0B)?);
        let spc = u64::from(u8_at(b, 0x0D)?);
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || spc == 0 || !spc.is_power_of_two() {
            return None;
        }
        let data = u64::from(u16_at(b, 0x0E)?).checked_add(u64::from(u8_at(b, 0x10)?).checked_mul(u64::from(u32_at(b, 0x24)?))?)?;
        let count = u64::from(u32_at(b, 0x20)?).checked_sub(data)? / spc;
        return Some((bps.checked_mul(spc)?, data.checked_mul(bps)?, count, false));
    }
    let p = parse_fat1x(b)?;
    let root_secs = p.root_entries.checked_mul(32)?.checked_add(p.bps - 1)? / p.bps;
    let data = p.reserved.checked_add(p.nfats.checked_mul(p.fatsz)?)?.checked_add(root_secs)?;
    Some((p.bps.checked_mul(p.spc)?, data.checked_mul(p.bps)?, p.total.checked_sub(data)? / p.spc, false))
}

/// Faixas (relativas ao volume) ocupadas hoje: metadados e clusters alocados.
pub fn allocated_ranges(src: &dyn BlockSource) -> Option<Vec<(u64, u64)>> {
    let (geo, alloc) = match open_exfat(src) {
        Some((g, a, _)) => (g, a),
        None => match open_fat32(src) {
            Some((g, a, _)) => (g, a),
            None => open_fat1x(src).map(|(g, a, _, _)| (g, a))?,
        },
    };
    let mut out: Vec<(u64, u64)> = metadata_ranges(src).unwrap_or_else(|| vec![(0, geo.heap_offset)]);
    for c in 2..geo.cluster_count.saturating_add(2) {
        if !alloc.is_allocated(c) {
            continue;
        }
        let Some(a) = geo.cluster_offset(c) else { continue };
        let b = a.saturating_add(geo.cluster_size);
        match out.last_mut() {
            Some(last) if last.1 == a => last.1 = b,
            _ => out.push((a, b)),
        }
    }
    Some(out)
}

/// Estruturas gravadas pela formatação antes da área de dados (boot e FATs; no
/// FAT12/16 também a raiz fixa). O resto dessa região é só alinhamento e pode
/// conter dados de um sistema anterior.
fn metadata_ranges(src: &dyn BlockSource) -> Option<Vec<(u64, u64)>> {
    let b = read_bytes(src, 0, 512)?;
    if is_exfat(&b) {
        let bps = 1u64 << u32::from(u8_at(&b, 108)?).min(12);
        let fat_off = u64::from(u32_at(&b, 80)?).checked_mul(bps)?;
        let fat_len = u64::from(u32_at(&b, 84)?).checked_mul(bps)?.checked_mul(u64::from(u8_at(&b, 110)?.max(1)))?;
        return Some(vec![(0, bps.checked_mul(24)?), (fat_off, fat_off.checked_add(fat_len)?)]);
    }
    if is_fat32(&b) {
        let bps = u64::from(u16_at(&b, 0x0B)?);
        let reserved = u64::from(u16_at(&b, 0x0E)?).checked_mul(bps)?;
        let fats = u64::from(u8_at(&b, 0x10)?).checked_mul(u64::from(u32_at(&b, 0x24)?))?.checked_mul(bps)?;
        return Some(vec![(0, reserved.checked_add(fats)?)]);
    }
    None
}

/// Remonta pastas de volumes FAT/exFAT formatados a partir das pastas achadas pela
/// varredura profunda ([`find_dirs`]). As árvores usam offsets absolutos (o volume
/// "anterior" é a fonte inteira).
///
/// - `boots`: geometrias dos volumes atuais (absolutas: cluster, início dos dados,
///   nº de clusters, exFAT); uma formatação rápida costuma manter a mesma;
/// - `exclude`: faixas absolutas ordenadas a ignorar (arquivos vivos: uma imagem
///   de disco guardada num arquivo não é um volume anterior);
/// - `used`: faixas absolutas ordenadas ocupadas pelo sistema de arquivos atual
///   (dão a confiança: o que caiu nelas provavelmente foi sobrescrito);
/// - `known`: offsets absolutos de pastas que a varredura normal já percorre
///   ([`known_dir_offsets`]), inclusive as excluídas.
///
/// Sem geometria conhecida, ela é deduzida: cada pasta FAT diz o próprio número de
/// cluster (entrada "."); no exFAT, as pastas-filhas citadas por outras pastas.
pub fn rebuild(
    src: &dyn BlockSource,
    hits: &[(u64, bool)],
    boots: &[(u64, u64, u64, bool)],
    exclude: &[(u64, u64)],
    used: &[(u64, u64)],
    known: &HashSet<u64>,
) -> Vec<(String, ScanResult)> {
    let total = src.len_bytes();
    let excluded = |off: u64| {
        let i = exclude.partition_point(|&(_, b)| b <= off);
        exclude.get(i).is_some_and(|&(a, _)| a <= off)
    };
    let mut out = Vec::new();
    for exfat in [false, true] {
        let mut hs: Vec<u64> = hits.iter().filter(|h| h.1 == exfat && !excluded(h.0) && !known.contains(&h.0)).map(|h| h.0).collect();
        hs.sort_unstable();
        hs.dedup();
        if hs.is_empty() {
            continue;
        }
        // Evidências (offset, nº do cluster) para deduzir a geometria.
        let mut sector = vec![0u8; 4096];
        let mut pairs: Vec<(u64, u64)> = Vec::new();
        let mut fat_info: HashMap<u64, (u64, u64)> = HashMap::new(); // offset → (próprio, pai)
        let mut ex_refs: Vec<u64> = Vec::new();
        for &h in &hs {
            let Ok(n) = src.read_at(h, &mut sector) else { continue };
            let b = sector.get(..n).unwrap_or_default();
            if exfat {
                let mut k = 0usize;
                while let Some(rest) = b.get(k..) {
                    match exfat_set(rest) {
                        Some((is_dir, first, _, _, n)) => {
                            if is_dir && first >= 2 && ex_refs.len() < 256 {
                                ex_refs.push(first);
                            }
                            k = k.saturating_add(n.saturating_mul(32));
                        }
                        None => k = k.saturating_add(32),
                    }
                    if k >= 512 {
                        break;
                    }
                }
            } else if let Some((me, parent)) = fat_dot(b) {
                fat_info.insert(h, (me, parent));
                pairs.push((h, me));
            }
        }
        if exfat {
            ex_refs.sort_unstable();
            ex_refs.dedup();
            for &c in &ex_refs {
                for &h in hs.iter().take(1024) {
                    pairs.push((h, c));
                }
            }
        }
        let mut votes: HashMap<(u64, u64), u32> = HashMap::new();
        for shift in 9..=if exfat { 25u32 } else { 19 } {
            let cs = 1u64 << shift;
            for &(h, c) in &pairs {
                if let Some(base) = c.checked_mul(cs).and_then(|x| h.checked_sub(x)) {
                    *votes.entry((cs, base)).or_insert(0) += 1;
                }
            }
        }
        // Geometrias atuais (do mesmo tipo) ganham um voto a mais.
        for &(cs, heap, _, ex) in boots {
            if ex == exfat {
                if let Some(base) = cs.checked_mul(2).and_then(|x| heap.checked_sub(x)) {
                    *votes.entry((cs, base)).or_insert(0) += 1;
                }
            }
        }
        let mut cands: Vec<((u64, u64), u32)> = votes.into_iter().filter(|(_, n)| *n >= 2).collect();
        cands.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut claimed: HashSet<u64> = HashSet::new();
        let mut taken = 0usize;
        for ((cs, base), _) in cands {
            if taken >= 8 {
                break;
            }
            let Some(heap) = base.checked_add(cs.saturating_mul(2)) else { continue };
            let count = boots
                .iter()
                .find(|b| b.0 == cs && b.1 == heap)
                .map_or(total.saturating_sub(heap) / cs, |b| b.2)
                .min(total.saturating_sub(heap) / cs);
            let geo = Geo { cluster_size: cs, heap_offset: heap, cluster_count: count };
            let end = heap.saturating_add(count.saturating_mul(cs));
            // Pastas desta geometria: no FAT, as que batem com o próprio número; no exFAT, as da região.
            let mine: Vec<u64> = hs
                .iter()
                .copied()
                .filter(|&h| !claimed.contains(&h) && h >= heap && h < end)
                .filter(|&h| exfat || fat_info.get(&h).is_some_and(|&(me, _)| geo.cluster_offset(me) == Some(h)))
                .collect();
            if mine.len() < 2 && !boots.iter().any(|b| b.0 == cs && b.1 == heap) || mine.is_empty() {
                continue;
            }
            claimed.extend(mine.iter().copied());
            taken += 1;
            let alloc = Alloc { fat: Vec::new(), exfat, bits: 32, bitmap: None, old: Some((geo, used.to_vec())) };
            let fsname: &'static str = if exfat { "exfat" } else { "fat" };
            let mut ctx = Ctx { src, geo, alloc, res: ScanResult::default(), fsname, visited_dirs: HashSet::new() };
            let root_name = if exfat { "[exFAT anterior]" } else { "[FAT anterior]" };
            let Some(root_id) = ctx.push(dir_entry(root_name, None, Origin::Deleted, fsname)) else { continue };
            let to_cluster = |h: u64| (h - heap) / cs + 2;
            if exfat {
                rebuild_exfat_tree(&mut ctx, &mine, &to_cluster, root_id);
            } else {
                let mut by_cluster: Vec<(u64, u64)> = mine.iter().filter_map(|h| fat_info.get(h).copied()).collect();
                by_cluster.sort_unstable();
                let selves: HashSet<u64> = by_cluster.iter().map(|x| x.0).collect();
                // Primeiro as pastas cuja pai sumiu (estavam na raiz, que a formatação zera);
                // depois as que sobraram sem ligação.
                let (tops, rest): (Vec<_>, Vec<_>) = by_cluster.iter().partition(|(me, p)| *p == 0 || *p == *me || !selves.contains(p));
                for (me, _) in tops.into_iter().chain(rest) {
                    if ctx.visited_dirs.contains(&me) {
                        continue;
                    }
                    let Some(id) = ctx.push(dir_entry(&format!("pasta sem nome (cluster {me})"), Some(root_id), Origin::Orphan, fsname))
                    else {
                        break;
                    };
                    walk_fat_dir(&mut ctx, me, id, true, 1);
                }
            }
            prune_empty_dirs(&mut ctx.res);
            if ctx.res.entries.iter().any(|e| !e.is_dir) {
                out.push((root_name.to_string(), ctx.res));
            }
        }
    }
    out
}

fn rebuild_exfat_tree(ctx: &mut Ctx<'_>, hits: &[u64], to_cluster: &dyn Fn(u64) -> u64, root_id: usize) {
    let cs = ctx.geo.cluster_size;
    let mut clusters: Vec<u64> = hits.iter().map(|&h| to_cluster(h)).collect();
    clusters.sort_unstable();
    clusters.dedup();
    // Clusters cobertos por pastas citadas por outras pastas (a própria pasta e as continuações).
    let mut covered: HashSet<u64> = HashSet::new();
    for &c in &clusters {
        let Some(data) = ctx.geo.cluster_offset(c).and_then(|o| read_bytes(ctx.src, o, cs)) else { continue };
        let mut k = 0usize;
        while let Some(rest) = data.get(k..) {
            if rest.len() < 64 {
                break;
            }
            match exfat_set(rest) {
                Some((is_dir, first, size, _, n)) => {
                    if is_dir && first >= 2 {
                        let span = size.div_ceil(cs).clamp(1, 4096);
                        for i in 0..span {
                            covered.insert(first.saturating_add(i));
                        }
                    }
                    k = k.saturating_add(n.saturating_mul(32));
                }
                None => k = k.saturating_add(32),
            }
        }
    }
    for c in clusters.into_iter().filter(|c| !covered.contains(c)) {
        if ctx.visited_dirs.contains(&c) {
            continue;
        }
        let Some(id) = ctx.push(dir_entry(&format!("pasta sem nome (cluster {c})"), Some(root_id), Origin::Orphan, "exfat")) else {
            break;
        };
        walk_exfat_dir(ctx, c, Some((cs, true)), id, true, 1);
    }
}

/// Remove pastas que ficaram sem nenhum arquivo dentro (lixo de reconstrução),
/// renumerando as entradas.
fn prune_empty_dirs(res: &mut ScanResult) {
    let n = res.entries.len();
    let mut keep = vec![false; n];
    for e in res.entries.iter().filter(|e| !e.is_dir) {
        let mut cur = Some(e.id);
        let mut steps = 0;
        while let Some(i) = cur {
            match keep.get_mut(i) {
                Some(k) if !*k => *k = true,
                _ => break,
            }
            cur = res.entries.get(i).and_then(|x| x.parent);
            steps += 1;
            if steps > n {
                break;
            }
        }
    }
    if let Some(k) = keep.first_mut() {
        *k = true; // a raiz fica
    }
    let mut map = vec![usize::MAX; n];
    let mut kept = Vec::new();
    for (i, e) in std::mem::take(&mut res.entries).into_iter().enumerate() {
        if keep.get(i).copied().unwrap_or(false) {
            if let Some(m) = map.get_mut(i) {
                *m = kept.len();
            }
            kept.push(e);
        }
    }
    for (i, e) in kept.iter_mut().enumerate() {
        e.id = i;
        e.parent = e.parent.and_then(|p| map.get(p).copied()).filter(|&p| p != usize::MAX);
    }
    res.entries = kept;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_time() {
        // 2024-03-15 10:20:30 -> 1710498030
        let date = ((2024 - 1980) << 9) | (3 << 5) | 15;
        let time = (10 << 11) | (20 << 5) | 15;
        assert_eq!(dos_to_unix(date, time), Some(1_710_498_030));
        assert_eq!(dos_to_unix(0, 0), None);
    }

    #[test]
    fn lfn_checksum_known() {
        // "README  TXT"
        assert_eq!(lfn_checksum(b"README  TXT"), 0x73);
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn finds_fat_dir_starts_and_rejects_noise() {
        let mut buf = vec![0u8; 4096];
        buf[1024..1035].copy_from_slice(b".          ");
        buf[1024 + 11] = 0x10;
        buf[1024 + 26] = 7; // próprio cluster = 7
        buf[1056..1067].copy_from_slice(b"..         ");
        buf[1056 + 11] = 0x10;
        buf[2048..2059].copy_from_slice(b".          "); // sem ".." logo depois
        buf[2048 + 11] = 0x10;
        let mut out = Vec::new();
        find_dirs(&buf, 1 << 20, &mut out);
        assert_eq!(out, vec![((1 << 20) + 1024, false)]);
        assert_eq!(fat_dot(&buf[1024..]), Some((7, 0)));
        // Base desalinhada: só posições múltiplas de 512 contam.
        let mut out = Vec::new();
        find_dirs(&buf[24..], 1000, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn exfat_set_needs_valid_checksum() {
        let mut set = [[0u8; 32]; 3];
        set[0][0] = 0x85;
        set[0][1] = 2;
        set[0][4] = 0x10; // pasta
        set[1][0] = 0xC0;
        set[1][3] = 1;
        set[1][20] = 9; // 1º cluster
        set[2][0] = 0xC1;
        set[2][2] = b'a';
        let sum = entry_set_checksum(&set, false).to_le_bytes();
        set[0][2] = sum[0];
        set[0][3] = sum[1];
        let flat: Vec<u8> = set.iter().flatten().copied().chain([0u8; 32]).collect();
        assert_eq!(exfat_set(&flat).map(|x| (x.0, x.1, x.4)), Some((true, 9, 3)));
        let mut bad = flat.clone();
        if let Some(b) = bad.get_mut(66) {
            *b = b'b';
        }
        assert!(exfat_set(&bad).is_none());
    }

    #[test]
    fn prune_keeps_only_paths_to_files() {
        let mut res = ScanResult::default();
        for (i, (parent, dir)) in [(None, true), (Some(0), true), (Some(0), true), (Some(2), false)].into_iter().enumerate() {
            let mut e = dir_entry(&format!("e{i}"), parent, Origin::Deleted, "fat");
            e.id = i;
            e.is_dir = dir;
            res.entries.push(e);
        }
        prune_empty_dirs(&mut res);
        let names: Vec<(&str, Option<usize>)> = res.entries.iter().map(|e| (e.name.as_str(), e.parent)).collect();
        assert_eq!(names, vec![("e0", None), ("e2", Some(0)), ("e3", Some(1))]);
    }
}
