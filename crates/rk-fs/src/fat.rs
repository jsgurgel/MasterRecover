//! FAT32 e exFAT: arquivos vivos e excluídos a partir das entradas de diretório
//! (guia, seções 7.2 e 7.3).

use std::collections::HashSet;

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
        let (clusters, conf) = if contiguous {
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

pub fn scan_fat32(src: &dyn BlockSource) -> Option<ScanResult> {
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
    let mut ctx = Ctx {
        src,
        geo,
        alloc: Alloc { fat, exfat: false, bits: 32, bitmap: None },
        res: ScanResult::default(),
        fsname: "fat32",
        visited_dirs: HashSet::new(),
    };
    let root_id = ctx.push(dir_entry("[FAT32]", None, Origin::Live, "fat32"))?;
    let orphan_id = ctx.push(dir_entry("[Órfãos]", Some(root_id), Origin::Orphan, "fat32"))?;
    let _ = orphan_id;
    walk_fat_dir(&mut ctx, root, root_id, false, 0);
    Some(ctx.res)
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
    let clusters = if deleted_dir {
        // Cadeia perdida: lê clusters contíguos livres até achar o fim do diretório.
        guess_deleted_clusters(&ctx.alloc, &ctx.geo, start, 16).map(|(c, _)| c)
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

/// `Some(12)` ou `Some(16)` se o setor 0 for um FAT12/16 coerente.
pub fn fat1x_kind(b: &[u8]) -> Option<u8> {
    parse_fat1x(b).map(|p| p.bits)
}

pub fn scan_fat1x(src: &dyn BlockSource) -> Option<ScanResult> {
    let b = read_bytes(src, 0, 512)?;
    let p = parse_fat1x(&b)?;
    let root_off = p.reserved.checked_add(p.nfats.checked_mul(p.fatsz)?)?.checked_mul(p.bps)?;
    let root_len = p.root_entries.checked_mul(32)?;
    let root_secs = root_len.checked_add(p.bps - 1)? / p.bps;
    let data_start = p.reserved.checked_add(p.nfats.checked_mul(p.fatsz)?)?.checked_add(root_secs)?;
    let cluster_count = p.total.checked_sub(data_start)? / p.spc;
    let geo = Geo { cluster_size: p.bps.checked_mul(p.spc)?, heap_offset: data_start.checked_mul(p.bps)?, cluster_count };
    let fat = read_bytes(src, p.reserved.checked_mul(p.bps)?, p.fatsz.checked_mul(p.bps)?.min(MAX_FAT_BYTES))?;
    let name: &'static str = if p.bits == 12 { "fat12" } else { "fat16" };
    let mut ctx = Ctx {
        src,
        geo,
        alloc: Alloc { fat, exfat: false, bits: p.bits, bitmap: None },
        res: ScanResult::default(),
        fsname: name,
        visited_dirs: HashSet::new(),
    };
    let root_id = ctx.push(dir_entry(if p.bits == 12 { "[FAT12]" } else { "[FAT16]" }, None, Origin::Live, name))?;
    ctx.push(dir_entry("[Órfãos]", Some(root_id), Origin::Orphan, name))?;
    let root = read_bytes(src, root_off, root_len)?;
    walk_fat_entries(&mut ctx, &root, root_id, false, 0);
    Some(ctx.res)
}

// --------------------------------------------------------------------------- exFAT

pub fn is_exfat(b: &[u8]) -> bool {
    bytes_at(b, 3, 8) == Some(b"EXFAT   ")
}

pub fn scan_exfat(src: &dyn BlockSource) -> Option<ScanResult> {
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
    let mut ctx = Ctx {
        src,
        geo,
        alloc: Alloc { fat, exfat: true, bits: 32, bitmap: None },
        res: ScanResult::default(),
        fsname: "exfat",
        visited_dirs: HashSet::new(),
    };
    // Bitmap de alocação: entrada 0x81 no diretório raiz.
    if let Some(rc) = ctx.alloc.chain(&ctx.geo, root, MAX_DIR_CLUSTERS) {
        if let Some(rd) = read_clusters(src, &ctx.geo, &rc) {
            for e in rd.chunks_exact(32) {
                if u8_at(e, 0) == Some(0x81) {
                    let (c, len) = (u64::from(u32_at(e, 20).unwrap_or(0)), u64_at(e, 24).unwrap_or(0));
                    let need = count.div_ceil(8);
                    if len >= need {
                        if let Some(off) = ctx.geo.cluster_offset(c) {
                            ctx.alloc.bitmap = read_bytes(src, off, need);
                        }
                    }
                    break;
                }
            }
        }
    }
    if ctx.alloc.bitmap.is_none() {
        ctx.res.warnings.push("bitmap de alocação do exFAT ilegível".into());
    }
    let root_id = ctx.push(dir_entry("[exFAT]", None, Origin::Live, "exfat"))?;
    walk_exfat_dir(&mut ctx, root, None, root_id, false, 0);
    Some(ctx.res)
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
}
