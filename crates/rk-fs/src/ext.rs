//! ext2/ext3/ext4 (guia, seção 7.4).
//!
//! - Arquivos vivos: árvore a partir do inode 2 (extents ou ponteiros de bloco).
//! - Excluídos: o nome sobrevive na "folga" das entradas de diretório (a entrada
//!   apagada é absorvida pela anterior). No ext3/ext4 o kernel zera os ponteiros e
//!   o tamanho no inode, então buscamos uma cópia antiga do bloco da tabela de
//!   inodes (e dos blocos de extents/indiretos) no **journal jbd2** — a técnica do
//!   extundelete/ext4magic. No ext2 os ponteiros ficam no inode.
//! - Inodes excluídos cujo nome se perdeu vão para `[Órfãos]` como `inode_N`.
//!
//! Tudo que vem do disco é hostil: limites em todo laço, aritmética verificada.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use rk_block::BlockSource;
use rk_core::bytes::{bytes_at, u16_at, u32_at, u8_at};
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

const SB_OFF: u64 = 1024;
const MAGIC: u16 = 0xEF53;
const EXT_MAGIC: u16 = 0xF30A;
const JBD2_MAGIC: u32 = 0xC03B_3998;

const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_FLEX_BG: u32 = 0x200;
const COMPAT_HAS_JOURNAL: u32 = 0x4;

const INODE_FLAG_EXTENTS: u32 = 0x0008_0000;
const INODE_FLAG_INLINE: u32 = 0x1000_0000;

const MAX_ENTRIES: usize = 5_000_000;
const MAX_DEPTH: usize = 64;
const MAX_RUNS: usize = 100_000;
const MAX_DIR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JOURNAL_BLOCKS: u64 = 1 << 20;
const MAX_JOURNAL_MAP: usize = 2_000_000;
const MAX_ORPHANS: usize = 100_000;
/// Teto de blocos de metadados (extents/indiretos) lidos por arquivo: impede que
/// ponteiros repetidos/cíclicos multipliquem o trabalho.
const MAX_META_READS: u32 = 100_000;
/// Teto de ponteiros visitados por arquivo no mapa de blocos (ext2/3).
const MAX_POINTERS: u64 = 1 << 24;
/// Teto de blocos conferidos no bitmap por arquivo.
const MAX_BITMAP_CHECKS: u64 = 1 << 22;

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes_at(b, off, 4)?.try_into().ok()?))
}

/// Versão aproximada (para o rótulo): ext4 se usa recursos do ext4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtVersion {
    Ext2,
    Ext3,
    Ext4,
}

/// Superbloco PRIMÁRIO (grupo 0) em `sb` (1024 bytes): tamanho do volume em bytes.
/// As cópias de segurança (grupos > 0) são recusadas: não marcam o início do volume.
pub fn primary_super_len(sb: &[u8]) -> Option<u64> {
    let s = Super::parse(sb)?;
    if u16_at(sb, 0x5A)? != 0 || s.inodes_count == 0 || s.first_data_block != u64::from(s.block_size == 1024) {
        return None;
    }
    s.blocks_count.checked_mul(s.block_size)
}

/// Lê o superbloco; `None` se não for ext2/3/4.
pub fn detect(src: &dyn BlockSource) -> Option<ExtVersion> {
    let sb = read(src, SB_OFF, 1024)?;
    let sb = Super::parse(&sb)?;
    Some(if sb.incompat & (INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG) != 0 {
        ExtVersion::Ext4
    } else if sb.compat & COMPAT_HAS_JOURNAL != 0 {
        ExtVersion::Ext3
    } else {
        ExtVersion::Ext2
    })
}

fn read(src: &dyn BlockSource, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

#[derive(Debug, Clone)]
struct Super {
    inodes_count: u32,
    blocks_count: u64,
    first_data_block: u64,
    block_size: u64,
    blocks_per_group: u64,
    inodes_per_group: u64,
    inode_size: u64,
    compat: u32,
    incompat: u32,
    desc_size: u64,
    first_meta_bg: u64,
    journal_inum: u32,
    label: String,
}

impl Super {
    fn parse(b: &[u8]) -> Option<Super> {
        if u16_at(b, 0x38)? != MAGIC {
            return None;
        }
        let log = u32_at(b, 0x18)?;
        if log > 6 {
            return None; // blocos de até 64 KiB
        }
        let block_size = 1024u64 << log;
        let rev = u32_at(b, 0x4C)?;
        let inode_size = if rev == 0 { 128 } else { u64::from(u16_at(b, 0x58)?) };
        if inode_size < 128 || inode_size > block_size || !inode_size.is_power_of_two() {
            return None;
        }
        let incompat = u32_at(b, 0x60)?;
        let mut blocks_count = u64::from(u32_at(b, 0x4)?);
        let mut desc_size = 32;
        if incompat & INCOMPAT_64BIT != 0 {
            blocks_count |= u64::from(u32_at(b, 0x150)?) << 32;
            desc_size = u64::from(u16_at(b, 0xFE)?);
            if !(32..=1024).contains(&desc_size) || !desc_size.is_power_of_two() {
                return None;
            }
        }
        let bpg = u64::from(u32_at(b, 0x20)?);
        let ipg = u64::from(u32_at(b, 0x28)?);
        if bpg == 0 || ipg == 0 || blocks_count == 0 || bpg > block_size.checked_mul(8)? || ipg > block_size.checked_mul(8)? {
            return None;
        }
        let label_raw = bytes_at(b, 0x78, 16)?;
        let label = String::from_utf8_lossy(label_raw.split(|&c| c == 0).next().unwrap_or_default()).to_string();
        Some(Super {
            inodes_count: u32_at(b, 0x0)?,
            blocks_count,
            first_data_block: u64::from(u32_at(b, 0x14)?),
            block_size,
            blocks_per_group: bpg,
            inodes_per_group: ipg,
            inode_size,
            compat: u32_at(b, 0x5C)?,
            incompat,
            desc_size,
            first_meta_bg: u64::from(u32_at(b, 0x104)?),
            journal_inum: u32_at(b, 0xE0)?,
            label,
        })
    }

    fn groups(&self) -> Option<u64> {
        let data = self.blocks_count.checked_sub(self.first_data_block)?;
        data.checked_add(self.blocks_per_group - 1)?.checked_div(self.blocks_per_group)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Group {
    block_bitmap: u64,
    inode_table: u64,
    flags: u16,
}

/// Inode como lido (de disco ou de uma cópia do journal).
#[derive(Debug, Clone)]
struct Inode {
    mode: u16,
    size: u64,
    mtime: i64,
    dtime: u32,
    links: u16,
    flags: u32,
    block: [u8; 60],
}

impl Inode {
    fn parse(b: &[u8]) -> Option<Inode> {
        let mut block = [0u8; 60];
        block.copy_from_slice(bytes_at(b, 0x28, 60)?);
        let size = u64::from(u32_at(b, 0x4)?) | (u64::from(u32_at(b, 0x6C)?) << 32);
        Some(Inode {
            mode: u16_at(b, 0)?,
            size,
            mtime: i64::from(u32_at(b, 0x10)?),
            dtime: u32_at(b, 0x14)?,
            links: u16_at(b, 0x1A)?,
            flags: u32_at(b, 0x20)?,
            block,
        })
    }
    fn kind(&self) -> u16 {
        self.mode & 0xF000
    }
    fn is_dir(&self) -> bool {
        self.kind() == 0x4000
    }
    fn is_file(&self) -> bool {
        self.kind() == 0x8000
    }
    fn alive(&self) -> bool {
        self.mode != 0 && self.links > 0 && self.dtime == 0
    }
    /// Ainda aponta para dados (ext2 após excluir, ou cópia antiga do journal)?
    fn has_pointers(&self) -> bool {
        if self.flags & INODE_FLAG_EXTENTS != 0 {
            u16_at(&self.block, 0) == Some(EXT_MAGIC) && u16_at(&self.block, 2).is_some_and(|n| n > 0)
        } else {
            self.block.iter().any(|&b| b != 0)
        }
    }
}

/// Mapeamento lógico → físico de um arquivo.
/// Bloco de diretório: (bloco lógico, bloco físico, conteúdo).
type DirBlock = (u64, Option<u64>, Vec<u8>);
/// Acrescenta à lista o bloco lógico → físico (0 = buraco).
type PushExt<'a> = dyn FnMut(&mut Vec<Ext>, u64, u64) -> Option<()> + 'a;

#[derive(Debug, Clone, Copy)]
struct Ext {
    logical: u64,
    phys: u64,
    len: u64,
    uninit: bool,
}

struct Journal {
    /// bloco do sistema de arquivos → cópias (sequência, posição física no disco)
    copies: HashMap<u64, Vec<(u32, u64)>>,
}

struct Fs<'a> {
    src: &'a dyn BlockSource,
    sb: Super,
    groups: Vec<Group>,
    bitmaps: HashMap<u64, Option<Vec<u8>>>,
    journal: Option<Journal>,
    res: ScanResult,
    visited_dirs: HashSet<u32>,
    named_inodes: HashSet<u32>,
    source: &'static str,
    meta_reads: Cell<u32>,
}

impl<'a> Fs<'a> {
    fn block_off(&self, b: u64) -> Option<u64> {
        if b >= self.sb.blocks_count {
            return None;
        }
        b.checked_mul(self.sb.block_size)
    }

    fn read_block(&self, b: u64) -> Option<Vec<u8>> {
        read(self.src, self.block_off(b)?, self.sb.block_size)
    }

    fn load_groups(src: &dyn BlockSource, sb: &Super) -> Option<Vec<Group>> {
        // Um superbloco hostil pode declarar milhões de grupos: só os que cabem na fonte.
        let group_bytes = sb.blocks_per_group.checked_mul(sb.block_size)?;
        let n = sb.groups()?.min(src.len_bytes() / group_bytes + 1);
        let per_block = sb.block_size / sb.desc_size;
        let mut out = Vec::with_capacity(usize::try_from(n).ok()?);
        let mut cache: Option<(u64, Vec<u8>)> = None;
        for g in 0..n {
            let blk = if sb.incompat & INCOMPAT_META_BG != 0 && g / per_block >= sb.first_meta_bg {
                // META_BG: o bloco de descritores fica no 1º grupo do "metagrupo".
                let first = (g / per_block).checked_mul(per_block)?;
                let base = sb.first_data_block.checked_add(first.checked_mul(sb.blocks_per_group)?)?;
                base.checked_add(u64::from(has_super(first)))?
            } else {
                sb.first_data_block.checked_add(1)?.checked_add(g / per_block)?
            };
            if cache.as_ref().map(|(b, _)| *b) != Some(blk) {
                let off = blk.checked_mul(sb.block_size)?;
                cache = Some((blk, read(src, off, sb.block_size)?));
            }
            let data = &cache.as_ref()?.1;
            let o = usize::try_from((g % per_block).checked_mul(sb.desc_size)?).ok()?;
            let d = bytes_at(data, o, usize::try_from(sb.desc_size).ok()?)?;
            let hi = |off: usize| -> u64 {
                if sb.desc_size >= 64 {
                    u64::from(u32_at(d, off).unwrap_or(0)) << 32
                } else {
                    0
                }
            };
            out.push(Group {
                block_bitmap: u64::from(u32_at(d, 0x0)?) | hi(0x20),
                inode_table: u64::from(u32_at(d, 0x8)?) | hi(0x28),
                flags: u16_at(d, 0x12)?,
            });
        }
        Some(out)
    }

    /// Posição (bloco, deslocamento no bloco) do inode `ino`.
    fn inode_loc(&self, ino: u32) -> Option<(u64, usize)> {
        if ino == 0 || ino > self.sb.inodes_count {
            return None;
        }
        let i = u64::from(ino - 1);
        let g = self.groups.get(usize::try_from(i / self.sb.inodes_per_group).ok()?)?;
        let byte = (i % self.sb.inodes_per_group).checked_mul(self.sb.inode_size)?;
        let blk = g.inode_table.checked_add(byte / self.sb.block_size)?;
        Some((blk, usize::try_from(byte % self.sb.block_size).ok()?))
    }

    fn inode(&self, ino: u32) -> Option<Inode> {
        let (blk, off) = self.inode_loc(ino)?;
        let data = read(self.src, self.block_off(blk)?.checked_add(u64::try_from(off).ok()?)?, self.sb.inode_size)?;
        Inode::parse(&data)
    }

    /// Cópias antigas de um bloco no journal, da mais nova para a mais velha.
    fn journal_copies(&self, blk: u64) -> Vec<Vec<u8>> {
        let Some(j) = &self.journal else { return vec![] };
        let Some(list) = j.copies.get(&blk) else { return vec![] };
        let mut list = list.clone();
        // Sequência com retorno a zero: compara pela distância (como o jbd2).
        list.sort_by(|a, b| (b.0.wrapping_sub(a.0) as i32).cmp(&0));
        list.iter().filter_map(|&(_, off)| read(self.src, off, self.sb.block_size)).collect()
    }

    /// Versão mais recente do inode, no journal, que ainda era um arquivo vivo com dados.
    fn inode_from_journal(&self, ino: u32) -> Option<Inode> {
        let (blk, off) = self.inode_loc(ino)?;
        let isz = usize::try_from(self.sb.inode_size).ok()?;
        self.journal_copies(blk).iter().filter_map(|b| Inode::parse(bytes_at(b, off, isz)?)).find(|i| i.alive() && i.has_pointers())
    }

    /// Lê um bloco de metadados (extents/indireto). Se no disco ele já foi
    /// esvaziado pela exclusão, tenta uma cópia antiga no journal.
    fn meta_block(&self, blk: u64, deleted: bool, looks_valid: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let n = self.meta_reads.get().checked_add(1)?;
        if n > MAX_META_READS {
            return None; // estrutura absurda (provável ciclo): desiste deste arquivo
        }
        self.meta_reads.set(n);
        let disk = self.read_block(blk);
        if let Some(d) = &disk {
            if looks_valid(d) {
                return disk;
            }
        }
        if deleted {
            if let Some(c) = self.journal_copies(blk).into_iter().find(|c| looks_valid(c)) {
                return Some(c);
            }
        }
        disk
    }

    fn is_block_allocated(&mut self, b: u64) -> bool {
        let Some(rel) = b.checked_sub(self.sb.first_data_block) else { return true };
        let g = rel / self.sb.blocks_per_group;
        let bit = rel % self.sb.blocks_per_group;
        if !self.bitmaps.contains_key(&g) {
            let bm = usize::try_from(g).ok().and_then(|gi| self.groups.get(gi)).and_then(|grp| {
                if grp.flags & 0x2 != 0 {
                    None // BLOCK_UNINIT: bitmap não inicializado = livre
                } else {
                    self.read_block(grp.block_bitmap)
                }
            });
            self.bitmaps.insert(g, bm);
        }
        match self.bitmaps.get(&g) {
            Some(Some(bm)) => usize::try_from(bit / 8).ok().and_then(|i| bm.get(i)).is_none_or(|byte| byte & (1u8 << (bit % 8)) != 0),
            Some(None) => false,
            None => true,
        }
    }

    // ------------------------------------------------------------------ mapeamento

    fn extents(&self, ino: &Inode, deleted: bool) -> Option<Vec<Ext>> {
        let mut out = Vec::new();
        self.meta_reads.set(0);
        if ino.flags & INODE_FLAG_EXTENTS != 0 {
            self.walk_extent_node(&ino.block, 0, deleted, &mut out)?;
        } else {
            self.walk_blockmap(ino, deleted, &mut out)?;
        }
        out.sort_by_key(|e| e.logical);
        Some(out)
    }

    fn walk_extent_node(&self, node: &[u8], level: usize, deleted: bool, out: &mut Vec<Ext>) -> Option<()> {
        if level > 5 || u16_at(node, 0)? != EXT_MAGIC {
            return None;
        }
        let entries = usize::from(u16_at(node, 2)?);
        let depth = u16_at(node, 6)?;
        for i in 0..entries {
            let e = 12usize.checked_add(i.checked_mul(12)?)?;
            let rec = bytes_at(node, e, 12)?;
            if depth == 0 {
                let logical = u64::from(u32_at(rec, 0)?);
                let mut len = u64::from(u16_at(rec, 4)?);
                let uninit = len > 32768;
                if uninit {
                    len -= 32768;
                }
                let phys = (u64::from(u16_at(rec, 6)?) << 32) | u64::from(u32_at(rec, 8)?);
                if len == 0 || phys.checked_add(len)? > self.sb.blocks_count {
                    return None;
                }
                if out.len() >= MAX_RUNS {
                    return None;
                }
                out.push(Ext { logical, phys, len, uninit });
            } else {
                let child = (u64::from(u16_at(rec, 8)?) << 32) | u64::from(u32_at(rec, 4)?);
                let valid = |b: &[u8]| u16_at(b, 0) == Some(EXT_MAGIC) && u16_at(b, 2).is_some_and(|n| n > 0);
                let blk = self.meta_block(child, deleted, &valid)?;
                self.walk_extent_node(&blk, level + 1, deleted, out)?;
            }
        }
        Some(())
    }

    fn walk_blockmap(&self, ino: &Inode, deleted: bool, out: &mut Vec<Ext>) -> Option<()> {
        let ptrs = self.sb.block_size / 4;
        let mut logical = 0u64;
        // Só interessa até o fim do arquivo; além disso é lixo (ou ataque).
        let wanted = ino.size.div_ceil(self.sb.block_size).min(MAX_POINTERS);
        let mut push = |out: &mut Vec<Ext>, logical: u64, b: u64| -> Option<()> {
            if b == 0 {
                return Some(()); // buraco (esparso)
            }
            if b >= self.sb.blocks_count {
                return None;
            }
            match out.last_mut() {
                Some(l) if l.logical.checked_add(l.len) == Some(logical) && l.phys.checked_add(l.len) == Some(b) => l.len += 1,
                _ => {
                    if out.len() >= MAX_RUNS {
                        return None;
                    }
                    out.push(Ext { logical, phys: b, len: 1, uninit: false });
                }
            }
            Some(())
        };
        for i in 0..12 {
            if logical >= wanted {
                break;
            }
            push(out, logical, u64::from(u32_at(&ino.block, i * 4)?))?;
            logical += 1;
        }
        let nonzero = |b: &[u8]| b.iter().any(|&x| x != 0);
        // Indiretos simples, duplos e triplos (recursão com profundidade fixa).
        #[allow(clippy::too_many_arguments)]
        fn walk(
            fs: &Fs<'_>,
            blk: u64,
            level: u32,
            deleted: bool,
            logical: &mut u64,
            ptrs: u64,
            wanted: u64,
            out: &mut Vec<Ext>,
            push: &mut PushExt<'_>,
            nonzero: &dyn Fn(&[u8]) -> bool,
        ) -> Option<()> {
            let span = ptrs.checked_pow(level)?;
            if *logical >= wanted {
                return Some(());
            }
            if blk == 0 {
                *logical = logical.checked_add(span)?;
                return Some(());
            }
            let data = fs.meta_block(blk, deleted, nonzero)?;
            for i in 0..usize::try_from(ptrs).ok()? {
                if *logical >= wanted {
                    break;
                }
                let b = u64::from(u32_at(&data, i.checked_mul(4)?)?);
                if level == 1 {
                    push(out, *logical, b)?;
                    *logical = logical.checked_add(1)?;
                } else {
                    walk(fs, b, level - 1, deleted, logical, ptrs, wanted, out, push, nonzero)?;
                }
            }
            Some(())
        }
        for (i, level) in [(12usize, 1u32), (13, 2), (14, 3)] {
            let b = u64::from(u32_at(&ino.block, i * 4)?);
            walk(self, b, level, deleted, &mut logical, ptrs, wanted, out, &mut push, &nonzero)?;
            if out.len() >= MAX_RUNS {
                break;
            }
        }
        Some(())
    }

    /// Converte o mapa em trechos de leitura, cortados no tamanho do arquivo.
    fn runs(&self, exts: &[Ext], size: u64) -> Option<Vec<Run>> {
        let bs = self.sb.block_size;
        let mut runs: Vec<Run> = Vec::new();
        let mut pos = 0u64; // bytes já cobertos
        for e in exts {
            if pos >= size {
                break;
            }
            let start = e.logical.checked_mul(bs)?;
            if start < pos {
                continue; // sobreposição (hostil): ignora
            }
            if start > pos {
                runs.push(Run::Zero { len: (start - pos).min(size - pos) });
                pos = start.min(size);
                if pos >= size {
                    break;
                }
            }
            let len = e.len.checked_mul(bs)?.min(size - pos);
            if e.uninit {
                runs.push(Run::Zero { len });
            } else {
                runs.push(Run::Data { offset: self.block_off(e.phys)?, len });
            }
            pos = pos.checked_add(len)?;
        }
        if pos < size {
            runs.push(Run::Zero { len: size - pos });
        }
        Some(runs)
    }

    fn content(&mut self, ino: &Inode, deleted: bool) -> (Content, Confidence) {
        if ino.flags & INODE_FLAG_INLINE != 0 {
            // Dados embutidos no inode (até 60 bytes; o resto fica num atributo estendido).
            let n = usize::try_from(ino.size.min(60)).unwrap_or(0);
            let conf = if ino.size <= 60 { Confidence::High } else { Confidence::Low };
            return (Content::Inline(ino.block.get(..n).unwrap_or_default().to_vec()), conf);
        }
        if ino.size == 0 {
            return (Content::Runs(vec![]), Confidence::High);
        }
        let Some(exts) = self.extents(ino, deleted) else { return (Content::None, Confidence::Low) };
        let Some(runs) = self.runs(&exts, ino.size) else { return (Content::None, Confidence::Low) };
        let mut conf = Confidence::High;
        if deleted {
            let mut budget = MAX_BITMAP_CHECKS;
            'outer: for e in &exts {
                for b in e.phys..e.phys.saturating_add(e.len.min(1 << 20)) {
                    budget = budget.saturating_sub(1);
                    if budget == 0 {
                        conf = Confidence::Medium; // grande demais para conferir tudo
                        break 'outer;
                    }
                    if self.is_block_allocated(b) {
                        conf = Confidence::Low; // já reutilizado por outro arquivo
                        break 'outer;
                    }
                }
            }
        }
        (Content::Runs(runs), conf)
    }

    // ------------------------------------------------------------------ árvore

    fn push(&mut self, mut e: Entry) -> Option<usize> {
        if self.res.entries.len() >= MAX_ENTRIES {
            return None;
        }
        e.id = self.res.entries.len();
        let id = e.id;
        self.res.entries.push(e);
        Some(id)
    }

    /// Blocos de um diretório.
    fn dir_blocks(&mut self, ino: &Inode, deleted: bool) -> Option<Vec<DirBlock>> {
        if ino.size > MAX_DIR_BYTES {
            return None;
        }
        if ino.flags & INODE_FLAG_INLINE != 0 {
            // Diretório embutido: 4 bytes do inode-pai e depois entradas.
            return Some(vec![(1, None, ino.block.get(4..).unwrap_or_default().to_vec())]);
        }
        let exts = self.extents(ino, deleted)?;
        let n_blocks = ino.size.div_ceil(self.sb.block_size);
        let mut out = Vec::new();
        for e in exts {
            for k in 0..e.len {
                let logical = e.logical.saturating_add(k);
                if logical >= n_blocks || e.uninit {
                    break;
                }
                let phys = e.phys.saturating_add(k);
                out.push((logical, Some(phys), self.read_block(phys)?));
            }
        }
        Some(out)
    }

    /// Entradas de um bloco de diretório: (inode, nome, tipo, apagada?).
    fn parse_dir_block(&self, blk: &[u8]) -> Vec<(u32, String, u8, bool)> {
        let mut out = Vec::new();
        let filetype = self.sb.incompat & INCOMPAT_FILETYPE != 0;
        let parse = |at: usize| -> Option<(u32, usize, usize, u8, String)> {
            let ino = u32_at(blk, at)?;
            let rec = usize::from(u16_at(blk, at.checked_add(4)?)?);
            let nl = usize::from(u8_at(blk, at.checked_add(6)?)?);
            let ft = if filetype { u8_at(blk, at.checked_add(7)?)? } else { 0 };
            let name = bytes_at(blk, at.checked_add(8)?, nl)?;
            let name = String::from_utf8_lossy(name).to_string();
            Some((ino, rec, nl, ft, name))
        };
        let plausible = |ino: u32, nl: usize, ft: u8, name: &str| {
            ino != 0 && ino <= self.sb.inodes_count && nl > 0 && ft <= 7 && !name.contains(['/', '\0'])
        };
        let mut at = 0usize;
        while at.checked_add(8).is_some_and(|e| e <= blk.len()) {
            let Some((ino, rec, nl, ft, name)) = parse(at) else { break };
            if rec < 8 || rec % 4 != 0 || at.saturating_add(rec) > blk.len() || nl.saturating_add(8) > rec {
                break; // bloco corrompido: para aqui
            }
            if ino != 0 && name != "." && name != ".." && plausible(ino, nl, ft, &name) {
                out.push((ino, name, ft, false));
            }
            // Folga: entradas apagadas que ficaram dentro desta.
            let used = if ino == 0 { 0 } else { (8 + nl + 3) & !3 };
            let mut s = at + used.max(8);
            while s.saturating_add(8) <= at + rec {
                match parse(s) {
                    Some((dino, drec, dnl, dft, dname))
                        if plausible(dino, dnl, dft, &dname)
                            && drec >= 8
                            && drec % 4 == 0
                            && s + 8 + dnl <= at + rec
                            && dname != "."
                            && dname != ".." =>
                    {
                        out.push((dino, dname, dft, true));
                        s += (8 + dnl + 3) & !3;
                    }
                    _ => s += 4,
                }
            }
            at += rec;
        }
        out
    }

    fn walk_dir(&mut self, dir_ino: u32, parent: usize, dir_deleted: bool, depth: usize) {
        if depth > MAX_DEPTH || !self.visited_dirs.insert(dir_ino) {
            return;
        }
        let inode = if dir_deleted { self.inode_from_journal(dir_ino).or_else(|| self.inode(dir_ino)) } else { self.inode(dir_ino) };
        let Some(inode) = inode else { return };
        let Some(blocks) = self.dir_blocks(&inode, dir_deleted) else {
            if !dir_deleted {
                self.res.warnings.push(format!("diretório (inode {dir_ino}) ilegível"));
            }
            return;
        };
        let mut items = Vec::new();
        let mut live_names: HashSet<(u32, String)> = HashSet::new();
        for (logical, phys, data) in &blocks {
            for it in self.parse_dir_block(data) {
                if !it.3 {
                    live_names.insert((it.0, it.1.clone()));
                }
                items.push(it);
            }
            // Versões antigas do bloco no journal: o kernel atual apaga o nome da
            // entrada excluída no disco, mas a cópia antiga ainda o tem.
            if let Some(phys) = phys {
                for old in self.journal_copies(*phys) {
                    // O bloco 0 de um diretório começa com "." apontando para ele mesmo;
                    // se não, o bloco foi reaproveitado e a cópia não é deste diretório.
                    if *logical == 0 && u32_at(&old, 0) != Some(dir_ino) {
                        continue;
                    }
                    for (ino, name, ft, _) in self.parse_dir_block(&old) {
                        if !live_names.contains(&(ino, name.clone())) {
                            items.push((ino, name, ft, true));
                        }
                    }
                }
            }
        }
        let mut seen_here = HashSet::new();
        let mut subdirs = Vec::new();
        for (ino, name, ft, slack) in items {
            let deleted = dir_deleted || slack;
            if deleted && !seen_here.insert((ino, name.clone())) {
                continue;
            }
            let cur = self.inode(ino);
            let (node, origin) = if !deleted {
                match cur {
                    Some(i) if i.alive() => (i, Origin::Live),
                    _ => continue,
                }
            } else {
                match cur {
                    // Inode vivo: foi renomeado/movido (o nome antigo ficou na folga) ou reutilizado.
                    Some(i) if i.alive() => continue,
                    Some(i) if i.has_pointers() && i.mode != 0 => (i, Origin::Deleted), // ext2
                    _ => match self.inode_from_journal(ino) {
                        Some(i) => (i, Origin::Deleted),
                        None => {
                            // Só o nome: lista sem conteúdo.
                            let is_dir = ft == 2;
                            self.push(Entry {
                                id: 0,
                                parent: Some(parent),
                                name,
                                is_dir,
                                size: 0,
                                mtime: None,
                                origin: Origin::Deleted,
                                confidence: Confidence::Low,
                                content: Content::None,
                                source: self.source.into(),
                            });
                            continue;
                        }
                    },
                }
            };
            if !node.is_dir() && !node.is_file() {
                continue; // links simbólicos, dispositivos, FIFOs
            }
            self.named_inodes.insert(ino);
            if node.is_dir() {
                let Some(id) = self.push(Entry {
                    id: 0,
                    parent: Some(parent),
                    name,
                    is_dir: true,
                    size: 0,
                    mtime: Some(node.mtime),
                    origin,
                    confidence: Confidence::High,
                    content: Content::None,
                    source: self.source.into(),
                }) else {
                    return;
                };
                subdirs.push((ino, id, origin != Origin::Live));
            } else {
                let (content, confidence) = self.content(&node, origin != Origin::Live);
                if self
                    .push(Entry {
                        id: 0,
                        parent: Some(parent),
                        name,
                        is_dir: false,
                        size: node.size,
                        mtime: Some(node.mtime),
                        origin,
                        confidence,
                        content,
                        source: self.source.into(),
                    })
                    .is_none()
                {
                    return;
                }
            }
        }
        for (ino, id, del) in subdirs {
            self.walk_dir(ino, id, del, depth + 1);
        }
    }

    /// Inodes excluídos que aparecem no journal mas cujo nome se perdeu.
    fn orphans(&mut self, orphan_dir: usize) {
        let Some(j) = &self.journal else { return };
        let ipb = self.sb.block_size / self.sb.inode_size;
        // Blocos da tabela de inodes presentes no journal → números de inode.
        let mut candidates = Vec::new();
        for (gi, g) in self.groups.iter().enumerate() {
            let tbl_blocks = self.sb.inodes_per_group.saturating_mul(self.sb.inode_size) / self.sb.block_size;
            for k in 0..tbl_blocks {
                let blk = g.inode_table.saturating_add(k);
                if j.copies.contains_key(&blk) {
                    let first =
                        (gi as u64).saturating_mul(self.sb.inodes_per_group).saturating_add(k.saturating_mul(ipb)).saturating_add(1);
                    candidates.extend((first..first.saturating_add(ipb)).filter_map(|i| u32::try_from(i).ok()));
                }
            }
            if candidates.len() > MAX_ORPHANS * 4 {
                break;
            }
        }
        let mut found = 0usize;
        for ino in candidates {
            if ino < 11 || self.named_inodes.contains(&ino) || found >= MAX_ORPHANS {
                continue; // 1–10 são reservados
            }
            if self.inode(ino).is_some_and(|i| i.alive()) {
                continue;
            }
            let Some(old) = self.inode_from_journal(ino) else { continue };
            if !old.is_file() {
                continue;
            }
            let (content, confidence) = self.content(&old, true);
            found += 1;
            if self
                .push(Entry {
                    id: 0,
                    parent: Some(orphan_dir),
                    name: format!("inode_{ino}"),
                    is_dir: false,
                    size: old.size,
                    mtime: Some(old.mtime),
                    origin: Origin::Orphan,
                    confidence,
                    content,
                    source: self.source.into(),
                })
                .is_none()
            {
                return;
            }
        }
    }
}

/// O grupo `g` tem cópia do superbloco (com `sparse_super`: 0, 1 e potências de 3, 5, 7)?
fn has_super(g: u64) -> bool {
    if g <= 1 {
        return true;
    }
    for p in [3u64, 5, 7] {
        let mut x = p;
        while x < g {
            match x.checked_mul(p) {
                Some(n) => x = n,
                None => break,
            }
        }
        if x == g {
            return true;
        }
    }
    false
}

/// Indexa o journal jbd2: para cada bloco do sistema de arquivos registrado,
/// onde estão as cópias (independe de o journal estar "limpo").
fn load_journal(fs: &Fs<'_>) -> Result<Option<Journal>, String> {
    if fs.sb.compat & COMPAT_HAS_JOURNAL == 0 || fs.sb.journal_inum == 0 {
        return Ok(None);
    }
    let ji = fs.inode(fs.sb.journal_inum).ok_or("inode do journal ilegível")?;
    let exts = fs.extents(&ji, false).ok_or("mapa do journal inválido")?;
    // Posição física de cada bloco lógico do journal.
    let mut phys: Vec<u64> = Vec::new();
    for e in &exts {
        if e.logical != phys.len() as u64 {
            return Err("journal fragmentado de forma inesperada".into());
        }
        for k in 0..e.len {
            if phys.len() as u64 >= MAX_JOURNAL_BLOCKS {
                break;
            }
            phys.push(fs.block_off(e.phys.saturating_add(k)).ok_or("bloco do journal fora do volume")?);
        }
    }
    let first = phys.first().copied().ok_or("journal vazio")?;
    let jsb = read(fs.src, first, fs.sb.block_size).ok_or("superbloco do journal ilegível")?;
    if be32(&jsb, 0) != Some(JBD2_MAGIC) || !matches!(be32(&jsb, 4), Some(3 | 4)) {
        return Err("superbloco do journal inválido".into());
    }
    if u64::from(be32(&jsb, 0xC).unwrap_or(0)) != fs.sb.block_size {
        return Err("tamanho de bloco do journal diferente do volume".into());
    }
    let maxlen = u64::from(be32(&jsb, 0x10).unwrap_or(0)).min(phys.len() as u64);
    let jfirst = u64::from(be32(&jsb, 0x14).unwrap_or(1)).max(1);
    let incompat = if be32(&jsb, 4) == Some(4) { be32(&jsb, 0x28).unwrap_or(0) } else { 0 };
    let csum3 = incompat & 0x10 != 0;
    let csum2 = incompat & 0x8 != 0;
    let is64 = incompat & 0x2 != 0;
    let tag_bytes: usize = if csum3 {
        16
    } else {
        let mut sz = 12 + if csum2 { 2 } else { 0 };
        if !is64 {
            sz -= 4;
        }
        sz
    };
    let tail = if csum2 || csum3 { 4 } else { 0 };
    let bs = usize::try_from(fs.sb.block_size).map_err(|_| "bloco grande demais")?;
    let mut copies: HashMap<u64, Vec<(u32, u64)>> = HashMap::new();
    let mut total = 0usize;
    let get = |i: u64| -> Option<u64> { phys.get(usize::try_from(i).ok()?).copied() };
    for jb in jfirst..maxlen {
        let Some(off) = get(jb) else { break };
        let Some(hdr) = read(fs.src, off, 12) else { continue };
        if be32(&hdr, 0) != Some(JBD2_MAGIC) || be32(&hdr, 4) != Some(1) {
            continue; // não é bloco descritor
        }
        let seq = be32(&hdr, 8).unwrap_or(0);
        let Some(desc) = read(fs.src, off, fs.sb.block_size) else { continue };
        let mut at = 12usize;
        let mut data_jb = jb;
        while at + tag_bytes + tail <= bs {
            let Some(lo) = be32(&desc, at) else { break };
            let (flags, hi) = if csum3 {
                (be32(&desc, at + 4).unwrap_or(0), be32(&desc, at + 8).unwrap_or(0))
            } else {
                let f = u32::from(u16::from_be_bytes([*desc.get(at + 6).unwrap_or(&0), *desc.get(at + 7).unwrap_or(&0)]));
                (f, if is64 { be32(&desc, at + 8).unwrap_or(0) } else { 0 })
            };
            data_jb += 1;
            if data_jb >= maxlen {
                data_jb = jfirst; // log circular
            }
            let fsblk = (if is64 { u64::from(hi) << 32 } else { 0 }) | u64::from(lo);
            // Blocos "escapados" (começavam com o número mágico) foram alterados: ignoramos.
            if flags & 0x1 == 0 && fsblk < fs.sb.blocks_count {
                if let Some(doff) = get(data_jb) {
                    if total < MAX_JOURNAL_MAP {
                        copies.entry(fsblk).or_default().push((seq, doff));
                        total += 1;
                    }
                }
            }
            at += tag_bytes;
            if flags & 0x2 == 0 {
                at += 16; // UUID segue a tag
            }
            if flags & 0x8 != 0 {
                break; // última tag
            }
        }
    }
    Ok(Some(Journal { copies }))
}

pub fn scan(src: &dyn BlockSource) -> Option<ScanResult> {
    let version = detect(src)?;
    let sbraw = read(src, SB_OFF, 1024)?;
    let sb = Super::parse(&sbraw)?;
    let groups = Fs::load_groups(src, &sb)?;
    let source = match version {
        ExtVersion::Ext2 => "ext2",
        ExtVersion::Ext3 => "ext3",
        ExtVersion::Ext4 => "ext4",
    };
    let mut fs = Fs {
        src,
        sb,
        groups,
        bitmaps: HashMap::new(),
        journal: None,
        res: ScanResult::default(),
        visited_dirs: HashSet::new(),
        named_inodes: HashSet::new(),
        source,
        meta_reads: Cell::new(0),
    };
    match load_journal(&fs) {
        Ok(j) => fs.journal = j,
        Err(e) => fs.res.warnings.push(format!("journal não usado ({e}): excluídos podem aparecer sem conteúdo")),
    }
    let label = if fs.sb.label.is_empty() {
        format!("[{}]", source.to_uppercase())
    } else {
        format!("[{}] {}", source.to_uppercase(), fs.sb.label)
    };
    let root = fs.push(Entry {
        id: 0,
        parent: None,
        name: label,
        is_dir: true,
        size: 0,
        mtime: None,
        origin: Origin::Live,
        confidence: Confidence::High,
        content: Content::None,
        source: source.into(),
    })?;
    let orphans = fs.push(Entry {
        id: 0,
        parent: Some(root),
        name: "[Órfãos]".into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin: Origin::Orphan,
        confidence: Confidence::High,
        content: Content::None,
        source: source.into(),
    })?;
    fs.walk_dir(2, root, false, 0);
    fs.orphans(orphans);
    Some(fs.res)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn sparse_super_groups() {
        let with: Vec<u64> = (0..60).filter(|&g| has_super(g)).collect();
        assert_eq!(with, vec![0, 1, 3, 5, 7, 9, 25, 27, 49]);
    }

    #[test]
    fn rejects_garbage_superblock() {
        let mut b = vec![0u8; 1024];
        assert!(Super::parse(&b).is_none());
        b[0x38] = 0x53;
        b[0x39] = 0xEF;
        b[0x18] = 200; // tamanho de bloco absurdo
        assert!(Super::parse(&b).is_none());
    }
}
