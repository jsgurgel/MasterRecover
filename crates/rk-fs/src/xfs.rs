//! XFS (v4 e v5): árvore viva e arquivos excluídos.
//!
//! O kernel atual zera o inode liberado (modo, tamanho e extents) e compacta as pastas
//! pequenas (formato "local"), então o inode no disco não diz mais nada depois da
//! exclusão. Os excluídos vêm de duas fontes:
//! - **diário (log)**: cópias antigas dos inodes (com a lista de extents) e das pastas,
//!   gravadas enquanto o arquivo existia. Vale o último estado com links > 0.
//! - **sobras nos blocos de pasta**: a entrada excluída vira espaço livre, mas o nome e
//!   os 32 bits baixos do número do inode ficam; a tag no fim da entrada confirma a posição.
//!
//! Tudo o que vem do disco é hostil: todo acesso usa `get`, toda conta é verificada e
//! há tetos de entradas, extents, profundidade e bytes lidos.

use std::collections::{HashMap, HashSet};

use rk_block::BlockSource;
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

const MAX_ENTRIES: usize = 5_000_000;
const MAX_EXTENTS: usize = 1 << 20;
const MAX_DIR_BYTES: u64 = 256 << 20;
const MAX_LOG_BYTES: u64 = 2 << 30;
const MAX_RECORD: u64 = 2 << 20;
const MAX_LOG_INODES: usize = 2_000_000;
const MAX_NAMES: usize = 5_000_000;
const MAX_DEPTH: usize = 4096;
/// Pastas: os dados ficam abaixo de 32 GiB lógicos; acima vêm índices (leaf/free).
const DIR_LEAF_OFFSET: u64 = 1 << 35;

const S_IFMT: u16 = 0o170_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;

const FMT_LOCAL: u8 = 1;
const FMT_EXTENTS: u8 = 2;
const FMT_BTREE: u8 = 3;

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

/// Inteiros do log: os itens são gravados na ordem de bytes da máquina que montou.
#[derive(Clone, Copy)]
struct Endian {
    little: bool,
}
impl Endian {
    fn u16(self, b: &[u8], off: usize) -> Option<u16> {
        be(b, off).map(if self.little { u16::from_le_bytes } else { u16::from_be_bytes })
    }
    fn u32(self, b: &[u8], off: usize) -> Option<u32> {
        be(b, off).map(if self.little { u32::from_le_bytes } else { u32::from_be_bytes })
    }
    fn u64(self, b: &[u8], off: usize) -> Option<u64> {
        be(b, off).map(if self.little { u64::from_le_bytes } else { u64::from_be_bytes })
    }
}
const BIG: Endian = Endian { little: false };

fn read(src: &dyn BlockSource, off: u64, len: u64) -> Option<Vec<u8>> {
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

// ---------------------------------------------------------------------- superbloco

#[derive(Debug, Clone)]
struct Geo {
    bs: u64,
    dblocks: u64,
    agblocks: u64,
    agcount: u64,
    agblklog: u32,
    isize: u64,
    inopblog: u32,
    dirbs: u64,
    ftype: bool,
    v5: bool,
    rootino: u64,
    logstart: u64,
    logblocks: u64,
    label: String,
}

impl Geo {
    fn parse(b: &[u8]) -> Option<Geo> {
        if b.get(0..4)? != b"XFSB" {
            return None;
        }
        let bs = u64::from(be32(b, 4)?);
        let blocklog = u32::from(*b.get(120)?);
        if !(9..=16).contains(&blocklog) || bs != 1u64 << blocklog {
            return None;
        }
        let dblocks = be64(b, 8)?;
        let agblocks = u64::from(be32(b, 84)?);
        let agcount = u64::from(be32(b, 88)?);
        let agblklog = u32::from(*b.get(124)?);
        let isize = u64::from(be16(b, 104)?);
        let inodelog = u32::from(*b.get(122)?);
        let inopblog = u32::from(*b.get(123)?);
        let version = be16(b, 100)? & 0xF;
        if dblocks == 0
            || agblocks == 0
            || agcount == 0
            || !(1..=31).contains(&agblklog)
            || agblocks > 1u64 << agblklog
            || !(8..=11).contains(&inodelog)
            || isize != 1u64 << inodelog
            || inopblog != blocklog.checked_sub(inodelog)?
            || !(4..=5).contains(&version)
            || agcount.checked_mul(agblocks)? < dblocks
        {
            return None;
        }
        let v5 = version == 5;
        let dirblklog = u32::from(*b.get(192)?);
        if dirblklog > 8 {
            return None;
        }
        let ftype = if v5 { be32(b, 216)? & 1 != 0 } else { be32(b, 200)? & 0x200 != 0 };
        let label: String = String::from_utf8_lossy(b.get(108..120)?).trim_end_matches('\0').to_string();
        Some(Geo {
            bs,
            dblocks,
            agblocks,
            agcount,
            agblklog,
            isize,
            inopblog,
            dirbs: bs.checked_shl(dirblklog)?,
            ftype,
            v5,
            rootino: be64(b, 56)?,
            logstart: be64(b, 48)?,
            logblocks: u64::from(be32(b, 96)?),
            label,
        })
    }

    fn len_bytes(&self) -> Option<u64> {
        self.dblocks.checked_mul(self.bs)
    }

    /// Bloco do sistema (AG + bloco no AG) para offset absoluto em bytes.
    fn fsb_off(&self, fsb: u64) -> Option<u64> {
        let agno = fsb >> self.agblklog;
        let agbno = fsb & ((1u64 << self.agblklog) - 1);
        if agno >= self.agcount || agbno >= self.agblocks {
            return None;
        }
        agno.checked_mul(self.agblocks)?.checked_add(agbno)?.checked_mul(self.bs)
    }

    fn ino_off(&self, ino: u64) -> Option<u64> {
        let shift = self.agblklog.checked_add(self.inopblog)?;
        if shift >= 64 {
            return None;
        }
        let agno = ino >> shift;
        let agbno = (ino >> self.inopblog) & ((1u64 << self.agblklog) - 1);
        let idx = ino & ((1u64 << self.inopblog) - 1);
        if agno >= self.agcount || agbno >= self.agblocks {
            return None;
        }
        agno.checked_mul(self.agblocks)?.checked_add(agbno)?.checked_mul(self.bs)?.checked_add(idx.checked_mul(self.isize)?)
    }
}

/// Tamanho do volume XFS cujo superbloco está no início de `b`.
pub fn volume_len(b: &[u8]) -> Option<u64> {
    Geo::parse(b)?.len_bytes()
}

pub fn detect(src: &dyn BlockSource) -> bool {
    read(src, 0, 512).and_then(|b| Geo::parse(&b)).is_some()
}

// ---------------------------------------------------------------------- inodes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    off: u64,
    block: u64,
    count: u64,
    unwritten: bool,
}

fn extent_at(b: &[u8], at: usize) -> Option<Extent> {
    let l0 = be64(b, at)?;
    let l1 = be64(b, at.checked_add(8)?)?;
    Some(Extent {
        unwritten: l0 >> 63 != 0,
        off: (l0 & !(1u64 << 63)) >> 9,
        block: ((l0 & 0x1FF) << 43) | (l1 >> 21),
        count: l1 & 0x1F_FFFF,
    })
}

/// Um inode, do disco ou de uma cópia no log.
#[derive(Debug, Clone)]
struct Inode {
    mode: u16,
    format: u8,
    nlink: u32,
    size: u64,
    nextents: u64,
    mtime: Option<i64>,
    gen: u32,
    /// Bytes do "data fork": extents, raiz da árvore ou dados locais.
    fork: Vec<u8>,
    fork_fmt: u8,
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    /// Núcleo do inode (`xfs_dinode` no disco, `xfs_log_dinode` no log; mesmos offsets).
    fn core(b: &[u8], e: Endian) -> Option<Inode> {
        if e.u16(b, 0)? != 0x494E {
            return None;
        }
        let version = *b.get(4)?;
        if !(1..=3).contains(&version) {
            return None;
        }
        let flags2 = if version == 3 { e.u64(b, 120)? } else { 0 };
        let mtime = if flags2 & 0x8 != 0 {
            // bigtime: nanossegundos desde 1901-12-13 (época Unix menos 2^31 s).
            let ns = e.u64(b, 40)?;
            i64::try_from(ns / 1_000_000_000).ok().map(|s| s - (1i64 << 31))
        } else {
            Some(i64::from(e.u32(b, 40)?.cast_signed()))
        };
        let nextents = if version == 3 && flags2 & 0x10 != 0 { e.u64(b, 24)? } else { u64::from(e.u32(b, 76)?) };
        Some(Inode {
            mode: e.u16(b, 2)?,
            format: *b.get(5)?,
            nlink: if version == 1 { u32::from(e.u16(b, 6)?) } else { e.u32(b, 16)? },
            size: e.u64(b, 56)?,
            nextents,
            mtime: mtime.filter(|&t| t > 0),
            gen: e.u32(b, 92)?,
            fork: Vec::new(),
            fork_fmt: 0,
        })
    }

    /// Inode do disco (big-endian), com o data fork.
    fn disk(b: &[u8], g: &Geo, ino: u64) -> Option<Inode> {
        let mut i = Inode::core(b, BIG)?;
        let version = *b.get(4)?;
        let start: usize = if version == 3 { 176 } else { 100 };
        if version == 3 && be64(b, 152)? != ino {
            return None; // inode de outro lugar (lixo ou bloco reaproveitado)
        }
        let forkoff = usize::from(*b.get(82)?);
        let end = if forkoff > 0 { start.checked_add(forkoff.checked_mul(8)?)? } else { usize::try_from(g.isize).ok()? };
        i.fork = b.get(start..end.min(b.len()))?.to_vec();
        i.fork_fmt = i.format;
        Some(i)
    }
}

// ---------------------------------------------------------------------- pastas

/// Nome de entrada de pasta aceitável (não vazio, sem '/' nem NUL).
fn valid_name(n: &[u8]) -> bool {
    !n.is_empty() && !n.contains(&0) && !n.contains(&b'/')
}

#[derive(Debug, Clone)]
struct Name {
    parent: u64,
    name: String,
    child: u64,
    /// Tipo pela entrada da pasta (1 arquivo, 2 pasta), se o FS guarda.
    ftype: u8,
}

/// Pasta "local" (dentro do inode): (pai, entradas).
fn parse_sf(d: &[u8], ftype: bool, dir: u64, out: &mut Vec<Name>) -> Option<u64> {
    let count = usize::from(*d.first()?);
    let i8count = *d.get(1)?;
    let isz: usize = if i8count > 0 { 8 } else { 4 };
    let ino_at = |b: &[u8], at: usize| if isz == 8 { be64(b, at) } else { be32(b, at).map(u64::from) };
    let parent = ino_at(d, 2)?;
    let mut pos = 2usize.checked_add(isz)?;
    for _ in 0..count {
        let namelen = usize::from(*d.get(pos)?);
        let name = d.get(pos.checked_add(3)?..pos.checked_add(3)?.checked_add(namelen)?)?;
        pos = pos.checked_add(3)?.checked_add(namelen)?;
        let mut ft = 0u8;
        if ftype {
            ft = *d.get(pos)?;
            pos = pos.checked_add(1)?;
        }
        let child = ino_at(d, pos)?;
        pos = pos.checked_add(isz)?;
        if !valid_name(name) {
            return Some(parent);
        }
        out.push(Name { parent: dir, name: String::from_utf8_lossy(name).into_owned(), child, ftype: ft });
    }
    Some(parent)
}

fn round8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|v| v & !7)
}

/// Entradas de um bloco de dados de pasta (XD2B/XD2D/XDB3/XDD3): as vivas vão para
/// `live`, as sobras de excluídas para `dead`. Devolve o dono (v5) se houver.
fn parse_dir_block(b: &[u8], ftype: bool, dir: u64, live: &mut Vec<Name>, dead: &mut Vec<Name>) -> Option<u64> {
    let magic = b.get(0..4)?;
    let (hdr, block, owner) = match magic {
        b"XD2B" => (16usize, true, None),
        b"XD2D" => (16, false, None),
        b"XDB3" => (64, true, be64(b, 40)),
        b"XDD3" => (64, false, be64(b, 40)),
        _ => return None,
    };
    let dir = if dir == 0 { owner? } else { dir };
    let end = if block {
        let count = usize::try_from(be32(b, b.len().checked_sub(8)?)?).ok()?;
        b.len().checked_sub(8)?.checked_sub(count.checked_mul(8)?)?
    } else {
        b.len()
    };
    if end < hdr {
        return owner;
    }
    let extra = usize::from(ftype);
    let entsize = |namelen: usize| round8(8usize + 1 + namelen + extra + 2);
    // Entrada (viva ou antiga) em `at`, validada pela tag (= offset da entrada no bloco).
    // Uma entrada excluída unida ao espaço livre anterior fica com a tag desse espaço:
    // `starts` lista os inícios aceitos além do próprio.
    let entry_at = |at: usize, lim: usize, starts: &[usize]| -> Option<(Name, usize)> {
        let namelen = usize::from(*b.get(at.checked_add(8)?)?);
        let size = entsize(namelen)?;
        let stop = at.checked_add(size)?;
        if namelen == 0 || stop > lim {
            return None;
        }
        let tag = usize::from(be16(b, stop.checked_sub(2)?)?);
        if tag != at && !starts.contains(&tag) {
            return None;
        }
        let name = b.get(at.checked_add(9)?..at.checked_add(9)?.checked_add(namelen)?)?;
        if !valid_name(name) || name == b"." || name == b".." {
            return Some((Name { parent: dir, name: String::new(), child: 0, ftype: 0 }, size));
        }
        let ft = if ftype { *b.get(at.checked_add(9)?.checked_add(namelen)?)? } else { 0 };
        let child = if be16(b, at)? == 0xFFFF { u64::from(be32(b, at.checked_add(4)?)?) } else { be64(b, at)? };
        Some((Name { parent: dir, name: String::from_utf8_lossy(name).into_owned(), child, ftype: ft }, size))
    };
    let mut pos = hdr;
    while pos.checked_add(8)? <= end {
        if be16(b, pos)? == 0xFFFF {
            let len = usize::from(be16(b, pos.checked_add(2)?)?);
            if len < 8 || len % 8 != 0 || pos.checked_add(len)? > end {
                break;
            }
            // Espaço livre: pode conter uma ou mais entradas excluídas emendadas.
            let stop = pos.checked_add(len)?;
            let mut q = pos;
            let mut starts = vec![pos];
            while q.checked_add(12)? <= stop {
                match entry_at(q, stop, &starts) {
                    Some((n, size)) => {
                        if !n.name.is_empty() && n.child != 0 && dead.len() < MAX_NAMES {
                            dead.push(n);
                        }
                        if starts.len() < 512 {
                            starts.push(q);
                        }
                        q = q.checked_add(size)?;
                    }
                    None => q = q.checked_add(8)?,
                }
            }
            pos = stop;
        } else {
            let Some((n, size)) = entry_at(pos, end, &[]) else { break };
            if !n.name.is_empty() && live.len() < MAX_NAMES {
                live.push(n);
            }
            pos = pos.checked_add(size)?;
        }
    }
    owner
}

// ---------------------------------------------------------------------- log

/// O que o log ainda guarda.
#[derive(Default)]
struct LogInfo {
    /// Último estado conhecido de cada inode enquanto tinha links (> 0).
    inodes: HashMap<u64, (u64, Inode)>,
    /// Nomes vistos em cópias antigas de pastas: (ordem no log, nome).
    names: Vec<(u64, Name)>,
    /// Pai de cada pasta "local" (do cabeçalho da pasta).
    parents: HashMap<u64, u64>,
    /// Início do checkpoint em que cada inode perdeu o último link: as cópias de blocos
    /// de antes disso ainda têm a árvore de extents inteira.
    unlinked: HashMap<u64, u64>,
    /// Cópias de blocos da árvore de extents (BMAP/BMA3): setor -> versões (ordem, trechos).
    bufs: BufLog,
    buf_bytes: usize,
    records: usize,
}

const MAX_BUF_BYTES: usize = 256 << 20;

/// Versões de um bloco no log: (ordem, trechos (offset, bytes)).
type BufVersions = Vec<(u64, Vec<(usize, Vec<u8>)>)>;
type BufLog = HashMap<u64, BufVersions>;

#[derive(Default)]
struct Item {
    little: bool,
    kind: u16,
    regs: Vec<Vec<u8>>,
    need: usize,
}

#[derive(Default)]
struct Tid {
    partial: Vec<u8>,
    open: bool,
    item: Option<Item>,
    /// Ordem da primeira região da transação (checkpoint).
    start: u64,
}

struct LogReader<'a> {
    g: &'a Geo,
    info: LogInfo,
    seq: u64,
    start: u64,
}

impl LogReader<'_> {
    fn region(&mut self, t: &mut Tid, reg: Vec<u8>) {
        self.seq = self.seq.saturating_add(1);
        if t.start == 0 {
            t.start = self.seq;
        }
        self.start = t.start;
        if let Some(mut it) = t.item.take() {
            it.regs.push(reg);
            if it.regs.len() >= it.need {
                self.item(&it);
            } else {
                t.item = Some(it);
            }
            return;
        }
        let (Some(&b0), Some(&b1)) = (reg.first(), reg.get(1)) else { return };
        let (little, kind) = if b1 == 0x12 && (0x30..=0x4F).contains(&b0) {
            (true, u16::from_le_bytes([b0, b1]))
        } else if b0 == 0x12 && (0x30..=0x4F).contains(&b1) {
            (false, u16::from_be_bytes([b0, b1]))
        } else {
            return; // cabeçalho de transação ou região que não interessa
        };
        let e = Endian { little };
        let n = usize::from(e.u16(&reg, 2).unwrap_or(1));
        let need = match kind {
            0x123B => n.clamp(1, 8),
            0x123C => n.clamp(1, 64),
            _ if (1..=16).contains(&n) => n,
            _ => 1,
        };
        let it = Item { little, kind, regs: vec![reg], need };
        if need <= 1 {
            self.item(&it);
        } else {
            t.item = Some(it);
        }
    }

    fn item(&mut self, it: &Item) {
        match it.kind {
            0x123B => {
                let _ = self.inode_item(it);
            }
            0x123C => {
                let _ = self.buf_item(it);
            }
            _ => {}
        }
    }

    fn inode_item(&mut self, it: &Item) -> Option<()> {
        let e = Endian { little: it.little };
        let fmt = it.regs.first()?;
        let ino = match fmt.len() {
            56 => e.u64(fmt, 16)?,
            52 => e.u64(fmt, 12)?,
            _ => return None,
        };
        let fields = e.u32(fmt, 4)?;
        let mut node = Inode::core(it.regs.get(1)?, e)?;
        if fields & (0x2 | 0x4 | 0x8) != 0 {
            if let Some(f) = it.regs.get(2) {
                node.fork = f.clone();
                node.fork_fmt = node.format;
            }
        }
        if node.is_dir() && node.fork_fmt == FMT_LOCAL && !node.fork.is_empty() {
            let mut names = Vec::new();
            if let Some(p) = parse_sf(&node.fork, self.g.ftype, ino, &mut names) {
                self.info.parents.insert(ino, p);
            }
            for n in names {
                if self.info.names.len() < MAX_NAMES {
                    self.info.names.push((self.seq, n));
                }
            }
        }
        if node.mode == 0 || node.nlink == 0 {
            // Em exclusão: o estado útil é o anterior.
            if self.info.inodes.contains_key(&ino) {
                self.info.unlinked.entry(ino).or_insert(self.start);
            }
            return Some(());
        }
        self.info.unlinked.remove(&ino);
        let full = self.info.inodes.len() >= MAX_LOG_INODES;
        match self.info.inodes.get_mut(&ino) {
            Some((seq, old)) => {
                if node.fork.is_empty() {
                    node.fork = std::mem::take(&mut old.fork);
                    node.fork_fmt = old.fork_fmt;
                }
                *seq = self.seq;
                *old = node;
            }
            None if !full => {
                self.info.inodes.insert(ino, (self.seq, node));
            }
            None => {}
        }
        Some(())
    }

    /// Cópia (parcial, em trechos de 128 bytes) de um bloco: árvore de extents ou pasta.
    fn buf_item(&mut self, it: &Item) -> Option<()> {
        let e = Endian { little: it.little };
        let fmt = it.regs.first()?;
        let len = usize::from(e.u16(fmt, 6)?).checked_mul(512)?;
        if len == 0 || len > 65536 {
            return None;
        }
        let words = usize::try_from(e.u32(fmt, 16)?).ok()?.min(64);
        let daddr = u64::try_from(e.u64(fmt, 8)?.cast_signed()).ok()?;
        let mut buf = vec![0u8; len];
        let mut chunks: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut regs = it.regs.iter().skip(1);
        let mut bit = 0usize;
        let nbits = words.checked_mul(32)?.min(len / 128);
        while bit < nbits {
            let set = |i: usize| -> bool { e.u32(fmt, 20 + (i / 32) * 4).is_some_and(|w| w & (1u32 << (i % 32)) != 0) };
            if !set(bit) {
                bit += 1;
                continue;
            }
            let mut end = bit;
            while end < nbits && set(end) {
                end += 1;
            }
            let reg = regs.next()?;
            let at = bit.checked_mul(128)?;
            let n = (end - bit).checked_mul(128)?.min(reg.len());
            buf.get_mut(at..at.checked_add(n)?)?.copy_from_slice(reg.get(..n)?);
            chunks.push((at, reg.get(..n)?.to_vec()));
            bit = end;
        }
        let head = chunks.first().filter(|c| c.0 == 0).and_then(|c| c.1.get(0..4));
        let bmap = matches!(head, Some(b"BMA3" | b"BMAP"));
        if (bmap || self.info.bufs.contains_key(&daddr)) && self.info.buf_bytes < MAX_BUF_BYTES {
            self.info.buf_bytes += chunks.iter().map(|c| c.1.len()).sum::<usize>();
            self.info.bufs.entry(daddr).or_default().push((self.seq, chunks));
            return Some(());
        }
        if !self.g.v5 {
            return None; // pasta v4: o bloco não diz a que pasta pertence
        }
        let dirbs = usize::try_from(self.g.dirbs).ok()?;
        if buf.len() != dirbs {
            return None;
        }
        let (mut live, mut dead) = (Vec::new(), Vec::new());
        parse_dir_block(&buf, self.g.ftype, 0, &mut live, &mut dead);
        for n in live.into_iter().chain(dead) {
            if self.info.names.len() < MAX_NAMES {
                self.info.names.push((self.seq, n));
            }
        }
        Some(())
    }
}

fn read_log(src: &dyn BlockSource, g: &Geo) -> Option<LogInfo> {
    if g.logstart == 0 {
        return None; // log externo: não está nesta fonte
    }
    let start = g.fsb_off(g.logstart)?;
    let len = g.logblocks.checked_mul(g.bs)?.min(MAX_LOG_BYTES);
    if len < 1024 || start.checked_add(len)? > src.len_bytes() {
        return None;
    }
    // Leitura circular dentro do log.
    let read_wrap = |at: u64, n: u64| -> Option<Vec<u8>> {
        let at = at % len;
        let first = n.min(len - at);
        let mut v = read(src, start.checked_add(at)?, first)?;
        if first < n {
            v.extend(read(src, start, n - first)?);
        }
        Some(v)
    };
    // 1) acha cabeçalhos de registro.
    let mut heads: Vec<(u64, u64)> = Vec::new(); // (lsn, posição)
    const CHUNK: u64 = 8 << 20;
    let mut at = 0u64;
    while at < len {
        let n = CHUNK.min(len - at);
        let chunk = read(src, start.checked_add(at)?, n)?;
        for (i, s) in chunk.chunks_exact(512).enumerate() {
            if s.get(0..4) == Some(&[0xFE, 0xED, 0xBA, 0xBE][..]) && be32(s, 12).is_some_and(|l| l > 0) {
                heads.push((be64(s, 16).unwrap_or(0), at + (i as u64) * 512));
            }
        }
        at += n;
    }
    heads.sort_unstable();
    let mut lr = LogReader { g, info: LogInfo::default(), seq: 0, start: 0 };
    let mut tids: HashMap<u32, Tid> = HashMap::new();
    for &(_, pos) in &heads {
        let Some(h) = read_wrap(pos, 512) else { continue };
        let (Some(cycle), Some(version), Some(hlen), Some(nops)) = (be32(&h, 4), be32(&h, 8), be32(&h, 12), be32(&h, 40)) else {
            continue;
        };
        let hsize = be32(&h, 320).unwrap_or(0);
        let nh = if version & 2 != 0 && hsize > 32768 { u64::from(hsize).div_ceil(32768) } else { 1 };
        let dlen = u64::from(hlen).div_ceil(512) * 512;
        if dlen > MAX_RECORD || nh > 8 {
            continue;
        }
        let Some(raw) = read_wrap(pos, nh * 512 + dlen) else { continue };
        let Some(hdrs) = raw.get(..usize::try_from(nh * 512).ok()?) else { continue };
        let mut data = raw.get(hdrs.len()..).unwrap_or_default().to_vec();
        // Desfaz o carimbo de ciclo de cada setor (e confere que o registro está inteiro).
        let mut whole = true;
        for (i, sec) in data.chunks_exact_mut(512).enumerate() {
            if be32(sec, 0) != Some(cycle) {
                whole = false;
                break;
            }
            let saved = if i < 64 { be::<4>(hdrs, 44 + 4 * i) } else { be::<4>(hdrs, (i / 64) * 512 + 4 + 4 * (i % 64)) };
            let (Some(saved), Some(dst)) = (saved, sec.get_mut(0..4)) else {
                whole = false;
                break;
            };
            dst.copy_from_slice(&saved);
        }
        if !whole {
            continue;
        }
        lr.info.records += 1;
        let data = data.get(..usize::try_from(hlen).ok()?).unwrap_or_default();
        let mut q = 0usize;
        for _ in 0..nops.min(100_000) {
            let (Some(tid), Some(olen), Some(&client), Some(&flags)) = (be32(data, q), be32(data, q + 4), data.get(q + 8), data.get(q + 9))
            else {
                break;
            };
            let olen = usize::try_from(olen).unwrap_or(usize::MAX);
            let Some(pay) = q.checked_add(12).and_then(|s| data.get(s..s.checked_add(olen)?)) else { break };
            q = q + 12 + olen;
            if client != 0x69 {
                continue;
            }
            if tids.len() > 100_000 {
                tids.clear();
            }
            let t = tids.entry(tid).or_default();
            if flags & 0x08 != 0 && t.open {
                if t.partial.len().saturating_add(pay.len()) <= 4 << 20 {
                    t.partial.extend_from_slice(pay);
                }
            } else {
                t.partial = pay.to_vec();
            }
            t.open = flags & 0x04 != 0;
            if !t.open && !t.partial.is_empty() {
                let reg = std::mem::take(&mut t.partial);
                lr.region(t, reg);
            }
            if flags & 0x02 != 0 {
                tids.remove(&tid); // fim da transação
            }
        }
    }
    Some(lr.info)
}

// ---------------------------------------------------------------------- varredura

struct Fs<'a> {
    src: &'a dyn BlockSource,
    g: Geo,
    res: ScanResult,
    /// Faixas de bytes em uso por arquivos vivos, para medir a confiança dos excluídos.
    used: Vec<(u64, u64)>,
    budget: u64,
    /// Cópias de blocos da árvore de extents no log e, ao ler um inode do log, até onde
    /// valem (antes da exclusão).
    bufs: BufLog,
    bound: Option<u64>,
}

impl Fs<'_> {
    fn push(&mut self, mut e: Entry) -> Option<usize> {
        if self.res.entries.len() >= MAX_ENTRIES {
            return None;
        }
        e.id = self.res.entries.len();
        let id = e.id;
        self.res.entries.push(e);
        Some(id)
    }

    fn inode(&self, ino: u64) -> Option<Inode> {
        let off = self.g.ino_off(ino)?;
        let b = read(self.src, off, self.g.isize)?;
        Inode::disk(&b, &self.g, ino)
    }

    /// Extents do arquivo (lista no inode ou árvore B+ de extents).
    fn extents(&mut self, i: &Inode) -> Vec<Extent> {
        let mut out = Vec::new();
        match i.fork_fmt {
            FMT_EXTENTS => {
                let n = usize::try_from(i.nextents).unwrap_or(usize::MAX).min(i.fork.len() / 16);
                out.extend((0..n).filter_map(|k| extent_at(&i.fork, k * 16)));
            }
            FMT_BTREE => {
                // No disco a raiz é um `bmdr` (nível, nº de registros); no log é a cópia
                // em memória, com o cabeçalho completo de bloco (BMA3/BMAP).
                let (hdr, at) = match i.fork.get(0..4) {
                    Some(b"BMA3") => (72usize, 4usize),
                    Some(b"BMAP") => (24, 4),
                    _ => (4, 0),
                };
                let level = be16(&i.fork, at).unwrap_or(0);
                let n = usize::from(be16(&i.fork, at + 2).unwrap_or(0));
                let maxrecs = i.fork.len().saturating_sub(hdr) / 16;
                if n <= maxrecs && level > 0 {
                    for k in 0..n {
                        if let Some(p) = be64(&i.fork, hdr + maxrecs * 8 + k * 8) {
                            self.btree(p, level - 1, &mut out, 0);
                        }
                    }
                }
            }
            _ => {}
        }
        out.retain(|e| e.count > 0);
        out.sort_by_key(|e| e.off);
        out
    }

    fn btree(&mut self, fsb: u64, level: u16, out: &mut Vec<Extent>, depth: usize) {
        if depth > 8 || out.len() >= MAX_EXTENTS || self.budget == 0 {
            return;
        }
        self.budget -= 1;
        let Some(off) = self.g.fsb_off(fsb) else { return };
        let Some(mut b) = read(self.src, off, self.g.bs) else { return };
        if let (Some(bound), Some(vers)) = (self.bound, self.bufs.get(&(off / 512))) {
            for (seq, chunks) in vers {
                if *seq >= bound {
                    break;
                }
                for (at, c) in chunks {
                    if let Some(dst) = at.checked_add(c.len()).and_then(|e| b.get_mut(*at..e)) {
                        dst.copy_from_slice(c);
                    }
                }
            }
        }
        let (hdr, ok) = match b.get(0..4) {
            Some(b"BMA3") => (72usize, true),
            Some(b"BMAP") => (24, true),
            _ => (0, false),
        };
        if !ok || be16(&b, 4) != Some(level) {
            return;
        }
        let n = usize::from(be16(&b, 6).unwrap_or(0));
        let maxrecs = (b.len() - hdr) / 16;
        if n > maxrecs {
            return;
        }
        for k in 0..n {
            if level == 0 {
                if let Some(e) = extent_at(&b, hdr + k * 16) {
                    out.push(e);
                }
            } else if let Some(p) = be64(&b, hdr + maxrecs * 8 + k * 8) {
                self.btree(p, level - 1, out, depth + 1);
            }
        }
    }

    fn runs(&self, exts: &[Extent], size: u64) -> Option<Vec<Run>> {
        let mut runs = Vec::new();
        let mut pos = 0u64;
        for e in exts {
            if pos >= size {
                break;
            }
            let start = e.off.checked_mul(self.g.bs)?;
            if start < pos {
                continue; // sobreposição (hostil)
            }
            if start > pos {
                runs.push(Run::Zero { len: (start - pos).min(size - pos) });
                pos = start.min(size);
                if pos >= size {
                    break;
                }
            }
            let len = e.count.checked_mul(self.g.bs)?.min(size - pos);
            if e.unwritten {
                runs.push(Run::Zero { len });
            } else {
                runs.push(Run::Data { offset: self.g.fsb_off(e.block)?, len });
            }
            pos = pos.checked_add(len)?;
        }
        if pos < size {
            runs.push(Run::Zero { len: size - pos });
        }
        Some(runs)
    }

    fn content(&mut self, i: &Inode) -> (Content, Vec<Extent>) {
        if i.fork_fmt == FMT_LOCAL {
            let n = usize::try_from(i.size).unwrap_or(usize::MAX).min(i.fork.len());
            return (Content::Inline(i.fork.get(..n).unwrap_or_default().to_vec()), Vec::new());
        }
        if i.size == 0 {
            return (Content::Runs(Vec::new()), Vec::new());
        }
        let exts = self.extents(i);
        match self.runs(&exts, i.size) {
            Some(r) => (Content::Runs(r), exts),
            None => (Content::None, exts),
        }
    }

    /// Entradas de uma pasta: (vivas, sobras de excluídas).
    fn dir_entries(&mut self, ino: u64, i: &Inode) -> (Vec<Name>, Vec<Name>) {
        let (mut live, mut dead) = (Vec::new(), Vec::new());
        if i.fork_fmt == FMT_LOCAL {
            let n = usize::try_from(i.size).unwrap_or(usize::MAX).min(i.fork.len());
            parse_sf(i.fork.get(..n).unwrap_or_default(), self.g.ftype, ino, &mut live);
            return (live, dead);
        }
        let exts = self.extents(i);
        let fpd = self.g.dirbs / self.g.bs; // blocos por bloco de pasta
        let leaf = DIR_LEAF_OFFSET / self.g.bs;
        let mut read_bytes = 0u64;
        for e in &exts {
            if e.off >= leaf || e.unwritten {
                continue;
            }
            let mut k = (fpd - e.off % fpd) % fpd; // alinha ao início de um bloco de pasta
            while k.saturating_add(fpd) <= e.count && e.off.saturating_add(k) < leaf {
                read_bytes = read_bytes.saturating_add(self.g.dirbs);
                if read_bytes > MAX_DIR_BYTES {
                    return (live, dead);
                }
                let off = e.block.checked_add(k).and_then(|b| self.g.fsb_off(b));
                if let Some(b) = off.and_then(|o| read(self.src, o, self.g.dirbs)) {
                    parse_dir_block(&b, self.g.ftype, ino, &mut live, &mut dead);
                }
                k += fpd;
            }
        }
        (live, dead)
    }

    fn mark_used(&mut self, exts: &[Extent]) {
        for e in exts {
            if let (Some(s), Some(l)) = (self.g.fsb_off(e.block), e.count.checked_mul(self.g.bs)) {
                self.used.push((s, s.saturating_add(l)));
            }
        }
    }

    fn overlaps_live(&self, exts: &[Extent]) -> bool {
        exts.iter().any(|e| {
            let (Some(s), Some(l)) = (self.g.fsb_off(e.block), e.count.checked_mul(self.g.bs)) else { return true };
            let end = s.saturating_add(l);
            let i = self.used.partition_point(|r| r.1 <= s);
            self.used.get(i).is_some_and(|r| r.0 < end)
        })
    }
}

fn entry(name: String, parent: Option<usize>, is_dir: bool, origin: Origin, src: &str) -> Entry {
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
        source: src.into(),
    }
}

pub fn scan(src: &dyn BlockSource) -> Option<ScanResult> {
    let sb = read(src, 0, 512)?;
    let g = Geo::parse(&sb)?;
    let mut fs = Fs { src, g, res: ScanResult::default(), used: Vec::new(), budget: 1 << 20, bufs: HashMap::new(), bound: None };
    if fs.g.len_bytes().is_none_or(|l| l > src.len_bytes()) {
        fs.res.warnings.push("o volume XFS é maior que a fonte: parte do conteúdo pode faltar".into());
    }
    let label = if fs.g.label.is_empty() { "[XFS]".to_string() } else { format!("[XFS] {}", fs.g.label) };
    let root = fs.push(entry(label, None, true, Origin::Live, "xfs"))?;

    // 1) árvore viva a partir da raiz.
    let mut live_dirs: HashMap<u64, usize> = HashMap::new();
    let mut live_inos: HashMap<u64, u32> = HashMap::new(); // inode -> geração
    let mut live_names: HashSet<(u64, String)> = HashSet::new();
    let mut dead: Vec<Name> = Vec::new();
    let rootino = fs.g.rootino;
    live_dirs.insert(rootino, root);
    if let Some(r) = fs.inode(rootino) {
        live_inos.insert(rootino, r.gen);
    }
    let mut stack = vec![(rootino, root, 0usize)];
    while let Some((dino, did, depth)) = stack.pop() {
        let Some(d) = fs.inode(dino) else { continue };
        if !d.is_dir() {
            continue;
        }
        let (names, gone) = fs.dir_entries(dino, &d);
        dead.extend(gone);
        for n in names {
            live_names.insert((n.parent, n.name.clone()));
            let Some(child) = fs.inode(n.child) else { continue };
            if child.mode == 0 {
                continue;
            }
            live_inos.insert(n.child, child.gen);
            if child.is_dir() {
                if live_dirs.contains_key(&n.child) || depth >= MAX_DEPTH {
                    continue; // ciclo (hostil) ou profundo demais
                }
                let mut e = entry(n.name, Some(did), true, Origin::Live, "xfs");
                e.mtime = child.mtime;
                let Some(id) = fs.push(e) else { break };
                live_dirs.insert(n.child, id);
                stack.push((n.child, id, depth + 1));
            } else if child.is_reg() {
                let (content, exts) = fs.content(&child);
                fs.mark_used(&exts);
                let mut e = entry(n.name, Some(did), false, Origin::Live, "xfs");
                e.size = child.size;
                e.mtime = child.mtime;
                e.content = content;
                if fs.push(e).is_none() {
                    break;
                }
            }
        }
    }
    fs.used.sort_unstable();

    // 2) log.
    let mut log = match read_log(src, &fs.g) {
        Some(l) => l,
        None => {
            fs.res.warnings.push("log do XFS não lido: excluídos só pelas sobras nas pastas, sem conteúdo".into());
            LogInfo::default()
        }
    };

    fs.bufs = std::mem::take(&mut log.bufs);
    let bound = |ino: &u64| Some(log.unlinked.get(ino).copied().unwrap_or(u64::MAX));

    // 3) candidatos a excluído: o nome mais recente de cada inode.
    let mut cands: HashMap<u64, (u64, Name)> = HashMap::new();
    let add = |seq: u64, n: Name, cands: &mut HashMap<u64, (u64, Name)>| {
        if n.child == 0 || live_names.contains(&(n.parent, n.name.clone())) && live_inos.contains_key(&n.child) {
            return;
        }
        match cands.get(&n.child) {
            Some((s, _)) if *s >= seq => {}
            _ => {
                cands.insert(n.child, (seq, n));
            }
        }
    };
    for (seq, n) in &log.names {
        add(*seq, n.clone(), &mut cands);
    }
    for n in dead {
        add(u64::MAX - 1, n, &mut cands);
    }
    // Pastas excluídas com blocos próprios: as entradas delas também são excluídas.
    let dead_dirs: Vec<(u64, u64, Inode)> = log
        .inodes
        .iter()
        .filter(|(ino, (_, i))| i.is_dir() && i.fork_fmt != FMT_LOCAL && !live_dirs.contains_key(ino))
        .map(|(ino, (s, i))| (*ino, *s, i.clone()))
        .collect();
    for (ino, seq, i) in dead_dirs {
        fs.bound = bound(&ino);
        let (a, b) = fs.dir_entries(ino, &i);
        fs.bound = None;
        for n in a.into_iter().chain(b) {
            add(seq, n, &mut cands);
        }
    }
    // Ainda vivo (mesmo inode e mesma geração): renomeado ou outro link, não excluído.
    cands.retain(|ino, _| match (live_inos.get(ino), log.inodes.get(ino)) {
        (Some(_), None) => false,
        (Some(g), Some((_, i))) => *g != i.gen,
        _ => true,
    });

    let orphans = fs.push(entry("[Órfãos]".into(), Some(root), true, Origin::Orphan, "xfs"))?;
    let is_dir_cand = |ino: &u64, n: &Name| match log.inodes.get(ino) {
        Some((_, i)) => i.is_dir(),
        None => n.ftype == 2,
    };

    // 4) pastas excluídas, pais antes dos filhos.
    let mut dead_dir_ids: HashMap<u64, usize> = HashMap::new();
    let mut pending: Vec<u64> = cands.iter().filter(|(i, (_, n))| is_dir_cand(i, n)).map(|(i, _)| *i).collect();
    pending.sort_unstable();
    loop {
        let before = pending.len();
        let mut rest = Vec::new();
        for ino in pending {
            let Some((_, n)) = cands.get(&ino) else { continue };
            let parent = live_dirs.get(&n.parent).or_else(|| dead_dir_ids.get(&n.parent)).copied();
            let waits = parent.is_none() && cands.get(&n.parent).is_some_and(|(_, p)| is_dir_cand(&n.parent, p));
            if waits {
                rest.push(ino);
                continue;
            }
            let mut e = entry(n.name.clone(), Some(parent.unwrap_or(orphans)), true, Origin::Deleted, "xfs");
            if parent.is_none() {
                e.origin = Origin::Orphan;
            }
            e.mtime = log.inodes.get(&ino).and_then(|(_, i)| i.mtime);
            let Some(id) = fs.push(e) else { break };
            dead_dir_ids.insert(ino, id);
        }
        if rest.is_empty() {
            break;
        }
        if rest.len() == before {
            // Ciclo entre pastas excluídas (hostil): a primeira vai para os órfãos.
            if let Some(&first) = rest.first() {
                if let Some((_, n)) = cands.get_mut(&first) {
                    n.parent = u64::MAX;
                }
            }
        }
        pending = rest;
    }

    // 5) arquivos excluídos (com nome) e inodes do log sem nome.
    let mut placeholder: HashMap<u64, usize> = HashMap::new();
    let mut files: Vec<(u64, Option<Name>)> =
        cands.iter().filter(|(i, (_, n))| !is_dir_cand(i, n)).map(|(i, (_, n))| (*i, Some(n.clone()))).collect();
    for (ino, (_, i)) in &log.inodes {
        if i.is_reg() && !cands.contains_key(ino) && live_inos.get(ino).is_none_or(|g| *g != i.gen) {
            files.push((*ino, None));
        }
    }
    files.sort_by_key(|f| f.0);
    let mut no_content = 0usize;
    for (ino, n) in files {
        let logged = log.inodes.get(&ino).map(|(_, i)| i.clone());
        if logged.as_ref().is_some_and(|i| !i.is_reg()) {
            continue; // link simbólico, dispositivo...
        }
        let (parent, name, origin) = match &n {
            Some(n) => match live_dirs.get(&n.parent).or_else(|| dead_dir_ids.get(&n.parent)) {
                Some(&p) => (p, n.name.clone(), Origin::Deleted),
                None => {
                    let p = match placeholder.get(&n.parent) {
                        Some(&p) => p,
                        None => {
                            let e = entry(format!("inode_{}", n.parent), Some(orphans), true, Origin::Orphan, "xfs");
                            let Some(p) = fs.push(e) else { break };
                            placeholder.insert(n.parent, p);
                            p
                        }
                    };
                    (p, n.name.clone(), Origin::Orphan)
                }
            },
            None => (orphans, format!("inode_{ino}"), Origin::Orphan),
        };
        let mut e = entry(name, Some(parent), false, origin, "xfs");
        match logged {
            Some(i) => {
                fs.bound = bound(&ino);
                let (content, exts) = fs.content(&i);
                fs.bound = None;
                e.size = i.size;
                e.mtime = i.mtime;
                e.confidence = if matches!(content, Content::None) || fs.overlaps_live(&exts) { Confidence::Low } else { Confidence::High };
                e.content = content;
            }
            None => {
                no_content += 1;
                e.confidence = Confidence::Low;
            }
        }
        if fs.push(e).is_none() {
            break;
        }
    }
    if no_content > 0 {
        fs.res.warnings.push(format!(
            "{no_content} arquivo(s) excluído(s) do XFS sem cópia no log: aparecem só com o nome (use a varredura profunda)"
        ));
    }
    Some(fs.res)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::identity_op)]
mod tests {
    use super::*;

    #[test]
    fn extent_record_decodes() {
        // startoff 5, startblock 0x12345, count 7, sem "unwritten".
        let l0: u64 = (5u64 << 9) | (0x12345u64 >> 43);
        let l1: u64 = ((0x12345u64 & ((1 << 43) - 1)) << 21) | 7;
        let mut b = l0.to_be_bytes().to_vec();
        b.extend(l1.to_be_bytes());
        assert_eq!(extent_at(&b, 0), Some(Extent { off: 5, block: 0x12345, count: 7, unwritten: false }));
    }

    #[test]
    fn rejects_garbage_superblock() {
        let mut b = vec![0u8; 512];
        b[0..4].copy_from_slice(b"XFSB");
        assert!(Geo::parse(&b).is_none());
    }

    #[test]
    fn deleted_entry_survives_in_free_space() {
        // Bloco de dados v5 (XDD3) com uma entrada viva e uma excluída.
        let mut b = vec![0u8; 4096];
        b[0..4].copy_from_slice(b"XDD3");
        let mut put = |at: usize, ino: u64, name: &[u8], dead: bool| -> usize {
            let size = round8(8 + 1 + name.len() + 1 + 2).unwrap();
            b[at..at + 8].copy_from_slice(&ino.to_be_bytes());
            b[at + 8] = u8::try_from(name.len()).unwrap();
            b[at + 9..at + 9 + name.len()].copy_from_slice(name);
            b[at + 9 + name.len()] = 1;
            b[at + size - 2..at + size].copy_from_slice(&u16::try_from(at).unwrap().to_be_bytes());
            if dead {
                b[at..at + 2].copy_from_slice(&[0xFF, 0xFF]);
                b[at + 2..at + 4].copy_from_slice(&u16::try_from(size).unwrap().to_be_bytes());
            }
            at + size
        };
        let next = put(64, 1234, b"vivo.txt", false);
        let end = put(next, 5678, b"apagado.jpg", true);
        // O resto do bloco é espaço livre.
        b[end..end + 2].copy_from_slice(&[0xFF, 0xFF]);
        b[end + 2..end + 4].copy_from_slice(&u16::try_from(4096 - end).unwrap().to_be_bytes());
        b[4094..4096].copy_from_slice(&u16::try_from(end).unwrap().to_be_bytes());
        let (mut live, mut dead) = (Vec::new(), Vec::new());
        parse_dir_block(&b, true, 99, &mut live, &mut dead);
        assert_eq!(live.len(), 1);
        assert_eq!((live[0].name.as_str(), live[0].child), ("vivo.txt", 1234));
        assert_eq!(dead.len(), 1);
        assert_eq!((dead[0].name.as_str(), dead[0].child, dead[0].parent), ("apagado.jpg", 5678, 99));
    }

    #[test]
    fn short_form_dir() {
        // count=1, i8count=0, pai=128, "a.txt" -> 131, ftype 1.
        let mut d = vec![1u8, 0, 0, 0, 0, 128, 5, 0, 0x60];
        d.extend_from_slice(b"a.txt");
        d.push(1);
        d.extend_from_slice(&131u32.to_be_bytes());
        let mut out = Vec::new();
        assert_eq!(parse_sf(&d, true, 7, &mut out), Some(128));
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].name.as_str(), out[0].child, out[0].ftype), ("a.txt", 131, 1));
    }
}
