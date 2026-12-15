//! LVM2: rótulo do volume físico (PV), área de metadados em texto e volumes lógicos (LV)
//! lineares, em faixas (striped), espelhados (mirror/raid1) e RAID 4/5/6/10 do dm-raid.

use std::collections::HashMap;
use std::sync::Arc;

use rk_block::{BlockSource, ReadError, SourceInfo};

use crate::{Layout, Level, Params, RaidSource};

/// Valor inicial do CRC do LVM (CRC-32 refletido sem XOR final).
const CRC_INIT: u32 = 0xF597_A6CF;
const MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
/// Limites contra metadados hostis.
const MAX_TEXT: u64 = 4 << 20;
const MAX_DEPTH: usize = 16;
const MAX_NODES: usize = 200_000;
const MAX_AREAS: usize = 16;
const MAX_NEST: usize = 4;
/// Volumes (internos inclusive) montados ao abrir um LV e segmentos de cada um.
const MAX_BUILDS: usize = 1024;
const MAX_SEGS: usize = 65_536;
/// Maior volume lógico aceito (limite do LVM2: 8 EiB).
const MAX_LV: u64 = 8 << 60;

fn crc(data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new_with_initial(CRC_INIT ^ 0xFFFF_FFFF);
    h.update(data);
    h.finalize() ^ 0xFFFF_FFFF
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)?.try_into().ok().map(u32::from_le_bytes)
}

fn u64le(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)?.try_into().ok().map(u64::from_le_bytes)
}

// ------------------------------------------------------------------ texto

/// Valor da configuração em texto do LVM.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Str(String),
    Num(i64),
    List(Vec<Node>),
    Sec(Vec<(String, Node)>),
}

impl Node {
    pub fn get(&self, k: &str) -> Option<&Node> {
        match self {
            Node::Sec(v) => v.iter().find(|(n, _)| n == k).map(|(_, x)| x),
            _ => None,
        }
    }

    pub fn num(&self, k: &str) -> Option<i64> {
        match self.get(k)? {
            Node::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn unum(&self, k: &str) -> Option<u64> {
        u64::try_from(self.num(k)?).ok()
    }

    pub fn text(&self, k: &str) -> Option<&str> {
        match self.get(k)? {
            Node::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn list(&self, k: &str) -> &[Node] {
        match self.get(k) {
            Some(Node::List(l)) => l,
            _ => &[],
        }
    }

    pub fn sections(&self) -> impl Iterator<Item = (&str, &Node)> {
        let v: &[(String, Node)] = match self {
            Node::Sec(v) => v,
            _ => &[],
        };
        v.iter().filter(|(_, n)| matches!(n, Node::Sec(_))).map(|(k, n)| (k.as_str(), n))
    }

    fn has_flag(&self, k: &str, flag: &str) -> bool {
        self.list(k).iter().any(|n| matches!(n, Node::Str(s) if s == flag))
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn skip(&mut self) {
        while let Some(&c) = self.s.get(self.i) {
            if c == b'#' {
                while self.s.get(self.i).is_some_and(|&c| c != b'\n') {
                    self.i += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip();
        self.s.get(self.i).copied()
    }

    fn ident(&mut self) -> Option<String> {
        self.skip();
        let start = self.i;
        while self.s.get(self.i).is_some_and(|&c| c.is_ascii_alnum_or(b"_.-+")) {
            self.i += 1;
        }
        (self.i > start).then(|| String::from_utf8_lossy(self.s.get(start..self.i).unwrap_or_default()).into_owned())
    }

    fn count(&mut self) -> Option<()> {
        self.nodes += 1;
        (self.nodes <= MAX_NODES).then_some(())
    }

    fn value(&mut self, depth: usize) -> Option<Node> {
        self.count()?;
        match self.peek()? {
            b'"' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    let c = *self.s.get(self.i)?;
                    self.i += 1;
                    match c {
                        b'"' => break,
                        b'\\' => {
                            out.push(*self.s.get(self.i)?);
                            self.i += 1;
                        }
                        _ => out.push(c),
                    }
                }
                Some(Node::Str(String::from_utf8_lossy(&out).into_owned()))
            }
            b'[' => {
                if depth >= MAX_DEPTH {
                    return None;
                }
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    match self.peek()? {
                        b']' => {
                            self.i += 1;
                            break;
                        }
                        b',' => self.i += 1,
                        _ => v.push(self.value(depth + 1)?),
                    }
                }
                Some(Node::List(v))
            }
            _ => {
                let w = self.ident()?;
                Some(w.parse::<i64>().map(Node::Num).unwrap_or(Node::Str(w)))
            }
        }
    }

    /// Corpo de uma seção (até `}` ou o fim).
    fn section(&mut self, depth: usize) -> Option<Node> {
        if depth >= MAX_DEPTH {
            return None;
        }
        let mut v = Vec::new();
        loop {
            match self.peek() {
                None => break,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                _ => {}
            }
            let k = self.ident()?;
            self.count()?;
            match self.peek()? {
                b'{' => {
                    self.i += 1;
                    v.push((k, self.section(depth + 1)?));
                }
                b'=' => {
                    self.i += 1;
                    v.push((k, self.value(depth + 1)?));
                }
                _ => return None,
            }
        }
        Some(Node::Sec(v))
    }
}

trait IdentByte {
    fn is_ascii_alnum_or(&self, extra: &[u8]) -> bool;
}

impl IdentByte for u8 {
    fn is_ascii_alnum_or(&self, extra: &[u8]) -> bool {
        self.is_ascii_alphanumeric() || extra.contains(self)
    }
}

/// Interpreta o texto dos metadados (limites de profundidade e de tamanho).
pub fn parse_text(s: &[u8]) -> Option<Node> {
    // O LVM grava o texto terminado em NUL.
    let s = s.split(|&c| c == 0).next().unwrap_or_default();
    let mut p = Parser { s, i: 0, nodes: 0 };
    p.section(0)
}

// ------------------------------------------------------------------ PV

/// Volume físico com os metadados do VG mais recentes que ele traz.
#[derive(Clone)]
pub struct Pv {
    /// UUID do PV (32 caracteres, sem hífens).
    pub uuid: String,
    pub src: Arc<dyn BlockSource>,
    /// Nome do VG e a seção dele.
    pub vg: Option<(String, Node)>,
}

/// Lê o rótulo LVM2 (setores 0 a 3) e a área de metadados de um PV.
pub fn probe(src: Arc<dyn BlockSource>) -> Option<Pv> {
    let mut head = vec![0u8; 2048];
    let n = src.read_at(0, &mut head).ok()?;
    head.truncate(n);
    let (sector, label) = head.chunks(512).enumerate().find(|(_, s)| s.starts_with(b"LABELONE"))?;
    if u64le(label, 8)? != sector as u64 || crc(label.get(20..512)?) != u32le(label, 16)? || label.get(24..32)? != b"LVM2 001" {
        return None;
    }
    let off = u32le(label, 20)? as usize;
    let ph = label.get(off..)?;
    let uuid = String::from_utf8_lossy(ph.get(..32)?).into_owned();
    // Listas de áreas: dados e depois metadados, cada uma terminada por (0, 0).
    let mut at = 40usize;
    let mut lists: [Vec<(u64, u64)>; 2] = [Vec::new(), Vec::new()];
    for list in &mut lists {
        loop {
            let (o, s) = (u64le(ph, at)?, u64le(ph, at + 8)?);
            at += 16;
            if o == 0 && s == 0 {
                break;
            }
            if list.len() >= MAX_AREAS {
                return None;
            }
            list.push((o, s));
        }
    }
    let mut best: Option<(i64, String, Node)> = None;
    for &(mda, _) in &lists[1] {
        if let Some((name, node)) = read_mda(src.as_ref(), mda) {
            let seq = node.num("seqno").unwrap_or(0);
            if best.as_ref().is_none_or(|b| seq > b.0) {
                best = Some((seq, name, node));
            }
        }
    }
    Some(Pv { uuid, src, vg: best.map(|(_, n, v)| (n, v)) })
}

fn read_mda(src: &dyn BlockSource, mda: u64) -> Option<(String, Node)> {
    let mut h = vec![0u8; 512];
    src.read_exact_at(mda, &mut h).ok()?;
    if h.get(4..20)? != MDA_MAGIC || crc(h.get(4..512)?) != u32le(&h, 0)? {
        return None;
    }
    let (start, size) = (u64le(&h, 24)?, u64le(&h, 32)?);
    if start != mda || size <= 512 {
        return None;
    }
    let (off, len, sum) = (u64le(&h, 40)?, u64le(&h, 48)?, u32le(&h, 56)?);
    if off == 0 || len == 0 || len > MAX_TEXT || off >= size {
        return None;
    }
    // Buffer circular: o que passa do fim continua logo depois do cabeçalho.
    let mut text = vec![0u8; usize::try_from(len).ok()?];
    let first = len.min(size - off);
    let (a, b) = text.split_at_mut(usize::try_from(first).ok()?);
    src.read_exact_at(mda.checked_add(off)?, a).ok()?;
    if !b.is_empty() {
        src.read_exact_at(mda.checked_add(512)?, b).ok()?;
    }
    if crc(&text) != sum {
        return None;
    }
    let root = parse_text(&text)?;
    // A primeira seção é o VG.
    let (name, vg) = root.sections().next()?;
    Some((name.to_string(), vg.clone()))
}

// ------------------------------------------------------------------ LV

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvInfo {
    pub vg: String,
    pub name: String,
    pub size: u64,
    /// Tipos dos segmentos ("linear", "striped", "raid5"...).
    pub kind: String,
}

/// Grupos de volumes achados (com os metadados mais recentes de cada um).
fn groups(pvs: &[Pv]) -> HashMap<String, (String, Node)> {
    let mut g: HashMap<String, (String, Node)> = HashMap::new();
    for pv in pvs {
        let Some((name, node)) = &pv.vg else { continue };
        let id = node.text("id").unwrap_or(name).to_string();
        let seq = node.num("seqno").unwrap_or(0);
        if g.get(&id).is_none_or(|(_, n)| seq > n.num("seqno").unwrap_or(0)) {
            g.insert(id, (name.clone(), node.clone()));
        }
    }
    g
}

fn seg_type(seg: &Node) -> String {
    let t = seg.text("type").unwrap_or("?");
    if t == "striped" && seg.unum("stripe_count") == Some(1) {
        "linear".into()
    } else {
        t.to_string()
    }
}

/// Volumes lógicos visíveis.
pub fn logical_volumes(pvs: &[Pv]) -> Vec<LvInfo> {
    let mut out = Vec::new();
    for (name, vg) in groups(pvs).values() {
        let ext = vg.unum("extent_size").unwrap_or(0).saturating_mul(512);
        let Some(lvs) = vg.get("logical_volumes") else { continue };
        for (lv, node) in lvs.sections() {
            if !node.has_flag("status", "VISIBLE") {
                continue;
            }
            let segs: Vec<&Node> = node.sections().map(|(_, s)| s).collect();
            let extents: u64 = segs.iter().map(|s| s.unum("extent_count").unwrap_or(0)).fold(0, u64::saturating_add);
            let mut kinds: Vec<String> = segs.iter().map(|s| seg_type(s)).collect();
            kinds.dedup();
            out.push(LvInfo { vg: name.clone(), name: lv.to_string(), size: extents.saturating_mul(ext), kind: kinds.join("+") });
        }
    }
    out.sort_by(|a, b| (&a.vg, &a.name).cmp(&(&b.vg, &b.name)));
    out
}

enum Map {
    /// Faixas (linear = 1 faixa): tamanho da faixa e, por faixa, (dispositivo, início).
    Striped { stripe: u64, areas: Vec<Option<(Arc<dyn BlockSource>, u64)>> },
    /// Outro volume (RAID montado, imagem de espelho), a partir de um offset.
    Dev(Arc<dyn BlockSource>, u64),
}

struct Seg {
    start: u64,
    len: u64,
    map: Map,
}

/// Volume lógico montado.
pub struct LvSource {
    segs: Vec<Seg>,
    len: u64,
    label: String,
    base: Arc<dyn BlockSource>,
}

struct Ctx<'a> {
    vg: &'a Node,
    ext: u64,
    pvs: HashMap<String, (Arc<dyn BlockSource>, u64)>,
    warnings: Vec<String>,
    builds: usize,
}

/// Abre o LV `lv` do VG `vg` (nome). Devolve a fonte e avisos (PV ausente…).
pub fn open(pvs: &[Pv], vg: &str, lv: &str) -> Result<(Arc<dyn BlockSource>, Vec<String>), String> {
    let g = groups(pvs);
    let (_, node) = g.values().find(|(n, _)| n == vg).ok_or_else(|| format!("grupo de volumes {vg} não encontrado"))?;
    let ext = node.unum("extent_size").filter(|&e| e > 0).ok_or("extent_size ausente")?.checked_mul(512).ok_or("extent_size inválido")?;
    let mut map = HashMap::new();
    for (name, pvn) in node.get("physical_volumes").map(|p| p.sections().collect::<Vec<_>>()).unwrap_or_default() {
        let id: String = pvn.text("id").unwrap_or("").chars().filter(|c| *c != '-').collect();
        let pe = pvn.unum("pe_start").unwrap_or(0).saturating_mul(512);
        if let Some(pv) = pvs.iter().find(|p| p.uuid == id) {
            map.insert(name.to_string(), (Arc::clone(&pv.src), pe));
        }
    }
    let mut cx = Ctx { vg: node, ext, pvs: map, warnings: Vec::new(), builds: 0 };
    let src = build(&mut cx, lv, 0)?;
    let mut w = cx.warnings;
    w.dedup();
    Ok((src, w))
}

fn build(cx: &mut Ctx, lv: &str, depth: usize) -> Result<Arc<dyn BlockSource>, String> {
    if depth > MAX_NEST {
        return Err("volumes lógicos aninhados demais".into());
    }
    cx.builds += 1;
    if cx.builds > MAX_BUILDS {
        return Err("volumes lógicos internos demais".into());
    }
    let node = cx.vg.get("logical_volumes").and_then(|l| l.get(lv)).ok_or_else(|| format!("volume lógico {lv} não encontrado"))?.clone();
    let mut segs = Vec::new();
    let mut base: Option<Arc<dyn BlockSource>> = None;
    for (_, seg) in node.sections() {
        let start = seg.unum("start_extent").ok_or("segmento sem start_extent")?.checked_mul(cx.ext).ok_or("segmento fora do limite")?;
        let count = seg.unum("extent_count").filter(|&c| c > 0).ok_or("segmento sem extent_count")?;
        let len = count.checked_mul(cx.ext).ok_or("segmento grande demais")?;
        if start.checked_add(len).is_none_or(|e| e > MAX_LV) || segs.len() >= MAX_SEGS {
            return Err("segmento grande demais".into());
        }
        let ty = seg.text("type").unwrap_or("");
        let map = match ty {
            "striped" => {
                let stripes = seg.list("stripes");
                let n = seg.unum("stripe_count").unwrap_or(1);
                if n == 0 || n > crate::MAX_MEMBERS as u64 || stripes.len() as u64 != n * 2 {
                    return Err(format!("{lv}: lista de faixas inválida"));
                }
                let stripe = if n > 1 {
                    seg.unum("stripe_size")
                        .filter(|&s| s > 0)
                        .ok_or("stripe_size ausente")?
                        .checked_mul(512)
                        .ok_or("stripe_size inválido")?
                } else {
                    0
                };
                let mut areas = Vec::new();
                for pair in stripes.chunks(2) {
                    let (Some(Node::Str(pv)), Some(Node::Num(pe))) = (pair.first(), pair.get(1)) else {
                        return Err(format!("{lv}: faixa inválida"));
                    };
                    let pe = u64::try_from(*pe).map_err(|_| "extent negativo")?;
                    match cx.pvs.get(pv) {
                        Some((src, pe_start)) => {
                            let at = pe.checked_mul(cx.ext).and_then(|x| x.checked_add(*pe_start)).ok_or("extent fora do limite")?;
                            base.get_or_insert_with(|| Arc::clone(src));
                            areas.push(Some((Arc::clone(src), at)));
                        }
                        None => {
                            cx.warnings.push(format!("volume físico {pv} ausente: partes de {lv} serão lidas como zeros"));
                            areas.push(None);
                        }
                    }
                }
                Map::Striped { stripe, areas }
            }
            "mirror" => {
                let imgs = seg.list("mirrors");
                let mut legs = Vec::new();
                for pair in imgs.chunks(2) {
                    if let (Some(Node::Str(name)), Some(Node::Num(off))) = (pair.first(), pair.get(1)) {
                        let off = u64::try_from(*off).map_err(|_| "extent negativo")?.checked_mul(cx.ext).ok_or("extent fora do limite")?;
                        match build(cx, name, depth + 1) {
                            Ok(s) => legs.push((s, off)),
                            Err(e) => cx.warnings.push(format!("{name}: {e}")),
                        }
                    }
                }
                let (s, off) = legs.into_iter().next().ok_or_else(|| format!("{lv}: nenhuma cópia do espelho disponível"))?;
                base.get_or_insert_with(|| Arc::clone(&s));
                Map::Dev(s, off)
            }
            t if t.starts_with("raid") => {
                let raid = raid_seg(cx, lv, seg, t, depth)?;
                base.get_or_insert_with(|| Arc::clone(&raid));
                Map::Dev(raid, 0)
            }
            other => return Err(format!("{lv}: segmento do tipo \"{other}\" não suportado (thin, cache, snapshot e VDO ficam de fora)")),
        };
        segs.push(Seg { start, len, map });
    }
    if segs.is_empty() {
        return Err(format!("{lv}: sem segmentos"));
    }
    segs.sort_by_key(|s| s.start);
    let len = segs.iter().map(|s| s.start.saturating_add(s.len)).max().unwrap_or(0);
    let base = base.ok_or_else(|| format!("{lv}: nenhum volume físico disponível"))?;
    Ok(Arc::new(LvSource { segs, len, label: format!("LVM {lv}"), base }))
}

/// Segmento RAID do dm-raid: monta os `rimage` como membros de um RAID do md.
fn raid_seg(cx: &mut Ctx, lv: &str, seg: &Node, ty: &str, depth: usize) -> Result<Arc<dyn BlockSource>, String> {
    let names: Vec<String> = seg.list("raids").iter().filter_map(|n| if let Node::Str(s) = n { Some(s.clone()) } else { None }).collect();
    let images: Vec<&String> = names.iter().filter(|n| !n.contains("_rmeta_")).collect();
    let metas: Vec<&String> = names.iter().filter(|n| n.contains("_rmeta_")).collect();
    let n = images.len();
    if n == 0 || n > crate::MAX_MEMBERS {
        return Err(format!("{lv}: lista de imagens RAID inválida"));
    }
    let (level, layout, q_last) = match ty {
        "raid0" | "raid0_meta" => (Level::Raid0, Layout::LeftSymmetric, false),
        "raid1" => (Level::Raid1, Layout::LeftSymmetric, false),
        "raid10" => (Level::Raid10, Layout::LeftSymmetric, false),
        "raid4" | "raid5_n" => (Level::Raid4, Layout::ParityN, false),
        "raid5" | "raid5_ls" => (Level::Raid5, Layout::LeftSymmetric, false),
        "raid5_rs" => (Level::Raid5, Layout::RightSymmetric, false),
        "raid5_la" => (Level::Raid5, Layout::LeftAsymmetric, false),
        "raid5_ra" => (Level::Raid5, Layout::RightAsymmetric, false),
        "raid6" | "raid6_zr" => (Level::Raid6, Layout::RotatingZeroRestart, false),
        "raid6_nr" => (Level::Raid6, Layout::RotatingNRestart, false),
        "raid6_nc" => (Level::Raid6, Layout::RotatingNContinue, false),
        "raid6_n_6" => (Level::Raid6, Layout::ParityN, false),
        "raid6_ls_6" => (Level::Raid6, Layout::LeftSymmetric, true),
        "raid6_rs_6" => (Level::Raid6, Layout::RightSymmetric, true),
        "raid6_la_6" => (Level::Raid6, Layout::LeftAsymmetric, true),
        "raid6_ra_6" => (Level::Raid6, Layout::RightAsymmetric, true),
        other => return Err(format!("{lv}: RAID do tipo \"{other}\" não suportado")),
    };
    let chunk = seg.unum("stripe_size").unwrap_or(0).saturating_mul(512);
    let mut p = Params::new(level, if level == Level::Raid1 { 0 } else { chunk }, layout, n);
    p.q_last = q_last;
    if level == Level::Raid10 {
        p.copies = u32::try_from(seg.unum("data_copies").unwrap_or(2)).unwrap_or(2);
    }
    let mut members = Vec::with_capacity(n);
    for (i, name) in images.iter().enumerate() {
        match build(cx, name, depth + 1) {
            Ok(s) => members.push(Some(s)),
            Err(e) => {
                cx.warnings.push(format!("{name}: {e}"));
                members.push(None);
            }
        }
        // Início dos dados na imagem: superbloco do dm-raid no rmeta (versão 1.9+).
        if let Some(meta) = metas.get(i) {
            if let Ok(m) = build(cx, meta, depth + 1) {
                if let Some(off) = dm_raid_data_offset(m.as_ref()) {
                    if let Some(o) = p.offsets.get_mut(i) {
                        *o = off;
                    }
                }
            }
        }
    }
    let r = RaidSource::new(members, p, &format!("LVM {lv}"))?;
    if !r.complete() {
        cx.warnings.push(format!("{lv}: faltam imagens RAID demais; partes serão lidas como zeros"));
    }
    Ok(Arc::new(r))
}

/// `data_offset` do superbloco do dm-raid (`dm_raid_superblock`, só com o recurso 1.9.0).
fn dm_raid_data_offset(meta: &dyn BlockSource) -> Option<u64> {
    let mut b = vec![0u8; 512];
    meta.read_exact_at(0, &mut b).ok()?;
    if u32le(&b, 0)? != 0x6452_6D44 || u32le(&b, 4)? & 1 == 0 {
        return None;
    }
    u64le(&b, 84)?.checked_mul(512)
}

impl LvSource {
    fn piece(&self, pos: u64, out: &mut [u8]) -> Result<(), ReadError> {
        let Some(seg) = self.segs.iter().find(|s| pos >= s.start && pos - s.start < s.len) else {
            out.fill(0);
            return Ok(());
        };
        let o = pos - seg.start;
        match &seg.map {
            Map::Dev(d, base) => {
                let at = base.checked_add(o).ok_or(ReadError::Overflow)?;
                d.read_exact_at(at, out)
            }
            Map::Striped { stripe, areas } => {
                let (idx, within) = if *stripe == 0 || areas.len() <= 1 {
                    (0, o)
                } else {
                    let c = o / stripe;
                    let n = areas.len() as u64;
                    (usize::try_from(c % n).unwrap_or(usize::MAX), (c / n) * stripe + o % stripe)
                };
                match areas.get(idx) {
                    Some(Some((d, at))) => d.read_exact_at(at.checked_add(within).ok_or(ReadError::Overflow)?, out),
                    _ => {
                        out.fill(0);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Bytes até o próximo limite (fim do segmento ou da faixa).
    fn span(&self, pos: u64) -> u64 {
        let Some(seg) = self.segs.iter().find(|s| pos >= s.start && pos - s.start < s.len) else {
            return self.segs.iter().map(|s| s.start).filter(|&s| s > pos).min().unwrap_or(self.len).saturating_sub(pos).max(1);
        };
        let left = seg.start + seg.len - pos;
        match &seg.map {
            Map::Striped { stripe, areas } if *stripe > 0 && areas.len() > 1 => left.min(stripe - (pos - seg.start) % stripe),
            _ => left,
        }
    }
}

impl BlockSource for LvSource {
    fn sector_size(&self) -> u32 {
        self.base.sector_size()
    }

    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        if offset > self.len {
            return Err(ReadError::OutOfRange { offset, len: self.len });
        }
        let want = usize::try_from((self.len - offset).min(buf.len() as u64)).map_err(|_| ReadError::Overflow)?;
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let k = usize::try_from(self.span(pos)).unwrap_or(usize::MAX).min(want - done);
            self.piece(pos, buf.get_mut(done..done + k).ok_or(ReadError::Overflow)?)?;
            done += k;
        }
        Ok(want)
    }

    fn info(&self) -> SourceInfo {
        let b = self.base.info();
        SourceInfo { path: self.label.clone(), len_bytes: self.len, model: None, serial: None, ..b }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn parses_lvm_text() {
        let t = br#"vg0 {
id = "abc"
seqno = 3 # comment
status = ["READ", "WRITE"]
logical_volumes {
lv1 {
status = ["VISIBLE"]
segment1 { start_extent = 0
extent_count = 2
type = "striped"
stripe_count = 1
stripes = [ "pv0", 5 ] } } } }
contents = "Text Format Volume Group"
"#;
        let root = parse_text(t).unwrap();
        let (name, vg) = root.sections().next().unwrap();
        assert_eq!(name, "vg0");
        assert_eq!(vg.num("seqno"), Some(3));
        let seg = vg.get("logical_volumes").unwrap().get("lv1").unwrap().get("segment1").unwrap();
        assert_eq!(seg.list("stripes"), &[Node::Str("pv0".into()), Node::Num(5)]);
        assert_eq!(root.text("contents"), Some("Text Format Volume Group"));
    }

    #[test]
    fn hostile_text_is_bounded() {
        // Aninhamento profundo e listas enormes não estouram a pilha nem a memória.
        let deep = "a { ".repeat(10_000);
        assert!(parse_text(deep.as_bytes()).is_none());
        let lists = "a = ".to_string() + &"[".repeat(10_000);
        assert!(parse_text(lists.as_bytes()).is_none());
        let many = "x = [".to_string() + &"1,".repeat(300_000) + "]";
        assert!(parse_text(many.as_bytes()).is_none());
        // Bytes aleatórios.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            let mut v = Vec::new();
            for _ in 0..200 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let t = b"ab{}[]=,\"\\# \n12-";
                v.push(t[(x % t.len() as u64) as usize]);
            }
            let _ = parse_text(&v);
        }
    }

    #[test]
    fn crc_matches_lvm() {
        // Valor do LVM para a string vazia é o próprio valor inicial.
        assert_eq!(crc(b""), CRC_INIT);
    }
}
