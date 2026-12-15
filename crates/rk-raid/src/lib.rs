//! RAID e LVM virtuais: monta, só lendo, um volume espalhado por vários discos ou imagens.
//!
//! - [`RaidSource`]: linear, RAID 0, 1, 4, 5, 6 e 10 (near), com os layouts do md do
//!   Linux (os mesmos que o LVM usa por baixo). Um membro ausente ou ilegível é
//!   reconstruído pela paridade P (RAID 4/5/6) ou lido de outra cópia (RAID 1/10); o
//!   que não dá para reconstruir sai como zeros, para a varredura continuar.
//! - [`md`]: superblocos do md (0.90 e 1.x) e montagem automática pelos metadados.
//! - [`lvm`]: volumes físicos LVM2, metadados em texto e volumes lógicos.
//! - [`detect`]: parâmetros de RAID 0/1/5 sem metadados (controladora de hardware,
//!   NAS), por testes de paridade e pela coerência das estruturas do sistema de arquivos.

use std::sync::Arc;

use rk_block::{BlockSource, ReadError, SourceInfo};

pub mod detect;
pub mod lvm;
pub mod md;

/// Máximo de membros (o md aceita até 1920; arrays reais raramente passam de 32).
pub const MAX_MEMBERS: usize = 64;
/// Faixa de tamanho do chunk aceita.
pub const MIN_CHUNK: u64 = 512;
pub const MAX_CHUNK: u64 = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Linear,
    Raid0,
    Raid1,
    Raid4,
    Raid5,
    Raid6,
    Raid10,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Linear => "linear",
            Level::Raid0 => "RAID 0",
            Level::Raid1 => "RAID 1",
            Level::Raid4 => "RAID 4",
            Level::Raid5 => "RAID 5",
            Level::Raid6 => "RAID 6",
            Level::Raid10 => "RAID 10",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        Some(match s.trim().to_ascii_lowercase().trim_start_matches("raid").trim() {
            "linear" | "jbod" => Level::Linear,
            "0" => Level::Raid0,
            "1" => Level::Raid1,
            "4" => Level::Raid4,
            "5" => Level::Raid5,
            "6" => Level::Raid6,
            "10" => Level::Raid10,
            _ => return None,
        })
    }

    /// Discos de paridade por faixa.
    fn parity(self) -> usize {
        match self {
            Level::Raid4 | Level::Raid5 => 1,
            Level::Raid6 => 2,
            _ => 0,
        }
    }
}

/// Onde ficam a paridade e os dados em cada faixa (algoritmos do md, `raid5.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    LeftAsymmetric,
    RightAsymmetric,
    LeftSymmetric,
    RightSymmetric,
    /// Paridade sempre no primeiro disco.
    Parity0,
    /// Paridade sempre nos últimos discos (RAID 4).
    ParityN,
    /// RAID 6 do DDF/LVM (`raid6_zr`, `raid6_nr`, `raid6_nc`).
    RotatingZeroRestart,
    RotatingNRestart,
    RotatingNContinue,
}

impl Layout {
    pub fn label(self) -> &'static str {
        match self {
            Layout::LeftAsymmetric => "left-asymmetric",
            Layout::RightAsymmetric => "right-asymmetric",
            Layout::LeftSymmetric => "left-symmetric",
            Layout::RightSymmetric => "right-symmetric",
            Layout::Parity0 => "parity-first",
            Layout::ParityN => "parity-last",
            Layout::RotatingZeroRestart => "rotating-zero-restart",
            Layout::RotatingNRestart => "rotating-n-restart",
            Layout::RotatingNContinue => "rotating-n-continue",
        }
    }

    pub fn parse(s: &str) -> Option<Layout> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "la" | "left-asymmetric" | "left_asymmetric" => Layout::LeftAsymmetric,
            "ra" | "right-asymmetric" | "right_asymmetric" => Layout::RightAsymmetric,
            "ls" | "left-symmetric" | "left_symmetric" => Layout::LeftSymmetric,
            "rs" | "right-symmetric" | "right_symmetric" => Layout::RightSymmetric,
            "p0" | "parity-first" | "parity_first" => Layout::Parity0,
            "pn" | "parity-last" | "parity_last" => Layout::ParityN,
            "zr" | "rotating-zero-restart" => Layout::RotatingZeroRestart,
            "nr" | "rotating-n-restart" => Layout::RotatingNRestart,
            "nc" | "rotating-n-continue" => Layout::RotatingNContinue,
            _ => return None,
        })
    }

    /// Layout do md pelo número gravado no superbloco (`layout`), com `q_last` para as
    /// variantes "_6" do RAID 6 (RAID 5 nos n-1 primeiros discos e Q no último).
    pub fn from_md(n: u32) -> Option<(Layout, bool)> {
        Some(match n {
            0 => (Layout::LeftAsymmetric, false),
            1 => (Layout::RightAsymmetric, false),
            2 => (Layout::LeftSymmetric, false),
            3 => (Layout::RightSymmetric, false),
            4 => (Layout::Parity0, false),
            5 => (Layout::ParityN, false),
            8 => (Layout::RotatingZeroRestart, false),
            9 => (Layout::RotatingNRestart, false),
            10 => (Layout::RotatingNContinue, false),
            16 => (Layout::LeftAsymmetric, true),
            17 => (Layout::RightAsymmetric, true),
            18 => (Layout::LeftSymmetric, true),
            19 => (Layout::RightSymmetric, true),
            20 => (Layout::Parity0, true),
            _ => return None,
        })
    }
}

/// Parâmetros de montagem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    pub level: Level,
    /// Tamanho do chunk (faixa por disco) em bytes; ignorado no RAID 1 e no linear.
    pub chunk: u64,
    pub layout: Layout,
    /// RAID 6 "_6": RAID 5 nos n-1 primeiros discos e Q no último.
    pub q_last: bool,
    /// RAID 10: cópias "near" (o padrão do md é 2).
    pub copies: u32,
    /// Início dos dados em cada membro (bytes).
    pub offsets: Vec<u64>,
    /// Bytes úteis de cada membro a partir do offset (0 = até o fim do membro).
    pub sizes: Vec<u64>,
}

impl Params {
    pub fn new(level: Level, chunk: u64, layout: Layout, members: usize) -> Params {
        Params { level, chunk, layout, q_last: false, copies: 2, offsets: vec![0; members], sizes: vec![0; members] }
    }

    pub fn describe(&self, members: usize) -> String {
        let mut s = format!("{}, {members} membros", self.level.label());
        if !matches!(self.level, Level::Linear | Level::Raid1) {
            s.push_str(&format!(", chunk de {}", human(self.chunk)));
        }
        if self.level.parity() > 0 {
            s.push_str(&format!(", {}", self.layout.label()));
            if self.q_last {
                s.push_str(" (Q no último)");
            }
        }
        if self.level == Level::Raid10 {
            s.push_str(&format!(", {} cópias", self.copies));
        }
        s
    }
}

/// `u64` → `usize` (os valores aqui são índices pequenos de membro).
fn us(x: u64) -> usize {
    usize::try_from(x).unwrap_or(usize::MAX)
}

pub fn human(b: u64) -> String {
    if b >= 1 << 20 && b.is_multiple_of(1 << 20) {
        format!("{} MiB", b >> 20)
    } else if b >= 1024 && b.is_multiple_of(1024) {
        format!("{} KiB", b >> 10)
    } else {
        format!("{b} bytes")
    }
}

/// Posição de um chunk virtual: faixa (chunk no membro) e discos de dados/paridade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Loc {
    stripe: u64,
    data: usize,
    p: Option<usize>,
    q: Option<usize>,
}

/// Volume RAID montado a partir dos membros (`None` = membro ausente).
pub struct RaidSource {
    members: Vec<Option<Arc<dyn BlockSource>>>,
    p: Params,
    /// Bytes úteis por membro (striped: o menor, arredondado para o chunk).
    per: u64,
    len: u64,
    label: String,
}

impl RaidSource {
    pub fn new(members: Vec<Option<Arc<dyn BlockSource>>>, mut p: Params, label: &str) -> Result<RaidSource, String> {
        let n = members.len();
        if n == 0 || n > MAX_MEMBERS {
            return Err(format!("número de membros inválido ({n})"));
        }
        if members.iter().all(Option::is_none) {
            return Err("nenhum membro disponível".into());
        }
        p.offsets.resize(n, 0);
        p.sizes.resize(n, 0);
        let striped = !matches!(p.level, Level::Linear | Level::Raid1);
        if striped && (p.chunk < MIN_CHUNK || p.chunk > MAX_CHUNK || !p.chunk.is_multiple_of(512)) {
            return Err(format!("chunk inválido ({} bytes)", p.chunk));
        }
        let min = match p.level {
            Level::Raid4 | Level::Raid5 => 2,
            Level::Raid6 => 4,
            Level::Raid10 => p.copies.max(2) as usize,
            _ => 1,
        };
        if n < min {
            return Err(format!("{} precisa de pelo menos {min} membros", p.level.label()));
        }
        if p.level == Level::Raid10 && (p.copies < 2 || p.copies as usize > n) {
            return Err(format!("RAID 10 com {} cópias em {n} membros", p.copies));
        }
        // Tamanho útil de cada membro: o informado ou o que sobra depois do offset.
        let mut sizes = Vec::with_capacity(n);
        for (i, m) in members.iter().enumerate() {
            let off = p.offsets.get(i).copied().unwrap_or(0);
            let given = p.sizes.get(i).copied().unwrap_or(0);
            let s = match m {
                Some(m) => {
                    let avail = m.len_bytes().checked_sub(off).ok_or_else(|| format!("membro {}: início dos dados além do fim", i + 1))?;
                    if given == 0 {
                        avail
                    } else {
                        given.min(avail)
                    }
                }
                None => given,
            };
            sizes.push(s);
        }
        let known: Vec<u64> = sizes.iter().copied().filter(|&s| s > 0).collect();
        let smallest = known.iter().copied().min().ok_or("tamanho dos membros desconhecido")?;
        // Membro ausente sem tamanho informado: assume o dos outros.
        for s in sizes.iter_mut().filter(|s| **s == 0) {
            *s = smallest;
        }
        let per = if striped { smallest / p.chunk * p.chunk } else { smallest };
        let nn = n as u64;
        let len = match p.level {
            Level::Linear => sizes.iter().try_fold(0u64, |a, &s| a.checked_add(s)).ok_or("tamanho total estoura")?,
            Level::Raid0 => per.checked_mul(nn).ok_or("tamanho total estoura")?,
            Level::Raid1 => per,
            Level::Raid4 | Level::Raid5 | Level::Raid6 => per.checked_mul(nn - p.level.parity() as u64).ok_or("tamanho total estoura")?,
            Level::Raid10 => per.checked_mul(nn).ok_or("tamanho total estoura")? / u64::from(p.copies) / p.chunk * p.chunk,
        };
        if len == 0 {
            return Err("volume vazio".into());
        }
        p.sizes = sizes;
        let missing = members.iter().filter(|m| m.is_none()).count();
        let mut label = format!("{label} ({})", p.describe(n));
        if missing > 0 {
            label.push_str(&format!(", {missing} ausente(s)"));
        }
        Ok(RaidSource { members, p, per, len, label })
    }

    pub fn params(&self) -> &Params {
        &self.p
    }

    /// Posição do membro que guarda o início do volume (chunk virtual 0).
    pub fn first_data_member(&self) -> usize {
        match self.p.level {
            Level::Linear | Level::Raid1 | Level::Raid10 => 0,
            _ => self.locate(0).data,
        }
    }

    /// RAID 6: a paridade P confere numa faixa (XOR de todos menos o Q da montagem dá
    /// zero)? `None` = faixa vazia, ilegível ou nível sem Q. Aponta qual disco é P e qual é Q.
    pub fn q_consistent(&self, stripe: u64) -> Option<bool> {
        if self.p.level != Level::Raid6 {
            return None;
        }
        let n = self.members.len();
        let loc = self.locate(stripe.checked_mul((n - 2) as u64)?);
        let off = stripe.checked_mul(self.p.chunk)?;
        let mut x = vec![0u8; 512];
        let mut tmp = vec![0u8; 512];
        let mut any = false;
        for i in 0..n {
            if Some(i) == loc.q {
                continue;
            }
            if !self.member_read(i, off, &mut tmp).ok()? {
                return None;
            }
            any |= tmp.iter().any(|&b| b != 0);
            for (a, b) in x.iter_mut().zip(&tmp) {
                *a ^= b;
            }
        }
        any.then(|| x.iter().all(|&b| b == 0))
    }

    /// Bytes úteis por membro.
    pub fn member_bytes(&self) -> u64 {
        self.per
    }

    /// Quantos membros faltam (ausentes).
    pub fn missing(&self) -> usize {
        self.members.iter().filter(|m| m.is_none()).count()
    }

    /// Dá para ler tudo com os membros presentes?
    pub fn complete(&self) -> bool {
        let miss = self.missing();
        match self.p.level {
            Level::Linear | Level::Raid0 => miss == 0,
            Level::Raid1 => miss < self.members.len(),
            Level::Raid4 | Level::Raid5 => miss <= 1,
            Level::Raid6 => miss <= 2,
            Level::Raid10 => (0..self.members.len()).step_by(self.p.copies as usize).all(|g| {
                // Para os layouts near com n múltiplo das cópias, cada grupo precisa de um.
                (g..g + self.p.copies as usize).any(|i| self.members.get(i).is_some_and(Option::is_some))
            }),
        }
    }

    fn locate(&self, vchunk: u64) -> Loc {
        let n = self.members.len();
        let nn = n as u64;
        let par = self.p.level.parity();
        if par == 0 {
            // RAID 0.
            return Loc { stripe: vchunk / nn, data: us(vchunk % nn), p: None, q: None };
        }
        // Variante "_6" do RAID 6: RAID 5 nos n-1 primeiros e Q no último.
        let (disks, q_fixed) = if self.p.level == Level::Raid6 && self.p.q_last { (n - 1, Some(n - 1)) } else { (n, None) };
        let par_here = if q_fixed.is_some() { 1 } else { par };
        let data_disks = (disks - par_here) as u64;
        let stripe = vchunk / (n - par) as u64;
        let mut dd = us(vchunk % (n - par) as u64);
        let dn = disks as u64;
        let rot = us(stripe % dn);
        let (pd, qd);
        if par_here == 1 {
            // RAID 4/5 (ou a parte RAID 5 do "_6").
            match self.p.layout {
                Layout::LeftAsymmetric | Layout::RotatingNRestart => {
                    pd = us(data_disks) - rot;
                    if dd >= pd {
                        dd += 1;
                    }
                }
                Layout::RightAsymmetric | Layout::RotatingZeroRestart => {
                    pd = rot;
                    if dd >= pd {
                        dd += 1;
                    }
                }
                Layout::LeftSymmetric | Layout::RotatingNContinue => {
                    pd = us(data_disks) - rot;
                    dd = (pd + 1 + dd) % disks;
                }
                Layout::RightSymmetric => {
                    pd = rot;
                    dd = (pd + 1 + dd) % disks;
                }
                Layout::Parity0 => {
                    pd = 0;
                    dd += 1;
                }
                Layout::ParityN => {
                    pd = us(data_disks);
                }
            }
            qd = q_fixed;
        } else {
            // RAID 6 com P e Q girando.
            let last = n - 1;
            match self.p.layout {
                Layout::LeftAsymmetric | Layout::RotatingNRestart => {
                    pd = last - rot;
                    if pd == last {
                        dd += 1;
                        qd = Some(0);
                    } else {
                        qd = Some(pd + 1);
                        if dd >= pd {
                            dd += 2;
                        }
                    }
                }
                Layout::RightAsymmetric | Layout::RotatingZeroRestart => {
                    pd = rot;
                    if pd == last {
                        dd += 1;
                        qd = Some(0);
                    } else {
                        qd = Some(pd + 1);
                        if dd >= pd {
                            dd += 2;
                        }
                    }
                }
                Layout::LeftSymmetric => {
                    pd = last - rot;
                    qd = Some((pd + 1) % n);
                    dd = (pd + 2 + dd) % n;
                }
                Layout::RightSymmetric => {
                    pd = rot;
                    qd = Some((pd + 1) % n);
                    dd = (pd + 2 + dd) % n;
                }
                Layout::RotatingNContinue => {
                    pd = last - rot;
                    qd = Some((pd + n - 1) % n);
                    dd = (pd + 1 + dd) % n;
                }
                Layout::Parity0 => {
                    pd = 0;
                    qd = Some(1);
                    dd += 2;
                }
                Layout::ParityN => {
                    pd = n - 2;
                    qd = Some(n - 1);
                }
            }
        }
        Loc { stripe, data: dd, p: Some(pd), q: qd }
    }

    fn member_read(&self, i: usize, off: u64, out: &mut [u8]) -> Result<bool, ReadError> {
        let Some(Some(m)) = self.members.get(i) else { return Ok(false) };
        let base = self.p.offsets.get(i).copied().unwrap_or(0);
        m.read_exact_at(base.checked_add(off).ok_or(ReadError::Overflow)?, out)?;
        Ok(true)
    }

    /// Lê um pedaço dentro de um chunk (ou do volume linear/espelhado).
    fn piece(&self, pos: u64, out: &mut [u8]) -> Result<(), ReadError> {
        let n = self.members.len();
        match self.p.level {
            Level::Linear => {
                let mut start = 0u64;
                for (i, &s) in self.p.sizes.iter().enumerate() {
                    if pos < start + s {
                        if !self.member_read(i, pos - start, out)? {
                            out.fill(0);
                        }
                        return Ok(());
                    }
                    start += s;
                }
                out.fill(0);
                Ok(())
            }
            Level::Raid1 => {
                let mut last = None;
                for i in 0..n {
                    match self.member_read(i, pos, out) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => last = Some(e),
                    }
                }
                match last {
                    Some(e) => Err(e),
                    None => {
                        out.fill(0);
                        Ok(())
                    }
                }
            }
            Level::Raid10 => {
                let c = self.p.chunk;
                let k = u64::from(self.p.copies);
                let (vchunk, within) = (pos / c, pos % c);
                let mut last = None;
                for j in 0..k {
                    let g = vchunk * k + j;
                    let disk = us(g % n as u64);
                    match self.member_read(disk, (g / n as u64) * c + within, out) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => last = Some(e),
                    }
                }
                match last {
                    Some(e) => Err(e),
                    None => {
                        out.fill(0);
                        Ok(())
                    }
                }
            }
            Level::Raid0 | Level::Raid4 | Level::Raid5 | Level::Raid6 => {
                let c = self.p.chunk;
                let loc = self.locate(pos / c);
                let moff = loc.stripe * c + pos % c;
                if moff >= self.per {
                    out.fill(0);
                    return Ok(());
                }
                let err = match self.member_read(loc.data, moff, out) {
                    Ok(true) => return Ok(()),
                    Ok(false) => None,
                    Err(e) => Some(e),
                };
                if loc.p.is_some() && self.rebuild(&loc, moff, out) {
                    return Ok(());
                }
                match err {
                    Some(e) => Err(e),
                    None => {
                        out.fill(0);
                        Ok(())
                    }
                }
            }
        }
    }

    /// Reconstrói um pedaço do membro `loc.data` pelos outros. Com P basta o XOR; no
    /// RAID 6, Q cobre a falta de P ou de um segundo membro de dados.
    fn rebuild(&self, loc: &Loc, moff: u64, out: &mut [u8]) -> bool {
        self.rebuild_p(loc, moff, out) || (loc.q.is_some() && self.rebuild_q(loc, moff, out)) || {
            out.fill(0);
            false
        }
    }

    /// XOR de todos os outros membros, menos Q.
    fn rebuild_p(&self, loc: &Loc, moff: u64, out: &mut [u8]) -> bool {
        out.fill(0);
        let mut tmp = vec![0u8; out.len()];
        for i in 0..self.members.len() {
            if i == loc.data || Some(i) == loc.q {
                continue;
            }
            if !matches!(self.member_read(i, moff, &mut tmp), Ok(true)) {
                return false;
            }
            xor(out, &tmp);
        }
        true
    }

    /// Membros na ordem da síndrome Q: o da posição `e` entra multiplicado por 2^e. Nos
    /// layouts nativos do md a conta começa depois de Q e pula P; nos do padrão DDF
    /// (rotating-*) o expoente é a posição do disco (`raid6_idx_to_slot` do kernel).
    fn syndrome_order(&self, loc: &Loc) -> Vec<Option<usize>> {
        let n = self.members.len();
        let parity = |i: usize| Some(i) == loc.p || Some(i) == loc.q;
        if matches!(self.p.layout, Layout::RotatingZeroRestart | Layout::RotatingNRestart | Layout::RotatingNContinue) {
            return (0..n).map(|i| (!parity(i)).then_some(i)).collect();
        }
        let d0 = loc.q.map_or(0, |q| q + 1);
        (0..n).map(|k| (d0 + k) % n).filter(|&i| !parity(i)).map(Some).collect()
    }

    /// Resolve o membro de dados pela síndrome Q (e por P, se outro membro de dados faltar).
    fn rebuild_q(&self, loc: &Loc, moff: u64, out: &mut [u8]) -> bool {
        let (Some(pd), Some(qd)) = (loc.p, loc.q) else { return false };
        let order = self.syndrome_order(loc);
        let Some(x) = order.iter().position(|d| *d == Some(loc.data)) else { return false };
        // `out` acumula Q dos presentes (regra de Horner) e `pxy` o XOR deles.
        out.fill(0);
        let mut pxy = vec![0u8; out.len()];
        let mut tmp = vec![0u8; out.len()];
        let mut second = None;
        for (e, d) in order.iter().enumerate().rev() {
            out.iter_mut().for_each(|b| *b = gf_mul2(*b));
            let Some(d) = *d else { continue };
            if e == x {
                continue;
            }
            if matches!(self.member_read(d, moff, &mut tmp), Ok(true)) {
                xor(out, &tmp);
                xor(&mut pxy, &tmp);
            } else if second.replace(e).is_some() {
                return false;
            }
        }
        if !matches!(self.member_read(qd, moff, &mut tmp), Ok(true)) {
            return false;
        }
        xor(out, &tmp);
        let gx = gf_pow2(x);
        let Some(y) = second else {
            // Q ^ soma = 2^x · Dx
            gf_scale(out, gf_inv(gx));
            return true;
        };
        if !matches!(self.member_read(pd, moff, &mut tmp), Ok(true)) {
            return false;
        }
        xor(&mut pxy, &tmp);
        // Dx ^ Dy = pxy e 2^x·Dx ^ 2^y·Dy = out  =>  Dx = (out ^ 2^y·pxy) / (2^x ^ 2^y)
        let gy = gf_pow2(y);
        gf_scale(&mut pxy, gy);
        xor(out, &pxy);
        gf_scale(out, gf_inv(gx ^ gy));
        true
    }
}

fn xor(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// GF(2^8) com o polinômio 0x11d, o do RAID 6 do Linux.
fn gf_mul2(v: u8) -> u8 {
    (v << 1) ^ ((v >> 7) * 0x1D)
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = gf_mul2(a);
        b >>= 1;
    }
    r
}

fn gf_pow2(e: usize) -> u8 {
    (0..e).fold(1, |v, _| gf_mul2(v))
}

/// Inverso: v^254.
fn gf_inv(v: u8) -> u8 {
    (0..254).fold(1, |r, _| gf_mul(r, v))
}

/// Multiplica todo o bloco por uma constante.
fn gf_scale(buf: &mut [u8], k: u8) {
    let mut t = [0u8; 256];
    for (v, o) in (0..=255u8).zip(t.iter_mut()) {
        *o = gf_mul(v, k);
    }
    for b in buf {
        *b = t.get(usize::from(*b)).copied().unwrap_or(0);
    }
}

impl BlockSource for RaidSource {
    fn sector_size(&self) -> u32 {
        self.members.iter().flatten().map(|m| m.sector_size()).max().unwrap_or(512)
    }

    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        if offset > self.len {
            return Err(ReadError::OutOfRange { offset, len: self.len });
        }
        let want = usize::try_from((self.len - offset).min(buf.len() as u64)).map_err(|_| ReadError::Overflow)?;
        let step = match self.p.level {
            Level::Linear | Level::Raid1 => 4 << 20,
            _ => self.p.chunk,
        };
        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            let mut k = usize::try_from(step - pos % step).unwrap_or(usize::MAX).min(want - done);
            if self.p.level == Level::Linear {
                // Não atravessa a fronteira entre membros.
                let mut start = 0u64;
                for &s in &self.p.sizes {
                    if pos < start + s {
                        k = k.min(usize::try_from(start + s - pos).unwrap_or(usize::MAX));
                        break;
                    }
                    start += s;
                }
            }
            let out = buf.get_mut(done..done + k).ok_or(ReadError::Overflow)?;
            self.piece(pos, out)?;
            done += k;
        }
        Ok(want)
    }

    fn info(&self) -> SourceInfo {
        let first = self.members.iter().flatten().next().map(|m| m.info());
        SourceInfo {
            path: self.label.clone(),
            kind: first.as_ref().map(|i| i.kind).unwrap_or(rk_block::SourceKind::ImageFile),
            len_bytes: self.len,
            logical_sector_size: self.sector_size(),
            model: None,
            serial: None,
            rotational: if self.members.iter().flatten().any(|m| m.info().rotational == Some(true)) {
                Some(true)
            } else {
                first.and_then(|i| i.rotational)
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests_mem {
    use super::*;
    use rk_block::SourceKind;

    pub struct Mem(pub Vec<u8>);
    impl BlockSource for Mem {
        fn sector_size(&self) -> u32 {
            512
        }
        fn len_bytes(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
            let o = usize::try_from(off).map_err(|_| ReadError::Overflow)?;
            let src = self.0.get(o..).ok_or(ReadError::OutOfRange { offset: off, len: self.0.len() as u64 })?;
            let n = buf.len().min(src.len());
            buf.get_mut(..n).ok_or(ReadError::Overflow)?.copy_from_slice(src.get(..n).ok_or(ReadError::Overflow)?);
            Ok(n)
        }
        fn info(&self) -> SourceInfo {
            SourceInfo {
                path: "mem".into(),
                kind: SourceKind::ImageFile,
                len_bytes: self.0.len() as u64,
                logical_sector_size: 512,
                model: None,
                serial: None,
                rotational: None,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::tests_mem::Mem;
    use super::*;

    /// Escreve o volume `data` nos membros conforme `src.locate`, com a paridade P
    /// (XOR) e Q (soma de 2^e · D), e confere a leitura de volta,
    /// também com cada membro ausente e, no RAID 6, com cada par ausente.
    fn roundtrip(level: Level, layout: Layout, q_last: bool, n: usize) {
        let chunk = 1024u64;
        let per = chunk * 12;
        let mut p = Params::new(level, chunk, layout, n);
        p.q_last = q_last;
        let probe =
            RaidSource::new((0..n).map(|_| Some(Arc::new(Mem(vec![0; per as usize])) as Arc<dyn BlockSource>)).collect(), p.clone(), "t")
                .unwrap();
        let len = probe.len_bytes();
        let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 1024) as u8).collect();
        let mut disks = vec![vec![0u8; per as usize]; n];
        let mut seen = vec![vec![false; (per / chunk) as usize]; n];
        for v in 0..len / chunk {
            let l = probe.locate(v);
            let at = (l.stripe * chunk) as usize;
            assert!(!seen[l.data][l.stripe as usize], "{level:?} {layout:?}: chunk {v} sobrepõe");
            seen[l.data][l.stripe as usize] = true;
            disks[l.data][at..at + chunk as usize].copy_from_slice(&data[(v * chunk) as usize..((v + 1) * chunk) as usize]);
            assert_ne!(Some(l.data), l.p);
            assert_ne!(Some(l.data), l.q);
        }
        // Paridade.
        for s in 0..per / chunk {
            let l = probe.locate(s * (n - level.parity()) as u64);
            let at = (s * chunk) as usize;
            if let Some(pd) = l.p {
                for i in 0..chunk as usize {
                    let mut x = 0u8;
                    for (d, disk) in disks.iter().enumerate() {
                        if d != pd && Some(d) != l.q {
                            x ^= disk[at + i];
                        }
                    }
                    disks[pd][at + i] = x;
                }
                if let Some(qd) = l.q {
                    let order = probe.syndrome_order(&l);
                    for i in 0..chunk as usize {
                        let q = order.iter().enumerate().fold(0u8, |q, (e, d)| q ^ d.map_or(0, |d| gf_mul(gf_pow2(e), disks[d][at + i])));
                        disks[qd][at + i] = q;
                    }
                }
            }
        }
        let mk = |skip: &[usize]| {
            disks
                .iter()
                .enumerate()
                .map(|(i, d)| if skip.contains(&i) { None } else { Some(Arc::new(Mem(d.clone())) as Arc<dyn BlockSource>) })
                .collect::<Vec<_>>()
        };
        let mut skips = vec![vec![]];
        if level.parity() > 0 {
            skips.extend((0..n).map(|i| vec![i]));
        }
        if level.parity() > 1 {
            skips.extend((0..n).flat_map(|i| (i + 1..n).map(move |j| vec![i, j])));
        }
        for skip in skips {
            let r = RaidSource::new(mk(&skip), p.clone(), "t").unwrap();
            let mut out = vec![0u8; len as usize];
            r.read_exact_at(0, &mut out).unwrap();
            assert!(r.complete());
            assert!(out == data, "{level:?} {layout:?} q_last={q_last} n={n} sem {skip:?}");
            // Leitura desalinhada.
            let mut o2 = vec![0u8; 3000];
            r.read_exact_at(777, &mut o2).unwrap();
            assert_eq!(o2, data[777..3777]);
        }
    }

    #[test]
    fn all_layouts_roundtrip_and_rebuild() {
        for n in [3, 4, 5] {
            roundtrip(Level::Raid0, Layout::LeftSymmetric, false, n);
            for l in [
                Layout::LeftAsymmetric,
                Layout::RightAsymmetric,
                Layout::LeftSymmetric,
                Layout::RightSymmetric,
                Layout::Parity0,
                Layout::ParityN,
            ] {
                roundtrip(Level::Raid5, l, false, n);
            }
        }
        for n in [4, 5, 6] {
            for l in [
                Layout::LeftAsymmetric,
                Layout::RightAsymmetric,
                Layout::LeftSymmetric,
                Layout::RightSymmetric,
                Layout::Parity0,
                Layout::ParityN,
                Layout::RotatingZeroRestart,
                Layout::RotatingNRestart,
                Layout::RotatingNContinue,
            ] {
                roundtrip(Level::Raid6, l, false, n);
            }
            for l in [Layout::LeftAsymmetric, Layout::RightAsymmetric, Layout::LeftSymmetric, Layout::RightSymmetric, Layout::Parity0] {
                roundtrip(Level::Raid6, l, true, n);
            }
        }
    }

    #[test]
    fn md_left_symmetric_matches_kernel_table() {
        // RAID 5, 3 discos, left-symmetric (tabela do mdadm): faixa 0 = D0 D1 P,
        // faixa 1 = D3 P D2, faixa 2 = P D4 D5.
        let r = RaidSource::new(
            (0..3).map(|_| Some(Arc::new(Mem(vec![0; 8192])) as Arc<dyn BlockSource>)).collect(),
            Params::new(Level::Raid5, 1024, Layout::LeftSymmetric, 3),
            "t",
        )
        .unwrap();
        let disks: Vec<(usize, Option<usize>)> = (0..6)
            .map(|v| {
                let l = r.locate(v);
                (l.data, l.p)
            })
            .collect();
        assert_eq!(disks, vec![(0, Some(2)), (1, Some(2)), (2, Some(1)), (0, Some(1)), (1, Some(0)), (2, Some(0))]);
    }

    #[test]
    fn raid10_and_raid1_survive_missing() {
        let chunk = 512u64;
        let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        // RAID 10 near-2 em 4 discos: chunk v vai para os discos (2v)%4 e (2v+1)%4.
        let mut disks = vec![vec![0u8; 4096]; 4];
        for v in 0..16u64 {
            for j in 0..2u64 {
                let g = v * 2 + j;
                let (d, at) = ((g % 4) as usize, ((g / 4) * chunk) as usize);
                disks[d][at..at + 512].copy_from_slice(&data[(v * chunk) as usize..((v + 1) * chunk) as usize]);
            }
        }
        for skip in [None, Some(0), Some(3)] {
            let m = disks
                .iter()
                .enumerate()
                .map(|(i, d)| if Some(i) == skip { None } else { Some(Arc::new(Mem(d.clone())) as Arc<dyn BlockSource>) })
                .collect();
            let r = RaidSource::new(m, Params::new(Level::Raid10, chunk, Layout::LeftSymmetric, 4), "t").unwrap();
            assert_eq!(r.len_bytes(), 8192);
            let mut out = vec![0u8; 8192];
            r.read_exact_at(0, &mut out).unwrap();
            assert_eq!(out, data);
            assert!(r.complete());
        }
        let m = vec![None, Some(Arc::new(Mem(data.clone())) as Arc<dyn BlockSource>)];
        let r = RaidSource::new(m, Params::new(Level::Raid1, 0, Layout::LeftSymmetric, 2), "t").unwrap();
        let mut out = vec![0u8; 8192];
        r.read_exact_at(0, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn gf_arithmetic() {
        // 2^8 = 0x1d no polinômio 0x11d; o gerador 2 tem ordem 255.
        assert_eq!(gf_pow2(8), 0x1D);
        assert_eq!(gf_pow2(255), 1);
        assert!((1..255).all(|e| gf_pow2(e) != 1));
        assert!((1..=255u8).all(|v| gf_mul(v, gf_inv(v)) == 1));
    }

    #[test]
    fn hostile_params_are_rejected() {
        let one = || Some(Arc::new(Mem(vec![0; 4096])) as Arc<dyn BlockSource>);
        assert!(RaidSource::new(vec![], Params::new(Level::Raid0, 4096, Layout::LeftSymmetric, 0), "t").is_err());
        assert!(RaidSource::new(vec![one(), one()], Params::new(Level::Raid0, 0, Layout::LeftSymmetric, 2), "t").is_err());
        assert!(RaidSource::new(vec![one(), one()], Params::new(Level::Raid0, 1000, Layout::LeftSymmetric, 2), "t").is_err());
        assert!(RaidSource::new(vec![one(), one(), one()], Params::new(Level::Raid6, 512, Layout::LeftSymmetric, 3), "t").is_err());
        assert!(RaidSource::new(vec![None, None], Params::new(Level::Raid1, 512, Layout::LeftSymmetric, 2), "t").is_err());
        let mut p = Params::new(Level::Raid0, 512, Layout::LeftSymmetric, 2);
        p.offsets = vec![u64::MAX, 0];
        assert!(RaidSource::new(vec![one(), one()], p, "t").is_err());
        // Chunk maior que o membro: volume vazio.
        assert!(RaidSource::new(vec![one(), one()], Params::new(Level::Raid0, 8192, Layout::LeftSymmetric, 2), "t").is_err());
    }
}
