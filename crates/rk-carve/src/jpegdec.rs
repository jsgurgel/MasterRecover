//! Validação de JPEG por decodificação (só a parte Huffman, sem IDCT) e reparo de JPEG
//! partido em dois pedaços ("bifragment gap carving", Garfinkel 2007).
//!
//! A decodificação acha o ponto exato em que os dados deixam de ser do arquivo: código de
//! Huffman inválido, coeficiente fora do bloco, DC fora da faixa, marcador fora de lugar
//! ou bytes sobrando no fim de um trecho. Para reparar, volta a blocos anteriores ao erro
//! (o corte fica numa fronteira de bloco) e procura adiante o bloco em que a decodificação
//! continua e termina exatamente no EOI, com o número certo de MCUs.
//!
//! Só JPEG sequencial com Huffman (SOF0/SOF1), o das câmeras. Progressivo e aritmético
//! ficam de fora (resultado "sem suporte").

use std::rc::Rc;

use rk_block::BlockSource;

const LUT_BITS: u32 = 9;

/// Bytes do arquivo por posição lógica: até `split` vêm de `base`, depois de `second`.
pub(crate) struct Mapped<'a> {
    src: &'a dyn BlockSource,
    base: u64,
    split: u64,
    second: u64,
    /// Tamanho lógico máximo.
    max: u64,
    cache_at: u64,
    cache: Vec<u8>,
}

impl<'a> Mapped<'a> {
    pub(crate) fn new(src: &'a dyn BlockSource, base: u64, max: u64) -> Self {
        Mapped { src, base, split: u64::MAX, second: 0, max, cache_at: 0, cache: Vec::new() }
    }

    fn with_split(src: &'a dyn BlockSource, base: u64, split: u64, second: u64, max: u64) -> Self {
        Mapped { src, base, split, second, max, cache_at: 0, cache: Vec::new() }
    }

    fn get(&mut self, pos: u64) -> Option<u8> {
        if pos >= self.max {
            return None;
        }
        let p = if pos < self.split { self.base.checked_add(pos)? } else { self.second.checked_add(pos - self.split)? };
        let rel = p.checked_sub(self.cache_at);
        if rel.is_none_or(|r| r >= self.cache.len() as u64) {
            const C: u64 = 64 * 1024;
            let at = p - p % C;
            let n = C.min(self.src.len_bytes().checked_sub(at)?);
            let mut v = vec![0u8; usize::try_from(n).ok()?];
            let got = self.src.read_at(at, &mut v).ok()?;
            v.truncate(got);
            self.cache = v;
            self.cache_at = at;
        }
        self.cache.get(usize::try_from(p - self.cache_at).ok()?).copied()
    }
}

// ---------------------------------------------------------------------- Huffman

#[derive(Debug)]
struct Huff {
    lut: Vec<u16>,
    maxcode: [i32; 17],
    mincode: [i32; 17],
    valptr: [i32; 17],
    vals: Vec<u8>,
}

impl Huff {
    fn build(counts: &[u8], vals: &[u8]) -> Option<Huff> {
        let mut maxcode = [-1i32; 17];
        let mut mincode = [0i32; 17];
        let mut valptr = [0i32; 17];
        let mut lut = vec![0u16; 1 << LUT_BITS];
        let mut code: i32 = 0;
        let mut k: usize = 0;
        for l in 1u16..=16 {
            let li = usize::from(l);
            let n = usize::from(*counts.get(li - 1)?);
            *valptr.get_mut(li)? = i32::try_from(k).ok()?;
            *mincode.get_mut(li)? = code;
            for _ in 0..n {
                if u32::from(l) <= LUT_BITS {
                    let shift = LUT_BITS - u32::from(l);
                    let first = usize::try_from(code).ok()? << shift;
                    let sym = u16::from(*vals.get(k)?);
                    for e in lut.get_mut(first..first + (1 << shift))? {
                        *e = (l << 8) | sym;
                    }
                }
                code += 1;
                k += 1;
            }
            if n > 0 {
                *maxcode.get_mut(li)? = code - 1;
            }
            if code > (1 << l) {
                return None; // tabela impossível
            }
            code <<= 1;
        }
        (k == vals.len()).then_some(Huff { lut, maxcode, mincode, valptr, vals: vals.to_vec() })
    }
}

// ---------------------------------------------------------------------- bits

/// Zeros seguidos a partir dos quais o fluxo é considerado quebrado.
const MAX_ZERO_RUN: u32 = 4096;

#[derive(Debug, Clone, Default)]
struct Bits {
    /// Próximo byte a ler (posição lógica).
    pos: u64,
    acc: u64,
    n: u32,
    /// Bits de zeros acrescentados depois de um marcador (não são dados).
    pad: u32,
    /// Marcador encontrado: (byte do marcador, posição do 0xFF).
    marker: Option<(u8, u64)>,
    /// Bytes zero seguidos. Imagens com áreas lisas chegam a ter centenas (ex.: 976 bytes
    /// num JPEG real), mas um bloco inteiro de zeros é lacuna: como bits, os zeros
    /// decodificam "bem" por muito tempo e esconderiam o corte.
    zeros: u32,
}

impl Bits {
    fn push(&mut self, b: u8) {
        self.acc |= u64::from(b) << (56 - self.n);
        self.n += 8;
    }

    fn fill(&mut self, s: &mut Mapped<'_>) -> Option<()> {
        while self.n <= 56 {
            if self.marker.is_some() {
                self.push(0);
                self.pad += 8;
                continue;
            }
            let b = s.get(self.pos)?;
            if b == 0 {
                self.zeros += 1;
                if self.zeros >= MAX_ZERO_RUN {
                    return None;
                }
            } else {
                self.zeros = 0;
            }
            if b != 0xFF {
                self.pos += 1;
                self.push(b);
                continue;
            }
            let mut q = self.pos + 1;
            let mut b2 = s.get(q)?;
            while b2 == 0xFF {
                q += 1;
                b2 = s.get(q)?;
            }
            if b2 == 0 {
                self.pos = q + 1;
                self.push(0xFF);
            } else {
                self.marker = Some((b2, self.pos));
            }
        }
        Some(())
    }

    fn consume(&mut self, k: u32) -> Option<()> {
        if k > self.n {
            return None;
        }
        self.acc = if k == 64 { 0 } else { self.acc << k };
        self.n -= k;
        // Consumir zeros de enchimento = ler além do fim real dos dados.
        (self.n >= self.pad).then_some(())
    }

    fn peek(&self, k: u32) -> u64 {
        if k == 0 {
            0
        } else {
            self.acc >> (64 - k)
        }
    }

    fn symbol(&mut self, h: &Huff, s: &mut Mapped<'_>) -> Option<u8> {
        if self.n < 16 {
            self.fill(s)?;
        }
        let e = *h.lut.get(usize::try_from(self.peek(LUT_BITS)).ok()?)?;
        if e != 0 {
            self.consume(u32::from(e >> 8))?;
            return Some((e & 0xFF) as u8);
        }
        for l in (LUT_BITS + 1)..=16 {
            let li = usize::try_from(l).ok()?;
            let code = i32::try_from(self.peek(l)).ok()?;
            if code <= *h.maxcode.get(li)? {
                self.consume(l)?;
                let idx = h.valptr.get(li)? + code - h.mincode.get(li)?;
                return h.vals.get(usize::try_from(idx).ok()?).copied();
            }
        }
        None
    }

    fn receive(&mut self, k: u32, s: &mut Mapped<'_>) -> Option<i32> {
        if k == 0 {
            return Some(0);
        }
        if self.n < k {
            self.fill(s)?;
        }
        let v = i32::try_from(self.peek(k)).ok()?;
        self.consume(k)?;
        // Extensão de sinal do JPEG.
        Some(if v < (1 << (k - 1)) { v - (1 << k) + 1 } else { v })
    }

    /// Fim de um trecho (antes de RSTn ou do marcador final): só pode sobrar o
    /// enchimento até o byte; devolve o marcador e a posição dele.
    fn at_marker(&mut self, s: &mut Mapped<'_>) -> Option<(u8, u64)> {
        self.fill(s)?;
        let m = self.marker?;
        (self.n - self.pad < 8).then_some(m)
    }

    fn restart(&mut self, pos: u64) {
        *self = Bits { pos, ..Bits::default() };
    }
}

// ---------------------------------------------------------------------- decodificador

#[derive(Debug, Clone, Copy)]
struct Comp {
    id: u8,
    h: u32,
    v: u32,
}

#[derive(Debug)]
struct Frame {
    width: u32,
    height: u32,
    precision: u8,
    comps: Vec<Comp>,
    hmax: u32,
    vmax: u32,
}

#[derive(Debug, Clone)]
struct Scan {
    /// (componente no frame, tabela DC, tabela AC)
    comps: Vec<(usize, Rc<Huff>, Rc<Huff>)>,
    total: u64,
    mcu: u64,
    rst: u8,
    /// MCU cujo RSTn já foi tratado (o estado salvo para retomar vem depois dele).
    rst_done: u64,
    preds: [i32; 4],
}

/// Resultado da verificação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// Decodificou inteiro: tamanho exato (até o fim do EOI).
    Ok(u64),
    /// Os dados deixam de fazer sentido perto desta posição lógica.
    Broken(u64),
    /// Formato não suportado (progressivo, aritmético, altura no DNL...).
    Unsupported,
}

#[derive(Clone)]
pub(crate) struct Jpeg {
    frame: Option<Rc<Frame>>,
    dc: [Option<Rc<Huff>>; 4],
    ac: [Option<Rc<Huff>>; 4],
    ri: u64,
    scans: u32,
    /// Posição do próximo marcador (fora de um trecho entrópico).
    pos: u64,
    scan: Option<Scan>,
    bits: Bits,
}

impl Jpeg {
    pub(crate) fn new() -> Self {
        Jpeg { frame: None, dc: Default::default(), ac: Default::default(), ri: 0, scans: 0, pos: 2, scan: None, bits: Bits::default() }
    }

    /// Posição lógica do próximo byte a ler.
    fn reading(&self) -> u64 {
        if self.scan.is_some() {
            // Um marcador já visto (0xFF e o byte seguinte) também foi lido: um estado
            // assim não serve para retomar antes dele.
            if self.bits.marker.is_some() {
                self.bits.pos.saturating_add(2)
            } else {
                self.bits.pos
            }
        } else {
            self.pos
        }
    }

    /// Roda até o fim. `snap` é chamado no início de cada MCU (para retomar depois).
    pub(crate) fn run(&mut self, s: &mut Mapped<'_>, snap: &mut dyn FnMut(&Jpeg)) -> Check {
        let mut guard = 0u32;
        loop {
            if self.scan.is_some() {
                match self.decode_scan(s, snap) {
                    Ok(()) => {}
                    Err(c) => return c,
                }
                continue;
            }
            guard += 1;
            if guard > 10_000 {
                return Check::Broken(self.pos);
            }
            match self.segment(s) {
                Ok(Some(len)) => return Check::Ok(len),
                Ok(None) => {}
                Err(c) => return c,
            }
        }
    }

    fn u8(s: &mut Mapped<'_>, p: u64) -> Result<u8, Check> {
        s.get(p).ok_or(Check::Broken(p))
    }

    fn be16(s: &mut Mapped<'_>, p: u64) -> Result<u32, Check> {
        Ok(u32::from(Self::u8(s, p)?) << 8 | u32::from(Self::u8(s, p + 1)?))
    }

    /// Um segmento de cabeçalho; `Some(tamanho)` no EOI.
    fn segment(&mut self, s: &mut Mapped<'_>) -> Result<Option<u64>, Check> {
        let p = self.pos;
        if Self::u8(s, p)? != 0xFF {
            return Err(Check::Broken(p));
        }
        let mut q = p + 1;
        let mut m = Self::u8(s, q)?;
        while m == 0xFF {
            q += 1;
            m = Self::u8(s, q)?;
        }
        let at = q + 1; // primeiro byte depois do marcador
        match m {
            0xD9 => {
                return if self.scans > 0 { Ok(Some(at)) } else { Err(Check::Broken(p)) };
            }
            0xD8 | 0x00 | 0xD0..=0xD7 => return Err(Check::Broken(p)),
            0x01 => {
                self.pos = at;
                return Ok(None);
            }
            _ => {}
        }
        let len = u64::from(Self::be16(s, at)?);
        if len < 2 {
            return Err(Check::Broken(p));
        }
        let seg = |s: &mut Mapped<'_>, k: u64| Self::u8(s, at + 2 + k);
        match m {
            0xC0 | 0xC1 => {
                if self.frame.is_some() {
                    return Err(Check::Broken(p));
                }
                let precision = seg(s, 0)?;
                let height = u32::from(seg(s, 1)?) << 8 | u32::from(seg(s, 2)?);
                let width = u32::from(seg(s, 3)?) << 8 | u32::from(seg(s, 4)?);
                let nc = u64::from(seg(s, 5)?);
                if height == 0 {
                    return Err(Check::Unsupported); // altura no DNL
                }
                if !matches!(precision, 8 | 12) || width == 0 || !(1..=4).contains(&nc) || len != 8 + 3 * nc {
                    return Err(Check::Broken(p));
                }
                let mut comps = Vec::new();
                for i in 0..nc {
                    let hv = seg(s, 7 + 3 * i)?;
                    let (h, v) = (u32::from(hv >> 4), u32::from(hv & 15));
                    if !(1..=4).contains(&h) || !(1..=4).contains(&v) {
                        return Err(Check::Broken(p));
                    }
                    comps.push(Comp { id: seg(s, 6 + 3 * i)?, h, v });
                }
                let hmax = comps.iter().map(|c| c.h).max().unwrap_or(1);
                let vmax = comps.iter().map(|c| c.v).max().unwrap_or(1);
                self.frame = Some(Rc::new(Frame { width, height, precision, comps, hmax, vmax }));
            }
            0xC2 | 0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return Err(Check::Unsupported),
            0xC4 => {
                let mut k = 0u64;
                while k + 17 <= len - 2 {
                    let tc = seg(s, k)?;
                    let (class, id) = (tc >> 4, usize::from(tc & 15));
                    let mut counts = [0u8; 16];
                    let mut total = 0usize;
                    for (i, c) in counts.iter_mut().enumerate() {
                        *c = seg(s, k + 1 + i as u64)?;
                        total += usize::from(*c);
                    }
                    if class > 1 || id > 3 || total > 256 || k + 17 + total as u64 > len - 2 {
                        return Err(Check::Broken(p));
                    }
                    let mut vals = Vec::with_capacity(total);
                    for i in 0..total as u64 {
                        vals.push(seg(s, k + 17 + i)?);
                    }
                    let h = Rc::new(Huff::build(&counts, &vals).ok_or(Check::Broken(p))?);
                    let slot = if class == 0 { self.dc.get_mut(id) } else { self.ac.get_mut(id) };
                    *slot.ok_or(Check::Broken(p))? = Some(h);
                    k += 17 + total as u64;
                }
                if k != len - 2 {
                    return Err(Check::Broken(p));
                }
            }
            0xDD => {
                if len != 4 {
                    return Err(Check::Broken(p));
                }
                self.ri = u64::from(Self::be16(s, at + 2)?);
            }
            0xDA => {
                let f = self.frame.clone().ok_or(Check::Broken(p))?;
                let ns = u64::from(seg(s, 0)?);
                if !(1..=4).contains(&ns) || len != 6 + 2 * ns {
                    return Err(Check::Broken(p));
                }
                let mut comps = Vec::new();
                for i in 0..ns {
                    let cid = seg(s, 1 + 2 * i)?;
                    let t = seg(s, 2 + 2 * i)?;
                    let ci = f.comps.iter().position(|c| c.id == cid).ok_or(Check::Broken(p))?;
                    let dc = self.dc.get(usize::from(t >> 4)).cloned().flatten().ok_or(Check::Broken(p))?;
                    let ac = self.ac.get(usize::from(t & 15)).cloned().flatten().ok_or(Check::Broken(p))?;
                    comps.push((ci, dc, ac));
                }
                let (ss, se, a) = (seg(s, 1 + 2 * ns)?, seg(s, 2 + 2 * ns)?, seg(s, 3 + 2 * ns)?);
                if ss != 0 || se != 63 || a != 0 {
                    return Err(Check::Broken(p));
                }
                let total = if ns == 1 {
                    let c = f.comps.get(comps.first().map_or(0, |c| c.0)).copied().ok_or(Check::Broken(p))?;
                    let w = (f.width * c.h).div_ceil(f.hmax).div_ceil(8);
                    let h = (f.height * c.v).div_ceil(f.vmax).div_ceil(8);
                    u64::from(w) * u64::from(h)
                } else {
                    u64::from(f.width.div_ceil(8 * f.hmax)) * u64::from(f.height.div_ceil(8 * f.vmax))
                };
                let start = at + len;
                self.bits.restart(start);
                self.scan = Some(Scan { comps, total, mcu: 0, rst: 0, rst_done: 0, preds: [0; 4] });
                self.scans += 1;
                return Ok(None);
            }
            _ => {}
        }
        self.pos = at + len;
        Ok(None)
    }

    fn decode_scan(&mut self, s: &mut Mapped<'_>, snap: &mut dyn FnMut(&Jpeg)) -> Result<(), Check> {
        let f = self.frame.clone().ok_or(Check::Broken(self.bits.pos))?;
        let dc_lim: i32 = if f.precision == 12 { 1 << 15 } else { 1 << 11 };
        let max_s: u8 = if f.precision == 12 { 15 } else { 11 };
        loop {
            let Some(sc) = self.scan.as_ref() else { return Ok(()) };
            if sc.mcu >= sc.total {
                // Fim do trecho: depois do enchimento, um marcador.
                let (m, at) = self.bits.at_marker(s).ok_or(Check::Broken(self.bits.pos))?;
                if (0xD0..=0xD7).contains(&m) {
                    return Err(Check::Broken(at)); // RSTn depois do último MCU
                }
                self.scan = None;
                self.pos = at;
                return Ok(());
            }
            if self.ri > 0 && sc.mcu > 0 && sc.mcu % self.ri == 0 && sc.rst_done != sc.mcu {
                let want = 0xD0 + sc.rst;
                match self.bits.at_marker(s) {
                    Some((m, at)) if m == want => {
                        self.bits.restart(at + 2);
                        if let Some(sc) = self.scan.as_mut() {
                            sc.rst = (sc.rst + 1) % 8;
                            sc.preds = [0; 4];
                            sc.rst_done = sc.mcu;
                        }
                    }
                    _ => return Err(Check::Broken(self.bits.pos)),
                }
            }
            snap(self);
            let Some(sc) = self.scan.as_mut() else { return Ok(()) };
            let single = sc.comps.len() == 1;
            for (ci, dc, ac) in &sc.comps {
                let c = f.comps.get(*ci).copied().ok_or(Check::Broken(self.bits.pos))?;
                let blocks = if single { 1 } else { c.h * c.v };
                for _ in 0..blocks {
                    let err = Check::Broken(self.bits.pos);
                    let t = self.bits.symbol(dc, s).ok_or(err)?;
                    if t > max_s {
                        return Err(err);
                    }
                    let d = self.bits.receive(u32::from(t), s).ok_or(err)?;
                    let pred = sc.preds.get_mut(*ci).ok_or(err)?;
                    *pred = pred.checked_add(d).ok_or(err)?;
                    if pred.abs() >= dc_lim {
                        return Err(err);
                    }
                    let mut k = 1u32;
                    while k < 64 {
                        let rs = self.bits.symbol(ac, s).ok_or(err)?;
                        let (r, sz) = (u32::from(rs >> 4), u32::from(rs & 15));
                        if sz == 0 {
                            if r == 15 {
                                k += 16;
                                continue;
                            }
                            break; // EOB
                        }
                        k += r;
                        if k > 63 || sz > u32::from(max_s) - 1 {
                            return Err(err);
                        }
                        self.bits.receive(sz, s).ok_or(err)?;
                        k += 1;
                    }
                    if k > 64 {
                        return Err(err);
                    }
                }
            }
            sc.mcu += 1;
        }
    }
}

/// Decodifica o JPEG que começa em `base` (no máximo `max` bytes).
pub(crate) fn check(src: &dyn BlockSource, base: u64, max: u64) -> Check {
    let mut s = Mapped::new(src, base, max);
    if s.get(0) != Some(0xFF) || s.get(1) != Some(0xD8) {
        return Check::Broken(0);
    }
    Jpeg::new().run(&mut s, &mut |_| {})
}

// ---------------------------------------------------------------------- classificador

/// Classe de um bloco de disco.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockClass {
    Zeros,
    /// Texto (ASCII/UTF-8).
    Text,
    /// Dados entrópicos de JPEG: alta entropia e todo 0xFF seguido de 00, RSTn ou EOI.
    JpegData,
    /// Comprimido ou cifrado (alta entropia, mas com marcadores que o JPEG não teria).
    HighEntropy,
    Other,
}

/// Classifica um bloco (tipicamente 512 B ou 4 KiB).
pub fn classify(b: &[u8]) -> BlockClass {
    if b.is_empty() || b.iter().all(|&x| x == 0) {
        return BlockClass::Zeros;
    }
    let mut hist = [0u32; 256];
    for &x in b {
        if let Some(h) = hist.get_mut(usize::from(x)) {
            *h += 1;
        }
    }
    let n = b.len() as f64;
    let entropy: f64 = hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum();
    let printable = b.iter().filter(|&&x| x == b'\n' || x == b'\r' || x == b'\t' || (0x20..0x7F).contains(&x) || x >= 0x80).count();
    let ascii = b.iter().filter(|&&x| x < 0x80).count();
    if printable == b.len() && ascii * 10 >= b.len() * 9 {
        return BlockClass::Text;
    }
    // O fim do JPEG pode estar no bloco: só a parte antes do EOI conta.
    let body = match b.windows(2).position(|w| w == [0xFF, 0xD9]) {
        Some(i) => b.get(..i).unwrap_or_default(),
        None => b,
    };
    let jpeg_ok = body.windows(2).all(|w| w.first() != Some(&0xFF) || matches!(w.get(1), Some(0x00 | 0xD0..=0xD7)));
    let min_entropy = if b.len() >= 4096 { 7.0 } else { 6.0 };
    if entropy >= min_entropy {
        if jpeg_ok && (body.len() < 64 || body.windows(2).any(|w| w == [0xFF, 0x00]) || body.len() < 1024) {
            return BlockClass::JpegData;
        }
        return BlockClass::HighEntropy;
    }
    if jpeg_ok && body.len() < b.len() && body.len() < 64 {
        return BlockClass::JpegData; // só o finzinho do JPEG e depois sobra
    }
    BlockClass::Other
}

// ---------------------------------------------------------------------- reparo

/// Resultado de um reparo: trechos físicos (início, tamanho) e tamanho total.
pub(crate) struct Repaired {
    pub(crate) pieces: Vec<(u64, u64)>,
    pub(crate) len: u64,
}

/// Bytes decodificados por reparo (somando as tentativas): 48 MiB mais 128 vezes o
/// 1º pedaço, até 512 MiB. Os reparos dos testes usam até ~127 vezes o tamanho do
/// arquivo; o limite segura o pior caso (2º pedaço também danificado).
const REPAIR_BYTES_BASE: u64 = 48 << 20;
const REPAIR_BYTES_PER_BYTE: u64 = 128;
const REPAIR_BYTES_MAX: u64 = 512 << 20;
/// Tentativas que falham no mesmo ponto físico (fora do EOI) para concluir que ali o
/// arquivo está danificado (a decodificação Huffman se ressincroniza e converge).
const CONVERGE: u32 = 3;

impl Jpeg {
    /// A tentativa chegou ao EOI antes do último MCU (faltaram dados). Devolve a
    /// posição lógica do EOI.
    fn eoi_short(&self) -> Option<u64> {
        let sc = self.scan.as_ref()?;
        match self.bits.marker {
            Some((0xD9, at)) if sc.mcu < sc.total => Some(at),
            _ => None,
        }
    }
}

/// Distância máxima entre o fim do 1º pedaço e o começo do 2º.
const MAX_GAP: u64 = 16 << 20;
/// Quanto antes do erro o corte pode estar (o erro aparece um pouco depois do corte).
const MAX_LATENCY: u64 = 64 * 1024;

/// Tenta remontar um JPEG partido em dois pedaços. `budget` limita os bytes
/// decodificados (é descontado; compartilhado entre os reparos de uma varredura).
pub(crate) fn repair(src: &dyn BlockSource, base: u64, unit: u64, max: u64, budget: &mut u64) -> Option<Repaired> {
    let total = src.len_bytes();
    // 1) decodifica guardando o estado no primeiro MCU de cada bloco.
    let mut snaps: Vec<(u64, Jpeg)> = Vec::new(); // (bloco lógico, estado)
    let mut s = Mapped::new(src, base, max);
    let mut j = Jpeg::new();
    let at = match j.run(&mut s, &mut |st| {
        let b = st.reading() / unit;
        if snaps.last().is_none_or(|l| l.0 < b) {
            if snaps.len() >= 4096 {
                snaps.drain(..2048);
            }
            snaps.push((b, st.clone()));
        }
    }) {
        Check::Broken(at) => at,
        _ => return None,
    };
    let first = snaps.first()?.0;
    // O erro é registrado no início do bloco de 8x8 em que apareceu: o corte verdadeiro
    // pode estar até um bloco de dados depois. Começa na fronteira seguinte.
    let top = (at + 1024) / unit * unit;
    // 2) classes dos blocos depois do erro (uma leitura só).
    // O 2º pedaço começa depois do ponto do erro (que fica dentro da lacuna).
    let gap_from = (at / unit + 1) * unit;
    let scan_len = MAX_GAP.min(total.checked_sub(base.checked_add(gap_from)?)?);
    let mut classes: Vec<bool> = Vec::new();
    let mut pos = 0u64;
    while pos < scan_len {
        let n = (1u64 << 20).min(scan_len - pos);
        let mut buf = vec![0u8; usize::try_from(n).ok()?];
        let got = src.read_at(base + gap_from + pos, &mut buf).ok()?;
        buf.truncate(got);
        if buf.is_empty() {
            break;
        }
        classes.extend(buf.chunks(usize::try_from(unit).ok()?).map(|b| classify(b) == BlockClass::JpegData));
        pos += got as u64;
    }
    // 3) cortes candidatos, do mais perto do erro para trás.
    // Trechos [S, E): começando em S, os dados chegaram ao EOI físico E antes do último
    // MCU. Começar depois de S (até E) pula ainda mais dados, e um corte mais cedo
    // perde mais: as duas coisas só aumentam a falta. Esses candidatos são pulados.
    // Também: quando várias tentativas falham no mesmo ponto físico P, começar entre a
    // menor delas e P leva a P de novo (inclusive a tentativa certa, se P vier depois
    // dela: o arquivo está danificado em P).
    let mut short: Vec<(u64, u64)> = Vec::new();
    let mut fails: std::collections::HashMap<u64, (u32, u64)> = std::collections::HashMap::new();
    let cap = REPAIR_BYTES_BASE.saturating_add(at.saturating_mul(REPAIR_BYTES_PER_BYTE)).min(REPAIR_BYTES_MAX);
    let mut work = 0u64;
    let mut cut = top;
    let lowest = at.saturating_sub(MAX_LATENCY);
    while cut >= lowest && cut / unit > first {
        // Estado salvo antes de ler qualquer byte do corte em diante.
        let snap = snaps.iter().rev().find(|(_, st)| st.reading() <= cut).map(|(_, st)| st.clone());
        if let Some(snap) = snap {
            for (k, ok) in classes.iter().enumerate() {
                if !*ok {
                    continue;
                }
                let second = base + gap_from + k as u64 * unit;
                if second < base + cut + unit || short.iter().any(|&(a, e)| a <= second && second < e) {
                    continue;
                }
                let mut st = snap.clone();
                let mut s2 = Mapped::with_split(src, base, cut, second, max);
                let from = st.reading();
                let res = st.run(&mut s2, &mut |_| {});
                if let Check::Ok(len) = res {
                    if len > cut {
                        return Some(Repaired { pieces: vec![(base, cut), (second, len - cut)], len });
                    }
                }
                let end = match res {
                    Check::Ok(n) | Check::Broken(n) => n,
                    Check::Unsupported => from,
                };
                if short.len() >= 4096 {
                    short.drain(..2048);
                }
                if let Some(e) = st.eoi_short().filter(|&e| e > cut) {
                    short.push((second, second + (e - cut)));
                } else if end > cut + 2 * unit {
                    // Falhou bem depois da junção, no 2º pedaço.
                    let p = second + (end - cut);
                    let f = fails.entry(p / 64).or_insert((0, second));
                    f.0 += 1;
                    f.1 = f.1.min(second);
                    if f.0 == CONVERGE {
                        short.push((f.1, p));
                    }
                }
                let spent = end.saturating_sub(from).max(1);
                work = work.saturating_add(spent);
                *budget = budget.saturating_sub(spent);
                if work > cap || *budget == 0 {
                    return None;
                }
            }
        }
        if cut < unit {
            break;
        }
        cut -= unit;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn canonical_table() {
        // Tabela DC padrão de luminância (K.3).
        let counts = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
        let vals: Vec<u8> = (0..12).collect();
        let h = Huff::build(&counts, &vals).unwrap();
        assert_eq!(h.maxcode[2], 0); // "00" -> 0
        assert!(Huff::build(&[3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[1, 2, 3]).is_none());
    }

    #[test]
    fn classifier_basics() {
        assert_eq!(classify(&[0u8; 4096]), BlockClass::Zeros);
        assert_eq!(classify(&b"ola mundo, isto e texto\n".repeat(200)), BlockClass::Text);
        let mut x = 7u64;
        let rnd: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        assert_eq!(classify(&rnd), BlockClass::HighEntropy); // tem 0xFF seguido de outros bytes
        let jp: Vec<u8> = rnd.iter().flat_map(|&b| if b == 0xFF { vec![0xFF, 0x00] } else { vec![b] }).take(4096).collect();
        assert_eq!(classify(&jp), BlockClass::JpegData);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stderr)]
mod real_files {
    use super::*;

    /// JPEGs do sistema (se houver): os sequenciais decodificam inteiros até o EOI.
    #[test]
    fn system_jpegs_decode() {
        let Ok(out) = std::process::Command::new("find").args(["/usr/share", "-name", "*.jpg", "-size", "+8k"]).output() else {
            return;
        };
        let (mut ok, mut unsupported, mut bad) = (0, 0, Vec::new());
        for path in String::from_utf8_lossy(&out.stdout).lines().take(200) {
            let Ok(src) = rk_block::FileSource::open(std::path::Path::new(path)) else { continue };
            let len = src.len_bytes();
            match check(&src, 0, len) {
                Check::Ok(n) if n <= len && len - n < 4096 => ok += 1,
                Check::Unsupported => unsupported += 1,
                other => bad.push(format!("{path}: {other:?} (tamanho {len})")),
            }
        }
        eprintln!("JPEGs do sistema: {ok} ok, {unsupported} sem suporte, {} com erro", bad.len());
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
