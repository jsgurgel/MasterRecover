//! H.264 e HEVC dentro do MP4: unidades NAL com prefixo de tamanho, o bastante dos
//! cabeçalhos (SPS, PPS e fatia) para saber onde começa cada quadro e a ordem de exibição.

use crate::bits::Bits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Codec {
    H264(H264),
    Hevc(Hevc),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H264 {
    sps: Vec<(u32, H264Sps)>,
    /// (pps_id, sps_id)
    pps: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct H264Sps {
    separate: bool,
    frame_num_bits: u32,
    /// `None`: tipos 1 e 2 de contagem (sem reordenação útil aqui).
    poc_bits: Option<u32>,
    frame_only: bool,
    mbs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hevc {
    sps: Vec<(u32, HevcSps)>,
    pps: Vec<(u32, HevcPps)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HevcSps {
    separate: bool,
    poc_bits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HevcPps {
    sps: u32,
    output_flag: bool,
    extra_bits: u32,
}

/// O que uma NAL diz sobre o quadro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nal {
    /// Delimitador de quadro: sempre abre um novo.
    Delimiter,
    /// Parâmetros e SEI que vêm antes das fatias.
    Prefix,
    /// Dados que podem vir depois das fatias (filler, fim de sequência, SEI sufixo).
    Suffix,
    Slice(Slice),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    /// Primeira fatia do quadro (ou campo).
    pub first: bool,
    /// Zera a contagem de ordem (IDR).
    pub idr: bool,
    /// Ponto de acesso (quadro-chave).
    pub key: bool,
    /// Serve de base para a contagem do quadro seguinte.
    pub anchor: bool,
    pub poc_lsb: Option<u32>,
    pub poc_bits: u32,
    /// Vídeo entrelaçado em campos: campo inferior?
    pub bottom: Option<bool>,
    /// H.264: número do quadro e quantos bits ele tem.
    pub frame_num: Option<(u32, u32)>,
}

/// Remove os bytes de escape (00 00 03) dos primeiros `max` bytes.
fn unescape(d: &[u8], max: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len().min(max));
    let mut zeros = 0;
    for &b in d.iter().take(max) {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

fn nal_list<'a>(d: &'a [u8], at: &mut usize, n: usize, out: &mut Vec<&'a [u8]>) -> Option<()> {
    for _ in 0..n {
        let len = usize::from(u16::from_be_bytes(d.get(*at..*at + 2)?.try_into().ok()?));
        out.push(d.get(*at + 2..*at + 2 + len)?);
        *at += 2 + len;
    }
    Some(())
}

impl H264 {
    /// `avcC`: devolve também quantos bytes tem o prefixo de tamanho.
    pub fn parse(avcc: &[u8]) -> Option<(H264, usize)> {
        let size = usize::from(avcc.get(4)? & 3) + 1;
        let mut at = 6;
        let mut l = Vec::new();
        nal_list(avcc, &mut at, usize::from(avcc.get(5)? & 31), &mut l)?;
        let sps = l.iter().map(|n| Self::sps(n)).collect::<Option<Vec<_>>>()?;
        l.clear();
        let n = usize::from(*avcc.get(at)?);
        at += 1;
        nal_list(avcc, &mut at, n, &mut l)?;
        let pps = l.iter().map(|n| Self::pps(n)).collect::<Option<Vec<_>>>()?;
        (!sps.is_empty() && !pps.is_empty()).then_some((H264 { sps, pps }, size))
    }

    fn pps(n: &[u8]) -> Option<(u32, u32)> {
        let r = unescape(n.get(1..)?, 32);
        let mut b = Bits::new(&r);
        Some((b.ue()?, b.ue()?))
    }

    fn sps(n: &[u8]) -> Option<(u32, H264Sps)> {
        let r = unescape(n.get(1..)?, 512);
        let mut b = Bits::new(&r);
        let profile = b.get(8)?;
        b.skip(16)?;
        let id = b.ue()?;
        let mut separate = false;
        if matches!(profile, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
            let chroma = b.ue()?;
            if chroma == 3 {
                separate = b.flag()?;
            }
            b.ue()?;
            b.ue()?;
            b.bit()?;
            if b.flag()? {
                for i in 0..if chroma == 3 { 12 } else { 8 } {
                    if b.flag()? {
                        let (mut last, mut next) = (8i32, 8i32);
                        for _ in 0..if i < 6 { 16 } else { 64 } {
                            if next != 0 {
                                next = (last + b.se()?).rem_euclid(256);
                            }
                            if next != 0 {
                                last = next;
                            }
                        }
                    }
                }
            }
        }
        let frame_num_bits = b.ue()?.checked_add(4).filter(|n| *n <= 16)?;
        let poc_bits = match b.ue()? {
            0 => Some(b.ue()?.checked_add(4).filter(|n| *n <= 16)?),
            1 => {
                b.bit()?;
                b.se()?;
                b.se()?;
                for _ in 0..b.ue()?.min(256) {
                    b.se()?;
                }
                None
            }
            2 => None,
            _ => return None,
        };
        b.ue()?;
        b.bit()?;
        let w = b.ue()?.checked_add(1).filter(|w| *w <= 4096)?;
        let h = b.ue()?.checked_add(1).filter(|h| *h <= 4096)?;
        let frame_only = b.flag()?;
        Some((id, H264Sps { separate, frame_num_bits, poc_bits, frame_only, mbs: w * h * if frame_only { 1 } else { 2 } }))
    }

    /// Classifica uma NAL pelos primeiros bytes dela; `None` = não é uma NAL plausível.
    fn nal(&self, d: &[u8]) -> Option<Nal> {
        let h = *d.first()?;
        if h & 0x80 != 0 {
            return None;
        }
        let (ref_idc, ty) = ((h >> 5) & 3, h & 31);
        match ty {
            1 | 5 => {
                if ty == 5 && ref_idc == 0 {
                    return None;
                }
                let r = unescape(d.get(1..)?, 48);
                let mut b = Bits::new(&r);
                let first_mb = b.ue()?;
                let slice_type = b.ue()?;
                let pps_id = b.ue()?;
                let sps_id = self.pps.iter().find(|p| p.0 == pps_id)?.1;
                let sps = self.sps.iter().find(|s| s.0 == sps_id)?.1;
                // Num IDR só cabem fatias I e SI.
                if slice_type > 9 || first_mb >= sps.mbs || ty == 5 && !matches!(slice_type % 5, 2 | 4) {
                    return None;
                }
                if sps.separate {
                    b.get(2)?;
                }
                let frame_num = b.get(sps.frame_num_bits)?;
                if ty == 5 && frame_num != 0 {
                    return None;
                }
                let mut bottom = None;
                if !sps.frame_only && b.flag()? {
                    bottom = Some(b.flag()?);
                }
                if ty == 5 {
                    b.ue().filter(|v| *v < 65536)?;
                }
                let poc_lsb = match sps.poc_bits {
                    Some(n) => Some(b.get(n)?),
                    None => None,
                };
                Some(Nal::Slice(Slice {
                    first: first_mb == 0,
                    idr: ty == 5,
                    key: ty == 5,
                    anchor: ref_idc != 0,
                    poc_lsb,
                    poc_bits: sps.poc_bits.unwrap_or(0),
                    bottom,
                    frame_num: Some((frame_num, sps.frame_num_bits)),
                }))
            }
            9 if ref_idc == 0 => Some(Nal::Delimiter),
            6 if ref_idc == 0 => Some(Nal::Prefix),
            7 | 8 if ref_idc != 0 => Some(Nal::Prefix),
            10..=12 if ref_idc == 0 => Some(Nal::Suffix),
            _ => None,
        }
    }
}

impl Hevc {
    pub fn parse(hvcc: &[u8]) -> Option<(Hevc, usize)> {
        let size = usize::from(hvcc.get(21)? & 3) + 1;
        let mut at = 23;
        let (mut sps, mut pps) = (Vec::new(), Vec::new());
        for _ in 0..*hvcc.get(22)? {
            let ty = hvcc.get(at)? & 0x3F;
            let n = usize::from(u16::from_be_bytes(hvcc.get(at + 1..at + 3)?.try_into().ok()?));
            at += 3;
            let mut l = Vec::new();
            nal_list(hvcc, &mut at, n, &mut l)?;
            for n in l {
                match ty {
                    33 => sps.push(Self::sps(n)?),
                    34 => pps.push(Self::pps(n)?),
                    _ => {}
                }
            }
        }
        (!sps.is_empty() && !pps.is_empty()).then_some((Hevc { sps, pps }, size))
    }

    fn sps(n: &[u8]) -> Option<(u32, HevcSps)> {
        let r = unescape(n.get(2..)?, 512);
        let mut b = Bits::new(&r);
        b.skip(4)?;
        let sub = b.get(3)?;
        b.bit()?;
        // profile_tier_level
        b.skip(96)?;
        let mut present = Vec::new();
        for _ in 0..sub {
            present.push((b.flag()?, b.flag()?));
        }
        if sub > 0 {
            b.skip(2 * (8 - sub as usize))?;
        }
        for (profile, level) in present {
            b.skip(if profile { 88 } else { 0 } + if level { 8 } else { 0 })?;
        }
        let id = b.ue()?;
        let separate = b.ue()? == 3 && b.flag()?;
        b.ue()?;
        b.ue()?;
        if b.flag()? {
            for _ in 0..4 {
                b.ue()?;
            }
        }
        b.ue()?;
        b.ue()?;
        let poc_bits = b.ue()?.checked_add(4).filter(|n| *n <= 16)?;
        Some((id, HevcSps { separate, poc_bits }))
    }

    fn pps(n: &[u8]) -> Option<(u32, HevcPps)> {
        let r = unescape(n.get(2..)?, 64);
        let mut b = Bits::new(&r);
        let id = b.ue()?;
        let sps = b.ue()?;
        b.bit()?;
        let output_flag = b.flag()?;
        Some((id, HevcPps { sps, output_flag, extra_bits: b.get(3)? }))
    }

    fn nal(&self, d: &[u8]) -> Option<Nal> {
        let (a, z) = (*d.first()?, *d.get(1)?);
        // forbidden_zero_bit, nuh_layer_id = 0 e temporal_id_plus1 != 0.
        if a & 0x81 != 0 || z & 0xF8 != 0 || z & 7 == 0 {
            return None;
        }
        let ty = a >> 1;
        match ty {
            0..=9 | 16..=21 => {
                let r = unescape(d.get(2..)?, 48);
                let mut b = Bits::new(&r);
                let first = b.flag()?;
                let irap = ty >= 16;
                if irap {
                    b.bit()?;
                }
                let pps_id = b.ue()?;
                let pps = self.pps.iter().find(|p| p.0 == pps_id)?.1;
                let sps = self.sps.iter().find(|s| s.0 == pps.sps)?.1;
                let idr = ty == 19 || ty == 20;
                let mut poc_lsb = None;
                if first {
                    b.skip(pps.extra_bits as usize)?;
                    if b.ue()? > 2 {
                        return None;
                    }
                    if pps.output_flag {
                        b.bit()?;
                    }
                    if sps.separate {
                        b.get(2)?;
                    }
                    poc_lsb = Some(if idr { 0 } else { b.get(sps.poc_bits)? });
                }
                Some(Nal::Slice(Slice {
                    first,
                    idr,
                    key: irap,
                    // Camada temporal 0, menos RADL/RASL e as "sub-layer non-reference".
                    anchor: z & 7 == 1 && (irap || ty < 6 && ty % 2 == 1),
                    poc_lsb,
                    poc_bits: sps.poc_bits,
                    bottom: None,
                    frame_num: None,
                }))
            }
            35 => Some(Nal::Delimiter),
            32..=34 | 39 => Some(Nal::Prefix),
            36..=38 | 40 => Some(Nal::Suffix),
            _ => None,
        }
    }
}

impl Codec {
    pub fn nal(&self, d: &[u8]) -> Option<Nal> {
        match self {
            Codec::H264(c) => c.nal(d),
            Codec::Hevc(c) => c.nal(d),
        }
    }
}

/// Reconstrói a contagem completa de ordem de exibição (o disco só guarda os bits baixos).
#[derive(Default, Clone)]
pub struct Poc {
    epoch: u64,
    prev: i64,
    last_num: Option<u32>,
}

impl Poc {
    /// A fatia continua a sequência? Um quadro de verdade repete ou incrementa o número do
    /// anterior e fica perto dele na ordem de exibição; dado aleatório quase nunca.
    pub fn follows(&self, s: &Slice) -> bool {
        if s.idr {
            return true;
        }
        let num = match (s.frame_num, self.last_num) {
            (Some((n, bits)), Some(p)) => n == p || n == (p + 1) % (1 << bits),
            _ => true,
        };
        let near = self.clone().next(s).is_none_or(|(_, p)| (p - self.prev).abs() <= 64);
        num && near
    }

    /// Chave de ordenação: (grupo desde o último IDR, contagem).
    pub fn next(&mut self, s: &Slice) -> Option<(u64, i64)> {
        self.last_num = s.frame_num.map(|f| f.0);
        let lsb = i64::from(s.poc_lsb?);
        if s.idr {
            self.epoch += 1;
            self.prev = lsb;
            return Some((self.epoch, lsb));
        }
        let max = 1i64 << s.poc_bits;
        let (pl, pm) = (self.prev.rem_euclid(max), self.prev - self.prev.rem_euclid(max));
        let msb = if lsb < pl && pl - lsb >= max / 2 {
            pm + max
        } else if lsb > pl && lsb - pl > max / 2 {
            pm - max
        } else {
            pm
        };
        let poc = msb + lsb;
        if s.anchor {
            self.prev = poc;
        }
        Some((self.epoch, poc))
    }
}
