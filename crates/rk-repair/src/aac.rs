//! Comprimento de um quadro AAC-LC cru (`raw_data_block`, ISO/IEC 14496-3).
//!
//! Dentro do MP4 os quadros AAC não têm cabeçalho nem tamanho: quem dizia onde cada um
//! acaba era o índice perdido. Aqui a sintaxe inteira é percorrida (sem decodificar o
//! som) para achar o fim, e cada campo inválido derruba a hipótese.

use std::sync::OnceLock;

use crate::aac_tables::{BOOKS, SFB_LONG, SFB_SHORT};
use crate::bits::Bits;

/// Árvore de Huffman: cada nó tem dois filhos; negativo = folha (índice da entrada).
struct Tree {
    nodes: Vec<[i32; 2]>,
    extra: Vec<u8>,
}

impl Tree {
    fn build(book: &[(u8, u32, u8)]) -> Tree {
        let mut nodes = vec![[0i32; 2]];
        let mut extra = Vec::with_capacity(book.len());
        for &(len, code, ex) in book {
            let leaf = -i32::try_from(extra.len()).unwrap_or(0) - 1;
            extra.push(ex);
            let mut at = 0usize;
            for i in (0..len).rev() {
                let b = ((code >> i) & 1) as usize;
                if i == 0 {
                    if let Some(s) = nodes.get_mut(at).and_then(|n| n.get_mut(b)) {
                        *s = leaf;
                    }
                    break;
                }
                let next = nodes.get(at).and_then(|n| n.get(b)).copied().unwrap_or(0);
                at = if next > 0 {
                    next as usize
                } else {
                    let k = nodes.len();
                    if let Some(s) = nodes.get_mut(at).and_then(|n| n.get_mut(b)) {
                        *s = i32::try_from(k).unwrap_or(0);
                    }
                    nodes.push([0; 2]);
                    k
                };
            }
        }
        Tree { nodes, extra }
    }

    fn read(&self, b: &mut Bits) -> Option<u8> {
        let mut at = 0usize;
        loop {
            let n = *self.nodes.get(at)?.get(b.bit()? as usize)?;
            match n {
                0 => return None,
                n if n < 0 => return self.extra.get((-n - 1) as usize).copied(),
                n => at = n as usize,
            }
        }
    }
}

fn trees() -> &'static [Tree] {
    static T: OnceLock<Vec<Tree>> = OnceLock::new();
    T.get_or_init(|| BOOKS.iter().map(|b| Tree::build(b)).collect())
}

/// Configuração tirada do `AudioSpecificConfig` do arquivo de referência.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub sf_index: usize,
    pub channels: u32,
}

impl Config {
    /// Interpreta o `AudioSpecificConfig`; só AAC-LC (também como base do HE-AAC).
    pub fn parse(asc: &[u8]) -> Option<Config> {
        let mut b = Bits::new(asc);
        let rate = |b: &mut Bits| -> Option<u32> {
            let i = b.get(4)?;
            if i == 15 {
                b.skip(24)?;
            }
            Some(i)
        };
        let mut object = b.get(5)?;
        let sf = rate(&mut b)?;
        let ch = b.get(4)?;
        if object == 5 || object == 29 {
            // SBR/PS com sinalização explícita: o núcleo vem depois.
            rate(&mut b)?;
            object = b.get(5)?;
        }
        if object != 2 || sf >= 12 {
            return None;
        }
        // Quadros de 960 amostras não são usados em MP4.
        if b.flag()? {
            return None;
        }
        let channels = match ch {
            1..=6 => ch,
            7 => 8,
            _ => return None,
        };
        Some(Config { sf_index: sf as usize, channels })
    }
}

struct Ics {
    short: bool,
    max_sfb: usize,
    /// Janelas em cada grupo (1 grupo de 1 no longo).
    groups: Vec<usize>,
}

fn ics_info(b: &mut Bits, cfg: &Config) -> Option<Ics> {
    if b.flag()? {
        return None;
    }
    let short = b.get(2)? == 2;
    b.bit()?;
    if short {
        let max_sfb = b.get(4)? as usize;
        let mut groups = vec![1usize];
        for _ in 0..7 {
            if b.flag()? {
                *groups.last_mut()? += 1;
            } else {
                groups.push(1);
            }
        }
        (max_sfb < SFB_SHORT.get(cfg.sf_index)?.len()).then_some(Ics { short, max_sfb, groups })
    } else {
        let max_sfb = b.get(6)? as usize;
        // Predição: só nos perfis Main e LTP.
        if b.flag()? {
            return None;
        }
        (max_sfb < SFB_LONG.get(cfg.sf_index)?.len()).then_some(Ics { short, max_sfb, groups: vec![1] })
    }
}

fn channel(b: &mut Bits, cfg: &Config, common: Option<&Ics>) -> Option<()> {
    let gain = b.get(8)? as i32;
    let own;
    let ics = match common {
        Some(i) => i,
        None => {
            own = ics_info(b, cfg)?;
            &own
        }
    };
    let t = trees();
    // Seções: qual codebook em cada banda.
    let (bits, esc) = if ics.short { (3, 7) } else { (5, 31) };
    let mut books = Vec::with_capacity(ics.groups.len() * ics.max_sfb);
    for _ in &ics.groups {
        let mut k = 0;
        while k < ics.max_sfb {
            let cb = u8::try_from(b.get(4)?).ok()?;
            if cb == 12 {
                return None;
            }
            let mut len = 0usize;
            loop {
                let v = b.get(bits)?;
                len += v as usize;
                if v != esc {
                    break;
                }
                if len > ics.max_sfb {
                    return None;
                }
            }
            if len == 0 || k + len > ics.max_sfb {
                return None;
            }
            k += len;
            books.extend(std::iter::repeat_n(cb, len));
        }
    }
    // Fatores de escala: só conferem se ficam na faixa permitida.
    let mut sf = gain;
    let mut noise_first = true;
    let scf = t.first()?;
    for &cb in &books {
        match cb {
            0 => {}
            13 if noise_first => {
                noise_first = false;
                b.skip(9)?;
            }
            13..=15 => {
                scf.read(b)?;
            }
            _ => {
                sf += i32::from(scf.read(b)?) - 60;
                if !(0..=255).contains(&sf) {
                    return None;
                }
            }
        }
    }
    if b.flag()? {
        // Pulsos: só no bloco longo.
        if ics.short {
            return None;
        }
        let n = b.get(2)? as usize + 1;
        if b.get(6)? as usize >= SFB_LONG.get(cfg.sf_index)?.len() - 1 {
            return None;
        }
        b.skip(n * 9)?;
    }
    if b.flag()? {
        tns(b, ics.short)?;
    }
    // Controle de ganho: só no perfil SSR.
    if b.flag()? {
        return None;
    }
    let limits = if ics.short { SFB_SHORT.get(cfg.sf_index)? } else { SFB_LONG.get(cfg.sf_index)? };
    let mut it = books.iter();
    for &g in &ics.groups {
        for w in limits.windows(2).take(ics.max_sfb) {
            let cb = usize::from(*it.next()?);
            if cb == 0 || cb > 12 {
                continue;
            }
            let (&[a, z], dim) = (<&[u16; 2]>::try_from(w).ok()?, if cb < 5 { 4 } else { 2 });
            let tree = t.get(cb)?;
            for _ in 0..usize::from(z - a) * g / dim {
                let ex = tree.read(b)?;
                b.skip(usize::from(ex & 15))?;
                for _ in 0..ex >> 4 {
                    let mut n = 4;
                    while b.flag()? {
                        n += 1;
                        // Coeficientes vão até 8191 (13 bits).
                        if n > 12 {
                            return None;
                        }
                    }
                    b.skip(n)?;
                }
            }
        }
    }
    Some(())
}

fn tns(b: &mut Bits, short: bool) -> Option<()> {
    let (windows, nb, lb, ob, max) = if short { (8, 1, 4, 3, 7) } else { (1, 2, 6, 5, 12) };
    for _ in 0..windows {
        let n = b.get(nb)?;
        if n == 0 {
            continue;
        }
        let res = b.get(1)? + 3;
        for _ in 0..n {
            b.skip(lb)?;
            let order = b.get(ob)?;
            if order > max {
                return None;
            }
            if order > 0 {
                b.bit()?;
                let compress = b.bit()?;
                b.skip(((res - compress) * order) as usize)?;
            }
        }
    }
    Some(())
}

/// Tamanho em bytes do quadro que começa em `data[0]`, se for um quadro válido.
pub fn frame_len(data: &[u8], cfg: &Config) -> Option<usize> {
    let mut b = Bits::new(data);
    let mut channels = 0;
    loop {
        match b.get(3)? {
            // SCE e LFE: um canal.
            0 | 3 => {
                b.get(4)?;
                channel(&mut b, cfg, None)?;
                channels += 1;
            }
            // CPE: dois canais.
            1 => {
                b.get(4)?;
                let common = if b.flag()? {
                    let i = ics_info(&mut b, cfg)?;
                    match b.get(2)? {
                        1 => b.skip(i.groups.len() * i.max_sfb)?,
                        3 => return None,
                        _ => {}
                    }
                    Some(i)
                } else {
                    None
                };
                channel(&mut b, cfg, common.as_ref())?;
                channel(&mut b, cfg, common.as_ref())?;
                channels += 2;
            }
            // DSE: dados soltos.
            4 => {
                b.get(4)?;
                let align = b.flag()?;
                let mut n = b.get(8)?;
                if n == 255 {
                    n += b.get(8)?;
                }
                if align {
                    b.align_zero()?;
                }
                b.skip(n as usize * 8)?;
            }
            // FIL: preenchimento ou SBR.
            6 => {
                let mut n = b.get(4)?;
                if n == 15 {
                    n = n + b.get(8)? - 1;
                }
                b.skip(n as usize * 8)?;
            }
            7 => {
                b.align_zero()?;
                return (channels == cfg.channels).then(|| b.byte_pos());
            }
            // CCE e PCE: fora do que câmeras e celulares gravam.
            _ => return None,
        }
        if channels > cfg.channels {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_specific_config() {
        // 44,1 kHz estéreo LC: 0x12 0x10. 48 kHz mono: 0x11 0x88.
        assert_eq!(Config::parse(&[0x12, 0x10]), Some(Config { sf_index: 4, channels: 2 }));
        assert_eq!(Config::parse(&[0x11, 0x88]), Some(Config { sf_index: 3, channels: 1 }));
        assert_eq!(Config::parse(&[0x0A, 0x10]), None); // Main
        assert_eq!(Config::parse(&[]), None);
    }

    #[test]
    fn silent_mono_frame() {
        // Quadro de silêncio clássico do codificador da Apple/ffmpeg (estéreo): 21 00 49 90 02 19 00 23 80.
        let cfg = Config { sf_index: 4, channels: 2 };
        let f = [0x21, 0x00, 0x49, 0x90, 0x02, 0x19, 0x00, 0x23, 0x80];
        assert_eq!(frame_len(&f, &cfg), Some(9));
        let mut more = f.to_vec();
        more.extend([0x55; 20]);
        assert_eq!(frame_len(&more, &cfg), Some(9));
        assert_eq!(frame_len(&f[..8], &cfg), None);
        assert_eq!(frame_len(&f, &Config { sf_index: 4, channels: 1 }), None);
    }
}
