//! Descompressão de blocos comprimidos do Btrfs (zlib, LZO e zstd), sempre com teto
//! de saída: dados do disco são hostis e uma "bomba" de compressão não pode esgotar a memória.

use std::io::Read;

use crate::model::Codec;

/// Descomprime `data` e devolve no máximo `max` bytes (`None` se o bloco estiver danificado
/// antes de produzir esses bytes).
pub fn decompress(codec: Codec, data: &[u8], max: usize) -> Option<Vec<u8>> {
    let out = match codec {
        Codec::Zlib => match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, max) {
            Ok(v) => v,
            // Teto atingido: o começo já serve.
            Err(e) if e.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => e.output,
            Err(_) => return None,
        },
        Codec::Zstd => {
            let mut src = data;
            let dec = ruzstd::decoding::StreamingDecoder::new(&mut src).ok()?;
            let mut v = Vec::new();
            dec.take(u64::try_from(max).ok()?).read_to_end(&mut v).ok()?;
            v
        }
        Codec::Lzo => btrfs_lzo(data, max)?,
    };
    Some(out)
}

/// LZO no formato do Btrfs: tamanho total (u32 LE) e segmentos (u32 LE + dados LZO1X),
/// cada um com até uma página descomprimida; o cabeçalho de segmento nunca cruza uma
/// fronteira de 4 KiB (o resto da página fica vazio).
fn btrfs_lzo(data: &[u8], max: usize) -> Option<Vec<u8>> {
    const SECTOR: usize = 4096;
    let le32 = |at: usize| -> Option<usize> {
        let b: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(b)).ok()
    };
    let total = le32(0)?.min(data.len());
    let mut out = Vec::new();
    let mut pos = 4usize;
    while pos < total && out.len() < max {
        if SECTOR - pos % SECTOR < 4 {
            pos = pos.checked_add(SECTOR - pos % SECTOR)?;
            continue;
        }
        let n = le32(pos)?;
        pos = pos.checked_add(4)?;
        let seg = data.get(pos..pos.checked_add(n)?)?;
        lzo1x(seg, &mut out, max)?;
        pos = pos.checked_add(n)?;
    }
    out.truncate(max);
    Some(out)
}

/// Descompressor LZO1X (o mesmo algoritmo de `lzo1x_decompress_safe` do Linux), com
/// todas as posições conferidas. Para ao chegar a `max` bytes.
pub fn lzo1x(src: &[u8], out: &mut Vec<u8>, max: usize) -> Option<()> {
    let mut ip = 0usize;
    let byte = |ip: &mut usize| -> Option<usize> {
        let b = *src.get(*ip)?;
        *ip += 1;
        Some(usize::from(b))
    };
    // Literais: copia `n` bytes da entrada.
    let literals = |ip: &mut usize, out: &mut Vec<u8>, n: usize| -> Option<()> {
        let s = src.get(*ip..ip.checked_add(n)?)?;
        out.extend_from_slice(s);
        *ip += n;
        Some(())
    };
    // Cópia de trás (pode se sobrepor ao que está sendo escrito).
    let back = |out: &mut Vec<u8>, dist: usize, n: usize| -> Option<()> {
        let from = out.len().checked_sub(dist)?;
        for k in 0..n {
            let b = *out.get(from.checked_add(k)?)?;
            out.push(b);
        }
        Some(())
    };
    // Comprimento estendido: zeros valem 255 cada, mais o próximo byte e `base`.
    let extend = |ip: &mut usize, base: usize| -> Option<usize> {
        let mut t = 0usize;
        while *src.get(*ip)? == 0 {
            t = t.checked_add(255)?;
            *ip += 1;
            if t > 1 << 24 {
                return None;
            }
        }
        t.checked_add(base)?.checked_add(byte(ip)?)
    };
    let le16 = |ip: &mut usize| -> Option<usize> {
        let v = usize::from(*src.get(*ip)?) | usize::from(*src.get(ip.checked_add(1)?)?) << 8;
        *ip += 2;
        Some(v)
    };

    let mut state: usize;
    let first = *src.first()?;
    if first > 17 {
        ip = 1;
        let t = usize::from(first) - 17;
        literals(&mut ip, out, t)?;
        state = if t < 4 { t } else { 4 };
    } else {
        state = 0;
    }
    loop {
        if out.len() >= max {
            return Some(());
        }
        let mut t = byte(&mut ip)?;
        let (dist, len, next);
        if t < 16 {
            if state == 0 {
                if t == 0 {
                    t = extend(&mut ip, 15)?;
                }
                literals(&mut ip, out, t.checked_add(3)?)?;
                state = 4;
                continue;
            } else if state != 4 {
                next = t & 3;
                dist = 1 + (t >> 2) + (byte(&mut ip)? << 2);
                len = 2;
            } else {
                next = t & 3;
                dist = 1 + 0x0800 + (t >> 2) + (byte(&mut ip)? << 2);
                len = 3;
            }
        } else if t >= 64 {
            next = t & 3;
            dist = 1 + ((t >> 2) & 7) + (byte(&mut ip)? << 3);
            len = (t >> 5) + 1;
        } else if t >= 32 {
            let mut n = (t & 31) + 2;
            if n == 2 {
                n = extend(&mut ip, 31)?.checked_add(2)?;
            }
            let v = le16(&mut ip)?;
            dist = 1 + (v >> 2);
            next = v & 3;
            len = n;
        } else {
            let mut n = (t & 7) + 2;
            if n == 2 {
                n = extend(&mut ip, 7)?.checked_add(2)?;
            }
            let v = le16(&mut ip)?;
            let d = ((t & 8) << 11) + (v >> 2);
            if d == 0 {
                return Some(()); // fim do fluxo
            }
            dist = d + 0x4000;
            next = v & 3;
            len = n;
        }
        back(out, dist, len)?;
        state = next;
        literals(&mut ip, out, next)?;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lzo_literals_and_match() {
        // "abcabcabc": 3 literais (primeiro byte 17+3), depois cópia de distância 3,
        // comprimento 6 (código M2 >= 64: len = (t>>5)+1 => t>>5 = 5... usa M3).
        // M3 (32..63): n = (t&31)+2 = 6 => t = 32+4 = 36; dist = 1 + v>>2 = 3 => v = 8.
        let src = [20, b'a', b'b', b'c', 36, 8, 0, 0x11, 0, 0];
        let mut out = Vec::new();
        lzo1x(&src, &mut out, 1 << 20).unwrap();
        assert_eq!(out, b"abcabcabc");
    }

    #[test]
    fn hostile_input_never_panics() {
        let mut x = 0x1234_5678_u64;
        for _ in 0..20_000 {
            let mut v = Vec::new();
            for _ in 0..(x % 64) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.push(x.to_le_bytes()[0]);
            }
            x = x.wrapping_add(1);
            for c in [Codec::Zlib, Codec::Lzo, Codec::Zstd] {
                if let Some(o) = decompress(c, &v, 4096) {
                    assert!(o.len() <= 4096);
                }
            }
        }
    }

    #[test]
    fn zlib_respects_the_limit() {
        let plain = vec![7u8; 1 << 20];
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 6);
        let out = decompress(Codec::Zlib, &z, 1000).unwrap();
        assert_eq!(out.len(), 1000);
    }
}
