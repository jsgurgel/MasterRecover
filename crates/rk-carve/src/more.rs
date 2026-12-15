//! Formatos adicionais do carving (Fase 2). Cada parser percorre a estrutura do
//! formato e devolve o tamanho exato, ou `None`. `strong = true` só quando há
//! verificação por checksum (CRC) — isso vira "confiança ótima" na interface.
//!
//! Todos os dados são hostis: laços com teto, aritmética verificada e leituras
//! limitadas à janela do `Reader`.

use std::collections::HashSet;

use crate::{crc32_range, crc32_update, Hit, Reader};

const CHUNK: u64 = 256 * 1024;

// ------------------------------------------------------------------ TIFF e RAW

/// TIFF e RAWs baseados em TIFF (CR2, NEF, ARW, DNG). O tamanho é o maior
/// fim entre IFDs, valores e faixas/blocos de imagem referenciados.
pub(crate) fn tiff(r: &Reader<'_>) -> Option<Hit> {
    let le = r.bytes(0, 2)? == b"II";
    let u16v = |o: u64| if le { r.le16(o) } else { r.be16(o) };
    let u32v = |o: u64| if le { r.le32(o) } else { r.be32(o) };
    if u16v(2)? != 42 {
        return None;
    }
    let mut end = 8u64;
    let mut queue = vec![u64::from(u32v(4)?)];
    let mut seen = HashSet::new();
    let (mut width, mut make, mut dng) = (false, String::new(), false);
    let mut strips: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
    let mut tiles: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
    let mut jpeg = (0u64, 0u64);
    // Teto global de inteiros lidos (tabelas de faixas/blocos) por arquivo.
    let budget = std::cell::Cell::new(1_000_000u64);
    while let Some(ifd) = queue.pop() {
        if ifd < 8 || !seen.insert(ifd) || seen.len() > 256 {
            if seen.len() > 256 {
                return None;
            }
            continue;
        }
        let n = u64::from(u16v(ifd)?);
        if n == 0 || n > 4096 {
            return None;
        }
        let ifd_end = ifd.checked_add(2 + n * 12 + 4)?;
        end = end.max(ifd_end);
        for k in 0..n {
            let e = ifd + 2 + k * 12;
            let tag = u16v(e)?;
            let typ = u16v(e + 2)?;
            let count = u64::from(u32v(e + 4)?);
            let tsize = match typ {
                1 | 2 | 6 | 7 => 1u64,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => return None, // tipo inválido: não é TIFF de verdade
            };
            let size = count.checked_mul(tsize)?;
            let val_off = if size > 4 { u64::from(u32v(e + 8)?) } else { e + 8 };
            if size > 4 {
                end = end.max(val_off.checked_add(size)?);
            }
            // Lê um vetor de inteiros (SHORT/LONG) do valor da entrada.
            let ints = |max: u64| -> Option<Vec<u64>> {
                let c = count.min(max);
                budget.set(budget.get().checked_sub(c)?);
                (0..c)
                    .map(|i| match typ {
                        3 => u16v(val_off + i * 2).map(u64::from),
                        4 | 13 => u32v(val_off + i * 4).map(u64::from),
                        _ => None,
                    })
                    .collect()
            };
            match tag {
                0x100 => width = true,
                0x10F if typ == 2 => {
                    make = String::from_utf8_lossy(&r.bytes(val_off, usize::try_from(count.min(64)).ok()?)?).to_uppercase();
                }
                0x111 => strips[0] = ints(100_000)?,
                0x117 => strips[1] = ints(100_000)?,
                0x144 => tiles[0] = ints(100_000)?,
                0x145 => tiles[1] = ints(100_000)?,
                0x201 => jpeg.0 = *ints(1)?.first()?,
                0x202 => jpeg.1 = *ints(1)?.first()?,
                0xC612 => dng = true,
                0x14A | 0x8769 | 0x8825 | 0xA005 => {
                    for v in ints(64)? {
                        queue.push(v);
                    }
                }
                _ => {}
            }
        }
        for pair in [&strips, &tiles] {
            for (o, c) in pair[0].iter().zip(pair[1].iter()) {
                end = end.max(o.checked_add(*c)?);
            }
        }
        if jpeg.1 > 0 {
            end = end.max(jpeg.0.checked_add(jpeg.1)?);
        }
        let next = u64::from(u32v(ifd_end - 4)?);
        if next != 0 {
            queue.push(next);
        }
    }
    if !width {
        return None;
    }
    // Todo o arquivo tem de caber na janela (senão os ponteiros são lixo).
    r.bytes(end.checked_sub(1)?, 1)?;
    let ext = if r.bytes(8, 2)? == b"CR" {
        "cr2"
    } else if dng {
        "dng"
    } else if make.contains("NIKON") {
        "nef"
    } else if make.contains("SONY") {
        "arw"
    } else {
        "tif"
    };
    Some(Hit { len: end, ext, strong: false })
}

// ------------------------------------------------------------------ MP3

/// (tamanho do quadro, chave de consistência) de um cabeçalho MPEG Layer III.
fn mp3_frame(h: u32) -> Option<(u64, u32)> {
    if h >> 21 != 0x7FF {
        return None;
    }
    let ver = (h >> 19) & 3; // 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5
    let layer = (h >> 17) & 3; // 1 = Layer III
    let br_i = ((h >> 12) & 0xF) as usize;
    let sr_i = ((h >> 10) & 3) as usize;
    let pad = u64::from((h >> 9) & 1);
    if ver == 1 || layer != 1 || br_i == 0 || br_i == 15 || sr_i == 3 {
        return None;
    }
    const BR1: [u64; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
    const BR2: [u64; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let (br, sr, coef) = match ver {
        3 => (*BR1.get(br_i)?, *[44100u64, 48000, 32000].get(sr_i)?, 144u64),
        2 => (*BR2.get(br_i)?, *[22050u64, 24000, 16000].get(sr_i)?, 72),
        _ => (*BR2.get(br_i)?, *[11025u64, 12000, 8000].get(sr_i)?, 72),
    };
    let len = coef.checked_mul(br * 1000)? / sr + pad;
    // A chave ignora taxa de bits e preenchimento (VBR muda isso entre quadros).
    Some((len, h & 0xFFFE_0C00))
}

pub(crate) fn mp3(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 0u64;
    let id3 = r.bytes(0, 3)? == b"ID3";
    if id3 {
        let h = r.bytes(0, 10)?;
        let sz = h.get(6..10)?;
        if sz.iter().any(|b| b & 0x80 != 0) || *h.get(3)? > 4 {
            return None;
        }
        let size = sz.iter().fold(0u64, |a, &b| (a << 7) | u64::from(b));
        pos = 10 + size + if h.get(5)? & 0x10 != 0 { 10 } else { 0 };
    }
    let mut frames = 0u32;
    let mut key = None;
    while let Some(h) = r.be32(pos) {
        let Some((len, k)) = mp3_frame(h) else { break };
        if *key.get_or_insert(k) != k || len < 24 {
            break;
        }
        if r.bytes(pos + len - 1, 1).is_none() {
            break; // quadro cortado no fim da janela
        }
        pos += len;
        frames += 1;
        if frames > 10_000_000 {
            return None;
        }
    }
    // Sem ID3, "FF FB" aparece por acaso: exige vários quadros seguidos.
    if frames < if id3 { 2 } else { 8 } {
        return None;
    }
    if r.bytes(pos, 3).as_deref() == Some(b"TAG") {
        pos += 128;
    }
    Some(Hit { len: pos, ext: "mp3", strong: false })
}

// ------------------------------------------------------------------ FLAC

fn crc8(data: &[u8]) -> u8 {
    let mut c = 0u8;
    for &b in data {
        c ^= b;
        for _ in 0..8 {
            c = if c & 0x80 != 0 { (c << 1) ^ 0x07 } else { c << 1 };
        }
    }
    c
}

fn crc16_update(mut c: u16, data: &[u8]) -> u16 {
    for &b in data {
        c ^= u16::from(b) << 8;
        for _ in 0..8 {
            c = if c & 0x8000 != 0 { (c << 1) ^ 0x8005 } else { c << 1 };
        }
    }
    c
}

/// Lê o cabeçalho de quadro FLAC em `p`; devolve (amostras no quadro, número codificado)
/// se o CRC-8 do cabeçalho confere.
fn flac_frame_header(r: &Reader<'_>, p: u64) -> Option<(u64, u64)> {
    let h = r.bytes(p, 16)?;
    let (b0, b1, b2, b3) = (*h.first()?, *h.get(1)?, *h.get(2)?, *h.get(3)?);
    if b0 != 0xFF || (b1 != 0xF8 && b1 != 0xF9) || b3 & 1 != 0 {
        return None;
    }
    let bs_code = b2 >> 4;
    let sr_code = b2 & 0xF;
    if bs_code == 0 || sr_code == 15 || (b3 >> 4) > 10 || ((b3 >> 1) & 7) == 3 || ((b3 >> 1) & 7) == 7 {
        return None;
    }
    // Número do quadro/amostra codificado como UTF-8 (até 7 bytes).
    let lead = *h.get(4)?;
    let n = match lead {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        0xF8..=0xFB => 5,
        0xFC..=0xFD => 6,
        0xFE => 7,
        _ => return None,
    };
    let mut num = if n == 1 { u64::from(lead) } else { u64::from(lead & (0x7F >> n)) };
    for i in 1..n {
        let c = *h.get(4 + i)?;
        if c & 0xC0 != 0x80 {
            return None;
        }
        num = (num << 6) | u64::from(c & 0x3F);
    }
    let mut at = 4 + n;
    let block = match bs_code {
        1 => 192u64,
        2..=5 => 576u64 << (bs_code - 2),
        6 => {
            at += 1;
            u64::from(*h.get(at - 1)?) + 1
        }
        7 => {
            at += 2;
            u64::from(u16::from_be_bytes([*h.get(at - 2)?, *h.get(at - 1)?])) + 1
        }
        _ => 256u64 << (bs_code - 8),
    };
    match sr_code {
        12 => at += 1,
        13 | 14 => at += 2,
        _ => {}
    }
    if crc8(h.get(..at)?) != *h.get(at)? {
        return None;
    }
    Some((block, num))
}

pub(crate) fn flac(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 4u64;
    let mut first = true;
    let mut total_samples = 0u64;
    let mut max_frame = 0u64;
    let mut blocks = 0u32;
    loop {
        let hdr = r.u8(pos)?;
        let typ = hdr & 0x7F;
        let len = u64::from(r.be24(pos + 1)?);
        if typ == 127 || (first && (typ != 0 || len != 34)) {
            return None;
        }
        if first {
            let si = r.bytes(pos + 4, 34)?;
            max_frame = u64::from(u32::from_be_bytes([0, *si.get(7)?, *si.get(8)?, *si.get(9)?]));
            total_samples = (u64::from(*si.get(13)? & 0x0F) << 32)
                | u64::from(u32::from_be_bytes([*si.get(14)?, *si.get(15)?, *si.get(16)?, *si.get(17)?]));
        }
        first = false;
        pos += 4 + len;
        blocks += 1;
        if hdr & 0x80 != 0 {
            break;
        }
        if blocks > 1000 {
            return None;
        }
    }
    let search = if max_frame > 0 { max_frame + 16 } else { 1 << 20 };
    let mut samples = 0u64;
    let mut frames = 0u64;
    let mut expect_num: Option<u64> = None;
    loop {
        let (block, num) = flac_frame_header(r, pos)?;
        if let Some(e) = expect_num {
            if num != e && num != samples {
                return None;
            }
        }
        frames += 1;
        if frames > 50_000_000 {
            return None;
        }
        let is_last = total_samples > 0 && samples + block >= total_samples;
        // Procura o fim do quadro: o CRC-16 dos bytes do quadro bate com os 2 últimos.
        let mut crc = 0u16;
        let mut p = pos;
        let mut end = None;
        let limit = pos.checked_add(search)?.min(r.max);
        let mut pending: Vec<u8> = Vec::new(); // últimos 2 bytes ainda não incluídos
        while p < limit && end.is_none() {
            let n = usize::try_from((limit - p).min(CHUNK)).ok()?;
            let chunk = r.bytes(p, n)?;
            for (i, &b) in chunk.iter().enumerate() {
                pending.push(b);
                if pending.len() > 2 {
                    let x = pending.remove(0);
                    crc = crc16_update(crc, &[x]);
                }
                let here = p + i as u64 + 1; // fim candidato (exclusivo)
                if here >= pos + 6 && pending.len() == 2 && crc == u16::from_be_bytes([*pending.first()?, *pending.get(1)?]) {
                    // No meio do arquivo, o próximo quadro tem de começar aqui.
                    if is_last || (r.u8(here) == Some(0xFF) && flac_frame_header(r, here).is_some()) {
                        end = Some(here);
                        break;
                    }
                }
            }
            p += n as u64;
        }
        let end = end?;
        samples += block;
        expect_num = Some(num + 1);
        pos = end;
        if is_last || (total_samples == 0 && flac_frame_header(r, pos).is_none()) {
            return Some(Hit { len: pos, ext: "flac", strong: true });
        }
    }
}

// ------------------------------------------------------------------ Ogg

fn ogg_crc(data: &[u8]) -> u32 {
    let mut c = 0u32;
    for &b in data {
        c ^= u32::from(b) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04C1_1DB7 } else { c << 1 };
        }
    }
    c
}

pub(crate) fn ogg(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 0u64;
    let mut open: HashSet<u32> = HashSet::new();
    let mut pages = 0u32;
    let mut ext = "ogg";
    loop {
        if r.bytes(pos, 4).as_deref() != Some(b"OggS") || r.u8(pos + 4)? != 0 {
            break;
        }
        let flags = r.u8(pos + 5)?;
        let serial = r.le32(pos + 14)?;
        let nseg = u64::from(r.u8(pos + 26)?);
        let table = r.bytes(pos + 27, usize::try_from(nseg).ok()?)?;
        let body: u64 = table.iter().map(|&b| u64::from(b)).sum();
        let plen = 27 + nseg + body;
        let mut page = r.bytes(pos, usize::try_from(plen).ok()?)?;
        let want = u32::from_le_bytes(page.get(22..26)?.try_into().ok()?);
        page.get_mut(22..26)?.fill(0);
        if ogg_crc(&page) != want {
            break; // página corrompida: o arquivo termina antes
        }
        if pages == 0 {
            if flags & 0x02 == 0 {
                return None;
            }
            let payload = page.get(usize::try_from(27 + nseg).ok()?..)?;
            if payload.starts_with(b"OpusHead") {
                ext = "opus";
            } else if payload.starts_with(b"\x80theora") {
                ext = "ogv";
            }
        }
        if flags & 0x02 != 0 {
            open.insert(serial);
        } else if !open.contains(&serial) {
            break; // página de outro arquivo
        }
        if flags & 0x04 != 0 {
            open.remove(&serial);
        }
        pos += plen;
        pages += 1;
        if open.is_empty() || pages > 50_000_000 {
            break;
        }
    }
    if pages < 2 {
        return None;
    }
    // Todos os fluxos fecharam (EOS) = arquivo completo e com CRC verificado.
    Some(Hit { len: pos, ext, strong: open.is_empty() })
}

// ------------------------------------------------------------------ RAR

fn vint(r: &Reader<'_>, p: u64) -> Option<(u64, u64)> {
    let mut v = 0u64;
    for i in 0..10u64 {
        let b = r.u8(p + i)?;
        v |= u64::from(b & 0x7F).checked_shl(u32::try_from(7 * i).ok()?)?;
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

pub(crate) fn rar(r: &Reader<'_>) -> Option<Hit> {
    let sig = r.bytes(0, 8)?;
    if sig.get(6) == Some(&0x01) && sig.get(7) == Some(&0x00) {
        // RAR 5
        let mut pos = 8u64;
        for _ in 0..10_000_000u32 {
            let crc = r.le32(pos)?;
            let (hsize, n) = vint(r, pos + 4)?;
            if hsize == 0 || hsize > 2 * 1024 * 1024 {
                return None;
            }
            if crc32_range(r, pos + 4, n + hsize)? != crc {
                return None;
            }
            let mut p = pos + 4 + n;
            let (typ, n1) = vint(r, p)?;
            p += n1;
            let (flags, n2) = vint(r, p)?;
            p += n2;
            if flags & 1 != 0 {
                p += vint(r, p)?.1; // extra area
            }
            let data = if flags & 2 != 0 { vint(r, p)?.0 } else { 0 };
            pos = (pos + 4 + n + hsize).checked_add(data)?;
            if typ == 5 {
                return Some(Hit { len: pos, ext: "rar", strong: true });
            }
            if !(1..=5).contains(&typ) {
                return None;
            }
        }
        None
    } else if sig.get(6) == Some(&0x00) {
        // RAR 1.5–4.x
        let mut pos = 7u64;
        for _ in 0..10_000_000u32 {
            let crc = r.le16(pos)?;
            let typ = r.u8(pos + 2)?;
            let flags = r.le16(pos + 3)?;
            let hsize = u64::from(r.le16(pos + 5)?);
            if hsize < 7 || !(0x72..=0x7B).contains(&typ) {
                return None;
            }
            // CRC: 16 bits baixos do CRC32 do cabeçalho a partir do tipo.
            if (crc32_range(r, pos + 2, hsize - 2)? & 0xFFFF) as u16 != crc {
                return None;
            }
            let add = if flags & 0x8000 != 0 { u64::from(r.le32(pos + 7)?) } else { 0 };
            pos = pos.checked_add(hsize)?.checked_add(add)?;
            if typ == 0x7B {
                return Some(Hit { len: pos, ext: "rar", strong: true });
            }
        }
        None
    } else {
        None
    }
}

// ------------------------------------------------------------------ gzip

pub(crate) fn gzip(r: &Reader<'_>) -> Option<Hit> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    let mut pos = 0u64;
    let mut members = 0u32;
    let mut first_out: Vec<u8> = Vec::new();
    loop {
        let h = r.bytes(pos, 10)?;
        if h.get(..3)? != b"\x1F\x8B\x08" {
            break;
        }
        let flg = *h.get(3)?;
        if flg & 0xE0 != 0 {
            return None;
        }
        let mut p = pos + 10;
        if flg & 0x04 != 0 {
            p += 2 + u64::from(r.le16(p)?);
        }
        for bit in [0x08u8, 0x10] {
            if flg & bit != 0 {
                let z = r.find(b"\0", p, p + 65_536)?;
                p = z + 1;
            }
        }
        if flg & 0x02 != 0 {
            p += 2;
        }
        // Descompacta em fluxo (janela circular de 32 KiB) só para achar o fim
        // exato do deflate e conferir o CRC32 e o tamanho do trailer.
        let mut st = DecompressorOxide::new();
        let mut out = vec![0u8; 32 * 1024];
        let mut out_pos = 0usize;
        let mut crc = 0xFFFF_FFFFu32;
        let mut total = 0u64;
        let mut inp = p;
        loop {
            let n = usize::try_from((r.max.checked_sub(inp)?).min(CHUNK)).ok()?;
            if n == 0 {
                return None;
            }
            let buf = r.bytes(inp, n)?;
            let more = if inp + (n as u64) < r.max { inflate_flags::TINFL_FLAG_HAS_MORE_INPUT } else { 0 };
            let (status, used, produced) = decompress(&mut st, &buf, &mut out, out_pos, more);
            let new_bytes = out.get(out_pos..out_pos + produced)?;
            crc = crc32_update(crc, new_bytes);
            if members == 0 && first_out.len() < 512 {
                first_out.extend(new_bytes.iter().take(512 - first_out.len()));
            }
            total += produced as u64;
            out_pos = (out_pos + produced) % out.len();
            inp += used as u64;
            match status {
                TINFLStatus::Done => break,
                TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => {
                    if used == 0 && produced == 0 {
                        return None;
                    }
                }
                _ => return None, // deflate inválido
            }
            if total > 8 * 1024 * 1024 * 1024 {
                return None;
            }
        }
        let want_crc = r.le32(inp)?;
        let want_size = r.le32(inp + 4)?;
        if !crc != want_crc || (total & 0xFFFF_FFFF) as u32 != want_size {
            return None;
        }
        pos = inp + 8;
        members += 1;
        if members > 1000 {
            break;
        }
    }
    if members == 0 {
        return None;
    }
    let ext = if first_out.get(257..262) == Some(b"ustar") { "tar.gz" } else { "gz" };
    Some(Hit { len: pos, ext, strong: true })
}

// ------------------------------------------------------------------ bzip2

pub(crate) fn bzip2(r: &Reader<'_>) -> Option<Hit> {
    let h = r.bytes(0, 10)?;
    if !(b'1'..=b'9').contains(h.get(3)?) || h.get(4..10)? != b"\x31\x41\x59\x26\x53\x59" {
        return None;
    }
    // Fim do fluxo: 48 bits 0x177245385090 em qualquer posição de bit, + CRC de 32 bits.
    const EOS: u64 = 0x1772_4538_5090;
    let mut window = 0u64; // últimos 64 bits lidos
    let mut p = 4u64;
    let mut bits_read = 0u64;
    while p < r.max {
        let n = usize::try_from((r.max - p).min(CHUNK)).ok()?;
        let chunk = r.bytes(p, n)?;
        for (i, &b) in chunk.iter().enumerate() {
            window = (window << 8) | u64::from(b);
            bits_read += 8;
            if bits_read < 56 {
                continue;
            }
            for shift in 0..8u32 {
                if (window >> shift) & 0xFFFF_FFFF_FFFF == EOS {
                    // EOS termina `shift` bits antes do fim do byte atual; o CRC
                    // ocupa os 32 bits seguintes; depois arredonda para o byte.
                    let end_bits = (p + i as u64 + 1) * 8 - u64::from(shift) + 32;
                    let len = end_bits.div_ceil(8);
                    r.bytes(len.checked_sub(1)?, 1)?;
                    return Some(Hit { len, ext: "bz2", strong: false });
                }
            }
        }
        p += n as u64;
    }
    None
}

// ------------------------------------------------------------------ xz

pub(crate) fn xz(r: &Reader<'_>) -> Option<Hit> {
    let h = r.bytes(0, 12)?;
    let flags = h.get(6..8)?.to_vec();
    if *flags.first()? != 0 || crc32_range(r, 6, 2)? != u32::from_le_bytes(h.get(8..12)?.try_into().ok()?) {
        return None;
    }
    // O rodapé ("YZ" no fim) fica em posição múltipla de 4; seu CRC e as flags
    // têm de bater com o cabeçalho.
    let mut from = 12u64;
    for _ in 0..1_000_000u32 {
        let y = r.find(b"YZ", from, r.max)?;
        from = y + 1;
        let end = y + 2;
        if end % 4 != 0 || end < 24 {
            continue;
        }
        let f = r.bytes(end - 12, 12)?;
        if f.get(8..10)? != flags.as_slice() {
            continue;
        }
        let crc = u32::from_le_bytes(f.get(0..4)?.try_into().ok()?);
        if crc32_range(r, end - 8, 6)? != crc {
            continue;
        }
        let backward = (u64::from(u32::from_le_bytes(f.get(4..8)?.try_into().ok()?)) + 1) * 4;
        // O índice começa com o indicador 0x00.
        if r.u8((end - 12).checked_sub(backward)?)? != 0 {
            continue;
        }
        return Some(Hit { len: end, ext: "xz", strong: true });
    }
    None
}

// ------------------------------------------------------------------ tar

fn octal(b: &[u8]) -> Option<u64> {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        // base 256 (GNU) para tamanhos grandes
        return b.iter().skip(1).try_fold(0u64, |a, &c| a.checked_mul(256)?.checked_add(u64::from(c)));
    }
    let s = std::str::from_utf8(b).ok()?.trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

pub(crate) fn tar(r: &Reader<'_>) -> Option<Hit> {
    let mut pos = 0u64;
    for entries in 0..10_000_000u32 {
        let h = r.bytes(pos, 512)?;
        if h.iter().all(|&b| b == 0) {
            if entries == 0 {
                return None;
            }
            // Fim: dois blocos zerados (o segundo pode faltar em arquivos cortados).
            let mut len = if r.bytes(pos + 512, 512).is_some_and(|b| b.iter().all(|&x| x == 0)) { pos + 1024 } else { pos + 512 };
            // O GNU tar completa com zeros até o fim do "registro" (padrão 10 KiB).
            let rec_end = len.div_ceil(10_240) * 10_240;
            if r.bytes(len, usize::try_from(rec_end - len).ok()?).is_some_and(|b| b.iter().all(|&x| x == 0)) {
                len = rec_end;
            }
            return Some(Hit { len, ext: "tar", strong: true });
        }
        let want = octal(h.get(148..156)?)?;
        let sum: u64 = h.iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u64::from(b) }).sum();
        if sum != want {
            return None;
        }
        let size = octal(h.get(124..136)?)?;
        let typ = *h.get(156)?;
        let has_data = !matches!(typ, b'1' | b'2' | b'3' | b'4' | b'5' | b'6');
        let data = if has_data { size.div_ceil(512).checked_mul(512)? } else { 0 };
        pos = pos.checked_add(512)?.checked_add(data)?;
    }
    None
}

// ------------------------------------------------------------------ PSD

pub(crate) fn psd(r: &Reader<'_>) -> Option<Hit> {
    let h = r.bytes(0, 26)?;
    if h.get(6..12)?.iter().any(|&b| b != 0) {
        return None;
    }
    let channels = u64::from(r.be16(12)?);
    let height = u64::from(r.be32(14)?);
    let width = u64::from(r.be32(18)?);
    let depth = u64::from(r.be16(22)?);
    if !(1..=56).contains(&channels)
        || !(1..=30_000).contains(&height)
        || !(1..=30_000).contains(&width)
        || ![1, 8, 16, 32].contains(&depth)
    {
        return None;
    }
    let mut pos = 26u64;
    for _ in 0..3 {
        // dados de modo de cor, recursos de imagem, camadas e máscaras
        let len = u64::from(r.be32(pos)?);
        pos = pos.checked_add(4 + len)?;
    }
    let comp = r.be16(pos)?;
    pos += 2;
    let rows = channels.checked_mul(height)?;
    match comp {
        0 => pos = pos.checked_add(rows.checked_mul((width * depth).div_ceil(8))?)?,
        1 => {
            // RLE: tabela com o tamanho de cada linha comprimida.
            let mut sum = 0u64;
            let mut p = pos;
            let mut left = rows;
            while left > 0 {
                let n = left.min(65_536);
                let t = r.bytes(p, usize::try_from(n * 2).ok()?)?;
                sum += t.chunks_exact(2).map(|c| c.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b))).sum::<u64>();
                p += n * 2;
                left -= n;
            }
            pos = p.checked_add(sum)?;
        }
        _ => return None, // ZIP: sem tamanho conhecido
    }
    r.bytes(pos.checked_sub(1)?, 1)?;
    Some(Hit { len: pos, ext: "psd", strong: false })
}

// ------------------------------------------------------------------ RTF

pub(crate) fn rtf(r: &Reader<'_>) -> Option<Hit> {
    let mut depth = 0i64;
    let mut p = 0u64;
    let mut escape = false;
    let mut bin_skip = 0u64;
    let mut word = Vec::<u8>::new();
    while p < r.max {
        let n = usize::try_from((r.max - p).min(CHUNK)).ok()?;
        let chunk = r.bytes(p, n)?;
        let mut i = 0usize;
        while i < chunk.len() {
            if bin_skip > 0 {
                let take = bin_skip.min((chunk.len() - i) as u64);
                bin_skip -= take;
                i += usize::try_from(take).ok()?;
                continue;
            }
            let b = *chunk.get(i)?;
            if b == 0 {
                return None; // RTF é texto: NUL indica que já saímos do arquivo
            }
            if escape {
                if b.is_ascii_alphabetic() || (b.is_ascii_digit() && !word.is_empty()) {
                    word.push(b);
                    i += 1;
                    continue;
                }
                // fim da palavra de controle
                if word.starts_with(b"bin") {
                    let num: u64 = std::str::from_utf8(word.get(3..)?).ok()?.parse().unwrap_or(0);
                    bin_skip = num + u64::from(b == b' ');
                    if b == b' ' {
                        i += 1;
                    }
                    escape = false;
                    word.clear();
                    continue;
                }
                escape = false;
                let was_word = !word.is_empty();
                word.clear();
                if !was_word {
                    i += 1; // símbolo de controle (\{ \} \\ etc.)
                    continue;
                }
            }
            match b {
                b'\\' => escape = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(Hit { len: p + i as u64 + 1, ext: "rtf", strong: false });
                    }
                    if depth < 0 {
                        return None;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        p += n as u64;
    }
    None
}

// ------------------------------------------------------------------ OLE2 (doc/xls/ppt/msg)

pub(crate) fn ole2(r: &Reader<'_>) -> Option<Hit> {
    if r.le16(28)? != 0xFFFE {
        return None;
    }
    let major = r.le16(26)?;
    let shift = r.le16(30)?;
    if !((major == 3 && shift == 9) || (major == 4 && shift == 12)) {
        return None;
    }
    let ss = 1u64 << shift;
    let sector_off = |n: u64| n.checked_add(1)?.checked_mul(ss);
    let n_fat = u64::from(r.le32(44)?);
    // Cada setor da FAT cobre ss/4 setores: mais do que cabe na janela é lixo.
    let max_fat = r.max / ss / (ss / 4) + 1;
    if n_fat == 0 || n_fat > max_fat {
        return None;
    }
    // Setores da FAT: 109 no cabeçalho + cadeia DIFAT.
    let mut fat_secs = Vec::new();
    for i in 0..109u64 {
        let s = r.le32(76 + i * 4)?;
        if s < 0xFFFF_FFFA {
            fat_secs.push(u64::from(s));
        }
    }
    let mut difat = r.le32(68)?;
    let mut guard = 0u32;
    while difat < 0xFFFF_FFFA && (fat_secs.len() as u64) < n_fat {
        guard += 1;
        if guard > 100_000 {
            return None;
        }
        let off = sector_off(u64::from(difat))?;
        let per = ss / 4 - 1;
        for i in 0..per {
            let s = r.le32(off + i * 4)?;
            if s < 0xFFFF_FFFA {
                fat_secs.push(u64::from(s));
            }
        }
        difat = r.le32(off + per * 4)?;
    }
    fat_secs.truncate(usize::try_from(n_fat).ok()?);
    // Maior setor em uso segundo a FAT.
    let per_fat = ss / 4;
    let mut max_used: Option<u64> = None;
    let mut fat_cache: Vec<Vec<u8>> = Vec::new();
    for (k, &fs) in fat_secs.iter().enumerate() {
        let data = r.bytes(sector_off(fs)?, usize::try_from(ss).ok()?)?;
        for (i, w) in data.chunks_exact(4).enumerate() {
            if rk_core::bytes::u32_at(w, 0)? != 0xFFFF_FFFF {
                max_used = Some((k as u64) * per_fat + i as u64);
            }
        }
        if fat_cache.len() < 64 {
            fat_cache.push(data);
        }
    }
    let len = sector_off(max_used?)?.checked_add(ss)?;
    r.bytes(len - 1, 1)?;
    // Classifica pelo nome dos fluxos do diretório (primeiro setor basta, em geral).
    let fat_next = |s: u64| -> Option<u64> {
        let blk = fat_cache.get(usize::try_from(s / per_fat).ok()?)?;
        let i = usize::try_from((s % per_fat) * 4).ok()?;
        Some(u64::from(u32::from_le_bytes(blk.get(i..i + 4)?.try_into().ok()?)))
    };
    let mut names = Vec::new();
    let mut dir = u64::from(r.le32(48)?);
    for _ in 0..64 {
        if dir >= 0xFFFF_FFFA {
            break;
        }
        let d = r.bytes(sector_off(dir)?, usize::try_from(ss).ok()?)?;
        for e in d.chunks_exact(128) {
            let nl = usize::from(rk_core::bytes::u16_at(e, 64)?).min(64);
            let units: Vec<u16> = e.get(..nl)?.chunks_exact(2).filter_map(|c| rk_core::bytes::u16_at(c, 0)).collect();
            names.push(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string());
        }
        dir = fat_next(dir).unwrap_or(0xFFFF_FFFE);
    }
    let has = |n: &str| names.iter().any(|x| x == n);
    let ext = if has("WordDocument") {
        "doc"
    } else if has("Workbook") || has("Book") {
        "xls"
    } else if has("PowerPoint Document") {
        "ppt"
    } else if names.iter().any(|x| x.starts_with("__substg1.0_")) {
        "msg"
    } else {
        "ole"
    };
    Some(Hit { len, ext, strong: false })
}

// ------------------------------------------------------------------ ASF (wmv/wma)

const ASF_HEADER: [u8; 16] = [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];
const ASF_DATA: [u8; 16] = [0x36, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];
const ASF_INDEXES: [[u8; 16]; 4] = [
    [0x90, 0x08, 0x00, 0x33, 0xB1, 0xE5, 0xCF, 0x11, 0x89, 0xF4, 0x00, 0xA0, 0xC9, 0x03, 0x49, 0xCB],
    [0xD3, 0x29, 0xE2, 0xD6, 0xDA, 0x35, 0xD1, 0x11, 0x90, 0x34, 0x00, 0xA0, 0xC9, 0x03, 0x49, 0xBE],
    [0xF8, 0x03, 0xB1, 0xFE, 0xAD, 0x12, 0x64, 0x4C, 0x84, 0x0F, 0x2A, 0x1D, 0x2F, 0x7A, 0xD4, 0x8C],
    [0xD0, 0x3F, 0xB7, 0x3C, 0x4A, 0x0C, 0x03, 0x48, 0x95, 0x3D, 0xED, 0xF7, 0xB6, 0x22, 0x8F, 0x0C],
];
const ASF_VIDEO: [u8; 16] = [0xC0, 0xEF, 0x19, 0xBC, 0x4D, 0x5B, 0xCF, 0x11, 0xA8, 0xFD, 0x00, 0x80, 0x5F, 0x5C, 0x44, 0x2B];

pub(crate) fn asf(r: &Reader<'_>) -> Option<Hit> {
    if r.bytes(0, 16)? != ASF_HEADER {
        return None;
    }
    let hsize = r.le64(16)?;
    if !(30..=64 * 1024 * 1024).contains(&hsize) {
        return None;
    }
    let header = r.bytes(0, usize::try_from(hsize).ok()?)?;
    let video = header.windows(16).any(|w| w == ASF_VIDEO);
    if r.bytes(hsize, 16)? != ASF_DATA {
        return None;
    }
    let dsize = r.le64(hsize + 16)?;
    if dsize < 50 {
        return None;
    }
    let mut pos = hsize.checked_add(dsize)?;
    for _ in 0..16 {
        match r.bytes(pos, 16) {
            Some(g) if ASF_INDEXES.iter().any(|x| *x == g.as_slice()) => {
                let s = r.le64(pos + 16)?;
                if s < 24 {
                    break;
                }
                pos = pos.checked_add(s)?;
            }
            _ => break,
        }
    }
    r.bytes(pos - 1, 1)?;
    Some(Hit { len: pos, ext: if video { "wmv" } else { "wma" }, strong: false })
}

// ------------------------------------------------------------------ FLV

pub(crate) fn flv(r: &Reader<'_>) -> Option<Hit> {
    let flags = r.u8(4)?;
    if flags & 0xFA != 0 || r.be32(5)? != 9 || r.be32(9)? != 0 {
        return None;
    }
    let mut pos = 13u64;
    let mut tags = 0u32;
    while let Some(t) = r.u8(pos) {
        if !matches!(t & 0x1F, 8 | 9 | 18) {
            break;
        }
        let Some(size) = r.be24(pos + 1) else { break };
        if r.be24(pos + 8) != Some(0) {
            break;
        }
        let size = u64::from(size);
        let Some(prev) = r.be32(pos + 11 + size) else { break };
        if u64::from(prev) != 11 + size {
            break;
        }
        pos += 15 + size;
        tags += 1;
        if tags > 50_000_000 {
            return None;
        }
    }
    if tags < 2 {
        return None;
    }
    Some(Hit { len: pos, ext: "flv", strong: false })
}

// ------------------------------------------------------------------ MIDI

pub(crate) fn midi(r: &Reader<'_>) -> Option<Hit> {
    let format = r.be16(8)?;
    let ntrks = r.be16(10)?;
    if format > 2 || ntrks == 0 {
        return None;
    }
    let mut pos = 14u64;
    let mut seen = 0u16;
    let mut all_eot = true;
    for _ in 0..u32::from(ntrks) + 64 {
        let id = r.bytes(pos, 4)?;
        let len = u64::from(r.be32(pos + 4)?);
        if !id.iter().all(u8::is_ascii_alphanumeric) {
            return None;
        }
        if id == b"MTrk" {
            seen += 1;
            if len < 3 || r.bytes(pos + 8 + len - 3, 3)? != b"\xFF\x2F\x00" {
                all_eot = false;
            }
        }
        pos = pos.checked_add(8 + len)?;
        if seen == ntrks {
            return Some(Hit { len: pos, ext: "mid", strong: all_eot });
        }
    }
    None
}

// ------------------------------------------------------------------ PST/OST

/// Outlook (MS-PST 2.2.2.6). O cabeçalho guarda o tamanho do arquivo (`ibFileEof`) e um
/// CRC dos 471 bytes a partir do offset 8 (CRC-32 sem inversão inicial nem final).
pub(crate) fn pst(r: &Reader<'_>) -> Option<Hit> {
    let client = r.bytes(8, 2)?;
    let ext = match client.as_slice() {
        b"SM" => "pst",
        b"SO" => "ost",
        _ => return None,
    };
    let ver = r.le16(10)?;
    let eof = match ver {
        14 | 15 => u64::from(r.le32(0xA8)?),
        23 | 36 => r.le64(0xB8)?,
        _ => return None,
    };
    // bPlatformCreate e bPlatformAccess valem 0x01; o primeiro AMap fica em 0x4400.
    if r.u8(14)? != 1 || r.u8(15)? != 1 || eof < 0x4600 || eof > r.max {
        return None;
    }
    let crc = crate::crc32_update(0, &r.bytes(8, 471)?);
    Some(Hit { len: eof, ext, strong: crc == r.le32(4)? })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_known_values() {
        assert_eq!(crc8(b"123456789"), 0xF4);
        assert_eq!(crc16_update(0, b"123456789"), 0xFEE8);
        assert_eq!(ogg_crc(b"123456789"), 0x89A1_897F);
    }

    #[test]
    fn mp3_header_math() {
        // MPEG1 Layer III, 128 kbit/s, 44,1 kHz, sem preenchimento = 417 bytes.
        assert_eq!(mp3_frame(0xFFFB_9064).map(|x| x.0), Some(417));
        assert!(mp3_frame(0xFFFF_FFFF).is_none());
    }

    #[test]
    fn tar_octal() {
        assert_eq!(octal(b"00000001750\0"), Some(1000));
        assert_eq!(octal(b"        \0"), Some(0));
        assert_eq!(octal(b"9999"), None);
    }
}
