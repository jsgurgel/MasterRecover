//! NTFS: varredura da MFT, arquivos vivos e excluídos, árvore de caminhos, órfãos,
//! data runs, dados residentes e ADS (guia, seção 7.1).
//!
//! Todo valor lido do disco é validado; registros inconsistentes são ignorados
//! (e contados em avisos), nunca causam pânico.

use std::collections::HashMap;

use rk_block::BlockSource;
use rk_core::bytes::{bytes_at, le_int, le_uint, u16_at, u32_at, u64_at, u8_at, utf16le};
use rk_core::{Confidence, Content, Entry, Origin, Run, ScanResult};

/// Limite de registros da MFT processados (protege memória com metadados absurdos).
const MAX_RECORDS: u64 = 50_000_000;
/// Limite de trechos por arquivo.
const MAX_RUNS: usize = 100_000;
/// Limite do $Bitmap lido (1 GiB de bitmap = 32 TiB de volume com clusters de 4 KiB).
const MAX_BITMAP: u64 = 1 << 30;

#[derive(Debug, Clone, Copy)]
pub struct Boot {
    pub bytes_per_sector: u64,
    pub cluster_size: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub record_size: u64,
}

/// Lê e valida o setor de boot NTFS.
pub fn parse_boot(b: &[u8]) -> Option<Boot> {
    if bytes_at(b, 3, 8)? != b"NTFS    " {
        return None;
    }
    let bps = u64::from(u16_at(b, 0x0B)?);
    if !(256..=4096).contains(&bps) || !bps.is_power_of_two() {
        return None;
    }
    let spc_raw = u8_at(b, 0x0D)?;
    // Valores > 0x80 significam 2^(256 - x) setores por cluster (clusters grandes).
    let spc: u64 = if spc_raw <= 0x80 { u64::from(spc_raw) } else { 1u64.checked_shl(256u32.checked_sub(u32::from(spc_raw))?)? };
    if spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let cluster_size = bps.checked_mul(spc)?;
    if cluster_size > 2 * 1024 * 1024 {
        return None;
    }
    let rec_raw = u8_at(b, 0x40)? as i8;
    let record_size = if rec_raw > 0 {
        u64::try_from(rec_raw).ok()?.checked_mul(cluster_size)?
    } else {
        1u64.checked_shl(u32::from(rec_raw.unsigned_abs()))?
    };
    if !(256..=65536).contains(&record_size) || !record_size.is_power_of_two() || record_size % bps != 0 {
        return None;
    }
    Some(Boot { bytes_per_sector: bps, cluster_size, total_sectors: u64_at(b, 0x28)?, mft_lcn: u64_at(b, 0x30)?, record_size })
}

/// Aplica o "fixup" (Update Sequence Array). Retorna `false` se o registro está rasgado.
fn apply_fixup(rec: &mut [u8], bps: usize) -> bool {
    let (Some(usa_off), Some(usa_cnt)) = (u16_at(rec, 4), u16_at(rec, 6)) else { return false };
    let (usa_off, usa_cnt) = (usize::from(usa_off), usize::from(usa_cnt));
    if usa_cnt < 2 || bps < 2 || usa_cnt.saturating_sub(1).saturating_mul(bps) > rec.len() {
        return false;
    }
    let Some(usn) = u16_at(rec, usa_off) else { return false };
    for i in 1..usa_cnt {
        let Some(end) = i.checked_mul(bps).and_then(|x| x.checked_sub(2)) else { return false };
        let Some(fix) = u16_at(rec, usa_off.saturating_add(i.saturating_mul(2))) else { return false };
        if u16_at(rec, end) != Some(usn) {
            return false;
        }
        let Some(dst) = rec.get_mut(end..end.saturating_add(2)) else { return false };
        dst.copy_from_slice(&fix.to_le_bytes());
    }
    true
}

/// Decodifica a runlist NTFS em (LCN inicial ou None se esparso, nº de clusters).
pub fn decode_runs(mut p: &[u8]) -> Option<Vec<(Option<u64>, u64)>> {
    let mut runs = Vec::new();
    let mut lcn: i64 = 0;
    while let Some(&hdr) = p.first() {
        if hdr == 0 {
            break;
        }
        let len_sz = usize::from(hdr & 0x0F);
        let off_sz = usize::from(hdr >> 4);
        if len_sz == 0 || len_sz > 8 || off_sz > 8 {
            return None;
        }
        let len = le_uint(bytes_at(p, 1, len_sz)?)?;
        if len == 0 {
            return None;
        }
        if off_sz == 0 {
            runs.push((None, len));
        } else {
            let delta = le_int(bytes_at(p, 1usize.checked_add(len_sz)?, off_sz)?)?;
            lcn = lcn.checked_add(delta)?;
            if lcn < 0 {
                return None;
            }
            runs.push((Some(u64::try_from(lcn).ok()?), len));
        }
        if runs.len() > MAX_RUNS {
            return None;
        }
        p = p.get(1usize.checked_add(len_sz)?.checked_add(off_sz)?..)?;
    }
    Some(runs)
}

fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    i64::try_from(ft / 10_000_000).ok()?.checked_sub(11_644_473_600)
}

#[derive(Debug, Clone)]
struct DataAttr {
    name: String,
    resident: Option<Vec<u8>>,
    start_vcn: u64,
    runs: Vec<(Option<u64>, u64)>,
    real_size: u64,
    compressed: bool,
    encrypted: bool,
}

#[derive(Debug, Clone, Default)]
struct FileName {
    parent_rec: u64,
    parent_seq: u16,
    name: String,
    namespace: u8,
    mtime: Option<i64>,
}

#[derive(Debug, Clone, Default)]
struct Record {
    in_use: bool,
    is_dir: bool,
    seq: u16,
    base: u64,
    names: Vec<FileName>,
    si_mtime: Option<i64>,
    data: Vec<DataAttr>,
}

fn parse_record(rec: &[u8]) -> Option<Record> {
    if bytes_at(rec, 0, 4)? != b"FILE" {
        return None;
    }
    let flags = u16_at(rec, 0x16)?;
    let mut r = Record {
        in_use: flags & 1 != 0,
        is_dir: flags & 2 != 0,
        seq: u16_at(rec, 0x10)?,
        base: u64_at(rec, 0x20)? & 0x0000_FFFF_FFFF_FFFF,
        ..Default::default()
    };
    let used = usize::try_from(u32_at(rec, 0x18)?).ok()?.min(rec.len());
    let mut off = usize::from(u16_at(rec, 0x14)?);
    let mut guard = 0u32;
    while off.checked_add(16)? <= used {
        guard = guard.saturating_add(1);
        if guard > 512 {
            break;
        }
        let atype = u32_at(rec, off)?;
        if atype == 0xFFFF_FFFF {
            break;
        }
        let alen = usize::try_from(u32_at(rec, off.checked_add(4)?)?).ok()?;
        if alen < 16 || alen % 8 != 0 || off.checked_add(alen)? > used {
            break; // atributo corrompido: para de ler este registro
        }
        let a = bytes_at(rec, off, alen)?;
        let non_res = u8_at(a, 8)? != 0;
        let name_len = usize::from(u8_at(a, 9)?);
        let name_off = usize::from(u16_at(a, 0x0A)?);
        let aflags = u16_at(a, 0x0C)?;
        let aname = if name_len > 0 { utf16le(bytes_at(a, name_off, name_len.checked_mul(2)?).unwrap_or_default()) } else { String::new() };
        let resident_value = || -> Option<&[u8]> {
            let vlen = usize::try_from(u32_at(a, 0x10)?).ok()?;
            let voff = usize::from(u16_at(a, 0x14)?);
            bytes_at(a, voff, vlen)
        };
        match atype {
            0x10 if !non_res => {
                if let Some(v) = resident_value() {
                    r.si_mtime = u64_at(v, 0x08).and_then(filetime_to_unix);
                }
            }
            0x30 if !non_res => {
                if let Some(v) = resident_value() {
                    if let (Some(pref), Some(nlen), Some(ns)) = (u64_at(v, 0), u8_at(v, 0x40), u8_at(v, 0x41)) {
                        if let Some(nb) = bytes_at(v, 0x42, usize::from(nlen).saturating_mul(2)) {
                            r.names.push(FileName {
                                parent_rec: pref & 0x0000_FFFF_FFFF_FFFF,
                                parent_seq: u16::try_from(pref >> 48).unwrap_or(0),
                                name: utf16le(nb),
                                namespace: ns,
                                mtime: u64_at(v, 0x10).and_then(filetime_to_unix),
                            });
                        }
                    }
                }
            }
            0x80 => {
                let compressed = aflags & 0x0001 != 0;
                let encrypted = aflags & 0x4000 != 0;
                if non_res {
                    let roff = usize::from(u16_at(a, 0x20)?);
                    let runs = bytes_at(a, roff, alen.saturating_sub(roff)).and_then(decode_runs);
                    if let Some(runs) = runs {
                        r.data.push(DataAttr {
                            name: aname,
                            resident: None,
                            start_vcn: u64_at(a, 0x10)?,
                            runs,
                            real_size: u64_at(a, 0x30)?,
                            compressed,
                            encrypted,
                        });
                    }
                } else if let Some(v) = resident_value() {
                    r.data.push(DataAttr {
                        name: aname,
                        resident: Some(v.to_vec()),
                        start_vcn: 0,
                        runs: vec![],
                        real_size: u64::try_from(v.len()).unwrap_or(0),
                        compressed,
                        encrypted,
                    });
                }
            }
            _ => {}
        }
        off = off.checked_add(alen)?;
    }
    Some(r)
}

fn best_name(names: &[FileName]) -> Option<&FileName> {
    // Prefere Win32 (1) ou Win32+DOS (3), depois POSIX (0); DOS 8.3 (2) por último.
    let rank = |ns: u8| match ns {
        1 | 3 => 0,
        0 => 1,
        _ => 2,
    };
    names.iter().min_by_key(|n| rank(n.namespace))
}

/// Mapa de clusters ocupados ($Bitmap), para estimar se um excluído foi sobrescrito.
struct Bitmap(Vec<u8>);
impl Bitmap {
    fn any_set(&self, lcn: u64, count: u64) -> bool {
        let mut c = lcn;
        let end = lcn.saturating_add(count);
        while c < end {
            let Ok(byte) = usize::try_from(c / 8) else { return true };
            match self.0.get(byte) {
                Some(v) if v & (1u8 << (c % 8)) != 0 => return true,
                Some(_) => {}
                None => return true, // fora do volume: trate como suspeito
            }
            c = c.saturating_add(1);
        }
        false
    }
}

/// Lê o conteúdo completo de um atributo não residente (com teto) seguindo seus runs.
fn read_runs(src: &dyn BlockSource, boot: &Boot, runs: &[(Option<u64>, u64)], max: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (lcn, n) in runs {
        let bytes = n.checked_mul(boot.cluster_size)?;
        let take = bytes.min(max.saturating_sub(u64::try_from(out.len()).ok()?));
        if take == 0 {
            break;
        }
        let start = out.len();
        out.resize(start.checked_add(usize::try_from(take).ok()?)?, 0);
        if let Some(l) = lcn {
            let off = l.checked_mul(boot.cluster_size)?;
            src.read_exact_at(off, out.get_mut(start..)?).ok()?;
        }
    }
    Some(out)
}

/// Varre um volume NTFS (`src` deve começar no setor de boot do volume).
pub fn scan(src: &dyn BlockSource) -> Option<ScanResult> {
    let mut b0 = vec![0u8; 512];
    src.read_exact_at(0, &mut b0).ok()?;
    let boot = parse_boot(&b0)?;
    let rs = usize::try_from(boot.record_size).ok()?;
    let bps = usize::try_from(boot.bytes_per_sector).ok()?;
    let mut res = ScanResult::default();

    // Registro 0 ($MFT) descreve onde está a própria MFT.
    let mut rec0 = vec![0u8; rs];
    let mft_off = boot.mft_lcn.checked_mul(boot.cluster_size)?;
    src.read_exact_at(mft_off, &mut rec0).ok()?;
    if !apply_fixup(&mut rec0, bps) {
        res.warnings.push("registro $MFT rasgado; tentando $MFTMirr não implementado nesta versão".into());
        return Some(res);
    }
    let mft = parse_record(&rec0)?;
    let mft_data = mft.data.iter().find(|d| d.name.is_empty() && d.resident.is_none())?;
    let n_records = (mft_data.real_size / boot.record_size).min(MAX_RECORDS);

    // Lê todos os registros seguindo os runs da MFT, em blocos.
    let mut records: Vec<Option<Record>> = Vec::with_capacity(usize::try_from(n_records).ok()?);
    let mut torn = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    'runs: for (lcn, n) in &mft_data.runs {
        let Some(lcn) = lcn else { continue };
        let mut pos = lcn.checked_mul(boot.cluster_size)?;
        let mut left = n.checked_mul(boot.cluster_size)?;
        while left > 0 {
            let chunk = left.min(buf.len() as u64);
            let chunk = chunk - chunk % boot.record_size;
            if chunk == 0 {
                break;
            }
            let dst = buf.get_mut(..usize::try_from(chunk).ok()?)?;
            if src.read_exact_at(pos, dst).is_err() {
                // Trecho ilegível: marca os registros como ausentes e segue.
                for _ in 0..(chunk / boot.record_size) {
                    records.push(None);
                }
            } else {
                for rec in dst.chunks_exact_mut(rs) {
                    if records.len() as u64 >= n_records {
                        break 'runs;
                    }
                    if bytes_at(rec, 0, 4) != Some(b"FILE") {
                        records.push(None);
                    } else if apply_fixup(rec, bps) {
                        records.push(parse_record(rec));
                    } else {
                        torn = torn.saturating_add(1);
                        records.push(None);
                    }
                }
            }
            pos = pos.checked_add(chunk)?;
            left = left.saturating_sub(chunk);
            if records.len() as u64 >= n_records {
                break 'runs;
            }
        }
    }
    if torn > 0 {
        res.warnings.push(format!("{torn} registros da MFT estavam rasgados (fixup inválido) e foram ignorados"));
    }

    // Registros de extensão: junta os atributos $DATA ao registro base.
    let mut ext: Vec<(usize, Vec<DataAttr>)> = Vec::new();
    for r in records.iter().flatten() {
        if r.base != 0 && !r.data.is_empty() {
            if let Ok(b) = usize::try_from(r.base) {
                ext.push((b, r.data.clone()));
            }
        }
    }
    for (b, data) in ext {
        if let Some(Some(base)) = records.get_mut(b) {
            base.data.extend(data);
        }
    }

    // $Bitmap (registro 6) para estimar sobrescrita.
    let bitmap = records.get(6).and_then(|r| r.as_ref()).and_then(|r| {
        let d = r.data.iter().find(|d| d.name.is_empty())?;
        if let Some(v) = &d.resident {
            return Some(Bitmap(v.clone()));
        }
        read_runs(src, &boot, &d.runs, d.real_size.min(MAX_BITMAP)).map(Bitmap)
    });
    if bitmap.is_none() {
        res.warnings.push("$Bitmap ilegível: a confiança dos excluídos não pode ser estimada".into());
    }

    // Raiz e pasta de órfãos virtuais.
    let root_id = 0usize;
    res.entries.push(Entry {
        id: 0,
        parent: None,
        name: "[NTFS]".into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin: Origin::Live,
        confidence: Confidence::High,
        content: Content::None,
        source: "ntfs".into(),
    });
    let orphan_id = 1usize;
    res.entries.push(Entry {
        id: 1,
        parent: Some(root_id),
        name: "[Órfãos]".into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin: Origin::Orphan,
        confidence: Confidence::Medium,
        content: Content::None,
        source: "ntfs".into(),
    });

    // 1ª passada: uma entrada por registro de arquivo/pasta do usuário.
    let mut rec_to_entry: HashMap<u64, usize> = HashMap::new();
    rec_to_entry.insert(5, root_id); // registro 5 = raiz
    let mut pending_parent: Vec<(usize, u64, u16)> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let Some(r) = r else { continue };
        let i = i as u64;
        if i < 16 || r.base != 0 {
            continue; // metadados do sistema / registros de extensão
        }
        let Some(fname) = best_name(&r.names) else { continue };
        if fname.parent_rec == 11 {
            continue; // dentro de $Extend
        }
        let origin = if r.in_use { Origin::Live } else { Origin::Deleted };
        let mtime = r.si_mtime.or(fname.mtime);
        // Agrupa os atributos $DATA por nome: "" = fluxo principal, outros = ADS.
        let mut groups: Vec<(String, Vec<&DataAttr>)> = Vec::new();
        for d in &r.data {
            match groups.iter_mut().find(|(n, _)| *n == d.name) {
                Some((_, g)) => g.push(d),
                None => groups.push((d.name.clone(), vec![d])),
            }
        }
        for (_, g) in groups.iter_mut() {
            g.sort_by_key(|d| d.start_vcn);
        }
        groups.sort_by(|a, b| a.0.cmp(&b.0));
        if !groups.first().is_some_and(|(n, _)| n.is_empty()) {
            groups.insert(0, (String::new(), Vec::new()));
        }
        if r.is_dir {
            groups.truncate(1);
        }
        for (sname, group) in groups {
            let is_main = sname.is_empty();
            let (content, size, conf) = build_content(&group, &boot, src.len_bytes(), bitmap.as_ref(), origin, r.is_dir);
            let id = res.entries.len();
            res.entries.push(Entry {
                id,
                parent: None,
                name: if is_main { fname.name.clone() } else { format!("{}:{sname}", fname.name) },
                is_dir: r.is_dir && is_main,
                size,
                mtime,
                origin,
                confidence: conf,
                content,
                source: "ntfs".into(),
            });
            if is_main {
                rec_to_entry.insert(i, id);
            }
            pending_parent.push((id, fname.parent_rec, fname.parent_seq));
        }
    }

    // 2ª passada: liga cada entrada à pasta-pai (conferindo o número de sequência).
    for (id, prec, pseq) in pending_parent {
        let parent_ok = records
            .get(usize::try_from(prec).unwrap_or(usize::MAX))
            .and_then(|r| r.as_ref())
            .is_some_and(|p| p.is_dir && (p.seq == pseq || pseq == 0 || p.seq == pseq.wrapping_add(1) && !p.in_use));
        let parent = match rec_to_entry.get(&prec) {
            Some(&p) if parent_ok || prec == 5 => p,
            _ => orphan_id,
        };
        if let Some(e) = res.entries.get_mut(id) {
            e.parent = Some(parent);
            if parent == orphan_id && e.origin == Origin::Deleted {
                e.origin = Origin::Orphan;
            }
        }
    }
    Some(res)
}

fn build_content(
    group: &[&DataAttr],
    boot: &Boot,
    vol_len: u64,
    bitmap: Option<&Bitmap>,
    origin: Origin,
    is_dir: bool,
) -> (Content, u64, Confidence) {
    if is_dir || group.is_empty() {
        return (Content::None, 0, Confidence::High);
    }
    if let Some(v) = group.iter().find_map(|d| d.resident.as_ref()) {
        return (Content::Inline(v.clone()), u64::try_from(v.len()).unwrap_or(0), Confidence::High);
    }
    let size = group.first().map(|d| d.real_size).unwrap_or(0);
    if group.iter().any(|d| d.compressed || d.encrypted) {
        // Descompressão LZNT1 e EFS ficam para uma fase posterior: não exportamos lixo.
        return (Content::None, size, Confidence::Low);
    }
    let mut runs = Vec::new();
    let mut conf = Confidence::High;
    for d in group {
        for (lcn, n) in &d.runs {
            let Some(len) = n.checked_mul(boot.cluster_size) else { return (Content::None, size, Confidence::Low) };
            match lcn {
                None => runs.push(Run::Zero { len }),
                Some(l) => {
                    let Some(off) = l.checked_mul(boot.cluster_size) else { return (Content::None, size, Confidence::Low) };
                    if off.checked_add(len).is_none_or(|end| end > vol_len) {
                        return (Content::None, size, Confidence::Low);
                    }
                    if origin != Origin::Live {
                        match bitmap {
                            Some(bm) if bm.any_set(*l, *n) => conf = Confidence::Low,
                            None => conf = conf.min(Confidence::Medium),
                            _ => {}
                        }
                    }
                    runs.push(Run::Data { offset: off, len });
                }
            }
        }
    }
    (Content::Runs(runs), size, conf)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn runlist_decoding() {
        // 0x21: 1 byte de tamanho, 2 de offset. 0x11: 1 e 1 (delta negativo -2).
        let r = decode_runs(&[0x21, 0x10, 0x00, 0x01, 0x11, 0x05, 0xFE, 0x01, 0x08, 0x00]).unwrap_or_default();
        assert_eq!(r, vec![(Some(0x100), 0x10), (Some(0xFE), 5), (None, 8)]);
        assert!(decode_runs(&[0x09]).is_none()); // tamanho com 9 bytes
        assert!(decode_runs(&[0x11, 0x01, 0x80]).is_none()); // LCN negativo
        assert!(decode_runs(&[0x01, 0x00]).is_none()); // run vazio
        assert!(decode_runs(&[0x21, 0x10]).is_none()); // truncado
    }

    #[test]
    fn garbage_records_do_not_panic() {
        let mut x: u64 = 99;
        for _ in 0..2000 {
            let mut rec = vec![0u8; 1024];
            for b in rec.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            rec.get_mut(0..4).unwrap_or_default().copy_from_slice(b"FILE");
            let _ = apply_fixup(&mut rec, 512);
            let _ = parse_record(&rec);
            let _ = parse_boot(&rec);
        }
    }
}
