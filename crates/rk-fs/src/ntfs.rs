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
    let get = |n: u64| records.get(usize::try_from(n).ok()?).and_then(Option::as_ref);
    let iter = records.iter().enumerate().filter_map(|(i, r)| Some((i as u64, r.as_ref()?)));
    build_tree(&mut res, "[NTFS]", iter, &get, &boot, src.len_bytes(), &Alloc::Bitmap(bitmap.as_ref()));
    add_usn_history(src, &boot, &records, &mut res);
    Some(res)
}

// ------------------------------------------------------------------ $UsnJrnl

/// Quanto do fim do $J lemos (o diário é circular; o mais recente fica no fim).
const USN_MAX_READ: u64 = 64 * 1024 * 1024;
/// Teto de eventos guardados.
const USN_MAX_EVENTS: usize = 200_000;
const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;

/// Um evento do diário de alterações do NTFS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnEvent {
    pub file_rec: u64,
    pub file_seq: u16,
    pub parent_rec: u64,
    pub time: Option<i64>,
    pub reason: u32,
    pub is_dir: bool,
    pub name: String,
}

/// Decodifica registros USN_RECORD v2/v3 de um trecho do $J. Áreas zeradas
/// (esparsas ou fim de página) e lixo são pulados de 8 em 8 bytes.
pub fn parse_usn(data: &[u8], out: &mut Vec<UsnEvent>) {
    let mut pos = 0usize;
    while let Some(rest) = data.get(pos..) {
        if rest.len() < 60 || out.len() >= USN_MAX_EVENTS {
            return;
        }
        match usn_record(rest) {
            Some((ev, len)) => {
                out.push(ev);
                pos = pos.saturating_add(len);
            }
            None => pos = pos.saturating_add(8),
        }
    }
}

fn usn_record(b: &[u8]) -> Option<(UsnEvent, usize)> {
    let len = usize::try_from(u32_at(b, 0)?).ok()?;
    let major = u16_at(b, 4)?;
    if len < 60 || len % 8 != 0 || len > 4096 || len > b.len() {
        return None;
    }
    let r = bytes_at(b, 0, len)?;
    // (file ref, pai, timestamp, motivo, atributos, tam. do nome, offset do nome)
    let (fref, pref, ts, reason, attrs, nlen, noff) = match major {
        2 => (u64_at(r, 8)?, u64_at(r, 16)?, u64_at(r, 32)?, u32_at(r, 40)?, u32_at(r, 52)?, u16_at(r, 56)?, u16_at(r, 58)?),
        // v3: referências de 128 bits; os 64 bits baixos bastam no NTFS.
        3 => (u64_at(r, 8)?, u64_at(r, 24)?, u64_at(r, 48)?, u32_at(r, 56)?, u32_at(r, 68)?, u16_at(r, 72)?, u16_at(r, 74)?),
        _ => return None,
    };
    let (nlen, noff) = (usize::from(nlen), usize::from(noff));
    let min_off = if major == 2 { 60 } else { 76 };
    if nlen == 0 || nlen % 2 != 0 || noff < min_off || noff.checked_add(nlen)? > len {
        return None;
    }
    let name = utf16le(bytes_at(r, noff, nlen)?);
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    let ev = UsnEvent {
        file_rec: fref & 0x0000_FFFF_FFFF_FFFF,
        file_seq: u16::try_from(fref >> 48).unwrap_or(0),
        parent_rec: pref & 0x0000_FFFF_FFFF_FFFF,
        time: filetime_to_unix(ts),
        reason,
        is_dir: attrs & 0x10 != 0,
        name,
    };
    Some((ev, len))
}

/// Lê o fim do fluxo $J do $UsnJrnl (registro em $Extend).
fn read_usn_journal(src: &dyn BlockSource, boot: &Boot, records: &[Option<Record>]) -> Option<Vec<u8>> {
    let jr = records
        .iter()
        .flatten()
        .find(|r| r.base == 0 && best_name(&r.names).is_some_and(|n| n.name == "$UsnJrnl" && n.parent_rec == 11))?;
    let mut parts: Vec<&DataAttr> = jr.data.iter().filter(|d| d.name == "$J").collect();
    parts.sort_by_key(|d| d.start_vcn);
    let mut runs: Vec<(Option<u64>, u64)> = parts.iter().flat_map(|d| d.runs.iter().copied()).collect();
    // Só os trechos alocados do fim, até USN_MAX_READ.
    let mut budget = USN_MAX_READ / boot.cluster_size.max(1);
    let mut tail: Vec<(Option<u64>, u64)> = Vec::new();
    while let Some((lcn, n)) = runs.pop() {
        if budget == 0 {
            break;
        }
        let Some(l) = lcn else { continue };
        let take = n.min(budget);
        tail.push((Some(l.checked_add(n - take)?), take));
        budget -= take;
    }
    tail.reverse();
    let total: u64 = tail.iter().map(|r| r.1).sum::<u64>().checked_mul(boot.cluster_size)?;
    read_runs(src, boot, &tail, total)
}

/// Exclusões registradas no $UsnJrnl cujo arquivo não aparece mais na MFT com esse
/// nome: ficam em "[Histórico do $UsnJrnl]", reproduzindo as pastas de origem.
/// Não têm conteúdo localizável (a exportação recusa); mostram o que existiu e quando.
fn add_usn_history(src: &dyn BlockSource, boot: &Boot, records: &[Option<Record>], res: &mut ScanResult) {
    let Some(data) = read_usn_journal(src, boot, records) else { return };
    let mut events = Vec::new();
    parse_usn(&data, &mut events);
    let rec = |n: u64| records.get(usize::try_from(n).ok()?).and_then(Option::as_ref);
    let mut gone: Vec<&UsnEvent> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for ev in events.iter().rev().filter(|e| e.reason & USN_REASON_FILE_DELETE != 0 && !e.is_dir) {
        if !seen.insert((ev.file_rec, ev.file_seq, ev.name.clone())) {
            continue;
        }
        // Ainda na MFT com o mesmo nome (o registro não foi reaproveitado): já listado.
        let still = rec(ev.file_rec).is_some_and(|r| r.names.iter().any(|n| n.name == ev.name));
        if !still {
            gone.push(ev);
        }
    }
    if gone.is_empty() {
        return;
    }
    let root = res.entries.len();
    res.entries.push(Entry {
        id: root,
        parent: Some(0),
        name: "[Histórico do $UsnJrnl]".into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin: Origin::Deleted,
        confidence: Confidence::Low,
        content: Content::None,
        source: "usnjrnl".into(),
    });
    let mut folders: HashMap<Vec<String>, usize> = HashMap::new();
    for ev in gone.into_iter().rev() {
        // Caminho da pasta de origem pelos nomes na MFT (até a raiz, registro 5).
        let mut path = Vec::new();
        let mut cur = ev.parent_rec;
        for _ in 0..64 {
            if cur == 5 {
                break;
            }
            let Some(n) = rec(cur).and_then(|r| best_name(&r.names)) else {
                path.clear();
                path.push(format!("pasta {}", ev.parent_rec));
                break;
            };
            path.push(n.name.clone());
            cur = n.parent_rec;
        }
        path.reverse();
        let mut parent = root;
        for k in 1..=path.len() {
            let key = path.get(..k).unwrap_or_default().to_vec();
            parent = match folders.get(&key) {
                Some(&id) => id,
                None => {
                    let id = res.entries.len();
                    res.entries.push(Entry {
                        id,
                        parent: Some(parent),
                        name: key.last().cloned().unwrap_or_default(),
                        is_dir: true,
                        size: 0,
                        mtime: None,
                        origin: Origin::Deleted,
                        confidence: Confidence::Low,
                        content: Content::None,
                        source: "usnjrnl".into(),
                    });
                    folders.insert(key, id);
                    id
                }
            };
        }
        let id = res.entries.len();
        res.entries.push(Entry {
            id,
            parent: Some(parent),
            name: ev.name.clone(),
            is_dir: false,
            size: 0,
            mtime: ev.time,
            origin: Origin::Deleted,
            confidence: Confidence::Low,
            content: Content::None,
            source: "usnjrnl".into(),
        });
    }
    res.warnings.push(format!(
        "$UsnJrnl: {} exclusão(ões) de arquivos que não estão mais na MFT (só nome e data, sem conteúdo)",
        res.entries.iter().filter(|e| e.source == "usnjrnl" && !e.is_dir).count()
    ));
}

/// Como saber se um cluster está ocupado hoje.
enum Alloc<'a> {
    /// Volume atual: o $Bitmap dele (None = ilegível).
    Bitmap(Option<&'a Bitmap>),
    /// Volume anterior (formatado): (offset no volume, tamanho) → ocupado pelo
    /// sistema de arquivos atual? (None = não se sabe).
    Old(&'a dyn Fn(u64, u64) -> Option<bool>),
}

/// Monta a árvore de pastas a partir dos registros (raiz = registro 5).
fn build_tree<'r>(
    res: &mut ScanResult,
    root_name: &str,
    recs: impl Iterator<Item = (u64, &'r Record)>,
    get: &dyn Fn(u64) -> Option<&'r Record>,
    boot: &Boot,
    vol_len: u64,
    alloc: &Alloc<'_>,
) {
    let old = matches!(alloc, Alloc::Old(_));
    let root_id = res.entries.len();
    res.entries.push(Entry {
        id: root_id,
        parent: None,
        name: root_name.into(),
        is_dir: true,
        size: 0,
        mtime: None,
        origin: if old { Origin::Deleted } else { Origin::Live },
        confidence: Confidence::High,
        content: Content::None,
        source: "ntfs".into(),
    });
    // Excluídos cuja pasta-pai não existe mais.
    let orphan_id = res.entries.len();
    res.entries.push(Entry {
        id: orphan_id,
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

    let mut rec_to_entry: HashMap<u64, usize> = HashMap::new();
    rec_to_entry.insert(5, root_id); // registro 5 = raiz
    let mut pending_parent: Vec<(usize, u64, u16)> = Vec::new();
    for (i, r) in recs {
        if i < 16 || r.base != 0 {
            continue; // metadados do sistema / registros de extensão
        }
        let Some(fname) = best_name(&r.names) else { continue };
        if fname.parent_rec == 11 {
            continue; // dentro de $Extend
        }
        // Num volume formatado nada mais está "vivo": tudo é perdido.
        let origin = if r.in_use && !old { Origin::Live } else { Origin::Deleted };
        let mtime = r.si_mtime.or(fname.mtime);
        // Fluxos: o principal (nome vazio) e os alternativos (ADS), cada um com seus trechos.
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
            let (content, size, conf) = build_content(&group, boot, vol_len, alloc, origin, r.in_use, r.is_dir);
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
        let parent_ok = get(prec).is_some_and(|p| p.is_dir && (p.seq == pseq || pseq == 0 || p.seq == pseq.wrapping_add(1) && !p.in_use));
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
}

fn build_content(
    group: &[&DataAttr],
    boot: &Boot,
    vol_len: u64,
    alloc: &Alloc<'_>,
    origin: Origin,
    in_use: bool,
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
                    match alloc {
                        Alloc::Bitmap(_) if origin == Origin::Live => {}
                        Alloc::Bitmap(Some(bm)) if bm.any_set(*l, *n) => conf = Confidence::Low,
                        Alloc::Bitmap(Some(_)) => {}
                        Alloc::Bitmap(None) => conf = conf.min(Confidence::Medium),
                        Alloc::Old(f) => match f(off, len) {
                            Some(true) => conf = Confidence::Low,
                            Some(false) => {}
                            None => conf = conf.min(Confidence::Medium),
                        },
                    }
                    runs.push(Run::Data { offset: off, len });
                }
            }
        }
    }
    if matches!(alloc, Alloc::Old(_)) && !in_use {
        // Já estava excluído antes da formatação: pode ter sido sobrescrito antes dela.
        conf = conf.min(Confidence::Medium);
    }
    (Content::Runs(runs), size, conf)
}

// ------------------------------------------------------------ formatação rápida

/// Teto de registros candidatos guardados durante a varredura profunda.
pub const MAX_HITS: usize = 2_000_000;

/// Cabeçalho plausível de registro do NTFS 3.1 (que traz o próprio número):
/// devolve (tamanho do registro, bytes por setor do fixup, número do registro).
fn record_header(b: &[u8]) -> Option<(u64, u64, u64)> {
    if bytes_at(b, 0, 4)? != b"FILE" || u16_at(b, 4)? != 0x30 {
        return None;
    }
    let usa_cnt = u64::from(u16_at(b, 6)?);
    let first = u32::from(u16_at(b, 0x14)?);
    let used = u32_at(b, 0x18)?;
    let rs = u64::from(u32_at(b, 0x1C)?);
    if !(rs == 1024 || rs == 4096) || usa_cnt < 2 || rs % (usa_cnt - 1) != 0 {
        return None;
    }
    let bps = rs / (usa_cnt - 1);
    if !(256..=4096).contains(&bps) || !bps.is_power_of_two() || first < 0x38 || first >= used || u64::from(used) > rs {
        return None;
    }
    Some((rs, bps, u64::from(u32_at(b, 0x2C)?)))
}

/// Procura registros de arquivo em `buf`, que começa no offset absoluto `base`,
/// nas posições alinhadas a 512 bytes. Acrescenta os offsets em `out` (até [`MAX_HITS`]).
pub fn find_records(buf: &[u8], base: u64, out: &mut Vec<u64>) {
    let mut i = usize::try_from((512 - base % 512) % 512).unwrap_or(usize::MAX);
    while let Some(b) = buf.get(i..) {
        if b.len() < 0x30 || out.len() >= MAX_HITS {
            return;
        }
        if b.starts_with(b"FILE") && record_header(b).is_some() {
            out.push(base.saturating_add(i as u64));
        }
        i = i.saturating_add(512);
    }
}

/// Lê e decodifica o registro em `off`: (número, registro).
fn read_record_at(src: &dyn BlockSource, off: u64) -> Option<(u64, Record)> {
    let mut h = [0u8; 0x30];
    src.read_exact_at(off, &mut h).ok()?;
    let (rs, bps, num) = record_header(&h)?;
    let mut rec = vec![0u8; usize::try_from(rs).ok()?];
    src.read_exact_at(off, &mut rec).ok()?;
    if !apply_fixup(&mut rec, usize::try_from(bps).ok()?) {
        return None;
    }
    Some((num, parse_record(&rec)?))
}

fn unnamed_runs(r: &Record) -> Option<&[(Option<u64>, u64)]> {
    r.data.iter().find(|d| d.name.is_empty() && d.resident.is_none() && d.start_vcn == 0).map(|d| d.runs.as_slice())
}

fn runs_to_ranges(runs: &[(Option<u64>, u64)], cs: u64, out: &mut Vec<(u64, u64)>) {
    for (lcn, n) in runs {
        if let (Some(a), Some(len)) = (lcn.and_then(|l| l.checked_mul(cs)), n.checked_mul(cs)) {
            out.push((a, a.saturating_add(len)));
        }
    }
}

/// Faixas (relativas ao volume) da $MFT e da $MFTMirr atuais: os registros que
/// estão nelas já aparecem na varredura normal.
pub fn mft_ranges(src: &dyn BlockSource) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut b0 = vec![0u8; 512];
    if src.read_exact_at(0, &mut b0).is_err() {
        return out;
    }
    let Some(boot) = parse_boot(&b0) else { return out };
    let Some(mft_off) = boot.mft_lcn.checked_mul(boot.cluster_size) else { return out };
    for k in 0..2u64 {
        let Some(off) = boot.record_size.checked_mul(k).and_then(|x| x.checked_add(mft_off)) else { continue };
        if let Some((_, r)) = read_record_at(src, off) {
            runs_to_ranges(unnamed_runs(&r).unwrap_or_default(), boot.cluster_size, &mut out);
        }
    }
    out
}

/// Clusters ocupados hoje segundo o $Bitmap (faixas relativas ao volume).
pub fn allocated_ranges(src: &dyn BlockSource) -> Option<Vec<(u64, u64)>> {
    let mut b0 = vec![0u8; 512];
    src.read_exact_at(0, &mut b0).ok()?;
    let boot = parse_boot(&b0)?;
    let off = boot.mft_lcn.checked_mul(boot.cluster_size)?.checked_add(boot.record_size.checked_mul(6)?)?;
    let (_, r) = read_record_at(src, off)?;
    let d = r.data.iter().find(|d| d.name.is_empty())?;
    let bm = match &d.resident {
        Some(v) => v.clone(),
        None => read_runs(src, &boot, &d.runs, d.real_size.min(MAX_BITMAP))?,
    };
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (i, byte) in bm.iter().enumerate() {
        if *byte == 0 {
            continue;
        }
        for bit in 0..8u64 {
            if byte & (1u8 << bit) == 0 {
                continue;
            }
            let lcn = (i as u64).saturating_mul(8).saturating_add(bit);
            let a = lcn.saturating_mul(boot.cluster_size);
            let b = a.saturating_add(boot.cluster_size);
            match out.last_mut() {
                Some(last) if last.1 == a => last.1 = b,
                _ => out.push((a, b)),
            }
        }
    }
    Some(out)
}

/// Uma MFT anterior (de antes de uma formatação) remontada.
#[derive(Debug, Clone)]
pub struct Rebuilt {
    /// Início do volume antigo na fonte.
    pub start: u64,
    pub len: u64,
    pub result: ScanResult,
}

#[derive(Debug, Clone, Copy)]
struct Geo {
    start: u64,
    len: u64,
    boot: Boot,
}

/// Remonta as árvores de pastas de MFTs anteriores a partir dos registros achados
/// pela varredura profunda ([`find_records`]).
///
/// - `hits`: offsets absolutos dos registros;
/// - `volumes`: (início, tamanho) dos volumes conhecidos (partições);
/// - `exclude`: faixas absolutas ordenadas a ignorar (MFTs atuais e arquivos vivos);
/// - `in_use(off, len)`: a faixa absoluta está ocupada pelo sistema de arquivos atual?
///
/// A geometria (início do volume e tamanho do cluster) vem do setor de boot atual,
/// da cópia de segurança no fim do volume ou, se ambos sumiram, do registro 0 antigo
/// conferido com a $MFTMirr.
pub fn rebuild(
    src: &dyn BlockSource,
    hits: &[u64],
    volumes: &[(u64, u64)],
    exclude: &[(u64, u64)],
    in_use: &dyn Fn(u64, u64) -> Option<bool>,
) -> Vec<Rebuilt> {
    let total = src.len_bytes();
    let excluded = |off: u64| {
        let i = exclude.partition_point(|&(_, b)| b <= off);
        exclude.get(i).is_some_and(|&(a, _)| a <= off)
    };
    let mut hits: Vec<u64> = hits.iter().copied().filter(|&h| !excluded(h)).collect();
    hits.sort_unstable();
    hits.dedup();
    if hits.is_empty() {
        return Vec::new();
    }
    let mut geos: Vec<Geo> = Vec::new();
    let mut sector = vec![0u8; 512];
    for &(start, len) in volumes {
        let mut found = None;
        for at in [Some(start), start.checked_add(len).and_then(|e| e.checked_sub(512))] {
            let Some(at) = at else { continue };
            if src.read_exact_at(at, &mut sector).is_ok() {
                if let Some(boot) = parse_boot(&sector) {
                    found = Some(boot);
                    break;
                }
            }
        }
        if let Some(boot) = found {
            geos.push(Geo { start, len, boot });
        }
    }
    // Registro 0 antigo: a $MFT aponta para si mesma; testa cada tamanho de cluster e
    // confirma pela $MFTMirr (cópia do registro 0 no lugar que o registro 1 indica).
    for &off in &hits {
        let Some((0, r0)) = read_record_at(src, off) else { continue };
        let Some(&(Some(lcn0), _)) = unnamed_runs(&r0).and_then(<[_]>::first) else { continue };
        let mut h = [0u8; 0x30];
        if src.read_exact_at(off, &mut h).is_err() {
            continue;
        }
        let Some((rs, bps, _)) = record_header(&h) else { continue };
        let Some((1, r1)) = off.checked_add(rs).and_then(|o| read_record_at(src, o)) else { continue };
        let Some(&(Some(mirr), _)) = unnamed_runs(&r1).and_then(<[_]>::first) else { continue };
        for shift in 9..=21u32 {
            let cs = 1u64 << shift;
            let Some(start) = lcn0.checked_mul(cs).and_then(|x| off.checked_sub(x)) else { continue };
            if start % 512 != 0 || geos.iter().any(|g| g.start == start) {
                continue;
            }
            let ok =
                mirr.checked_mul(cs).and_then(|x| x.checked_add(start)).and_then(|m| read_record_at(src, m)).is_some_and(|(n, _)| n == 0);
            if ok {
                let boot = Boot { bytes_per_sector: bps, cluster_size: cs, total_sectors: 0, mft_lcn: lcn0, record_size: rs };
                geos.push(Geo { start, len: total.saturating_sub(start), boot });
                break;
            }
        }
    }
    geos.sort_by_key(|g| g.start);

    let mut out = Vec::new();
    for (gi, g) in geos.iter().enumerate() {
        let end = g.start.saturating_add(g.len).min(geos.get(gi + 1).map_or(u64::MAX, |n| n.start));
        let lo = hits.partition_point(|&h| h < g.start);
        let hi = hits.partition_point(|&h| h < end);
        let mut recs: HashMap<u64, Record> = HashMap::new();
        for &off in hits.get(lo..hi).unwrap_or_default() {
            let Some((num, r)) = read_record_at(src, off) else { continue };
            match recs.get(&num) {
                // Duplicado: fica o mais novo (sequência maior; empate: o que estava em uso).
                Some(p) if (p.seq, p.in_use) >= (r.seq, r.in_use) => {}
                _ => {
                    recs.insert(num, r);
                }
            }
        }
        let ext: Vec<(u64, Vec<DataAttr>)> =
            recs.values().filter(|r| r.base != 0 && !r.data.is_empty()).map(|r| (r.base, r.data.clone())).collect();
        for (b, data) in ext {
            if let Some(base) = recs.get_mut(&b) {
                base.data.extend(data);
            }
        }
        if !recs.iter().any(|(&n, r)| n >= 16 && r.base == 0 && !r.names.is_empty()) {
            continue;
        }
        let mut order: Vec<(u64, &Record)> = recs.iter().map(|(&n, r)| (n, r)).collect();
        order.sort_by_key(|(n, _)| *n);
        let get = |n: u64| recs.get(&n);
        let start = g.start;
        let check = move |off: u64, len: u64| in_use(start.checked_add(off)?, len);
        let mut res = ScanResult::default();
        build_tree(&mut res, "[NTFS anterior]", order.into_iter(), &get, &g.boot, g.len, &Alloc::Old(&check));
        if res.entries.len() > 2 {
            out.push(Rebuilt { start: g.start, len: g.len, result: res });
        }
    }
    out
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

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn finds_record_headers_only_when_plausible() {
        let mut buf = vec![0u8; 8192];
        let mut put = |at: usize, alloc: u32, usa_cnt: u16| {
            buf[at..at + 4].copy_from_slice(b"FILE");
            buf[at + 4..at + 6].copy_from_slice(&0x30u16.to_le_bytes());
            buf[at + 6..at + 8].copy_from_slice(&usa_cnt.to_le_bytes());
            buf[at + 0x14..at + 0x16].copy_from_slice(&0x38u16.to_le_bytes());
            buf[at + 0x18..at + 0x1C].copy_from_slice(&0x100u32.to_le_bytes());
            buf[at + 0x1C..at + 0x20].copy_from_slice(&alloc.to_le_bytes());
            buf[at + 0x2C..at + 0x30].copy_from_slice(&42u32.to_le_bytes());
        };
        put(0, 1024, 3); // válido
        put(2048, 1000, 3); // tamanho impossível
        put(4096, 1024, 1); // fixup impossível
        let mut out = Vec::new();
        find_records(&buf, 0, &mut out);
        assert_eq!(out, vec![0]);
        assert_eq!(record_header(&buf), Some((1024, 512, 42)));
    }

    #[allow(clippy::indexing_slicing)]
    fn usn_v2(name: &str, fref: u64, reason: u32) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (60 + units.len()).div_ceil(8) * 8;
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&fref.to_le_bytes());
        r[16..24].copy_from_slice(&5u64.to_le_bytes());
        r[32..40].copy_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[56..58].copy_from_slice(&(units.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        r[60..60 + units.len()].copy_from_slice(&units);
        r
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn usn_records_parse_and_skip_garbage() {
        let mut data = vec![0u8; 64]; // área esparsa/zerada
        data.extend(usn_v2("relatório.docx", (3u64 << 48) | 70, USN_REASON_FILE_DELETE | 0x8000_0000));
        data.extend([0xAB; 24]); // lixo
        data.extend(usn_v2("b.txt", 71, 0x100));
        let mut ev = Vec::new();
        parse_usn(&data, &mut ev);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].name, "relatório.docx");
        assert_eq!((ev[0].file_rec, ev[0].file_seq, ev[0].parent_rec), (70, 3, 5));
        assert!(ev[0].reason & USN_REASON_FILE_DELETE != 0);
        assert!(ev[0].time.is_some());
        assert_eq!(ev[1].name, "b.txt");
        // Nome fora do registro: recusado.
        let mut bad = usn_v2("x.txt", 1, 0);
        bad[56..58].copy_from_slice(&400u16.to_le_bytes());
        let mut ev = Vec::new();
        parse_usn(&bad, &mut ev);
        assert!(ev.is_empty());
        // Lixo aleatório não entra em pânico.
        let mut x: u64 = 7;
        let junk: Vec<u8> = (0..65536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let mut ev = Vec::new();
        parse_usn(&junk, &mut ev);
    }
}
