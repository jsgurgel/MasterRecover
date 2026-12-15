//! # rk-part
//! Leitura de tabelas de partição MBR (com cadeia de EBRs) e GPT (com cabeçalho
//! reserva). Somente leitura; toda estrutura é validada antes de ser usada.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use rk_block::BlockSource;
use rk_core::bytes::{bytes_at, u32_at, u64_at, u8_at, utf16le};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Mbr,
    Gpt,
    /// Sem tabela: a fonte inteira é (provavelmente) um único volume.
    None,
}

#[derive(Debug, Clone)]
pub struct Partition {
    /// Número exibido ao usuário (1, 2, ...).
    pub number: u32,
    pub start: u64,
    pub len: u64,
    pub type_desc: String,
    pub name: Option<String>,
    pub logical: bool,
}

#[derive(Debug, Clone)]
pub struct PartitionTable {
    pub scheme: Scheme,
    pub sector_size: u32,
    pub partitions: Vec<Partition>,
    pub warnings: Vec<String>,
}

const MAX_EBR_CHAIN: usize = 256;
const MAX_GPT_ENTRIES: u32 = 16_384;

fn read_vec(src: &dyn BlockSource, off: u64, len: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; len];
    src.read_exact_at(off, &mut v).ok()?;
    Some(v)
}

/// Lê a tabela de partição da fonte.
pub fn read_table(src: &dyn BlockSource) -> PartitionTable {
    let mut warnings = Vec::new();
    let Some(s0) = read_vec(src, 0, 512) else {
        return PartitionTable {
            scheme: Scheme::None,
            sector_size: 512,
            partitions: vec![],
            warnings: vec!["não foi possível ler o setor 0".into()],
        };
    };
    let has_sig = s0.get(510..512) == Some(&[0x55, 0xAA][..]);
    let protective = has_sig && (0..4).any(|i| u8_at(&s0, 446 + i * 16 + 4) == Some(0xEE));

    // GPT: tenta com o tamanho de setor informado e com 512/4096.
    let mut sizes = vec![src.sector_size(), 512, 4096];
    sizes.dedup();
    let mut seen = HashSet::new();
    for ss in sizes.into_iter().filter(|s| seen.insert(*s)) {
        if let Some(t) = read_gpt(src, ss, &mut warnings) {
            if !protective {
                warnings.push("GPT encontrada sem MBR protetora".into());
            }
            return PartitionTable { scheme: Scheme::Gpt, sector_size: ss, partitions: t, warnings };
        }
    }
    if protective {
        warnings.push("MBR protetora presente, mas nenhuma GPT válida (primária ou reserva)".into());
    }
    if has_sig && !looks_like_volume_boot_sector(&s0) {
        let parts = read_mbr(src, &s0, &mut warnings);
        if !parts.is_empty() {
            return PartitionTable { scheme: Scheme::Mbr, sector_size: 512, partitions: parts, warnings };
        }
    }
    PartitionTable { scheme: Scheme::None, sector_size: src.sector_size(), partitions: vec![], warnings }
}

/// Setores de boot de volume (FAT/NTFS/exFAT) também terminam em 55AA; não são MBR.
fn looks_like_volume_boot_sector(s0: &[u8]) -> bool {
    let oem = bytes_at(s0, 3, 8).unwrap_or_default();
    oem == b"NTFS    "
        || oem == b"EXFAT   "
        || bytes_at(s0, 82, 8) == Some(b"FAT32   ")
        || bytes_at(s0, 54, 5).is_some_and(|f| f.starts_with(b"FAT1"))
}

fn mbr_type_desc(t: u8) -> String {
    let d = match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x07 => "NTFS/exFAT",
        0x0B | 0x0C => "FAT32",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8E => "Linux LVM",
        0xFD => "Linux RAID",
        0xEF => "EFI",
        _ => "",
    };
    if d.is_empty() {
        format!("tipo 0x{t:02X}")
    } else {
        format!("{d} (0x{t:02X})")
    }
}

fn is_extended(t: u8) -> bool {
    matches!(t, 0x05 | 0x0F | 0x85)
}

fn read_mbr(src: &dyn BlockSource, s0: &[u8], warnings: &mut Vec<String>) -> Vec<Partition> {
    let disk_len = src.len_bytes();
    let mut out = Vec::new();
    let push = |out: &mut Vec<Partition>, number: u32, start_lba: u64, sectors: u64, t: u8, logical: bool, warnings: &mut Vec<String>| {
        let (Some(start), Some(len)) = (start_lba.checked_mul(512), sectors.checked_mul(512)) else { return };
        if sectors == 0 || start >= disk_len {
            warnings.push(format!("partição {number} fora do disco; ignorada"));
            return;
        }
        let max = disk_len.saturating_sub(start);
        if len > max {
            warnings.push(format!("partição {number} passa do fim do disco; tamanho cortado"));
        }
        out.push(Partition { number, start, len: len.min(max), type_desc: mbr_type_desc(t), name: None, logical });
    };
    let mut ext: Option<u64> = None;
    for i in 0..4usize {
        let base = 446 + i * 16;
        let t = u8_at(s0, base + 4).unwrap_or(0);
        let lba = u64::from(u32_at(s0, base + 8).unwrap_or(0));
        let n = u64::from(u32_at(s0, base + 12).unwrap_or(0));
        if t == 0 {
            continue;
        }
        if is_extended(t) {
            if ext.is_none() {
                ext = Some(lba);
            }
            continue;
        }
        push(&mut out, u32::try_from(i).unwrap_or(0).saturating_add(1), lba, n, t, false, warnings);
    }
    // Cadeia de EBRs: cada uma descreve 1 lógica (relativa à própria EBR) e aponta a próxima
    // (relativa ao início da estendida). Limite de passos e detecção de ciclos.
    if let Some(ext_start) = ext {
        let mut visited = HashSet::new();
        let mut cur = ext_start;
        let mut number = 5u32;
        for _ in 0..MAX_EBR_CHAIN {
            if !visited.insert(cur) {
                warnings.push("ciclo na cadeia de partições lógicas; interrompido".into());
                break;
            }
            let Some(off) = cur.checked_mul(512) else { break };
            let Some(ebr) = read_vec(src, off, 512) else { break };
            if ebr.get(510..512) != Some(&[0x55, 0xAA][..]) {
                warnings.push("EBR inválida na cadeia de partições lógicas".into());
                break;
            }
            let t = u8_at(&ebr, 446 + 4).unwrap_or(0);
            let rel = u64::from(u32_at(&ebr, 446 + 8).unwrap_or(0));
            let n = u64::from(u32_at(&ebr, 446 + 12).unwrap_or(0));
            if t != 0 {
                if let Some(lba) = cur.checked_add(rel) {
                    push(&mut out, number, lba, n, t, true, warnings);
                    number = number.saturating_add(1);
                }
            }
            let nt = u8_at(&ebr, 462 + 4).unwrap_or(0);
            let nrel = u64::from(u32_at(&ebr, 462 + 8).unwrap_or(0));
            if nt == 0 || nrel == 0 {
                break;
            }
            match ext_start.checked_add(nrel) {
                Some(n) => cur = n,
                None => break,
            }
        }
    }
    out
}

fn guid_string(g: &[u8]) -> String {
    let d1 = u32_at(g, 0).unwrap_or(0);
    let d2 = rk_core::bytes::u16_at(g, 4).unwrap_or(0);
    let d3 = rk_core::bytes::u16_at(g, 6).unwrap_or(0);
    let rest: String = g.get(8..16).unwrap_or_default().iter().map(|b| format!("{b:02X}")).collect();
    format!("{d1:08X}-{d2:04X}-{d3:04X}-{}-{}", rest.get(..4).unwrap_or(""), rest.get(4..).unwrap_or(""))
}

fn gpt_type_desc(guid: &str) -> String {
    let d = match guid {
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Dados básicos (Windows: NTFS/FAT/exFAT)",
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "Partição de sistema EFI",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Reservada da Microsoft",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Recuperação do Windows",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux (sistema de arquivos)",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "A19D880F-05FC-4D3B-A006-743F0F84911E" => "Linux RAID",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap",
        "CA7D7CCB-63ED-4C53-861C-1742536059CC" => "LUKS",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "APFS",
        "48465300-0000-11AA-AA11-00306543ECAC" => "HFS+",
        _ => "",
    };
    if d.is_empty() {
        guid.to_string()
    } else {
        d.to_string()
    }
}

struct GptHeader {
    entries_lba: u64,
    count: u32,
    entry_size: u32,
    entries_crc: u32,
}

fn parse_gpt_header(buf: &[u8], ss: u32, at_lba: u64) -> Option<GptHeader> {
    if bytes_at(buf, 0, 8)? != b"EFI PART" {
        return None;
    }
    let hsize = u32_at(buf, 12)?;
    if hsize < 92 || hsize > ss {
        return None;
    }
    let crc = u32_at(buf, 16)?;
    let mut h = bytes_at(buf, 0, usize::try_from(hsize).ok()?)?.to_vec();
    h.get_mut(16..20)?.copy_from_slice(&[0, 0, 0, 0]);
    if crc32fast::hash(&h) != crc {
        return None;
    }
    if u64_at(buf, 24)? != at_lba {
        return None; // o cabeçalho tem que dizer que está onde o lemos
    }
    let count = u32_at(buf, 80)?;
    let entry_size = u32_at(buf, 84)?;
    if count == 0 || count > MAX_GPT_ENTRIES || !(128..=4096).contains(&entry_size) || !entry_size.is_multiple_of(8) {
        return None;
    }
    Some(GptHeader { entries_lba: u64_at(buf, 72)?, count, entry_size, entries_crc: u32_at(buf, 88)? })
}

fn read_gpt(src: &dyn BlockSource, ss: u32, warnings: &mut Vec<String>) -> Option<Vec<Partition>> {
    let ss64 = u64::from(ss);
    let ssz = usize::try_from(ss).ok()?;
    let last_lba = src.len_bytes().checked_div(ss64)?.checked_sub(1)?;
    let try_at = |lba: u64| -> Option<(GptHeader, Vec<u8>)> {
        let hb = read_vec(src, lba.checked_mul(ss64)?, ssz)?;
        let h = parse_gpt_header(&hb, ss, lba)?;
        let total = usize::try_from(h.count).ok()?.checked_mul(usize::try_from(h.entry_size).ok()?)?;
        let ents = read_vec(src, h.entries_lba.checked_mul(ss64)?, total)?;
        (crc32fast::hash(&ents) == h.entries_crc).then_some((h, ents))
    };
    let (h, ents) = match try_at(1) {
        Some(x) => x,
        None => {
            let b = try_at(last_lba)?;
            warnings.push("GPT primária danificada: usando o cabeçalho reserva do fim do disco".into());
            b
        }
    };
    let disk_len = src.len_bytes();
    let mut out = Vec::new();
    let es = usize::try_from(h.entry_size).ok()?;
    for (i, e) in ents.chunks_exact(es).enumerate() {
        let tg = bytes_at(e, 0, 16)?;
        if tg.iter().all(|b| *b == 0) {
            continue;
        }
        let first = u64_at(e, 32)?;
        let last = u64_at(e, 40)?;
        let number = u32::try_from(i).ok()?.saturating_add(1);
        if last < first {
            warnings.push(format!("partição GPT {number} com LBA final antes do inicial; ignorada"));
            continue;
        }
        let (Some(start), Some(len)) =
            (first.checked_mul(ss64), last.checked_sub(first).and_then(|d| d.checked_add(1)).and_then(|n| n.checked_mul(ss64)))
        else {
            continue;
        };
        if start >= disk_len {
            warnings.push(format!("partição GPT {number} fora do disco; ignorada"));
            continue;
        }
        let name = utf16le(bytes_at(e, 56, 72)?).trim_end_matches('\0').to_string();
        let name: String = name.chars().filter(|c| !c.is_control()).collect();
        out.push(Partition {
            number,
            start,
            len: len.min(disk_len.saturating_sub(start)),
            type_desc: gpt_type_desc(&guid_string(tg)),
            name: (!name.is_empty()).then_some(name),
            logical: false,
        });
    }
    Some(out)
}
