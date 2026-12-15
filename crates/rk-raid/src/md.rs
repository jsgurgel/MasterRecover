//! Superblocos do md (RAID por software do Linux), versões 0.90 e 1.0/1.1/1.2
//! (`include/uapi/linux/raid/md_p.h`), e montagem do array pelos papéis dos membros.

use std::sync::Arc;

use rk_block::BlockSource;

use crate::{Layout, Level, Params, RaidSource};

const MAGIC: u32 = 0xA92B_4EFC;

/// O que um membro diz sobre o array e sobre si mesmo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub version: &'static str,
    pub uuid: [u8; 16],
    pub name: String,
    /// -1 = linear, 0, 1, 4, 5, 6, 10.
    pub level: i32,
    pub layout: u32,
    pub chunk: u64,
    pub raid_disks: u32,
    /// Posição no array; `None` = reserva ou com falha.
    pub role: Option<u32>,
    pub data_offset: u64,
    /// Bytes usados por membro (o "size" do array) e disponíveis neste membro.
    pub used: u64,
    pub available: u64,
    pub events: u64,
}

impl Member {
    pub fn uuid_text(&self) -> String {
        let h: String = self.uuid.iter().map(|b| format!("{b:02x}")).collect();
        h.as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(":")
    }

    pub fn level_label(&self) -> String {
        match self.level {
            -1 => "linear".into(),
            l => format!("RAID {l}"),
        }
    }
}

/// Soma de 64 bits dobrada como o kernel faz (o excedente de 32 bits é descartado).
fn fold(sum: u64) -> u32 {
    u32::try_from(((sum & 0xFFFF_FFFF) + (sum >> 32)) & 0xFFFF_FFFF).unwrap_or(0)
}

fn u32le(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0)
}

fn u64le(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0)
}

fn read(src: &dyn BlockSource, at: u64, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    src.read_exact_at(at, &mut b).ok()?;
    Some(b)
}

/// Procura um superbloco md no membro (1.1 no início, 1.2 a 4 KiB, 1.0 e 0.90 no fim).
pub fn probe(src: &dyn BlockSource) -> Option<Member> {
    let len = src.len_bytes();
    let sectors = len / 512;
    let mut at = vec![0u64, 4096];
    if sectors >= 16 {
        at.push(((sectors - 16) & !7) * 512);
    }
    for a in at {
        if let Some(m) = read(src, a, 4096).and_then(|b| parse_v1(&b, a, len)) {
            return Some(m);
        }
    }
    if len >= 128 * 1024 {
        let a = (len & !0xFFFF) - 0x10000;
        if let Some(m) = read(src, a, 4096).and_then(|b| parse_v090(&b, a)) {
            return Some(m);
        }
    }
    None
}

fn parse_v1(b: &[u8], at: u64, len: u64) -> Option<Member> {
    if u32le(b, 0) != MAGIC || u32le(b, 4) != 1 {
        return None;
    }
    let max_dev = u32le(b, 220) as usize;
    let sb_len = 256 + max_dev.checked_mul(2)?;
    if max_dev > 1920 || sb_len > b.len() {
        return None;
    }
    // Soma de 32 bits (com o campo da soma zerado) dobrada em 32 bits.
    let mut sum: u64 = 0;
    for (i, w) in b.get(..sb_len & !3)?.chunks_exact(4).enumerate() {
        if i != 216 / 4 {
            sum += u64::from(u32::from_le_bytes(w.try_into().ok()?));
        }
    }
    if sb_len % 4 == 2 {
        sum += u64::from(u16::from_le_bytes(b.get(sb_len - 2..sb_len)?.try_into().ok()?));
    }
    let csum = fold(sum);
    if csum != u32le(b, 216) {
        return None;
    }
    if u64le(b, 144).checked_mul(512)? != at {
        return None;
    }
    let version = match at {
        0 => "1.1",
        4096 => "1.2",
        _ => "1.0",
    };
    let data_offset = u64le(b, 128).checked_mul(512)?;
    let available = u64le(b, 136).checked_mul(512)?;
    if data_offset.checked_add(available)? > len {
        return None;
    }
    let dev = u32le(b, 160) as usize;
    let role =
        b.get(256 + dev * 2..258 + dev * 2).and_then(|r| r.try_into().ok()).map(u16::from_le_bytes).filter(|&r| r < 0xFF00).map(u32::from);
    let name_raw = b.get(32..64)?;
    let name =
        String::from_utf8_lossy(name_raw.split(|&c| c == 0).next().unwrap_or_default()).chars().filter(|c| !c.is_control()).collect();
    Some(Member {
        version,
        uuid: b.get(16..32)?.try_into().ok()?,
        name,
        level: u32le(b, 72) as i32,
        layout: u32le(b, 76),
        chunk: u64::from(u32le(b, 88)) * 512,
        raid_disks: u32le(b, 92),
        role,
        data_offset,
        used: u64le(b, 80).checked_mul(512)?,
        available,
        events: u64le(b, 200),
    })
}

fn parse_v090(b: &[u8], at: u64) -> Option<Member> {
    let w = |i: usize| u32le(b, i * 4);
    if w(0) != MAGIC || w(1) != 0 || w(2) != 90 {
        return None;
    }
    let mut sum: u64 = 0;
    for i in 0..1024 {
        if i != 38 {
            sum += u64::from(w(i));
        }
    }
    if fold(sum) != w(38) {
        return None;
    }
    let mut uuid = [0u8; 16];
    for (k, i) in [5usize, 13, 14, 15].into_iter().enumerate() {
        uuid.get_mut(k * 4..k * 4 + 4)?.copy_from_slice(&w(i).to_le_bytes());
    }
    // Descritor deste disco: número, major, minor, posição, estado (bit 0 = com falha).
    let raid_disk = w(995);
    let faulty = w(996) & 1 != 0;
    let raid_disks = w(10);
    Some(Member {
        version: "0.90",
        uuid,
        name: String::new(),
        level: w(7) as i32,
        layout: w(64),
        chunk: u64::from(w(65)),
        raid_disks,
        role: (!faulty && raid_disk < raid_disks).then_some(raid_disk),
        data_offset: 0,
        used: u64::from(w(8)) * 1024,
        available: at,
        events: u64::from(w(39)) | (u64::from(w(40)) << 32),
    })
}

/// Monta o array a partir dos membros dados (em qualquer ordem). Usa o array com mais
/// membros presentes; membros com eventos mais antigos ficam de fora quando os atuais
/// bastam (estão desatualizados). Devolve a fonte e avisos.
pub fn assemble(srcs: &[Arc<dyn BlockSource>]) -> Result<(RaidSource, Vec<String>), String> {
    let found: Vec<(usize, Member)> = srcs.iter().enumerate().filter_map(|(i, s)| probe(s.as_ref()).map(|m| (i, m))).collect();
    if found.is_empty() {
        return Err("nenhum superbloco md nos discos escolhidos".into());
    }
    // O array com mais membros entre os dados.
    let mut best: Option<([u8; 16], usize)> = None;
    for (_, m) in &found {
        let c = found.iter().filter(|(_, x)| x.uuid == m.uuid).count();
        if best.is_none_or(|(_, b)| c > b) {
            best = Some((m.uuid, c));
        }
    }
    let uuid = best.map(|b| b.0).ok_or("array não encontrado")?;
    let mut warnings = Vec::new();
    let others = found.iter().filter(|(_, m)| m.uuid != uuid).count() + srcs.len() - found.len();
    if others > 0 {
        warnings.push(format!("{others} disco(s) escolhido(s) não pertence(m) a este array e foi(ram) ignorado(s)"));
    }
    let members: Vec<&(usize, Member)> = found.iter().filter(|(_, m)| m.uuid == uuid).collect();
    let head = &members.first().ok_or("array vazio")?.1;
    let n = head.raid_disks as usize;
    if n == 0 || n > crate::MAX_MEMBERS {
        return Err(format!("array com {n} discos"));
    }
    let level = match head.level {
        -1 => Level::Linear,
        0 => Level::Raid0,
        1 => Level::Raid1,
        4 => Level::Raid4,
        5 => Level::Raid5,
        6 => Level::Raid6,
        10 => Level::Raid10,
        l => return Err(format!("nível md {l} não suportado")),
    };
    let (layout, q_last) = match level {
        Level::Raid4 => (Layout::ParityN, false),
        Level::Raid5 | Level::Raid6 => Layout::from_md(head.layout).ok_or_else(|| format!("layout md {} não suportado", head.layout))?,
        _ => (Layout::LeftSymmetric, false),
    };
    let mut p = Params::new(level, head.chunk, layout, n);
    p.q_last = q_last;
    if level == Level::Raid10 {
        let (near, far, offset) = (head.layout & 0xFF, (head.layout >> 8) & 0xFF, head.layout >> 16);
        if far > 1 || offset != 0 {
            return Err("RAID 10 com layout \"far\" ou \"offset\" não suportado (só \"near\")".into());
        }
        p.copies = near;
    }
    // Membro mais atual por posição; os desatualizados só entram se faltar alguém.
    let newest = members.iter().map(|(_, m)| m.events).max().unwrap_or(0);
    let mut slots: Vec<Option<(usize, &Member)>> = vec![None; n];
    let mut stale = Vec::new();
    for (i, m) in members.iter().map(|(i, m)| (*i, m)) {
        let Some(r) = m.role.map(|r| r as usize).filter(|&r| r < n) else { continue };
        if m.events < newest {
            stale.push((r, i, m));
            continue;
        }
        if let Some(slot) = slots.get_mut(r) {
            *slot = Some((i, m));
        }
    }
    let have = slots.iter().filter(|s| s.is_some()).count();
    let needed = match level {
        Level::Raid4 | Level::Raid5 => n - 1,
        Level::Raid6 => n.saturating_sub(2),
        Level::Raid1 => 1,
        _ => n,
    };
    for (r, i, m) in stale {
        if have < needed && slots.get(r).is_some_and(Option::is_none) {
            if let Some(slot) = slots.get_mut(r) {
                *slot = Some((i, m));
            }
            warnings.push(format!("membro {} desatualizado (eventos {} de {newest}) usado porque falta disco", r + 1, m.events));
        } else {
            warnings.push(format!("membro {} desatualizado (eventos {} de {newest}) ignorado", r + 1, m.events));
        }
    }
    let mut list = Vec::with_capacity(n);
    for (r, s) in slots.iter().enumerate() {
        match s {
            Some((i, m)) => {
                list.push(srcs.get(*i).cloned());
                if let Some(o) = p.offsets.get_mut(r) {
                    *o = m.data_offset;
                }
                if let Some(z) = p.sizes.get_mut(r) {
                    *z = if level == Level::Linear || m.used == 0 { m.available } else { m.used };
                }
            }
            None => {
                list.push(None);
                // Tamanho do ausente: o usado pelo array.
                if let Some(z) = p.sizes.get_mut(r) {
                    *z = head.used;
                }
                warnings.push(format!("membro {} ausente", r + 1));
            }
        }
    }
    if level == Level::Raid0 {
        // O md empilha zonas quando os discos são desiguais; aqui só a primeira é montada.
        let zones = p.sizes.iter().map(|z| z.checked_div(p.chunk).unwrap_or(0));
        if zones.clone().min() != zones.max() {
            warnings
                .push("RAID 0 com discos de tamanhos diferentes: o trecho final, que só existe nos discos maiores, não será lido".into());
        }
    }
    let label = if head.name.is_empty() { format!("md {}", head.uuid_text()) } else { format!("md {}", head.name) };
    let src = RaidSource::new(list, p, &label)?;
    if !src.complete() {
        warnings.push("faltam membros demais: partes do volume serão lidas como zeros".into());
    }
    Ok((src, warnings))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::tests_mem::Mem;

    fn sb1(level: i32, disks: u32, role: u16, events: u64) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[16..32].copy_from_slice(&[7u8; 16]);
        b[32..36].copy_from_slice(b"test");
        b[72..76].copy_from_slice(&(level as u32).to_le_bytes());
        b[76..80].copy_from_slice(&2u32.to_le_bytes());
        b[80..88].copy_from_slice(&64u64.to_le_bytes());
        b[88..92].copy_from_slice(&8u32.to_le_bytes());
        b[92..96].copy_from_slice(&disks.to_le_bytes());
        b[128..136].copy_from_slice(&16u64.to_le_bytes());
        b[136..144].copy_from_slice(&64u64.to_le_bytes());
        b[144..152].copy_from_slice(&8u64.to_le_bytes());
        b[160..164].copy_from_slice(&u32::from(role).to_le_bytes());
        b[200..208].copy_from_slice(&events.to_le_bytes());
        b[220..224].copy_from_slice(&4u32.to_le_bytes());
        for i in 0..4u16 {
            b[256 + 2 * i as usize..258 + 2 * i as usize].copy_from_slice(&i.to_le_bytes());
        }
        let mut sum: u64 = 0;
        for w in b[..264].chunks_exact(4) {
            sum += u64::from(u32::from_le_bytes(w.try_into().unwrap()));
        }
        let c = ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32;
        b[216..220].copy_from_slice(&c.to_le_bytes());
        b
    }

    fn disk(sb: &[u8]) -> Arc<dyn BlockSource> {
        let mut d = vec![0u8; 8192 + 32768];
        d[4096..8192].copy_from_slice(sb);
        Arc::new(Mem(d))
    }

    #[test]
    fn v12_superblock_parses_and_checksum_is_enforced() {
        let sb = sb1(5, 3, 1, 9);
        let m = probe(disk(&sb).as_ref()).unwrap();
        assert_eq!((m.version, m.level, m.raid_disks, m.role, m.chunk, m.data_offset, m.events), ("1.2", 5, 3, Some(1), 4096, 8192, 9));
        assert_eq!(m.name, "test");
        let mut bad = sb.clone();
        bad[100] ^= 1;
        assert!(probe(disk(&bad).as_ref()).is_none());
    }

    #[test]
    fn raid0_with_unequal_disks_warns() {
        let refit = |mut b: Vec<u8>, used: u64, available: u64| {
            b[80..88].copy_from_slice(&used.to_le_bytes());
            b[136..144].copy_from_slice(&available.to_le_bytes());
            b[216..220].fill(0);
            let sum: u64 = b[..264].chunks_exact(4).map(|w| u64::from(u32::from_le_bytes(w.try_into().unwrap()))).sum();
            b[216..220].copy_from_slice(&fold(sum).to_le_bytes());
            b
        };
        let pair = |second: u64| [disk(&refit(sb1(0, 2, 0, 9), 0, 64)), disk(&refit(sb1(0, 2, 1, 9), 0, second))];
        let warned = |m: &[Arc<dyn BlockSource>]| assemble(m).unwrap().1.iter().any(|w| w.contains("tamanhos diferentes"));
        assert!(!warned(&pair(64)));
        assert!(warned(&pair(32)));
    }

    #[test]
    fn raid6_with_one_disk_is_rejected() {
        assert!(assemble(&[disk(&sb1(6, 1, 0, 9))]).is_err());
    }

    #[test]
    fn assemble_orders_by_role_and_drops_stale() {
        // Dados dos membros vazios: só a ordem e os avisos importam aqui.
        let d0 = disk(&sb1(5, 3, 0, 9));
        let d1 = disk(&sb1(5, 3, 1, 9));
        let d2_old = disk(&sb1(5, 3, 2, 3));
        let (r, w) = assemble(&[Arc::clone(&d2_old), Arc::clone(&d1), Arc::clone(&d0)]).unwrap();
        assert_eq!(r.len_bytes(), 2 * 32768);
        // Com dois atuais (basta para RAID 5) o desatualizado fica de fora.
        assert!(w.iter().any(|x| x.contains("desatualizado") && x.contains("ignorado")), "{w:?}");
        assert_eq!(r.missing(), 1);
    }

    #[test]
    fn hostile_superblocks_never_panic() {
        let base = sb1(6, 4, 3, 1);
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..3000 {
            let mut b = base.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let at = (x % 300) as usize;
                b[at] = (x >> 32) as u8;
            }
            let d = disk(&b);
            let _ = probe(d.as_ref());
            let _ = assemble(&[Arc::clone(&d), d]);
        }
    }
}
