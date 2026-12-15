//! Modo avançado: mapa de setores, marcação de estruturas no hexadecimal e de que
//! arquivo é cada trecho. Só lê; todos os tamanhos pedidos pela interface são limitados.

use rk_block::BlockSource;
use rk_core::{Content, Origin};
use serde::Serialize;

use crate::Session;

/// Maior trecho mostrado de uma vez no hexadecimal.
pub const HEX_MAX: u64 = 64 * 1024;
/// Maior número de células do mapa.
pub const MAP_MAX: usize = 4096;
/// Marcações no máximo por pedido.
const MARKS_MAX: usize = 4000;

/// Uma estrutura marcada no hexadecimal: faixa absoluta na fonte.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mark {
    pub start: u64,
    pub len: u64,
    /// "part", "boot", "meta", "sig", "file"
    pub kind: &'static str,
    pub label: String,
}

struct Marks {
    from: u64,
    to: u64,
    v: Vec<Mark>,
}

impl Marks {
    fn add(&mut self, start: u64, len: u64, kind: &'static str, label: impl Into<String>) {
        let end = start.saturating_add(len);
        if len == 0 || end <= self.from || start >= self.to || self.v.len() >= MARKS_MAX {
            return;
        }
        self.v.push(Mark { start, len, kind, label: label.into() });
    }
}

fn le16(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 2).and_then(|s| s.try_into().ok()).map_or(0, |a| u64::from(u16::from_le_bytes(a)))
}
fn le32(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 4).and_then(|s| s.try_into().ok()).map_or(0, |a| u64::from(u32::from_le_bytes(a)))
}
fn le64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map_or(0, u64::from_le_bytes)
}

fn read(src: &dyn BlockSource, at: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    match src.read_at(at, &mut b) {
        Ok(k) => b.truncate(k),
        Err(_) => b.clear(),
    }
    b
}

/// MBR e GPT.
fn partition_marks(src: &dyn BlockSource, m: &mut Marks) {
    let s0 = read(src, 0, 512);
    if s0.get(510..512) == Some([0x55, 0xAA].as_slice()) {
        let boot = s0.get(3..11) == Some(b"NTFS    ".as_slice()) || s0.get(82..87) == Some(b"FAT32".as_slice());
        if !boot {
            m.add(0, 446, "boot", "MBR: código de boot");
            for i in 0..4u64 {
                let e = 446 + 16 * usize::try_from(i).unwrap_or(0);
                let ty = s0.get(e + 4).copied().unwrap_or(0);
                if ty != 0 {
                    m.add(
                        446 + 16 * i,
                        16,
                        "part",
                        format!(
                            "MBR: partição {} (tipo 0x{ty:02x}, início LBA {}, {} setores)",
                            i + 1,
                            le32(&s0, e + 8),
                            le32(&s0, e + 12)
                        ),
                    );
                } else {
                    m.add(446 + 16 * i, 16, "part", format!("MBR: entrada {} vazia", i + 1));
                }
            }
            m.add(510, 2, "sig", "assinatura 55 AA");
        }
    }
    let g = read(src, 512, 512);
    if g.get(..8) == Some(b"EFI PART".as_slice()) {
        m.add(512, 8, "sig", "GPT: assinatura \"EFI PART\"");
        m.add(512 + 16, 4, "meta", "GPT: CRC32 do cabeçalho");
        m.add(512 + 24, 8, "meta", format!("GPT: LBA deste cabeçalho ({})", le64(&g, 24)));
        m.add(512 + 32, 8, "meta", format!("GPT: LBA do cabeçalho reserva ({})", le64(&g, 32)));
        m.add(512 + 56, 16, "meta", "GPT: GUID do disco");
        let lba = le64(&g, 72);
        let n = le32(&g, 80).min(256);
        let size = le32(&g, 84);
        m.add(512 + 72, 8, "meta", format!("GPT: LBA das entradas ({lba})"));
        m.add(512 + 80, 4, "meta", format!("GPT: número de entradas ({n})"));
        if (128..=4096).contains(&size) {
            let base = lba.saturating_mul(512);
            for i in 0..n {
                let at = base.saturating_add(i.saturating_mul(size));
                if at.saturating_add(size) <= m.from || at >= m.to {
                    continue;
                }
                let e = read(src, at, usize::try_from(size).unwrap_or(128));
                if e.get(..16).is_some_and(|t| t.iter().any(|&b| b != 0)) {
                    let name: String = char::decode_utf16(
                        e.get(56..128).unwrap_or_default().chunks_exact(2).filter_map(|c| c.try_into().ok()).map(u16::from_le_bytes),
                    )
                    .map_while(|c| c.ok().filter(|&c| c != '\0'))
                    .filter(|c| !c.is_control())
                    .collect();
                    m.add(at, size, "part", format!("GPT: entrada {} \"{name}\" (LBA {} a {})", i + 1, le64(&e, 32), le64(&e, 40)));
                }
            }
        }
    }
}

/// Estruturas do início de um volume.
fn volume_marks(src: &dyn BlockSource, start: u64, m: &mut Marks) {
    let b = read(src, start, 4096);
    if b.len() < 512 {
        return;
    }
    let s = start;
    let oem = b.get(3..11).unwrap_or_default();
    if oem == b"NTFS    " {
        m.add(s, 3, "boot", "NTFS: salto");
        m.add(s + 3, 8, "sig", "NTFS: OEM \"NTFS\"");
        m.add(s + 11, 2, "meta", format!("NTFS: bytes por setor ({})", le16(&b, 11)));
        m.add(s + 13, 1, "meta", format!("NTFS: setores por cluster ({})", b.get(13).copied().unwrap_or(0)));
        m.add(s + 40, 8, "meta", format!("NTFS: total de setores ({})", le64(&b, 40)));
        m.add(s + 48, 8, "meta", format!("NTFS: cluster da MFT ({})", le64(&b, 48)));
        m.add(s + 56, 8, "meta", format!("NTFS: cluster da MFTMirr ({})", le64(&b, 56)));
        m.add(s + 72, 8, "meta", "NTFS: número de série");
        m.add(s + 510, 2, "sig", "assinatura 55 AA");
    } else if oem == b"EXFAT   " {
        m.add(s + 3, 8, "sig", "exFAT: OEM \"EXFAT\"");
        m.add(s + 72, 8, "meta", format!("exFAT: tamanho do volume ({} setores)", le64(&b, 72)));
        m.add(s + 80, 4, "meta", format!("exFAT: início da FAT (setor {})", le32(&b, 80)));
        m.add(s + 88, 4, "meta", format!("exFAT: início dos clusters (setor {})", le32(&b, 88)));
        m.add(s + 96, 4, "meta", format!("exFAT: cluster da raiz ({})", le32(&b, 96)));
        m.add(s + 510, 2, "sig", "assinatura 55 AA");
    } else if b.get(54..57) == Some(b"FAT".as_slice()) || b.get(82..87) == Some(b"FAT32".as_slice()) {
        let fat32 = b.get(82..87) == Some(b"FAT32".as_slice());
        m.add(s + 3, 8, "meta", "FAT: OEM");
        m.add(s + 11, 2, "meta", format!("FAT: bytes por setor ({})", le16(&b, 11)));
        m.add(s + 13, 1, "meta", format!("FAT: setores por cluster ({})", b.get(13).copied().unwrap_or(0)));
        m.add(s + 14, 2, "meta", format!("FAT: setores reservados ({})", le16(&b, 14)));
        m.add(s + 16, 1, "meta", format!("FAT: número de FATs ({})", b.get(16).copied().unwrap_or(0)));
        if fat32 {
            m.add(s + 36, 4, "meta", format!("FAT32: setores por FAT ({})", le32(&b, 36)));
            m.add(s + 44, 4, "meta", format!("FAT32: cluster da raiz ({})", le32(&b, 44)));
            m.add(s + 82, 8, "sig", "FAT32: tipo \"FAT32\"");
        } else {
            m.add(s + 54, 8, "sig", "FAT12/16: tipo");
        }
        m.add(s + 510, 2, "sig", "assinatura 55 AA");
    } else if oem == b"-FVE-FS-" || b.get(0x1A8..0x1AC) == Some([0x3b, 0xd6, 0x67, 0x49].as_slice()) {
        m.add(s + 3, 8, "sig", "BitLocker: assinatura do volume");
        m.add(s + 0xA0, 16, "meta", "BitLocker: GUID");
    }
    if b.get(..6) == Some(b"LUKS\xba\xbe".as_slice()) {
        m.add(s, 6, "sig", "LUKS: assinatura");
        m.add(
            s + 6,
            2,
            "meta",
            format!("LUKS: versão {}", u16::from_be_bytes([b.get(6).copied().unwrap_or(0), b.get(7).copied().unwrap_or(0)])),
        );
    }
    if b.get(..4) == Some(b"XFSB".as_slice()) {
        m.add(s, 4, "sig", "XFS: superbloco \"XFSB\"");
        m.add(s + 4, 4, "meta", "XFS: tamanho do bloco");
        m.add(s + 8, 8, "meta", "XFS: total de blocos");
    }
    // ext2/3/4: superbloco em +1024.
    if b.get(1024 + 56..1024 + 58) == Some([0x53, 0xEF].as_slice()) {
        m.add(s + 1024, 4, "meta", format!("ext: total de inodes ({})", le32(&b, 1024)));
        m.add(s + 1028, 4, "meta", format!("ext: total de blocos ({})", le32(&b, 1028)));
        m.add(s + 1024 + 24, 4, "meta", format!("ext: tamanho do bloco (1024 << {})", le32(&b, 1024 + 24)));
        m.add(s + 1024 + 56, 2, "sig", "ext: assinatura EF53");
        m.add(s + 1024 + 120, 16, "meta", "ext: nome do volume");
    }
    if b.get(1024..1026) == Some(b"H+".as_slice()) || b.get(1024..1026) == Some(b"HX".as_slice()) {
        m.add(s + 1024, 2, "sig", "HFS+: assinatura");
        m.add(s + 1024 + 40, 4, "meta", "HFS+: tamanho do bloco");
    }
    let bt = read(src, start.saturating_add(0x10000), 0x100);
    if bt.get(0x40..0x48) == Some(b"_BHRfS_M".as_slice()) {
        m.add(s + 0x10000 + 0x40, 8, "sig", "Btrfs: assinatura do superbloco");
        m.add(s + 0x10000 + 0x50, 8, "meta", format!("Btrfs: raiz da árvore ({})", le64(&bt, 0x50)));
    }
}

const ATTR: &[(u32, &str)] = &[
    (0x10, "$STANDARD_INFORMATION"),
    (0x20, "$ATTRIBUTE_LIST"),
    (0x30, "$FILE_NAME"),
    (0x40, "$OBJECT_ID"),
    (0x50, "$SECURITY_DESCRIPTOR"),
    (0x60, "$VOLUME_NAME"),
    (0x70, "$VOLUME_INFORMATION"),
    (0x80, "$DATA"),
    (0x90, "$INDEX_ROOT"),
    (0xA0, "$INDEX_ALLOCATION"),
    (0xB0, "$BITMAP"),
    (0xC0, "$REPARSE_POINT"),
    (0x100, "$LOGGED_UTILITY_STREAM"),
];

/// Registros da MFT e blocos INDX no trecho mostrado (alinhados a 512).
fn record_marks(data: &[u8], base: u64, m: &mut Marks) {
    let mut i = (512 - base % 512) % 512;
    while let Some(at) = usize::try_from(i).ok().filter(|&a| a + 48 <= data.len()) {
        let r = data.get(at..).unwrap_or_default();
        let abs = base + i;
        if r.get(..4) == Some(b"FILE".as_slice()) {
            let flags = le16(r, 22);
            let state = if flags & 1 == 0 {
                "livre/excluído"
            } else if flags & 2 != 0 {
                "pasta"
            } else {
                "arquivo"
            };
            m.add(abs, 48, "meta", format!("MFT: registro {} ({state})", le32(r, 44)));
            let mut a = usize::try_from(le16(r, 20)).unwrap_or(0);
            let used = usize::try_from(le32(r, 24)).unwrap_or(0).min(4096).min(r.len());
            let mut guard = 0;
            while a + 16 <= used && guard < 64 {
                guard += 1;
                let ty = u32::try_from(le32(r, a)).unwrap_or(0);
                let len = usize::try_from(le32(r, a + 4)).unwrap_or(0);
                if ty == 0xFFFF_FFFF || len < 16 || a + len > used {
                    break;
                }
                let name = ATTR.iter().find(|(t, _)| *t == ty).map_or("atributo", |(_, n)| *n);
                let res = if r.get(a + 8) == Some(&0) { "residente" } else { "não residente" };
                m.add(abs + a as u64, len as u64, "file", format!("MFT: {name} ({res})"));
                a += len;
            }
        } else if r.get(..4) == Some(b"INDX".as_slice()) {
            m.add(abs, 24, "meta", format!("NTFS: bloco de índice INDX (VCN {})", le64(r, 16)));
        }
        i += 512;
    }
}

/// Bytes do trecho e o que há nele. `off` e `len` já validados pelo chamador.
pub fn annotate(src: &dyn BlockSource, s: &Session, off: u64, data: &[u8]) -> Vec<Mark> {
    let to = off.saturating_add(data.len() as u64);
    let mut m = Marks { from: off, to, v: Vec::new() };
    partition_marks(src, &mut m);
    for v in &s.volumes {
        volume_marks(src, v.start, &mut m);
    }
    record_marks(data, off, &mut m);
    // Arquivos cujos dados caem no trecho.
    let mut files = 0;
    let mut each = |start: u64, res: &rk_core::ScanResult| {
        for e in &res.entries {
            let Content::Runs(runs) = &e.content else { continue };
            for r in runs {
                let Some((a, b)) = r.disk_range() else { continue };
                let (a, b) = (start.saturating_add(a), start.saturating_add(b));
                if b > off && a < to && files < 200 {
                    files += 1;
                    let what = match e.origin {
                        Origin::Live => "vivo",
                        Origin::Deleted | Origin::Orphan => "excluído",
                        Origin::Carved => "por assinatura",
                    };
                    let c0 = a.max(off);
                    m.add(c0, b.min(to) - c0, "file", format!("dados de {} ({what})", res.path_of(e.id).join("/")));
                }
            }
        }
    };
    for v in &s.volumes {
        if let Some(r) = &v.result {
            each(v.start, r);
        }
    }
    if let Some(c) = &s.carve {
        each(0, &c.result);
    }
    m.v
}

/// Célula do mapa: quem ocupa (0 nada conhecido, 1 estrutura de volume/partição, 2 vivo,
/// 3 excluído, 4 por assinatura) e o conteúdo de uma amostra (0 zeros, 1 texto, 2 dados
/// de JPEG, 3 alta entropia, 4 outro, 5 ilegível).
pub fn sector_map(src: &dyn BlockSource, s: &Session, cells: usize, sample: bool) -> (u64, Vec<u8>, Vec<u8>) {
    let total = src.len_bytes();
    let cells = cells.clamp(1, MAP_MAX);
    let per = total.div_ceil(cells as u64).max(512);
    let n = usize::try_from(total.div_ceil(per)).unwrap_or(cells).min(cells);
    // Contadores por categoria com vetor de diferenças: O(trechos + células).
    let mut diff = vec![[0i64; 5]; n + 1];
    let mut mark = |a: u64, b: u64, k: usize| {
        if b <= a {
            return;
        }
        let i = usize::try_from(a / per).unwrap_or(n).min(n);
        let j = usize::try_from((b - 1) / per).unwrap_or(n).min(n.saturating_sub(1));
        if i > j {
            return;
        }
        if let Some(c) = diff.get_mut(i).and_then(|d| d.get_mut(k)) {
            *c += 1;
        }
        if let Some(c) = diff.get_mut(j + 1).and_then(|d| d.get_mut(k)) {
            *c -= 1;
        }
    };
    for v in &s.volumes {
        mark(v.start, v.start.saturating_add(65536.min(v.len)), 1);
        let Some(r) = &v.result else { continue };
        for e in &r.entries {
            let Content::Runs(runs) = &e.content else { continue };
            let k = match e.origin {
                Origin::Live => 2,
                Origin::Deleted | Origin::Orphan => 3,
                Origin::Carved => 4,
            };
            for run in runs {
                if let Some((a, b)) = run.disk_range() {
                    mark(v.start.saturating_add(a), v.start.saturating_add(b), k);
                }
            }
        }
    }
    if let Some(c) = &s.carve {
        for e in &c.result.entries {
            if let Content::Runs(runs) = &e.content {
                for run in runs {
                    if let Some((a, b)) = run.disk_range() {
                        mark(a, b, 4);
                    }
                }
            }
        }
    }
    mark(0, 512.min(total), 1);
    let mut owner = vec![0u8; n];
    let mut acc = [0i64; 5];
    for (i, o) in owner.iter_mut().enumerate() {
        if let Some(d) = diff.get(i) {
            for (x, y) in acc.iter_mut().zip(d) {
                *x += y;
            }
        }
        // Prioridade: excluído > assinatura > vivo > estrutura.
        *o = if acc[3] > 0 {
            3
        } else if acc[4] > 0 {
            4
        } else if acc[2] > 0 {
            2
        } else if acc[1] > 0 {
            1
        } else {
            0
        };
    }
    // Amostra de 4 KiB no meio de cada célula (só a pedido: no HDD são milhares de saltos).
    if !sample {
        return (per, owner, Vec::new());
    }
    let content = (0..n as u64)
        .map(|i| {
            let at = (i * per + per / 2) / 4096 * 4096;
            let b = read(src, at.min(total.saturating_sub(4096)), 4096);
            if b.is_empty() {
                return 5;
            }
            match rk_carve::classify(&b) {
                rk_carve::BlockClass::Zeros => 0,
                rk_carve::BlockClass::Text => 1,
                rk_carve::BlockClass::JpegData => 2,
                rk_carve::BlockClass::HighEntropy => 3,
                rk_carve::BlockClass::Other => 4,
            }
        })
        .collect();
    (per, owner, content)
}
