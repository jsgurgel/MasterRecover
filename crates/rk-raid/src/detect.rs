//! Parâmetros de RAID sem metadados (controladora de hardware, NAS, metadados perdidos).
//!
//! 1. Amostras dos membros dizem se é espelho (iguais) ou se tem paridade (XOR de todos
//!    dá zero); sem nenhum dos dois, é RAID 0.
//! 2. Para cada combinação de chunk, layout e ordem, o volume montado é pontuado pela
//!    coerência de estruturas que se repetem ao longo do disco: números dos registros
//!    da MFT, as duas cópias da FAT, cópias do superbloco e dos descritores do ext,
//!    cabeçalhos dos grupos do XFS, boot de reserva do NTFS, cópia do superbloco Btrfs.
//!    Montagem errada embaralha os chunks e essas estruturas deixam de bater.
//!
//! RAID 6 e RAID 10 não são deduzidos (precisam dos parâmetros informados).

use std::sync::Arc;

use rk_block::{BlockSource, CachedSource, ReadError, SourceInfo};

use crate::{Layout, Level, Params, RaidSource};

/// Até quantos membros a dedução tenta todas as ordens.
pub const MAX_AUTO: usize = 6;
const CHUNKS: [u64; 10] = [4 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20, 2 << 20];

#[derive(Debug, Clone)]
pub struct Guess {
    pub params: Params,
    /// Ordem dos membros: `order[i]` é o índice (nos dados) do membro na posição i.
    pub order: Vec<usize>,
    pub score: i64,
    /// 1º desempate (RAID 6): faixas em que a paridade P confere com o Q da montagem.
    pub parity: i64,
    /// 2º desempate: menos trocas de tipo de conteúdo entre blocos vizinhos (negativo).
    pub continuity: i64,
}

/// Resultado da dedução: o tipo visto nas amostras e as melhores montagens.
#[derive(Debug, Clone)]
pub struct Detection {
    pub kind: &'static str,
    pub guesses: Vec<Guess>,
}

/// Adapta `Arc<dyn BlockSource>` para o cache genérico.
struct Dyn(Arc<dyn BlockSource>);
impl BlockSource for Dyn {
    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.0.len_bytes()
    }
    fn read_at(&self, o: u64, b: &mut [u8]) -> Result<usize, ReadError> {
        self.0.read_at(o, b)
    }
    fn info(&self) -> SourceInfo {
        self.0.info()
    }
}

fn read(src: &dyn BlockSource, at: u64, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    src.read_exact_at(at, &mut b).ok()?;
    Some(b)
}

fn u16le(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 2).and_then(|s| s.try_into().ok()).map(|s| u64::from(u16::from_le_bytes(s))).unwrap_or(0)
}

fn u32le(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 4).and_then(|s| s.try_into().ok()).map(|s| u64::from(u32::from_le_bytes(s))).unwrap_or(0)
}

fn u32be(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 4).and_then(|s| s.try_into().ok()).map(|s| u64::from(u32::from_be_bytes(s))).unwrap_or(0)
}

fn u64le(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).and_then(|s| s.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0)
}

/// Tipo pelas amostras: "espelho", "pares" (espelhos em pares: RAID 10), "paridade"
/// (XOR de todos dá zero: RAID 4/5), "paridade dupla" (XOR de todos menos um dá zero:
/// RAID 6) ou "faixas" (RAID 0). Em "pares", também os pares.
fn sample_kind(m: &[Arc<dyn BlockSource>]) -> (&'static str, Vec<(usize, usize)>) {
    let n = m.len();
    let len = m.iter().map(|s| s.len_bytes()).min().unwrap_or(0);
    let (mut nonzero, mut equal, mut xor0, mut xor1) = (0u32, 0u32, 0u32, 0u32);
    let mut same = vec![vec![0u32; n]; n];
    let samples = 256u64;
    let xor_of = |blocks: &[Vec<u8>], skip: Option<usize>| {
        let mut x = vec![0u8; 4096];
        for (i, b) in blocks.iter().enumerate() {
            if Some(i) != skip {
                for (a, c) in x.iter_mut().zip(b) {
                    *a ^= c;
                }
            }
        }
        x.iter().all(|&v| v == 0)
    };
    for i in 0..samples {
        let at = (len / samples * i) / 4096 * 4096;
        let blocks: Vec<Vec<u8>> = m.iter().filter_map(|s| read(s.as_ref(), at, 4096)).collect();
        if blocks.len() != n || blocks.iter().all(|b| b.iter().all(|&x| x == 0)) {
            continue;
        }
        nonzero += 1;
        if blocks.windows(2).all(|w| w.first() == w.get(1)) {
            equal += 1;
        }
        for (a, ba) in blocks.iter().enumerate() {
            for (b, bb) in blocks.iter().enumerate() {
                if a != b && ba == bb {
                    if let Some(c) = same.get_mut(a).and_then(|r| r.get_mut(b)) {
                        *c += 1;
                    }
                }
            }
        }
        if xor_of(&blocks, None) {
            xor0 += 1;
        } else if (0..n).any(|k| xor_of(&blocks, Some(k))) {
            xor1 += 1;
        }
    }
    if nonzero == 0 {
        return ("vazio", Vec::new());
    }
    let most = |c: u32| c * 10 >= nonzero * 9;
    if most(equal) {
        return ("espelho", Vec::new());
    }
    // Cada membro igual a exatamente um outro: espelhos em pares.
    let twins: Vec<Vec<usize>> = same.iter().map(|r| r.iter().enumerate().filter(|(_, &c)| most(c)).map(|(j, _)| j).collect()).collect();
    if n >= 4 && n.is_multiple_of(2) && twins.iter().all(|t| t.len() == 1) {
        let mut pairs = Vec::new();
        for (i, t) in twins.iter().enumerate() {
            if let Some(&j) = t.first() {
                if i < j && twins.get(j).and_then(|x| x.first()) == Some(&i) {
                    pairs.push((i, j));
                }
            }
        }
        if pairs.len() * 2 == n {
            return ("pares", pairs);
        }
    }
    if n >= 3 && most(xor0) {
        ("paridade", Vec::new())
    } else if n >= 4 && most(xor0 + xor1) {
        ("paridade dupla", Vec::new())
    } else {
        ("faixas", Vec::new())
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn go(cur: &mut Vec<usize>, used: &mut Vec<bool>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == used.len() {
            out.push(cur.clone());
            return;
        }
        for i in 0..used.len() {
            if used.get(i).copied().unwrap_or(true) {
                continue;
            }
            if let Some(u) = used.get_mut(i) {
                *u = true;
            }
            cur.push(i);
            go(cur, used, out);
            cur.pop();
            if let Some(u) = used.get_mut(i) {
                *u = false;
            }
        }
    }
    let mut out = Vec::new();
    go(&mut Vec::new(), &mut vec![false; n], &mut out);
    out
}

/// Deduz os parâmetros. Os membros são lidos com cache (as sondas repetem os trechos).
pub fn detect(members: &[Arc<dyn BlockSource>]) -> Result<Detection, String> {
    let n = members.len();
    if !(2..=MAX_AUTO).contains(&n) {
        return Err(format!("a dedução automática funciona com 2 a {MAX_AUTO} discos; informe os parâmetros"));
    }
    let cached: Vec<Arc<dyn BlockSource>> =
        members.iter().map(|m| Arc::new(CachedSource::new(Dyn(Arc::clone(m)), 64 << 10, 1024)) as Arc<dyn BlockSource>).collect();
    let (kind, pairs) = sample_kind(&cached);
    let guesses = match kind {
        "espelho" => {
            let p = Params::new(Level::Raid1, 0, Layout::LeftSymmetric, n);
            vec![Guess { params: p, order: (0..n).collect(), score: 1, parity: 0, continuity: 0 }]
        }
        "pares" => {
            // RAID 10 near-2 = RAID 0 sobre um membro de cada par.
            let reps: Vec<Arc<dyn BlockSource>> = pairs.iter().filter_map(|&(a, _)| cached.get(a).cloned()).collect();
            search(&reps, &[(Level::Raid0, Layout::LeftSymmetric)])
                .into_iter()
                .map(|g| {
                    let mut p = Params::new(Level::Raid10, g.params.chunk, Layout::LeftSymmetric, n);
                    p.copies = 2;
                    let order = g.order.iter().filter_map(|&r| pairs.get(r)).flat_map(|&(a, b)| [a, b]).collect();
                    Guess { params: p, order, ..g }
                })
                .collect()
        }
        "paridade" => search(
            &cached,
            &[
                (Level::Raid5, Layout::LeftSymmetric),
                (Level::Raid5, Layout::LeftAsymmetric),
                (Level::Raid5, Layout::RightSymmetric),
                (Level::Raid5, Layout::RightAsymmetric),
                (Level::Raid5, Layout::Parity0),
                (Level::Raid4, Layout::ParityN),
            ],
        ),
        "paridade dupla" => search(
            &cached,
            &[
                (Level::Raid6, Layout::LeftSymmetric),
                (Level::Raid6, Layout::LeftAsymmetric),
                (Level::Raid6, Layout::RightSymmetric),
                (Level::Raid6, Layout::RightAsymmetric),
                (Level::Raid6, Layout::RotatingNContinue),
                (Level::Raid6, Layout::Parity0),
                (Level::Raid6, Layout::ParityN),
            ],
        ),
        _ => search(&cached, &[(Level::Raid0, Layout::LeftSymmetric)]),
    };
    Ok(Detection { kind, guesses })
}

/// Testa todas as ordens, chunks e layouts e devolve as 5 melhores montagens.
fn search(cached: &[Arc<dyn BlockSource>], combos: &[(Level, Layout)]) -> Vec<Guess> {
    let n = cached.len();
    // Membros com cara de início de volume (0x55AA no setor 0 ou superbloco ext/XFS).
    let starts: Vec<usize> =
        (0..n).filter(|&i| cached.get(i).and_then(|m| read(m.as_ref(), 0, 2048)).is_some_and(|b| looks_like_start(&b))).collect();
    let build = |p: &Params, order: &[usize]| {
        let list = order.iter().map(|&i| cached.get(i).cloned()).collect();
        RaidSource::new(list, p.clone(), "teste").ok()
    };
    let mut cands = Vec::new();
    for &(level, layout) in combos {
        // Posição (na ordem) do membro que guarda o início do volume neste layout.
        let slot =
            build(&Params::new(level, CHUNKS[0], layout, n), &(0..n).collect::<Vec<_>>()).map(|r| r.first_data_member()).unwrap_or(0);
        for order in permutations(n) {
            let first = order.get(slot).copied().unwrap_or(0);
            if !starts.is_empty() && !starts.contains(&first) {
                continue;
            }
            for &chunk in &CHUNKS {
                cands.push((Params::new(level, chunk, layout, n), order.clone()));
            }
        }
    }
    // Rodada rápida com poucas sondas; as melhores passam pela completa.
    let mut quick: Vec<(i64, Params, Vec<usize>)> =
        cands.into_iter().filter_map(|(p, o)| build(&p, &o).map(|r| (score(&r, 12), p, o))).collect();
    quick.sort_by(|a, b| b.0.cmp(&a.0));
    quick.truncate(48);
    let mut full: Vec<Guess> = quick
        .into_iter()
        .filter_map(|(_, p, o)| {
            build(&p, &o).map(|r| Guess { score: score(&r, 96), parity: q_score(&r), continuity: continuity(&r), params: p, order: o })
        })
        .collect();
    full.sort_by(|a, b| {
        (b.score, b.parity, b.continuity).cmp(&(a.score, a.parity, a.continuity)).then(a.params.chunk.cmp(&b.params.chunk))
    });
    full.truncate(5);
    full
}

/// O começo do conteúdo bate com a extensão do nome? `None` = extensão sem assinatura.
fn sig_ok(name: &str, head: &[u8]) -> Option<bool> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    let starts = |m: &[u8]| head.starts_with(m);
    Some(match ext.as_str() {
        "jpg" | "jpeg" => starts(&[0xFF, 0xD8, 0xFF]),
        "png" => starts(b"\x89PNG"),
        "gif" => starts(b"GIF8"),
        "pdf" => starts(b"%PDF"),
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "apk" | "epub" => starts(b"PK\x03\x04"),
        "bmp" => starts(b"BM"),
        "7z" => starts(&[0x37, 0x7A, 0xBC, 0xAF]),
        "gz" => starts(&[0x1F, 0x8B]),
        "mp3" => starts(b"ID3") || head.first() == Some(&0xFF),
        "wav" | "avi" | "webp" => starts(b"RIFF"),
        "mp4" | "mov" | "m4a" => head.get(4..8).is_some_and(|t| t == b"ftyp" || t == b"moov" || t == b"mdat" || t == b"wide"),
        "txt" | "csv" | "html" | "htm" | "xml" | "json" | "md" | "log" | "ini" => class(head) == 1,
        _ => return None,
    })
}

/// RAID 6: em faixas espalhadas, a paridade P confere com o Q desta montagem.
fn q_score(r: &RaidSource) -> i64 {
    let stripes = r.member_bytes() / r.params().chunk.max(1);
    (0..64u64).filter_map(|i| r.q_consistent(stripes / 64 * i)).map(|ok| if ok { 1 } else { -1 }).sum()
}

/// Tipo grosseiro de um bloco: zeros, texto, alta entropia ou outro.
fn class(b: &[u8]) -> u8 {
    if b.iter().all(|&x| x == 0) {
        return 0;
    }
    let text = b.iter().filter(|&&x| (0x20..0x7F).contains(&x) || x == b'\n' || x == b'\r' || x == b'\t').count();
    if text * 10 >= b.len() * 9 {
        return 1;
    }
    let mut seen = [false; 256];
    for &x in b {
        if let Some(s) = seen.get_mut(usize::from(x)) {
            *s = true;
        }
    }
    if seen.iter().filter(|&&v| v).count() > 200 {
        2
    } else {
        3
    }
}

/// Continuidade do conteúdo: menos trocas de tipo entre blocos de 4 KiB vizinhos em
/// janelas espalhadas pelo volume (montagem errada intercala trechos sem relação).
pub fn continuity(src: &dyn BlockSource) -> i64 {
    let len = src.len_bytes();
    let win = 1u64 << 20;
    let mut changes = 0i64;
    for w in 0..16u64 {
        let at = (len.saturating_sub(win) / 16 * w) / 4096 * 4096;
        let Some(b) = read(src, at, 1 << 20) else { continue };
        let cls: Vec<u8> = b.chunks(4096).map(class).collect();
        changes += cls.windows(2).filter(|p| p.first() != p.get(1)).count() as i64;
    }
    -changes
}

fn looks_like_start(b: &[u8]) -> bool {
    b.get(510..512) == Some(&[0x55, 0xAA]) || u16le(b, 1024 + 56) == 0xEF53 || b.get(0..4) == Some(b"XFSB")
}

/// Pontuação de uma montagem: +1 por estrutura coerente, -1 por incoerente.
pub fn score(src: &dyn BlockSource, probes: usize) -> i64 {
    let table = rk_part::read_table(src);
    let mut s = 0i64;
    let mut vols: Vec<(u64, u64)> = table.partitions.iter().map(|p| (p.start, p.len)).collect();
    if vols.is_empty() {
        vols.push((0, src.len_bytes()));
    } else {
        s += 2;
    }
    for (start, len) in vols.into_iter().take(4) {
        s += fs_score(src, start, len, probes);
    }
    s
}

fn fs_score(src: &dyn BlockSource, start: u64, len: u64, probes: usize) -> i64 {
    let Some(b) = read(src, start, 4096) else { return 0 };
    let mut s = 0i64;
    macro_rules! check {
        ($e:expr) => {{
            let ok: Option<bool> = $e;
            match ok {
                Some(true) => s += 1,
                Some(false) => s -= 1,
                None => {}
            }
        }};
    }
    if b.get(3..11) == Some(b"NTFS    ") {
        let bps = u16le(&b, 11).max(512);
        let spc = match b.get(13).copied().unwrap_or(1) {
            v if v > 0x80 => 1u64 << (256 - u32::from(v)).min(20),
            v => u64::from(v.max(1)),
        };
        let cluster = bps * spc;
        let rs = match b.get(0x40).copied().unwrap_or(0) as i8 {
            v if v < 0 => 1u64 << u32::from(v.unsigned_abs()).min(16),
            v => cluster * u64::from(v.max(1) as u8),
        };
        let mft = start.saturating_add(u64le(&b, 0x30).saturating_mul(cluster));
        // Registros espalhados pelos primeiros MiB da MFT (números conferem com a posição).
        for i in 0..probes as u64 {
            let k = if i < 8 { i } else { i * i * 3 };
            let at = mft.saturating_add(k * rs);
            if at >= start + len {
                break;
            }
            let Some(r) = read(src, at, 64) else { continue };
            if r.get(0..4) == Some(b"FILE") {
                check!(Some(u32le(&r, 0x2C) == k));
            } else if r.iter().any(|&x| x != 0) {
                check!(Some(false));
            }
        }
        // $MFTMirr (perto do meio do volume) igual aos primeiros registros da MFT.
        let mirr = start.saturating_add(u64le(&b, 0x38).saturating_mul(cluster));
        for k in 0..4u64 {
            if let (Some(a), Some(m)) = (read(src, mft + k * rs, 512), read(src, mirr + k * rs, 512)) {
                if a.get(0..4) == Some(b"FILE") {
                    check!(Some(a == m));
                }
            }
        }
        // Arquivos da MFT: o primeiro cluster bate com a extensão do nome.
        let mut seen = 0;
        for k in 16..16 + 16 * probes as u64 {
            if seen >= probes {
                break;
            }
            let Some(r) = read(src, mft + k * rs, usize::try_from(rs).unwrap_or(1024).min(4096)) else { break };
            if r.get(0..4) != Some(b"FILE") {
                continue;
            }
            // Registro fora do lugar: montagem errada (o LCN é absoluto e ainda bateria).
            if u32le(&r, 0x2C) != k {
                check!(Some(false));
                continue;
            }
            let Some((name, lcn)) = ntfs_file(&r) else { continue };
            if let Some(head) = read(src, start.saturating_add(lcn.saturating_mul(cluster)), 512) {
                if let Some(ok) = sig_ok(&name, &head) {
                    check!(Some(ok));
                    seen += 1;
                }
            }
        }
        // Boot de reserva no último setor do volume.
        let total = u64le(&b, 0x28).saturating_mul(bps);
        if let Some(bk) = read(src, start.saturating_add(total), 512) {
            check!(Some(bk.get(..512) == b.get(..512)));
        }
        return s;
    }
    let fat32 = b.get(0x52..0x5A) == Some(b"FAT32   ");
    if fat32 || b.get(0x36..0x3B) == Some(b"FAT12") || b.get(0x36..0x3B) == Some(b"FAT16") {
        let bps = u16le(&b, 11).max(512);
        let reserved = u16le(&b, 14);
        let nfats = b.get(16).copied().unwrap_or(0);
        let fatsz = if fat32 { u32le(&b, 36) } else { u16le(&b, 22) } * bps;
        if nfats >= 2 && fatsz > 0 {
            let f1 = start + reserved * bps;
            let step = (fatsz / probes as u64).max(512) / 512 * 512;
            for i in 0..probes as u64 {
                let o = i * step;
                if o >= fatsz {
                    break;
                }
                let (Some(a), Some(c)) = (read(src, f1 + o, 512), read(src, f1 + fatsz + o, 512)) else { continue };
                if a.iter().any(|&x| x != 0) || c.iter().any(|&x| x != 0) {
                    check!(Some(a == c));
                }
            }
        }
        // Subpastas da raiz: o primeiro cluster começa com "." e "..".
        let spc = u64::from(b.get(13).copied().unwrap_or(1).max(1));
        let cluster = spc * bps;
        let root_entries = u16le(&b, 17);
        let data = start + reserved * bps + u64::from(nfats) * fatsz + root_entries * 32;
        let root = if fat32 {
            Some(data + u32le(&b, 44).saturating_sub(2) * cluster)
        } else {
            Some(start + reserved * bps + u64::from(nfats) * fatsz)
        };
        if let Some(dir) = root.and_then(|r| read(src, r, usize::try_from(cluster.max(root_entries * 32)).unwrap_or(4096).min(1 << 16))) {
            let mut n = 0;
            for e in dir.chunks_exact(32) {
                let first = e.first().copied().unwrap_or(0);
                if first == 0 {
                    break;
                }
                let attr = e.get(11).copied().unwrap_or(0);
                if first == b'.' || first == 0xE5 || attr & 0x0F == 0x0F {
                    continue;
                }
                let c = (u16le(e, 20) << 16) | u16le(e, 26);
                if c < 2 {
                    continue;
                }
                if attr & 0x10 == 0 {
                    // Arquivo: nome 8.3 e o primeiro cluster.
                    let base = String::from_utf8_lossy(e.get(0..8).unwrap_or_default()).trim_end().to_string();
                    let ext = String::from_utf8_lossy(e.get(8..11).unwrap_or_default()).trim_end().to_string();
                    if let Some(head) = read(src, data + (c - 2) * cluster, 512) {
                        if let Some(ok) = sig_ok(&format!("{base}.{ext}"), &head) {
                            check!(Some(ok));
                            n += 1;
                        }
                    }
                    continue;
                }
                if let Some(sub) = read(src, data + (c - 2) * cluster, 64) {
                    check!(Some(sub.get(0..11) == Some(b".          ") && sub.get(32..43) == Some(b"..         ")));
                }
                n += 1;
                if n >= probes {
                    break;
                }
            }
        }
        // FAT32: cópia do boot no setor 6.
        if fat32 {
            if let Some(bk) = read(src, start + 6 * bps, 512) {
                check!(Some(bk.get(..90) == b.get(..90)));
            }
        }
        return s;
    }
    if let Some(sb) = read(src, start + 1024, 1024).filter(|sb| u16le(sb, 56) == 0xEF53) {
        let bs = 1024u64 << u32le(&sb, 24).min(6);
        let bpg = u32le(&sb, 32).max(1);
        let blocks = u32le(&sb, 4);
        let groups = blocks.div_ceil(bpg);
        let first = u32le(&sb, 20);
        let sparse = u32le(&sb, 100) & 1 != 0;
        let root_score = ext_root(src, start, &sb, bs, probes);
        let mut g = 1u64;
        let mut done = 0;
        while g < groups && done < probes {
            let backup = !sparse || is_backup_group(g);
            if backup {
                let blk = g * bpg + first;
                let at = start + blk * bs;
                if let Some(x) = read(src, at, 1024) {
                    check!(Some(u16le(&x, 56) == 0xEF53 && u16le(&x, 0x5A) == g));
                }
                // Cópia dos descritores de grupo logo depois.
                if let (Some(p), Some(c)) = (read(src, start + (first + 1) * bs, 512), read(src, start + (blk + 1) * bs, 512)) {
                    check!(Some(p == c));
                }
                done += 1;
            }
            g += 1;
        }
        return s + root_score;
    }
    if b.get(0..4) == Some(b"XFSB") {
        let bs = u32be(&b, 4).max(512);
        let agb = u32be(&b, 84);
        let agc = u32be(&b, 88);
        let sect = u64::from(u16::from_be_bytes([b.get(102).copied().unwrap_or(2), b.get(103).copied().unwrap_or(0)])).max(512);
        for g in 1..agc.min(probes as u64 + 1) {
            let at = start + g * agb * bs;
            let z = usize::try_from(sect).unwrap_or(512);
            if let Some(x) = read(src, at, 3 * z) {
                check!(Some(x.get(0..4) == Some(b"XFSB")));
                check!(Some(x.get(z..z + 4) == Some(b"XAGF")));
                check!(Some(x.get(2 * z..2 * z + 4) == Some(b"XAGI")));
            }
        }
        return s;
    }
    if let Some(x) = read(src, start + 0x10000, 0x100).filter(|x| x.get(0x40..0x48) == Some(b"_BHRfS_M")) {
        let _ = x;
        for copy in [64u64 << 20, 256 << 30] {
            if copy + 0x10000 > len {
                break;
            }
            if let Some(y) = read(src, start + copy, 0x100) {
                check!(Some(y.get(0x40..0x48) == Some(b"_BHRfS_M") && u64le(&y, 0x30) == copy));
            }
        }
        return s;
    }
    if let Some(h) = read(src, start + 1024, 512).filter(|h| h.get(0..2) == Some(b"H+") || h.get(0..2) == Some(b"HX")) {
        if let Some(alt) = read(src, start + len - 1024, 512) {
            check!(Some(alt.get(0..2) == h.get(0..2) && alt.get(40..48) == h.get(40..48)));
        }
        return s;
    }
    s
}

/// Nome e primeiro LCN do `$DATA` não residente de um registro da MFT (com fixup).
fn ntfs_file(rec: &[u8]) -> Option<(String, u64)> {
    let mut r = rec.to_vec();
    let usa = usize::from(u16::from_le_bytes(r.get(4..6)?.try_into().ok()?));
    let cnt = usize::from(u16::from_le_bytes(r.get(6..8)?.try_into().ok()?));
    for i in 1..cnt.min(r.len() / 512 + 1) {
        let fix: [u8; 2] = r.get(usa + 2 * i..usa + 2 * i + 2)?.try_into().ok()?;
        r.get_mut(i * 512 - 2..i * 512)?.copy_from_slice(&fix);
    }
    if u16::from_le_bytes(r.get(0x16..0x18)?.try_into().ok()?) & 1 == 0 {
        return None; // registro livre
    }
    let mut at = usize::from(u16::from_le_bytes(r.get(0x14..0x16)?.try_into().ok()?));
    let (mut name, mut lcn) = (None, None);
    for _ in 0..32 {
        let ty = u32le(&r, at);
        let len = usize::try_from(u32le(&r, at + 4)).ok()?;
        if ty == 0xFFFF_FFFF || len < 16 || at + len > r.len() {
            break;
        }
        let a = r.get(at..at + len)?;
        if ty == 0x30 && a.get(8) == Some(&0) {
            let off = usize::try_from(u16le(a, 0x14)).ok()?;
            let n = usize::from(*a.get(off + 64)?);
            let raw = a.get(off + 66..off + 66 + 2 * n)?;
            let u: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c.first().copied().unwrap_or(0), c.get(1).copied().unwrap_or(0)]))
                .collect();
            name = Some(String::from_utf16_lossy(&u));
        }
        if ty == 0x80 && a.get(8) == Some(&1) && a.get(9) == Some(&0) {
            let ro = usize::try_from(u16le(a, 0x20)).ok()?;
            let h = *a.get(ro)?;
            let (ls, os) = (usize::from(h & 0x0F), usize::from(h >> 4));
            if os > 0 && os <= 8 && ls <= 8 {
                let o = a.get(ro + 1 + ls..ro + 1 + ls + os)?;
                let mut v = [0u8; 8];
                v.get_mut(..os)?.copy_from_slice(o);
                lcn = Some(u64::from_le_bytes(v));
            }
        }
        at += len;
    }
    Some((name?, lcn?))
}

/// ext2/3/4: as entradas da raiz (subpastas começam com ".", arquivos batem com a extensão).
fn ext_root(src: &dyn BlockSource, start: u64, sb: &[u8], bs: u64, probes: usize) -> i64 {
    let ipg = u32le(sb, 40).max(1);
    let isize = u16le(sb, 88).max(128);
    let first = u32le(sb, 20);
    let is64 = u32le(sb, 96) & 0x80 != 0;
    let dsize = if is64 { u16le(sb, 0xFE).max(32) } else { 32 };
    let gdt = start + (first + 1) * bs;
    let inode = |n: u64| -> Option<Vec<u8>> {
        let g = (n - 1) / ipg;
        let d = read(src, gdt + g * dsize, usize::try_from(dsize).ok()?)?;
        let mut table = u32le(&d, 8);
        if is64 {
            table |= u32le(&d, 0x28) << 32;
        }
        read(src, start + table * bs + ((n - 1) % ipg) * isize, 256)
    };
    // Primeiro bloco de dados de um inode (extents ou ponteiros diretos).
    let first_block = |i: &[u8]| -> Option<u64> {
        if u32le(i, 0x20) & 0x80000 != 0 {
            if u16le(i, 0x28) != 0xF30A || u16le(i, 0x2A) == 0 || u16le(i, 0x2E) != 0 {
                return None;
            }
            Some((u16le(i, 0x28 + 12 + 6) << 32) | u32le(i, 0x28 + 12 + 8))
        } else {
            Some(u32le(i, 0x28)).filter(|&b| b > 0)
        }
    };
    // Percorre as pastas em largura a partir da raiz (inode 2).
    let mut s = 0i64;
    let mut n = 0;
    let mut queue = std::collections::VecDeque::from([2u64]);
    let mut dirs = 0;
    while let Some(d) = queue.pop_front() {
        dirs += 1;
        if dirs > 64 || n >= probes {
            break;
        }
        let Some(db) = inode(d).and_then(|i| first_block(&i)) else { continue };
        let Some(dir) = read(src, start + db * bs, usize::try_from(bs).unwrap_or(4096)) else { continue };
        let mut at = 0usize;
        while at + 8 <= dir.len() && n < probes {
            let ino = u32le(&dir, at);
            let rec = usize::try_from(u16le(&dir, at + 4)).unwrap_or(0);
            let nl = usize::from(dir.get(at + 6).copied().unwrap_or(0));
            let ty = dir.get(at + 7).copied().unwrap_or(0);
            if rec < 8 {
                break;
            }
            let name = String::from_utf8_lossy(dir.get(at + 8..at + 8 + nl).unwrap_or_default()).into_owned();
            if ino > 0 && name != "." && name != ".." && name != "lost+found" {
                if let Some(blk) = inode(ino).and_then(|i| first_block(&i)) {
                    if let Some(head) = read(src, start + blk * bs, 512) {
                        let ok = if ty == 2 { Some(u32le(&head, 0) == ino && head.get(8) == Some(&b'.')) } else { sig_ok(&name, &head) };
                        if ty == 2 && ok == Some(true) {
                            queue.push_back(ino);
                        }
                        if let Some(ok) = ok {
                            s += if ok { 1 } else { -1 };
                            n += 1;
                        }
                    }
                }
            }
            at += rec;
        }
    }
    s
}

fn is_backup_group(g: u64) -> bool {
    if g <= 1 {
        return true;
    }
    for base in [3u64, 5, 7] {
        let mut p = base;
        while p < g {
            p *= base;
        }
        if p == g {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn backup_groups() {
        let v: Vec<u64> = (0..30).filter(|&g| is_backup_group(g)).collect();
        assert_eq!(v, vec![0, 1, 3, 5, 7, 9, 25, 27]);
        assert_eq!(permutations(3).len(), 6);
        assert_eq!(permutations(5).len(), 120);
    }
}
