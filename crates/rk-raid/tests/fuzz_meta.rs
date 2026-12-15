//! Fuzzing por mutação dos metadados md (1.2, 1.0 e 0.90) e LVM2. Os dois têm soma de
//! verificação, então as somas são refeitas depois de cada mutação para o dado hostil
//! chegar à montagem. Exige: nenhum pânico, nenhum travamento. Usa os conjuntos de
//! testdata/gen_raid.py (pula se ausentes). Iterações: RK_FUZZ_ITERS (padrão 300).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stderr,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rk_block::{BlockSource, FileSource, ReadError, SourceInfo};

/// Fonte com um trecho trocado em memória.
struct Patched {
    base: Arc<dyn BlockSource>,
    at: u64,
    data: Vec<u8>,
}

impl BlockSource for Patched {
    fn sector_size(&self) -> u32 {
        self.base.sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.base.len_bytes()
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let n = self.base.read_at(off, buf)?;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            if let Some(v) = (off + i as u64).checked_sub(self.at).and_then(|k| self.data.get(k as usize)) {
                *b = *v;
            }
        }
        Ok(n)
    }
    fn info(&self) -> SourceInfo {
        self.base.info()
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn iters() -> usize {
    std::env::var("RK_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(300)
}

fn set(name: &str) -> Vec<Arc<dyn BlockSource>> {
    let d: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/out/raid").join(name);
    let Ok(dir) = std::fs::read_dir(&d) else {
        eprintln!("ausente: {name}");
        return Vec::new();
    };
    let mut f: Vec<_> = dir.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "img")).collect();
    f.sort();
    f.iter().map(|p| Arc::new(FileSource::open(p).unwrap()) as Arc<dyn BlockSource>).collect()
}

/// Lê início, fim e pontos aleatórios do volume montado; erros são aceitos.
fn poke(src: &dyn BlockSource, rng: &mut Rng) {
    let len = src.len_bytes();
    let mut b = vec![0u8; 70_000];
    for at in [0, len.saturating_sub(5), len / 2, rng.next() % len.max(1)] {
        let _ = src.read_at(at, &mut b);
    }
}

/// Uma iteração não pode passar disto (build de teste, máquina carregada).
const LIMIT: Duration = Duration::from_secs(20);

const INTERESTING: [u64; 9] = [0, 1, 2, 63, 64, 0xFFFF, 0xFFFF_FFFF, i64::MAX as u64, u64::MAX];

#[test]
fn md_superblocks() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut built = 0;
    for name in ["md_r5_ls", "md_r6_la", "md_r10", "md_linear", "md_r0_v10", "md_r1_v090"] {
        let members = set(name);
        if members.is_empty() {
            return;
        }
        let version = rk_raid::md::probe(members[0].as_ref()).unwrap().version;
        let len = members[0].len_bytes();
        let at = match version {
            "1.2" => 4096,
            "0.90" => (len & !0xFFFF) - 0x10000,
            _ => ((len / 512 - 16) & !7) * 512,
        };
        let v090 = version == "0.90";
        for it in 0..iters() {
            let mut list = members.clone();
            // Todos os membros com a mesma mutação (array coerente) ou só um.
            let which = if it % 2 == 0 { None } else { Some(rng.below(list.len())) };
            let patches: Vec<(usize, u64, usize)> = (0..1 + rng.below(4))
                .map(|_| {
                    let v = if rng.next().is_multiple_of(2) { INTERESTING[rng.below(9)] } else { rng.next() };
                    let span = if v090 { 1024 } else { 256 / 4 + 4 };
                    (rng.below(span) * 4, v, if rng.next().is_multiple_of(2) { 4 } else { 8 })
                })
                .collect();
            for (i, m) in list.iter_mut().enumerate() {
                if which.is_some_and(|w| w != i) {
                    continue;
                }
                let mut sb = vec![0u8; 4096];
                m.read_exact_at(at, &mut sb).unwrap();
                for &(o, v, n) in &patches {
                    // Preserva a assinatura e a versão.
                    if o >= 12 && o + n <= sb.len() {
                        sb[o..o + n].copy_from_slice(&v.to_le_bytes()[..n]);
                    }
                }
                let (words, field) = if v090 {
                    (1024, 152)
                } else {
                    let max_dev = u32::from_le_bytes(sb[220..224].try_into().unwrap()).min(1900) & !1;
                    sb[220..224].copy_from_slice(&max_dev.to_le_bytes());
                    ((256 + max_dev as usize * 2) / 4, 216)
                };
                sb[field..field + 4].fill(0);
                let sum: u64 = sb[..words * 4].chunks_exact(4).map(|w| u64::from(u32::from_le_bytes(w.try_into().unwrap()))).sum();
                let c = ((sum & 0xFFFF_FFFF) + (sum >> 32)) as u32;
                sb[field..field + 4].copy_from_slice(&c.to_le_bytes());
                *m = Arc::new(Patched { base: Arc::clone(m), at, data: sb });
            }
            let t = Instant::now();
            if let Ok((r, _)) = rk_raid::md::assemble(&list) {
                built += 1;
                poke(&r, &mut rng);
            }
            assert!(t.elapsed() < LIMIT, "{name}: iteração {it} demorou {:?}", t.elapsed());
        }
    }
    eprintln!("md: {built} arrays mutados montaram e foram lidos");
    assert!(built > 0, "nenhuma mutação passou da validação: o fuzz não chega à montagem");
}

fn crc(b: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new_with_initial(0xF597_A6CF ^ u32::MAX);
    h.update(b);
    h.finalize() ^ u32::MAX
}

/// Troca o texto dos metadados de um PV, refazendo as somas.
fn with_text(pv: &Arc<dyn BlockSource>, mda: u64, text: &[u8]) -> Arc<dyn BlockSource> {
    let mut h = vec![0u8; 512];
    pv.read_exact_at(mda, &mut h).unwrap();
    h[32..40].copy_from_slice(&(text.len() as u64 + 1024).to_le_bytes());
    h[40..48].copy_from_slice(&512u64.to_le_bytes());
    h[48..56].copy_from_slice(&(text.len() as u64).to_le_bytes());
    h[56..60].copy_from_slice(&crc(text).to_le_bytes());
    let c = crc(&h[4..]);
    h[..4].copy_from_slice(&c.to_le_bytes());
    h.extend_from_slice(text);
    Arc::new(Patched { base: Arc::clone(pv), at: mda, data: h })
}

type Pvs = Vec<Arc<dyn BlockSource>>;

/// (PVs, offset da área de metadados, texto original).
fn lvm() -> Option<(Pvs, u64, Vec<u8>)> {
    let pvs = set("lvm");
    let first = pvs.first()?;
    let mut head = vec![0u8; 1 << 20];
    first.read_exact_at(0, &mut head).unwrap();
    let mda = (0..head.len() / 512).map(|s| s * 512).find(|&o| &head[o + 4..o + 20] == b" LVM2 x[5A%r0N*>")?;
    let f = |o: usize| u64::from_le_bytes(head[mda + o..mda + o + 8].try_into().unwrap()) as usize;
    let text = head[mda + f(40)..mda + f(40) + f(48)].to_vec();
    Some((pvs, mda as u64, text))
}

fn open_all(pvs: &[Arc<dyn BlockSource>], mda: u64, text: &[u8], rng: &mut Rng) -> usize {
    let pvs: Vec<_> = pvs.iter().filter_map(|p| rk_raid::lvm::probe(with_text(p, mda, text))).collect();
    let mut n = 0;
    for lv in rk_raid::lvm::logical_volumes(&pvs).iter().take(8) {
        if let Ok((s, _)) = rk_raid::lvm::open(&pvs, &lv.vg, &lv.name) {
            n += 1;
            poke(s.as_ref(), rng);
        }
    }
    n
}

#[test]
fn lvm_text() {
    let Some((pvs, mda, text)) = lvm() else { return };
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    assert_eq!(open_all(&pvs, mda, &text, &mut rng), 3, "sem mutação os três LVs abrem");
    let mut opened = 0;
    for it in 0..iters() * 3 {
        let mut t = text.clone();
        for _ in 0..1 + rng.below(4) {
            match it % 3 {
                // Um número vira outro (extents, faixas, tamanhos).
                0 => {
                    let digits: Vec<usize> = (1..t.len()).filter(|&i| t[i].is_ascii_digit() && !t[i - 1].is_ascii_alphanumeric()).collect();
                    let i = digits[rng.below(digits.len())];
                    let end = (i..t.len()).find(|&k| !t[k].is_ascii_digit()).unwrap_or(t.len());
                    t.splice(i..end, INTERESTING[rng.below(8)].to_string().into_bytes());
                }
                // Bytes soltos.
                1 => {
                    let i = rng.below(t.len());
                    t[i] = rng.next() as u8;
                }
                // Um trecho copiado para outro lugar (listas e seções repetidas).
                _ => {
                    let a = rng.below(t.len());
                    let b = (a + rng.below(200)).min(t.len());
                    let piece = t[a..b].to_vec();
                    let i = rng.below(t.len());
                    t.splice(i..i, piece);
                }
            }
        }
        let start = Instant::now();
        opened += open_all(&pvs, mda, &t, &mut rng);
        assert!(start.elapsed() < LIMIT, "iteração {it} demorou {:?}", start.elapsed());
    }
    eprintln!("LVM: {opened} volumes abertos com texto mutado");
    assert!(opened > 0, "nenhuma mutação chegou à montagem");
}

/// Listas que se referenciam: 64 imagens por nível dariam 64^4 montagens sem um teto.
#[test]
fn lvm_fanout_is_bounded() {
    let Some((pvs, mda, text)) = lvm() else { return };
    let text = String::from_utf8(text).unwrap();
    // Só o cabeçalho e os PVs do original; os volumes lógicos são trocados.
    let head = &text[..text.find("logical_volumes").unwrap()];
    let imgs = |n: &str| vec![format!("\"{n}\""); 64].join(", ");
    let mut lvs = String::new();
    for d in 0..5 {
        lvs.push_str(&format!(
            "l{d} {{\nid = \"x{d}\"\nstatus = [\"VISIBLE\"]\nsegment1 {{\nstart_extent = 0\nextent_count = 1\ntype = \"raid1\"\nraids = [{}]\n}}\n}}\n",
            imgs(&format!("l{}", d + 1))
        ));
    }
    let bomb = format!("{head}logical_volumes {{\n{lvs}}}\n}}\n");
    let t = Instant::now();
    let _ = open_all(&pvs, mda, bomb.as_bytes(), &mut Rng(1));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}
