//! Pilha de abertura, igual para a interface e para a CLI:
//! discos/imagens → RAID (md pelos superblocos, parâmetros informados ou deduzidos) →
//! desbloqueio (LUKS/BitLocker) → LVM → desbloqueio dentro do volume lógico.

use std::path::Path;
use std::sync::Arc;

use rk_block::{AnySource, BlockSource, Health, SourceInfo, SourceKind};
use rk_core::SubSource;
use rk_raid::lvm::{LvInfo, Pv};
use rk_raid::{Layout, Level, Params};
use serde_json::{json, Value};

use crate::{encrypted_volumes, unlock_source, Encrypted};

/// O que abrir.
#[derive(Default)]
pub struct Spec<'a> {
    /// Membros (`None` = ausente, só com parâmetros de RAID informados).
    pub paths: Vec<Option<String>>,
    /// Parâmetros de RAID (`None` = automático).
    pub raid: Option<&'a Value>,
    /// Volume lógico "vg/lv"; `Some("")` = não usar o LVM; `None` = automático.
    pub lv: Option<String>,
    pub key: Option<&'a [u8]>,
    pub unlock_at: Option<u64>,
    /// Modo elevado: só dispositivos de bloco.
    pub block_only: bool,
}

/// Resultado da abertura.
pub struct Stack {
    pub src: Arc<dyn BlockSource>,
    pub info: SourceInfo,
    /// Fontes físicas por trás (para conferir o destino da exportação).
    pub members: Vec<SourceInfo>,
    pub health: Option<Health>,
    pub warnings: Vec<String>,
    pub unlocked: Option<u64>,
    pub encrypted: Vec<Encrypted>,
    /// Descrição do RAID montado (método, parâmetros).
    pub raid: Option<Value>,
    pub lv: Option<String>,
    pub lvs: Vec<LvInfo>,
    /// Como reabrir exatamente igual (vai para a sessão).
    pub reopen_paths: Vec<Option<String>>,
    pub reopen_raid: Option<Value>,
}

/// Falha; `code` = "needs_lv" pede a escolha do volume lógico (`lvs`).
#[derive(Debug)]
pub struct Fail {
    pub code: Option<&'static str>,
    pub error: String,
    pub lvs: Vec<LvInfo>,
}

impl Fail {
    fn new(e: impl Into<String>) -> Fail {
        Fail { code: None, error: e.into(), lvs: Vec::new() }
    }
}

/// Lê o tamanho do chunk ("64K", "1M", 65536).
fn size_of(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    let s = s.trim_end_matches("ib").trim_end_matches('b');
    let (num, mul) = match s.chars().last()? {
        'k' => (&s[..s.len() - 1], 1u64 << 10),
        'm' => (&s[..s.len() - 1], 1 << 20),
        _ => (s, 1),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mul)
}

/// Parâmetros de RAID informados: {level, chunk, layout, q_last, copies, offsets}.
pub fn parse_params(v: &Value, members: usize) -> Result<Params, String> {
    let level = match v.get("level") {
        Some(Value::Number(n)) => Level::parse(&n.to_string()),
        Some(Value::String(s)) => Level::parse(s),
        _ => None,
    }
    .ok_or("nível de RAID inválido (linear, 0, 1, 4, 5, 6 ou 10)")?;
    let chunk = match v.get("chunk") {
        Some(c) => size_of(c).ok_or("tamanho de chunk inválido")?,
        None => 64 << 10,
    };
    let layout = match v.get("layout").and_then(Value::as_str) {
        Some(l) => Layout::parse(l).ok_or("layout de RAID inválido")?,
        None if level == Level::Raid4 => Layout::ParityN,
        None => Layout::LeftSymmetric,
    };
    let mut p = Params::new(level, chunk, layout, members);
    p.q_last = v.get("q_last").and_then(Value::as_bool).unwrap_or(false);
    p.copies = v.get("copies").and_then(Value::as_u64).and_then(|c| u32::try_from(c).ok()).unwrap_or(2);
    match v.get("offsets") {
        Some(Value::Array(a)) => {
            for (i, o) in a.iter().take(members).enumerate() {
                if let Some(slot) = p.offsets.get_mut(i) {
                    *slot = size_of(o).ok_or("início dos dados inválido")?;
                }
            }
        }
        Some(o) => {
            let off = size_of(o).ok_or("início dos dados inválido")?;
            p.offsets = vec![off; members];
        }
        None => {}
    }
    Ok(p)
}

/// Parâmetros em JSON (para a sessão e para a interface).
pub fn params_json(p: &Params) -> Value {
    let level = match p.level {
        Level::Linear => "linear",
        Level::Raid0 => "0",
        Level::Raid1 => "1",
        Level::Raid4 => "4",
        Level::Raid5 => "5",
        Level::Raid6 => "6",
        Level::Raid10 => "10",
    };
    json!({ "level": level, "chunk": p.chunk, "layout": p.layout.label(), "q_last": p.q_last, "copies": p.copies, "offsets": p.offsets })
}

/// Fonte aberta, sua descrição e a saúde (SMART) do disco.
type One = (Arc<dyn BlockSource>, SourceInfo, Option<Health>);

fn open_one(path: &str, block_only: bool) -> Result<One, Fail> {
    let s = AnySource::open(Path::new(path)).map_err(|e| Fail::new(format!("não foi possível abrir {path}: {e}")))?;
    let info = s.info();
    // Elevado: só discos. Imagens são abertas sem privilégios (o usuário precisa conseguir lê-las).
    if block_only && info.kind != SourceKind::BlockDevice {
        return Err(Fail::new("no modo administrador só discos podem ser abertos; abra imagens sem elevação"));
    }
    let h = s.health();
    Ok((Arc::new(s), info, h))
}

/// PVs do LVM nas fontes (inteiras ou nas partições). `whole` = todas são a fonte inteira.
fn find_pvs(vols: &[Arc<dyn BlockSource>]) -> (Vec<Pv>, bool) {
    let mut pvs = Vec::new();
    let mut whole = true;
    for v in vols {
        if let Some(pv) = rk_raid::lvm::probe(Arc::clone(v)) {
            pvs.push(pv);
            continue;
        }
        for p in rk_part::read_table(v.as_ref()).partitions {
            if let Some(sub) = SubSource::new(Arc::clone(v), p.start, p.len) {
                if let Some(pv) = rk_raid::lvm::probe(Arc::new(sub)) {
                    pvs.push(pv);
                    whole = false;
                }
            }
        }
    }
    (pvs, whole)
}

fn distinct_pvs(pvs: &[Pv]) -> bool {
    let mut ids: Vec<&str> = pvs.iter().map(|p| p.uuid.as_str()).collect();
    ids.sort_unstable();
    let n = ids.len();
    ids.dedup();
    ids.len() == n
}

pub fn open(spec: &Spec) -> Result<Stack, Fail> {
    let n = spec.paths.len();
    if n == 0 || n > rk_raid::MAX_MEMBERS {
        return Err(Fail::new("número de discos inválido"));
    }
    let mut bases: Vec<Option<Arc<dyn BlockSource>>> = Vec::with_capacity(n);
    let mut members = Vec::new();
    let mut health = None;
    for p in &spec.paths {
        match p {
            Some(p) => {
                let (s, info, h) = open_one(p, spec.block_only)?;
                bases.push(Some(s));
                members.push(info);
                if health.is_none() {
                    health = h;
                }
            }
            None => bases.push(None),
        }
    }
    let present: Vec<Arc<dyn BlockSource>> = bases.iter().flatten().cloned().collect();
    let mut warnings = Vec::new();
    let mut raid = None;
    let mut reopen_paths = spec.paths.clone();
    let mut reopen_raid = None;
    // Fontes onde procurar o LVM (várias só quando os discos são PVs de um mesmo VG).
    let mut vols: Vec<Arc<dyn BlockSource>>;
    if let Some(r) = spec.raid {
        let p = parse_params(r, n).map_err(Fail::new)?;
        let src = rk_raid::RaidSource::new(bases, p.clone(), "RAID").map_err(Fail::new)?;
        if !src.complete() {
            warnings.push("faltam membros demais: partes do volume serão lidas como zeros".into());
        }
        raid = Some(json!({ "method": "manual", "desc": src.info().path, "params": params_json(&p) }));
        reopen_raid = Some(params_json(&p));
        vols = vec![Arc::new(src)];
    } else if n == 1 {
        vols = present.clone();
    } else if present.iter().any(|m| rk_raid::md::probe(m.as_ref()).is_some()) {
        let (src, w) = rk_raid::md::assemble(&present).map_err(Fail::new)?;
        warnings.extend(w);
        raid = Some(json!({ "method": "md", "desc": src.info().path, "params": params_json(src.params()) }));
        vols = vec![Arc::new(src)];
    } else if present.len() == n && {
        let (pvs, _) = find_pvs(&present);
        !pvs.is_empty() && distinct_pvs(&pvs)
    } {
        // Discos que são PVs de um VG: o LVM junta mais adiante.
        vols = present.clone();
    } else {
        if present.len() != n {
            return Err(Fail::new("membro ausente: informe os parâmetros do RAID"));
        }
        let d = rk_raid::detect::detect(&present).map_err(Fail::new)?;
        let best = d
            .guesses
            .first()
            .filter(|g| g.score > 0)
            .ok_or_else(|| Fail::new(format!("não foi possível deduzir os parâmetros do RAID (amostras: {}); informe-os", d.kind)))?;
        let ordered: Vec<Option<Arc<dyn BlockSource>>> = best.order.iter().map(|&i| present.get(i).cloned()).collect();
        let src = rk_raid::RaidSource::new(ordered, best.params.clone(), "RAID").map_err(Fail::new)?;
        reopen_paths = best.order.iter().map(|&i| spec.paths.get(i).cloned().flatten()).collect();
        let key = |g: &rk_raid::detect::Guess| (g.score, g.parity, g.continuity);
        if d.guesses.get(1).is_some_and(|g| key(g) == key(best)) {
            warnings.push("a dedução do RAID ficou empatada entre montagens; confira os arquivos ou informe os parâmetros".into());
        }
        raid = Some(json!({
            "method": "detectado", "desc": src.info().path, "params": params_json(&best.params),
            "score": best.score, "order": best.order, "samples": d.kind,
        }));
        reopen_raid = Some(params_json(&best.params));
        vols = vec![Arc::new(src)];
    }
    // Desbloqueio na fonte (LUKS/BitLocker no disco ou numa partição).
    let mut unlocked = None;
    let mut unlock_err = None;
    if vols.len() == 1 {
        if let (Some(k), Some(v)) = (spec.key, vols.first()) {
            match unlock_source(v, k, spec.unlock_at) {
                Ok((s, start)) => {
                    vols = vec![s];
                    unlocked = Some(start);
                }
                Err(e) => unlock_err = Some(e),
            }
        }
    }
    // LVM.
    let (pvs, whole) = find_pvs(&vols);
    let lvs = rk_raid::lvm::logical_volumes(&pvs);
    let mut lv = None;
    let pick = match &spec.lv {
        Some(s) if s.is_empty() => None,
        Some(s) => Some(
            lvs.iter()
                .find(|l| format!("{}/{}", l.vg, l.name) == *s)
                .ok_or_else(|| Fail::new(format!("volume lógico {s} não encontrado")))?,
        ),
        None if lvs.is_empty() => None,
        None if lvs.len() == 1 && (whole || vols.len() > 1) => lvs.first(),
        None => return Err(Fail { code: Some("needs_lv"), error: "escolha o volume lógico (LVM) a analisar".into(), lvs }),
    };
    if let Some(l) = pick {
        let (s, w) = rk_raid::lvm::open(&pvs, &l.vg, &l.name).map_err(Fail::new)?;
        warnings.extend(w);
        lv = Some(format!("{}/{}", l.vg, l.name));
        vols = vec![s];
    } else if vols.len() > 1 {
        return Err(Fail { code: Some("needs_lv"), error: "escolha o volume lógico (LVM) a analisar".into(), lvs });
    }
    let mut src = vols.into_iter().next().ok_or_else(|| Fail::new("nenhuma fonte"))?;
    // Senha para um volume dentro do LV (LUKS em cima do LVM).
    if let (Some(k), None) = (spec.key, unlocked) {
        match unlock_source(&src, k, spec.unlock_at) {
            Ok((s, start)) => {
                src = s;
                unlocked = Some(start);
            }
            Err(e) => return Err(Fail::new(format!("não foi possível desbloquear: {}", unlock_err.unwrap_or(e)))),
        }
    }
    let mut encrypted = Vec::new();
    if spec.key.is_none() {
        encrypted = encrypted_volumes(&src);
        // BitLocker com a proteção suspensa: a chave está em claro, abre sem senha.
        // (Um valor que não é texto não passa pela derivação de senha: é rápido.)
        if let Some(v) = encrypted.iter().find(|v| v.kind == rk_crypt::Kind::BitLocker) {
            if let Ok((s, start)) = unlock_source(&src, &[0xFF], Some(v.start)) {
                src = s;
                unlocked = Some(start);
                encrypted.clear();
                warnings.push("volume BitLocker com a proteção suspensa: aberto sem senha".to_string());
            }
        }
    }
    let info = if n == 1 && raid.is_none() && lv.is_none() && unlocked.is_none() {
        members.first().cloned().unwrap_or_else(|| src.info())
    } else {
        src.info()
    };
    Ok(Stack { src, info, members, health, warnings, unlocked, encrypted, raid, lv, lvs, reopen_paths, reopen_raid })
}
