//! # rk-engine
//!
//! Estado de uma sessão de recuperação e o protocolo JSON (uma mensagem por linha)
//! falado entre a interface (sem privilégios) e o `rk-helper` (que lê o disco).
//!
//! Segurança: o helper só conversa pela entrada/saída padrão herdadas do processo
//! que o iniciou (sem sockets, sem rede). Cada pedido é validado aqui, no lado que
//! tem privilégios; a interface nunca é considerada confiável.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub mod advanced;
pub mod case;
pub mod stack;

use base64::Engine as _;
use rk_block::{BlockSource, Owner, SourceInfo};
use rk_core::custody::Exported;
use rk_core::export::{export_with, ExportOptions};
use rk_core::{Entry, Origin, ScanResult, SubSource};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Versão do formato do arquivo de sessão.
pub const SESSION_VERSION: u32 = 1;
/// Maior pré-visualização entregue à interface.
pub const PREVIEW_MAX: u64 = 16 * 1024 * 1024;
/// Maior página de resultados por consulta.
pub const PAGE_MAX: usize = 2000;

// ------------------------------------------------------------------ sessão

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeScan {
    pub label: String,
    pub start: u64,
    pub len: u64,
    pub fs: String,
    pub result: Option<ScanResult>,
    /// Árvore remontada de um sistema de arquivos anterior (formatado), achada na
    /// varredura profunda; refeita a cada varredura profunda concluída.
    #[serde(default)]
    pub rebuilt: bool,
    /// Volume achado fora da tabela de partições (também refeito a cada varredura).
    #[serde(default)]
    pub lost: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarveState {
    pub result: ScanResult,
    pub next_offset: u64,
    pub done: bool,
    /// Offsets de registros da MFT vistos até aqui (para a retomada).
    #[serde(default)]
    pub mft_hits: Vec<u64>,
    /// Começos de pastas FAT (false) / exFAT (true) vistos até aqui.
    #[serde(default)]
    pub dir_hits: Vec<(u64, bool)>,
    /// Inícios de volume (boot/superbloco) vistos até aqui.
    #[serde(default)]
    pub vol_hits: Vec<u64>,
}

/// Tudo o que é preciso para reabrir uma varredura depois.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub version: u32,
    pub source_path: String,
    pub source_len: u64,
    /// SHA-256 do primeiro e do último MiB: confere que é o mesmo disco/imagem.
    pub fingerprint: String,
    pub volumes: Vec<VolumeScan>,
    pub carve: Option<CarveState>,
    /// Início do volume criptografado (LUKS) desbloqueado na fonte; a sessão vale para
    /// os dados decifrados dele. A senha nunca é gravada.
    #[serde(default)]
    pub unlocked: Option<u64>,
    /// Vários discos (RAID/LVM): os caminhos na ordem da montagem ("" = ausente).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
    /// Parâmetros do RAID montado (para reabrir igual, sem deduzir de novo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raid: Option<Value>,
    /// Volume lógico "vg/lv" aberto ("" = LVM ignorado).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lv: Option<String>,
}

/// Volume criptografado achado na fonte (disco inteiro ou partição).
#[derive(Debug, Clone)]
pub struct Encrypted {
    pub start: u64,
    pub len: u64,
    pub kind: rk_crypt::Kind,
    pub label: String,
}

/// Volumes LUKS da fonte: ela inteira, ou as partições da tabela.
pub fn encrypted_volumes(src: &Arc<dyn BlockSource>) -> Vec<Encrypted> {
    if let Some(kind) = rk_crypt::detect(src.as_ref()) {
        return vec![Encrypted { start: 0, len: src.len_bytes(), kind, label: "Volume inteiro".into() }];
    }
    let mut v = Vec::new();
    for p in &rk_part::read_table(src.as_ref()).partitions {
        let Some(sub) = SubSource::new(Arc::clone(src), p.start, p.len) else { continue };
        if let Some(kind) = rk_crypt::detect(&sub) {
            v.push(Encrypted { start: p.start, len: p.len, kind, label: format!("Partição {}", p.number) });
        }
    }
    v
}

/// Desbloqueia com a senha um volume LUKS da fonte (o de início `at`, ou o primeiro que
/// a senha abrir) e devolve a fonte decifrada e o início do volume.
pub fn unlock_source(src: &Arc<dyn BlockSource>, key: &[u8], at: Option<u64>) -> Result<(Arc<dyn BlockSource>, u64), String> {
    let vols = encrypted_volumes(src);
    if vols.is_empty() {
        return Err("nenhum volume criptografado (LUKS) nesta fonte".into());
    }
    let mut last = String::new();
    for v in vols.iter().filter(|v| at.is_none_or(|a| a == v.start)) {
        let Some(sub) = SubSource::new(Arc::clone(src), v.start, v.len) else { continue };
        match rk_crypt::unlock(Arc::new(sub), key) {
            Ok(l) => return Ok((Arc::new(l), v.start)),
            Err(e) => last = format!("{} ({}): {e}", v.label, v.kind.label()),
        }
    }
    Err(if last.is_empty() { "volume criptografado não encontrado".into() } else { last })
}

pub fn fingerprint(src: &dyn BlockSource) -> String {
    let mut h = Sha256::new();
    let len = src.len_bytes();
    let n = len.min(1 << 20);
    let mut buf = vec![0u8; usize::try_from(n).unwrap_or(0)];
    if src.read_exact_at(0, &mut buf).is_ok() {
        h.update(&buf);
    }
    if src.read_exact_at(len.saturating_sub(n), &mut buf).is_ok() {
        h.update(&buf);
    }
    h.update(len.to_le_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------------ categorias

pub fn category(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "heic" | "heif" | "webp" | "tif" | "tiff" | "avif" | "cr2" | "cr3" | "nef" | "arw"
        | "dng" | "raw" | "svg" | "ico" => "fotos",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp" | "txt" | "rtf" | "csv" | "md" | "epub"
        | "html" | "htm" | "xml" | "json" | "sqlite" | "db" | "vcf" | "ics" => "documentos",
        "mp4" | "mov" | "avi" | "mkv" | "webm" | "3gp" | "m4v" | "wmv" | "mpg" | "mpeg" | "flv" => "videos",
        "mp3" | "wav" | "flac" | "m4a" | "ogg" | "aac" | "wma" | "opus" => "audio",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "apk" | "jar" | "iso" => "compactados",
        "eml" | "msg" | "pst" | "ost" | "mbox" => "emails",
        _ => "outros",
    }
}

fn mime(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "webp" => "image/webp",
        "txt" | "csv" | "md" | "log" | "ini" | "json" | "xml" | "html" | "htm" | "eml" | "mbox" | "vcf" | "ics" => "text/plain",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "wav" => "audio/wav",
        "mp3" => "audio/mpeg",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "m4a" | "aac" => "audio/mp4",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" | "mkv" => "video/webm",
        "ogv" => "video/ogg",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

// ------------------------------------------------------------------ estado

/// Controle da varredura em andamento.
pub const RUN: u8 = 0;
pub const PAUSE: u8 = 1;
pub const STOP: u8 = 2;

pub struct Opened {
    pub path: PathBuf,
    pub src: Arc<dyn BlockSource>,
    pub info: SourceInfo,
    /// Discos/imagens físicos por trás da fonte (membros de RAID, PVs).
    pub members: Vec<SourceInfo>,
}

fn lvs_json(l: &[rk_raid::lvm::LvInfo]) -> Value {
    l.iter().map(|x| json!({ "id": format!("{}/{}", x.vg, x.name), "vg": x.vg, "name": x.name, "size": x.size, "kind": x.kind })).collect()
}

#[derive(Default)]
pub struct State {
    pub opened: Option<Opened>,
    pub session: Option<Session>,
    pub scanning: bool,
}

/// Identificador global de um item: volume (ou carving) + índice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gid {
    Vol(usize, usize),
    Carve(usize),
}

impl Gid {
    pub fn parse(s: &str) -> Option<Gid> {
        if let Some(r) = s.strip_prefix("c:") {
            return r.parse().ok().map(Gid::Carve);
        }
        let r = s.strip_prefix('v')?;
        let (v, i) = r.split_once(':')?;
        Some(Gid::Vol(v.parse().ok()?, i.parse().ok()?))
    }
    pub fn fmt(self) -> String {
        match self {
            Gid::Vol(v, i) => format!("v{v}:{i}"),
            Gid::Carve(i) => format!("c:{i}"),
        }
    }
}

pub struct Engine {
    pub state: Mutex<State>,
    pub control: AtomicU8,
    /// Modo pericial: registro de ações do caso aberto.
    pub case: Mutex<Option<case::Case>>,
    /// Usuário dono dos arquivos exportados quando rodamos elevados em nome de alguém.
    pub owner: Option<Owner>,
}

/// Filtro da lista (busca por nome, categoria, só excluídos, estado mínimo), comum à
/// consulta paginada e ao relatório.
struct Filter {
    text: rk_core::search::Query,
    cat: String,
    only_deleted: bool,
    min_conf: String,
}

fn entry_filter(req: &Value) -> Filter {
    Filter {
        text: rk_core::search::Query::parse(s_str(req, "text").unwrap_or("")),
        cat: s_str(req, "category").unwrap_or("").to_string(),
        only_deleted: req.get("deleted").and_then(Value::as_bool).unwrap_or(false),
        min_conf: s_str(req, "min_confidence").unwrap_or("").to_string(),
    }
}

impl Filter {
    /// Filtro para os itens de um resultado; a busca por texto usa o índice dele.
    fn for_result<'a>(&'a self, res: &'a ScanResult) -> impl Fn(&Entry) -> bool + 'a {
        let hits = (!self.text.is_empty()).then(|| res.search_index().search(&self.text));
        move |e: &Entry| {
            !e.is_dir
                && (!self.only_deleted || e.origin != Origin::Live)
                && (self.cat.is_empty() || category(&e.name) == self.cat)
                && match self.min_conf.as_str() {
                    "high" => e.confidence == rk_core::Confidence::High,
                    "medium" => e.confidence >= rk_core::Confidence::Medium,
                    _ => true,
                }
                && hits.as_ref().is_none_or(|h| h.get(e.id).copied().unwrap_or(false))
        }
    }
}

impl Engine {
    pub fn new(owner: Option<Owner>) -> Arc<Self> {
        Arc::new(Self { state: Mutex::new(State::default()), control: AtomicU8::new(RUN), case: Mutex::new(None), owner })
    }

    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Quando elevado (root em nome de um usuário), só aceita caminhos que pertencem a esse
/// usuário. Impede que a interface use o helper para ler ou gravar arquivos do sistema.
fn owned_by_user(path: &Path, owner: Option<&Owner>) -> Result<(), String> {
    if let Some(o) = owner {
        let mine = o.owns(path).map_err(|e| format!("{}: {e}", display_path(path)))?;
        if !mine {
            return Err(format!("por segurança, use uma pasta/arquivo seu (o dono de {} é outro usuário)", display_path(path)));
        }
    }
    Ok(())
}

/// Caminho para mostrar ao usuário: no Windows, sem o prefixo `\\?\` que
/// `canonicalize` acrescenta (`\\?\C:\x` → `C:\x`; `\\?\UNC\s\c` → `\\s\c`).
pub fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => s,
    }
}

fn err(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into() })
}

fn s_str<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// Linha de resultado enviada à interface.
fn row(gid: Gid, e: &Entry, path: String) -> Value {
    json!({
        "id": gid.fmt(),
        "name": e.name,
        "path": path,
        "dir": e.is_dir,
        "size": e.size,
        "mtime": e.mtime,
        "origin": match e.origin { Origin::Live => "live", Origin::Deleted => "deleted", Origin::Orphan => "orphan", Origin::Carved => "carved" },
        "confidence": match e.confidence { rk_core::Confidence::High => "high", rk_core::Confidence::Medium => "medium", rk_core::Confidence::Low => "low" },
        "category": if e.is_dir { "pasta" } else { category(&e.name) },
    })
}

impl Engine {
    /// Trata pedidos rápidos (síncronos). `scan` é tratado pelo binário (thread própria).
    pub fn handle(&self, req: &Value) -> Value {
        let cmd = s_str(req, "cmd").unwrap_or("");
        match cmd {
            "list_disks" => match rk_block::list_disks() {
                Ok(d) => json!({ "ok": true, "disks": d.iter()
                    // Dispositivos loop (snaps, imagens montadas) só com "all": true.
                    .filter(|d| req.get("all").and_then(Value::as_bool).unwrap_or(false) || !d.path.starts_with("/dev/loop"))
                    .map(|d| json!({
                    "path": d.path, "size": d.len_bytes, "model": d.model, "rotational": d.rotational,
                    "removable": d.removable, "readable": d.opened.is_some(),
                })).collect::<Vec<_>>() }),
                Err(e) => err(format!("não foi possível listar discos: {e}")),
            },
            "set_lang" => {
                rk_core::i18n::set_lang(rk_core::i18n::Lang::parse(s_str(req, "lang").unwrap_or("")));
                json!({ "ok": true, "lang": rk_core::i18n::lang().code() })
            }
            "open" => self.open(req),
            "status" => self.status(),
            "children" => self.children(req),
            "query" => self.query(req),
            "preview" => self.preview(req),
            "export" => self.export_logged(req),
            "report" => self.logged("list_report", self.report(req), &["path", "rows"]),
            "case_open" => self.case_open(req),
            "case_report" => self.case_report(),
            "hex" => self.hex(req),
            "sector_map" => self.sector_map(req),
            "scan_at" => self.logged("volume_scan", self.scan_at(req), &["offset", "fs", "files"]),
            "save_session" => self.logged("session_save", self.save_session(req), &["path"]),
            "load_session" => self.load_session(req),
            "pause" => {
                self.control.store(PAUSE, Ordering::SeqCst);
                json!({ "ok": true })
            }
            "resume" => {
                self.control.store(RUN, Ordering::SeqCst);
                json!({ "ok": true })
            }
            "stop" => {
                self.control.store(STOP, Ordering::SeqCst);
                json!({ "ok": true })
            }
            _ => err("comando desconhecido"),
        }
    }

    fn open(&self, req: &Value) -> Value {
        // Vários discos (RAID/LVM) em "paths" (null ou "" = membro ausente) ou um em "path".
        let paths: Vec<Option<String>> = match req.get("paths").and_then(Value::as_array) {
            Some(a) => a.iter().map(|v| v.as_str().filter(|s| !s.is_empty()).map(String::from)).collect(),
            None => match s_str(req, "path") {
                Some(p) => vec![Some(p.to_string())],
                None => return err("caminho ausente"),
            },
        };
        let mut st = self.lock();
        if st.scanning {
            return err("há uma varredura em andamento");
        }
        let key = req.get("key").and_then(Value::as_str).map(|k| zeroize::Zeroizing::new(k.as_bytes().to_vec()));
        let spec = stack::Spec {
            paths,
            raid: req.get("raid").filter(|v| v.is_object()),
            lv: req.get("lv").and_then(Value::as_str).map(String::from),
            key: key.as_ref().map(|k| k.as_slice()),
            unlock_at: req.get("unlock_at").and_then(Value::as_u64),
            block_only: self.owner.is_some(),
        };
        let o = match stack::open(&spec) {
            Ok(o) => o,
            Err(f) => {
                let mut v = err(f.error);
                if let (Some(c), Some(m)) = (f.code, v.as_object_mut()) {
                    m.insert("code".into(), json!(c));
                    m.insert("lvs".into(), lvs_json(&f.lvs));
                }
                return v;
            }
        };
        let src = o.src;
        let info = o.info;
        let unlocked = o.unlocked;
        let table = rk_part::read_table(src.as_ref());
        let mut volumes = Vec::new();
        if table.partitions.is_empty() {
            volumes.push(VolumeScan {
                label: "Volume inteiro".into(),
                start: 0,
                len: src.len_bytes(),
                fs: String::new(),
                result: None,
                rebuilt: false,
                lost: false,
            });
        }
        for p in &table.partitions {
            let label = match &p.name {
                Some(n) => format!("Partição {} — {n} ({})", p.number, p.type_desc),
                None => format!("Partição {} ({})", p.number, p.type_desc),
            };
            volumes.push(VolumeScan { label, start: p.start, len: p.len, fs: String::new(), result: None, rebuilt: false, lost: false });
        }
        let several = o.reopen_paths.len() > 1;
        let session = Session {
            version: SESSION_VERSION,
            source_path: o.reopen_paths.first().cloned().flatten().unwrap_or_default(),
            source_len: info.len_bytes,
            fingerprint: fingerprint(src.as_ref()),
            volumes,
            carve: None,
            unlocked,
            members: if several { o.reopen_paths.iter().map(|p| p.clone().unwrap_or_default()).collect() } else { Vec::new() },
            raid: o.reopen_raid.clone(),
            lv: o.lv.clone(),
        };
        let mut warnings = o.warnings;
        warnings.extend(table.warnings.iter().cloned());
        let resp = json!({
            "io_profile": rk_block::readahead::profile_for(&info).name,
            "unlocked": unlocked,
            "encrypted": o.encrypted.iter().map(|e| json!({ "start": e.start, "size": e.len, "kind": e.kind.label(), "label": e.label })).collect::<Vec<_>>(),
            "ok": true,
            "source": { "path": info.path, "size": info.len_bytes, "kind": format!("{:?}", info.kind),
                        "rotational": info.rotational, "model": info.model },
            "raid": o.raid,
            "lv": o.lv,
            "lvs": lvs_json(&o.lvs),
            "members": o.reopen_paths,
            "scheme": format!("{:?}", table.scheme),
            "warnings": warnings,
            "health": o.health.map(|h| json!({
                "protocol": h.protocol, "failing": h.failing, "power_on_hours": h.power_on_hours,
                "temperature_c": h.temperature_c, "reallocated": h.reallocated, "pending": h.pending,
                "uncorrectable": h.uncorrectable, "media_errors": h.media_errors, "percent_used": h.percent_used,
                "warnings": h.warnings,
            })),
            "volumes": session.volumes.iter().map(|v| json!({ "label": v.label, "size": v.len })).collect::<Vec<_>>(),
        });
        // O caso vale para a fonte com que foi aberto: a pasta dele pode estar no disco novo.
        *self.lock_case() = None;
        st.opened = Some(Opened { path: PathBuf::from(&session.source_path), src, info, members: o.members });
        st.session = Some(session);
        resp
    }

    /// Modo avançado: bytes de um trecho, com as estruturas e arquivos marcados.
    fn hex(&self, req: &Value) -> Value {
        let st = self.lock();
        let (Some(o), Some(s)) = (&st.opened, &st.session) else { return err("nenhuma fonte aberta") };
        let total = o.src.len_bytes();
        let off = req.get("offset").and_then(Value::as_u64).unwrap_or(0);
        let len = req.get("length").and_then(Value::as_u64).unwrap_or(4096).clamp(1, advanced::HEX_MAX);
        if off >= total {
            return err(format!("offset além do fim da fonte ({total} bytes)"));
        }
        let mut buf = vec![0u8; usize::try_from(len.min(total - off)).unwrap_or(4096)];
        let n = match o.src.read_at(off, &mut buf) {
            Ok(n) => n,
            Err(e) => return err(format!("não foi possível ler: {e}")),
        };
        buf.truncate(n);
        let marks = advanced::annotate(o.src.as_ref(), s, off, &buf);
        let class = |b: &[u8]| match rk_carve::classify(b) {
            rk_carve::BlockClass::Zeros => "zeros",
            rk_carve::BlockClass::Text => "texto",
            rk_carve::BlockClass::JpegData => "dados de JPEG",
            rk_carve::BlockClass::HighEntropy => "alta entropia (comprimido ou cifrado)",
            rk_carve::BlockClass::Other => "outro",
        };
        json!({
            "ok": true, "offset": off, "size": total, "sector": o.src.sector_size(),
            "data": base64::engine::general_purpose::STANDARD.encode(&buf),
            "class": class(&buf),
            "marks": marks,
        })
    }

    /// Modo avançado: mapa do disco (quem ocupa cada trecho e, a pedido, uma amostra).
    fn sector_map(&self, req: &Value) -> Value {
        let st = self.lock();
        let (Some(o), Some(s)) = (&st.opened, &st.session) else { return err("nenhuma fonte aberta") };
        let cells = usize::try_from(req.get("cells").and_then(Value::as_u64).unwrap_or(1024)).unwrap_or(1024);
        let sample = req.get("sample").and_then(Value::as_bool).unwrap_or(false);
        let (per, owner, content) = advanced::sector_map(o.src.as_ref(), s, cells, sample);
        json!({ "ok": true, "cell_bytes": per, "size": o.src.len_bytes(), "owner": owner, "content": content })
    }

    /// Modo avançado: analisa um volume que começa num offset escolhido pelo usuário
    /// (tabela de partições errada, volume dentro de outro…). Vira um volume a mais.
    fn scan_at(&self, req: &Value) -> Value {
        let (src, start, len) = {
            let st = self.lock();
            if st.scanning {
                return err("há uma varredura em andamento");
            }
            let Some(o) = &st.opened else { return err("nenhuma fonte aberta") };
            let total = o.src.len_bytes();
            let start = req.get("offset").and_then(Value::as_u64).unwrap_or(0);
            if start >= total {
                return err(format!("offset além do fim da fonte ({total} bytes)"));
            }
            let len = req.get("length").and_then(Value::as_u64).filter(|&l| l > 0).unwrap_or(total - start).min(total - start);
            (Arc::clone(&o.src), start, len)
        };
        let Some(sub) = SubSource::new(src, start, len) else { return err("volume vazio") };
        let (kind, res) = rk_fs::scan(&sub);
        let Some(res) = res else {
            return err(format!("nenhum sistema de arquivos reconhecido no offset {start}"));
        };
        let files = res.entries.iter().filter(|e| !e.is_dir).count();
        let mut st = self.lock();
        let Some(s) = st.session.as_mut() else { return err("nenhuma fonte aberta") };
        s.volumes.push(VolumeScan {
            label: format!("Volume manual (início em {})", human_offset(start)),
            start,
            len,
            fs: kind.label().into(),
            result: Some(res),
            rebuilt: false,
            lost: false,
        });
        json!({ "ok": true, "offset": start, "fs": kind.label(), "files": files, "volume": s.volumes.len() - 1 })
    }

    fn status(&self) -> Value {
        let st = self.lock();
        let Some(s) = &st.session else { return json!({ "ok": true, "open": false }) };
        let mut counts = serde_json::Map::new();
        let mut total = 0u64;
        let mut deleted = 0u64;
        let mut add = |e: &Entry| {
            if e.is_dir {
                return;
            }
            total += 1;
            if e.origin != Origin::Live {
                deleted += 1;
            }
            let c = counts.entry(category(&e.name)).or_insert(json!(0));
            *c = json!(c.as_u64().unwrap_or(0) + 1);
        };
        for v in &s.volumes {
            if let Some(r) = &v.result {
                r.entries.iter().for_each(&mut add);
            }
        }
        if let Some(c) = &s.carve {
            c.result.entries.iter().for_each(&mut add);
        }
        json!({
            "ok": true, "open": true, "case": self.case_summary(), "scanning": st.scanning, "total": total, "deleted": deleted,
            "categories": counts,
            "volumes": s.volumes.iter().map(|v| json!({ "label": v.label, "fs": v.fs, "scanned": v.result.is_some(),
                "rebuilt": v.rebuilt, "lost": v.lost,
                "warnings": v.result.as_ref().map(|r| r.warnings.clone()).unwrap_or_default() })).collect::<Vec<_>>(),
            "carve": s.carve.as_ref().map(|c| json!({ "done": c.done, "next_offset": c.next_offset, "len": s.source_len })),
        })
    }

    /// Filhos de um nó da árvore. Sem `node`: as raízes (uma por volume + carving).
    fn children(&self, req: &Value) -> Value {
        let st = self.lock();
        let Some(s) = &st.session else { return err("nenhuma fonte aberta") };
        let mut out = Vec::new();
        match s_str(req, "node").map(Gid::parse) {
            None => {
                for (vi, v) in s.volumes.iter().enumerate() {
                    if let Some(r) = &v.result {
                        if let Some(e) = r.entries.first() {
                            let mut rw = row(Gid::Vol(vi, 0), e, e.name.clone());
                            if let Some(o) = rw.as_object_mut() {
                                o.insert("name".into(), json!(format!("{} — {}", rk_core::i18n::tr(&v.label), rk_core::i18n::tr(&v.fs))));
                            }
                            out.push(rw);
                        }
                    }
                }
                if let Some(c) = &s.carve {
                    if let Some(e) = c.result.entries.first() {
                        out.push(row(Gid::Carve(0), e, e.name.clone()));
                    }
                }
            }
            Some(None) => return err("nó inválido"),
            Some(Some(g)) => {
                let (res, mk): (&ScanResult, Box<dyn Fn(usize) -> Gid>) = match g {
                    Gid::Vol(v, _) => match s.volumes.get(v).and_then(|x| x.result.as_ref()) {
                        Some(r) => (r, Box::new(move |i| Gid::Vol(v, i))),
                        None => return err("volume inválido"),
                    },
                    Gid::Carve(_) => match &s.carve {
                        Some(c) => (&c.result, Box::new(Gid::Carve)),
                        None => return err("sem carving"),
                    },
                };
                let parent = match g {
                    Gid::Vol(_, i) | Gid::Carve(i) => i,
                };
                for e in res.entries.iter().filter(|e| e.parent == Some(parent)) {
                    out.push(row(mk(e.id), e, res.path_of(e.id).join("/")));
                    if out.len() >= 50_000 {
                        break;
                    }
                }
            }
        }
        out.sort_by(|a, b| b["dir"].as_bool().cmp(&a["dir"].as_bool()).then(a["name"].as_str().cmp(&b["name"].as_str())));
        json!({ "ok": true, "items": out })
    }

    /// Lista plana filtrada e paginada (visão "por tipo" e busca).
    fn query(&self, req: &Value) -> Value {
        let st = self.lock();
        let Some(s) = &st.session else { return err("nenhuma fonte aberta") };
        let offset = usize::try_from(req.get("offset").and_then(Value::as_u64).unwrap_or(0)).unwrap_or(0);
        let limit = usize::try_from(req.get("limit").and_then(Value::as_u64).unwrap_or(500)).unwrap_or(500).min(PAGE_MAX);
        let keep = entry_filter(req);
        let mut total = 0usize;
        let mut items = Vec::new();
        let mut visit = |res: &ScanResult, mk: &dyn Fn(usize) -> Gid| {
            let keep = keep.for_result(res);
            for e in res.entries.iter().filter(|e| keep(e)) {
                if total >= offset && items.len() < limit {
                    items.push(row(mk(e.id), e, res.path_of(e.id).join("/")));
                }
                total += 1;
            }
        };
        for (vi, v) in s.volumes.iter().enumerate() {
            if let Some(r) = &v.result {
                visit(r, &|i| Gid::Vol(vi, i));
            }
        }
        if let Some(c) = &s.carve {
            visit(&c.result, &Gid::Carve);
        }
        json!({ "ok": true, "total": total, "items": items })
    }

    /// Resolve um id em (fonte para ler o conteúdo, resultado, índice).
    fn resolve<'a>(&self, st: &'a State, g: Gid) -> Option<(Box<dyn BlockSource>, &'a ScanResult, usize)> {
        let o = st.opened.as_ref()?;
        let s = st.session.as_ref()?;
        match g {
            Gid::Vol(v, i) => {
                let vol = s.volumes.get(v)?;
                let sub = SubSource::new(Arc::clone(&o.src), vol.start, vol.len)?;
                Some((Box::new(sub), vol.result.as_ref()?, i))
            }
            Gid::Carve(i) => {
                let sub = SubSource::new(Arc::clone(&o.src), 0, o.src.len_bytes())?;
                Some((Box::new(sub), &s.carve.as_ref()?.result, i))
            }
        }
    }

    fn preview(&self, req: &Value) -> Value {
        let st = self.lock();
        let Some(g) = s_str(req, "entry").and_then(Gid::parse) else { return err("item inválido") };
        let max = req.get("max").and_then(Value::as_u64).unwrap_or(4 << 20).min(PREVIEW_MAX);
        let Some((src, res, i)) = self.resolve(&st, g) else { return err("item não encontrado") };
        let Some(e) = res.entries.get(i) else { return err("item não encontrado") };
        if e.is_dir {
            return err("é uma pasta");
        }
        // Documentos do Office: lê o arquivo inteiro (até o teto) e devolve só o texto.
        if rk_core::office::is_office(&e.name) {
            if let Ok(data) = rk_core::read_to_vec(src.as_ref(), e, PREVIEW_MAX) {
                if let Some(text) = rk_core::office::extract_text(&e.name, &data) {
                    return json!({
                        "ok": true, "mime": "text/plain", "kind": "office", "size": e.size,
                        "truncated": e.size > PREVIEW_MAX || text.len() >= rk_core::office::MAX_TEXT,
                        "data": base64::engine::general_purpose::STANDARD.encode(text.as_bytes()),
                    });
                }
            }
        }
        match rk_core::read_to_vec(src.as_ref(), e, max) {
            Ok(data) => json!({
                "ok": true, "mime": mime(&e.name), "size": e.size, "truncated": e.size > max,
                "data": base64::engine::general_purpose::STANDARD.encode(&data),
            }),
            Err(er) => err(format!("não foi possível ler: {er}")),
        }
    }

    fn export(&self, req: &Value, manifest: &mut Option<Vec<Exported>>) -> Value {
        let st = self.lock();
        let Some(dest) = s_str(req, "dest") else { return err("destino ausente") };
        let dest = match std::fs::canonicalize(dest) {
            Ok(d) => d,
            Err(e) => return err(format!("destino inválido: {e}")),
        };
        if let Err(e) = owned_by_user(&dest, self.owner.as_ref()) {
            return err(e);
        }
        let Some(ids) = req.get("ids").and_then(Value::as_array) else { return err("lista de itens ausente") };
        let Some(o) = st.opened.as_ref() else { return err("nenhuma fonte aberta") };
        // Agrupa por volume para exportar com a janela de leitura certa.
        let mut groups: std::collections::BTreeMap<String, (Gid, Vec<usize>)> = std::collections::BTreeMap::new();
        for id in ids.iter().filter_map(Value::as_str).filter_map(Gid::parse) {
            let (key, i) = match id {
                Gid::Vol(v, i) => (format!("v{v}"), i),
                Gid::Carve(i) => ("c".to_string(), i),
            };
            groups.entry(key).or_insert((id, Vec::new())).1.push(i);
        }
        let opts = ExportOptions { owner: self.owner.clone(), sources: o.members.clone(), hash: manifest.is_some() };
        let (mut ok, mut failed) = (0usize, Vec::new());
        let mut bytes = 0u64;
        for (_, (g, list)) in groups {
            let Some((src, res, _)) = self.resolve(&st, g) else { continue };
            match export_with(src.as_ref(), &o.info, res, &list, &dest, &opts) {
                Ok(rep) => {
                    if let Some(m) = manifest {
                        m.extend(rep.exported.iter().zip(&rep.sha256).filter_map(|((i, p, n), sum)| {
                            let e = res.entries.get(*i)?;
                            Some(Exported {
                                sha256: sum.clone(),
                                size: *n,
                                file: display_path(p),
                                evidence: res.path_of(*i).join("/"),
                                origin: e.origin.label().into(),
                                mtime: e.mtime,
                            })
                        }));
                    }
                    ok += rep.exported.len();
                    bytes += rep.exported.iter().map(|(_, _, n)| *n).sum::<u64>();
                    failed.extend(rep.failed.into_iter().map(|(i, e)| json!({ "path": res.path_of(i).join("/"), "error": e })));
                }
                Err(e) => return err(e.to_string()),
            }
        }
        json!({ "ok": true, "exported": ok, "bytes": bytes, "failed": failed, "dest": display_path(&dest) })
    }

    /// Relatório HTML ou CSV dos arquivos encontrados (com os filtros da lista).
    fn report(&self, req: &Value) -> Value {
        let st = self.lock();
        let Some(dest) = s_str(req, "dest") else { return err("destino ausente") };
        let dest = match std::fs::canonicalize(dest) {
            Ok(d) => d,
            Err(e) => return err(format!("destino inválido: {e}")),
        };
        if let Err(e) = owned_by_user(&dest, self.owner.as_ref()) {
            return err(e);
        }
        let (Some(o), Some(s)) = (st.opened.as_ref(), st.session.as_ref()) else { return err("nenhuma fonte aberta") };
        // O relatório também é escrita: nunca no disco de origem.
        if let Err(e) = rk_core::export::check_destinations(&o.info, &o.members, &dest) {
            return err(e.to_string());
        }
        let csv = s_str(req, "format") == Some("csv");
        let keep = entry_filter(req);
        let mut rows = Vec::new();
        // Poucos rótulos fixos: traduz cada um uma vez só.
        let mut memo: std::collections::HashMap<&'static str, String> = std::collections::HashMap::new();
        let mut label = |k: &'static str| memo.entry(k).or_insert_with(|| rk_core::i18n::tr(k)).clone();
        let mut add = |res: &ScanResult| {
            let keep = keep.for_result(res);
            for e in res.entries.iter().filter(|e| keep(e)) {
                rows.push(rk_core::report::Row {
                    path: res.path_of(e.id).join("/"),
                    size: e.size,
                    mtime: e.mtime,
                    origin: label(e.origin.label()),
                    confidence: label(e.confidence.label()),
                    category: label(category(&e.name)),
                });
            }
        };
        for v in &s.volumes {
            if let Some(r) = &v.result {
                add(r);
            }
        }
        if let Some(c) = &s.carve {
            add(&c.result);
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
        let content = if csv {
            rk_core::report::csv(&rows)
        } else {
            let meta = rk_core::report::Meta {
                source: o.info.path.clone(),
                model: o.info.model.clone(),
                size: o.info.len_bytes,
                generated: now,
                volumes: s.volumes.iter().map(|v| (rk_core::i18n::tr(&v.label), rk_core::i18n::tr(&v.fs))).collect(),
                warnings: s
                    .volumes
                    .iter()
                    .filter_map(|v| v.result.as_ref())
                    .flat_map(|r| r.warnings.iter().map(|w| rk_core::i18n::tr(w)))
                    .take(50)
                    .collect(),
                app_version: env!("CARGO_PKG_VERSION").into(),
            };
            rk_core::report::html(&meta, &rows)
        };
        let name = format!(
            "{}-{}.{}",
            rk_core::i18n::tr("relatorio-masterrecover"),
            rk_core::report::utc(now).replace([' ', ':'], "-"),
            if csv { "csv" } else { "html" }
        );
        match rk_core::report::write(&dest, &name, &content, &ExportOptions { owner: self.owner.clone(), ..Default::default() }) {
            Ok(p) => json!({ "ok": true, "path": display_path(&p), "rows": rows.len() }),
            Err(e) => err(e.to_string()),
        }
    }

    fn save_session(&self, req: &Value) -> Value {
        let st = self.lock();
        let Some(path) = s_str(req, "path") else { return err("caminho ausente") };
        let Some(s) = &st.session else { return err("nada para salvar") };
        let Some(o) = &st.opened else { return err("nada para salvar") };
        let path = PathBuf::from(path);
        // A sessão também é "escrita": nunca no disco de origem.
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else { return err("caminho inválido") };
        if let Err(e) = rk_core::export::check_destinations(&o.info, &o.members, parent) {
            return err(e.to_string());
        }
        let parent = match std::fs::canonicalize(parent) {
            Ok(p) => p,
            Err(e) => return err(format!("pasta inválida: {e}")),
        };
        if let Err(e) = owned_by_user(&parent, self.owner.as_ref()) {
            return err(e);
        }
        let Some(fname) = path.file_name() else { return err("caminho inválido") };
        let path = parent.join(fname);
        if std::fs::symlink_metadata(&path).map(|m| !m.is_file()).unwrap_or(false) {
            return err("o destino existe e não é um arquivo comum");
        }
        let data = match serde_json::to_vec(s) {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        let tmp = path.with_extension("mrsession.tmp");
        let res = (|| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            // Arquivo temporário novo (nunca reaproveita um existente, nem link).
            let _ = std::fs::remove_file(&tmp);
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            std::io::Write::write_all(&mut f, &data)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            if let Some(o) = &self.owner {
                o.give(&path)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => json!({ "ok": true, "path": display_path(&path) }),
            Err(e) => err(format!("não foi possível salvar: {e}")),
        }
    }

    fn load_session(&self, req: &Value) -> Value {
        let Some(path) = s_str(req, "path") else { return err("caminho ausente") };
        // Limite de tamanho: um arquivo de sessão gigante não pode esgotar a memória.
        if let Err(e) = owned_by_user(Path::new(path), self.owner.as_ref()) {
            return err(e);
        }
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() && m.len() <= 2 << 30 => {}
            Ok(_) => return err("arquivo de sessão inválido ou grande demais"),
            Err(e) => return err(e.to_string()),
        }
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        let s: Session = match serde_json::from_slice(&data) {
            Ok(s) => s,
            Err(e) => return err(format!("sessão corrompida: {e}")),
        };
        if s.version != SESSION_VERSION {
            return err("versão de sessão não suportada");
        }
        // Reabre a mesma fonte e confere a identidade antes de confiar nos offsets.
        let mut req_open = serde_json::Map::new();
        if s.members.is_empty() {
            req_open.insert("path".into(), json!(s.source_path));
        } else {
            req_open.insert("paths".into(), json!(s.members));
        }
        if let Some(r) = &s.raid {
            req_open.insert("raid".into(), r.clone());
        }
        // Sem LV gravado: não abre LVM (a sessão foi feita sobre o disco).
        req_open.insert("lv".into(), json!(s.lv.clone().unwrap_or_default()));
        match (s.unlocked, req.get("key").and_then(Value::as_str)) {
            (Some(at), Some(k)) => {
                req_open.insert("key".into(), json!(k));
                req_open.insert("unlock_at".into(), json!(at));
            }
            (Some(_), None) => {
                return json!({ "ok": false, "code": "needs_key",
                               "error": "esta sessão é de um volume criptografado: informe a senha" });
            }
            (None, _) => {}
        }
        let req_open = Value::Object(req_open);
        let opened = self.open(&req_open);
        if opened.get("ok") != Some(&json!(true)) {
            return opened;
        }
        let mut st = self.lock();
        let Some(o) = &st.opened else { return err("fonte não abriu") };
        if o.src.len_bytes() != s.source_len || fingerprint(o.src.as_ref()) != s.fingerprint {
            st.opened = None;
            st.session = None;
            return err("a fonte atual não é a mesma da sessão salva (tamanho ou conteúdo diferente)");
        }
        let n = s.volumes.len();
        st.session = Some(s);
        drop(st);
        let mut r = self.status();
        if let Some(o) = r.as_object_mut() {
            o.insert("volumes_loaded".into(), json!(n));
        }
        r
    }
}

/// Varredura completa (sistemas de arquivos e, se `deep`, carving), com eventos.
/// Roda numa thread própria; respeita pausa/parada pelo `control`.
pub fn run_scan(engine: &Engine, deep: bool, emit: &dyn Fn(Value)) {
    let (src, n_vol) = {
        let mut st = engine.lock();
        let (Some(o), Some(s)) = (&st.opened, &st.session) else {
            emit(json!({ "event": "scan_error", "error": "nenhuma fonte aberta" }));
            return;
        };
        let x = (Arc::clone(&o.src), s.volumes.len());
        if let Err(e) = engine.log("scan_start", &json!({ "deep": deep })) {
            emit(json!({ "event": "scan_error", "error": e }));
            return;
        }
        st.scanning = true;
        x
    };
    engine.control.store(RUN, Ordering::SeqCst);
    for vi in 0..n_vol {
        let (start, len, done) = {
            let st = engine.lock();
            let Some(v) = st.session.as_ref().and_then(|s| s.volumes.get(vi)) else { break };
            (v.start, v.len, v.result.is_some())
        };
        if done {
            continue;
        }
        emit(json!({ "event": "progress", "phase": "quick", "volume": vi, "of": n_vol }));
        let Some(sub) = SubSource::new(Arc::clone(&src), start, len) else { continue };
        let (kind, res) = rk_fs::scan(&sub);
        let mut st = engine.lock();
        if let Some(v) = st.session.as_mut().and_then(|s| s.volumes.get_mut(vi)) {
            v.fs = kind.label().into();
            v.result = Some(res.unwrap_or_default());
        }
    }
    emit(json!({ "event": "quick_done" }));
    if deep {
        let start = {
            let st = engine.lock();
            match st.session.as_ref().and_then(|s| s.carve.as_ref()) {
                Some(c) if c.done => None,
                Some(c) => Some(c.next_offset),
                None => Some(0),
            }
        };
        if let Some(start) = start {
            // Só espaço livre: pula o que pertence a arquivos vivos já listados (evita
            // duplicatas e acelera). Excluídos NÃO são pulados: o carving pode
            // recuperar melhor um excluído cujo mapa se perdeu.
            let (skip, volume_starts) = {
                let st = engine.lock();
                let mut ranges = Vec::new();
                let mut starts = Vec::new();
                if let Some(s) = st.session.as_ref() {
                    for v in &s.volumes {
                        starts.push(v.start);
                        let Some(r) = &v.result else { continue };
                        for e in r.entries.iter().filter(|e| e.origin == rk_core::Origin::Live) {
                            if let rk_core::Content::Runs(runs) = &e.content {
                                for run in runs {
                                    if let Some((s, e)) = run.disk_range() {
                                        if let Some(a) = v.start.checked_add(s) {
                                            ranges.push((a, a.saturating_add(e - s)));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                (rk_carve::merge_ranges(ranges), starts)
            };
            let opts = rk_carve::CarveOptions { start, skip, volume_starts, ..Default::default() };
            let mut last_emit = std::time::Instant::now();
            let mut mft_hits: Vec<u64> = Vec::new();
            let mut dir_hits: Vec<(u64, bool)> = Vec::new();
            let mut vol_hits: Vec<u64> = Vec::new();
            let res = rk_carve::carve_visit(
                src.as_ref(),
                &opts,
                |done, total| {
                    loop {
                        match engine.control.load(Ordering::SeqCst) {
                            STOP => return false,
                            PAUSE => {
                                emit(json!({ "event": "paused", "done": done, "total": total }));
                                std::thread::sleep(std::time::Duration::from_millis(300));
                            }
                            _ => break,
                        }
                    }
                    if last_emit.elapsed().as_millis() > 300 {
                        emit(json!({ "event": "progress", "phase": "deep", "done": done, "total": total }));
                        last_emit = std::time::Instant::now();
                    }
                    true
                },
                &mut |pos, buf| {
                    rk_fs::ntfs::find_records(buf, pos, &mut mft_hits);
                    rk_fs::fat::find_dirs(buf, pos, &mut dir_hits);
                    rk_fs::find_volumes(buf, pos, &mut vol_hits);
                },
            );
            let mut st = engine.lock();
            if let Some(s) = st.session.as_mut() {
                let next = res.stopped_at.unwrap_or(s.source_len);
                let done = res.stopped_at.is_none();
                // Junta com o que já tinha sido achado antes de uma pausa/retomada.
                let (merged, mut hits, mut dirs, mut vols) = match s.carve.take() {
                    Some(mut prev) => {
                        merge_carve(&mut prev.result, res);
                        (prev.result, prev.mft_hits, prev.dir_hits, prev.vol_hits)
                    }
                    None => (res, Vec::new(), Vec::new(), Vec::new()),
                };
                vols.extend(vol_hits);
                hits.extend(mft_hits);
                hits.truncate(rk_fs::ntfs::MAX_HITS);
                dirs.extend(dir_hits);
                dirs.truncate(rk_fs::fat::MAX_DIR_HITS);
                s.carve = Some(CarveState { result: merged, next_offset: next, done, mft_hits: hits, dir_hits: dirs, vol_hits: vols });
            }
            drop(st);
            emit(json!({ "event": "progress", "phase": "rebuild" }));
            find_lost_volumes(engine, &src);
            rebuild_formatted(engine, &src);
        }
    }
    let stopped = engine.control.load(Ordering::SeqCst) == STOP;
    let st = engine.status();
    let logged = engine.log("scan_end", &json!({ "complete": !stopped, "files": st.get("total"), "lost": st.get("deleted") }));
    engine.lock().scanning = false;
    engine.control.store(RUN, Ordering::SeqCst);
    emit(json!({ "event": "scan_done", "stopped": stopped, "case_error": logged.err() }));
}

/// Volumes fora da tabela de partições (tabela apagada ou corrompida): cada início
/// de volume achado na varredura profunda que não pertence a um volume reconhecido
/// vira um volume a mais, analisado como os outros.
fn find_lost_volumes(engine: &Engine, src: &Arc<dyn BlockSource>) {
    let (hits, known) = {
        let mut st = engine.lock();
        let Some(s) = st.session.as_mut() else { return };
        s.volumes.retain(|v| !v.rebuilt);
        let Some(c) = s.carve.as_ref().filter(|c| c.done) else { return };
        let unknown = rk_fs::FsKind::Unknown.label();
        let known: Vec<(u64, u64)> =
            s.volumes.iter().filter(|v| v.result.is_some() && !v.fs.is_empty() && v.fs != unknown).map(|v| (v.start, v.len)).collect();
        (c.vol_hits.clone(), known)
    };
    let lost = rk_fs::lost_volumes(src.as_ref(), &hits, &known);
    let mut add = Vec::new();
    for v in lost {
        let Some(sub) = SubSource::new(Arc::clone(src), v.start, v.len) else { continue };
        let (kind, res) = rk_fs::scan(&sub);
        let Some(res) = res.filter(|r| r.entries.iter().any(|e| !e.is_dir)) else { continue };
        add.push(VolumeScan {
            label: format!("Partição perdida (início em {})", human_offset(v.start)),
            start: v.start,
            len: v.len,
            fs: kind.label().into(),
            result: Some(res),
            rebuilt: true,
            lost: true,
        });
    }
    let mut st = engine.lock();
    if let Some(s) = st.session.as_mut() {
        s.volumes.extend(add);
    }
}

/// Copia a fonte aberta para `<dest>/<name>.img` (+ `.map`), tolerando setores ruins;
/// retoma se a cópia já existir. Usa o mesmo controle de pausa/parada da varredura.
pub fn run_image(engine: &Engine, req: &Value, emit: &dyn Fn(Value)) {
    let fail = |m: String| emit(json!({ "event": "image_error", "error": m }));
    let Some(dest) = s_str(req, "dest") else { return fail("destino ausente".into()) };
    let name = s_str(req, "name").unwrap_or("disco");
    let dest = match std::fs::canonicalize(dest) {
        Ok(d) => d,
        Err(e) => return fail(format!("destino inválido: {e}")),
    };
    if let Err(e) = owned_by_user(&dest, engine.owner.as_ref()) {
        return fail(e);
    }
    let (src, info) = {
        let mut st = engine.lock();
        let Some(o) = st.opened.as_ref() else { return fail("nenhuma fonte aberta".into()) };
        let x = (Arc::clone(&o.src), o.info.clone());
        if let Err(e) = engine.log("image_start", &json!({ "dest": display_path(&dest), "file": name })) {
            return fail(e);
        }
        st.scanning = true;
        x
    };
    engine.control.store(RUN, Ordering::SeqCst);
    let opts = rk_core::imaging::ImageOptions { owner: engine.owner.clone() };
    let mut last = std::time::Instant::now();
    let r = rk_core::imaging::create_image(src.as_ref(), &info, &dest, name, &opts, |p| {
        loop {
            match engine.control.load(Ordering::SeqCst) {
                STOP => return false,
                PAUSE => {
                    emit(json!({ "event": "paused", "done": p.finished, "total": p.total }));
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
                _ => break,
            }
        }
        if last.elapsed().as_millis() > 300 {
            emit(json!({ "event": "image_progress", "pass": p.pass, "pos": p.pos, "total": p.total,
                         "finished": p.finished, "bad": p.bad }));
            last = std::time::Instant::now();
        }
        true
    });
    let logged = match &r {
        Ok(rep) => engine.log_image(rep, emit),
        Err(e) => engine.log("image_end", &json!({ "complete": false, "error": e.to_string() })).map(|()| None),
    };
    engine.lock().scanning = false;
    engine.control.store(RUN, Ordering::SeqCst);
    match r {
        Ok(rep) => emit(json!({ "event": "image_done", "image": display_path(&rep.image), "map": display_path(&rep.map),
            "total": rep.total, "finished": rep.finished, "bad": rep.bad, "stopped": rep.stopped, "resumed": rep.resumed,
            "sha256": logged.as_ref().ok().cloned().flatten(), "case_error": logged.err() })),
        Err(e) => fail(e.to_string()),
    }
}

/// (início, tamanho, sistema de arquivos, faixas dos arquivos vivos) de um volume.
type VolInfo = (u64, u64, String, Vec<(u64, u64)>);

/// Com a varredura profunda concluída, remonta as pastas de sistemas de arquivos
/// anteriores (formatação rápida) a partir dos registros achados no caminho.
fn rebuild_formatted(engine: &Engine, src: &Arc<dyn BlockSource>) {
    let (hits, dir_hits, vols) = {
        let st = engine.lock();
        let Some(s) = st.session.as_ref() else { return };
        let Some(c) = s.carve.as_ref().filter(|c| c.done) else { return };
        let vols: Vec<VolInfo> =
            s.volumes.iter().filter(|v| !v.rebuilt || v.lost).map(|v| (v.start, v.len, v.fs.clone(), live_ranges(v))).collect();
        (c.mft_hits.clone(), c.dir_hits.clone(), vols)
    };
    // Já mostrado pela varredura normal: MFTs atuais e arquivos vivos.
    let mut exclude = Vec::new();
    // Ocupado hoje: arquivos vivos e tudo o que o $Bitmap / a FAT marcam.
    let mut used = Vec::new();
    // Geometria dos volumes FAT/exFAT atuais (absoluta).
    let mut boots = Vec::new();
    let mut known_dirs = std::collections::HashSet::new();
    for (start, len, fs, live) in &vols {
        let shift = |r: &[(u64, u64)], out: &mut Vec<(u64, u64)>| {
            out.extend(r.iter().filter_map(|&(a, b)| Some((start.checked_add(a)?, start.checked_add(b)?))));
        };
        shift(live, &mut exclude);
        shift(live, &mut used);
        let Some(sub) = SubSource::new(Arc::clone(src), *start, *len) else { continue };
        if fs == rk_fs::FsKind::Ntfs.label() {
            shift(&rk_fs::ntfs::mft_ranges(&sub), &mut exclude);
            if let Some(a) = rk_fs::ntfs::allocated_ranges(&sub) {
                shift(&a, &mut used);
            }
        } else if let Some(a) = rk_fs::fat::allocated_ranges(&sub) {
            shift(&a, &mut used);
            known_dirs.extend(rk_fs::fat::known_dir_offsets(&sub).into_iter().filter_map(|o| start.checked_add(o)));
            let mut b0 = vec![0u8; 512];
            if sub.read_exact_at(0, &mut b0).is_ok() {
                if let Some((cs, heap, count, ex)) = rk_fs::fat::boot_geometry(&b0) {
                    boots.push((cs, start.saturating_add(heap), count, ex));
                }
            }
        }
    }
    let exclude = rk_carve::merge_ranges(exclude);
    let used = rk_carve::merge_ranges(used);
    let in_use = |off: u64, len: u64| {
        let end = off.checked_add(len)?;
        let i = used.partition_point(|&(_, b)| b <= off);
        Some(used.get(i).is_some_and(|&(a, _)| a < end))
    };
    let known: Vec<(u64, u64)> = vols.iter().map(|v| (v.0, v.1)).collect();
    let found = rk_fs::ntfs::rebuild(src.as_ref(), &hits, &known, &exclude, &in_use);
    let fat_found = rk_fs::fat::rebuild(src.as_ref(), &dir_hits, &boots, &exclude, &used, &known_dirs);
    let mut st = engine.lock();
    let Some(s) = st.session.as_mut() else { return };
    s.volumes.retain(|v| !v.rebuilt || v.lost);
    for r in found {
        s.volumes.push(VolumeScan {
            label: format!("NTFS anterior à formatação (início em {})", human_offset(r.start)),
            start: r.start,
            len: r.len,
            fs: rk_fs::FsKind::Ntfs.label().into(),
            result: Some(r.result),
            rebuilt: true,
            lost: false,
        });
    }
    for (name, result) in fat_found {
        let fs = if name.starts_with("[exFAT") { rk_fs::FsKind::Exfat.label() } else { "FAT" };
        s.volumes.push(VolumeScan {
            label: format!("{fs} anterior à formatação"),
            start: 0,
            len: src.len_bytes(),
            fs: fs.into(),
            result: Some(result),
            rebuilt: true,
            lost: false,
        });
    }
}

/// Faixas (relativas ao volume) dos arquivos vivos de um volume já varrido.
fn live_ranges(v: &VolumeScan) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(r) = &v.result else { return out };
    for e in r.entries.iter().filter(|e| e.origin == Origin::Live) {
        if let rk_core::Content::Runs(runs) = &e.content {
            out.extend(runs.iter().filter_map(rk_core::Run::disk_range));
        }
    }
    out
}

fn human_offset(b: u64) -> String {
    const MIB: u64 = 1 << 20;
    if b.is_multiple_of(MIB) {
        format!("{} MiB", b / MIB)
    } else {
        format!("byte {b}")
    }
}

/// Acrescenta os arquivos de `add` (de uma retomada) ao resultado anterior,
/// reaproveitando as pastas por extensão.
fn merge_carve(base: &mut ScanResult, add: ScanResult) {
    let mut folder_of: std::collections::HashMap<String, usize> =
        base.entries.iter().filter(|e| e.is_dir && e.parent == Some(0)).map(|e| (e.name.clone(), e.id)).collect();
    if base.entries.is_empty() {
        *base = add;
        return;
    }
    for e in add.entries.iter().filter(|e| !e.is_dir) {
        let ext = add.entries.get(e.parent.unwrap_or(0)).map(|p| p.name.clone()).unwrap_or_default();
        let parent = match folder_of.get(&ext) {
            Some(&id) => id,
            None => {
                let id = base.entries.len();
                let mut d = add.entries.get(e.parent.unwrap_or(0)).cloned().unwrap_or_else(|| e.clone());
                d.id = id;
                d.parent = Some(0);
                base.entries.push(d);
                folder_of.insert(ext, id);
                id
            }
        };
        let mut n = e.clone();
        n.id = base.entries.len();
        n.parent = Some(parent);
        base.entries.push(n);
    }
    base.warnings.extend(add.warnings);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gid_roundtrip_and_rejects_garbage() {
        for g in [Gid::Vol(0, 5), Gid::Vol(3, 0), Gid::Carve(9)] {
            assert_eq!(Gid::parse(&g.fmt()), Some(g));
        }
        for bad in ["", "v", "v1", "v:1", "x1:2", "c:", "c:-1", "v1:99999999999999999999999"] {
            assert_eq!(Gid::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn windows_paths_are_shown_without_verbatim_prefix() {
        assert_eq!(display_path(Path::new(r"\\?\D:\Recuperados")), r"D:\Recuperados");
        assert_eq!(display_path(Path::new(r"\\?\UNC\srv\c\x")), r"\\srv\c\x");
        assert_eq!(display_path(Path::new(r"\\?\Volume{x}\a")), r"\\?\Volume{x}\a");
        assert_eq!(display_path(Path::new("/home/a/b")), "/home/a/b");
    }

    #[test]
    fn categories() {
        assert_eq!(category("IMG.JPG"), "fotos");
        assert_eq!(category("a.tar.gz"), "compactados");
        assert_eq!(category("semextensao"), "outros");
    }
}
