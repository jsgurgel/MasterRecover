//! Modo pericial: registro de ações encadeado por hash, SHA-256 da fonte e relatório de
//! cadeia de custódia.
//!
//! O registro (`registro-pericial.jsonl`) é texto, uma ação por linha, e só cresce. O campo
//! `hash` é o SHA-256 dos bytes da própria linha antes de `,"hash":"`, e `prev` repete o
//! `hash` da linha anterior: mudar, tirar ou trocar a ordem de uma linha quebra a corrente.
//! Isso acusa alteração, mas não impede que alguém refaça o registro inteiro: por isso o
//! relatório mostra o último hash, que deve ser anotado fora do computador.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rk_block::{BlockSource, Owner};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::export::{create_unique, give_to_owner, sanitize_component, ExportError, ExportOptions};
use crate::i18n::tr;
use crate::imaging::{open_existing, ImageOptions};
use crate::report::{esc, utc};

pub const LOG_NAME: &str = "registro-pericial.jsonl";
/// Maior registro e maior linha aceitos ao reabrir.
const MAX_LOG: u64 = 256 << 20;
const MAX_LINE: usize = 1 << 20;
/// Teto de arquivos listados no relatório (o manifesto tem todos).
const MAX_FILES: usize = 100_000;
const MARK: &str = ",\"hash\":\"";

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len().saturating_mul(2)), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn invalid(m: impl Into<String>) -> ExportError {
    ExportError::Io(io::Error::new(io::ErrorKind::InvalidData, m.into()))
}

/// Uma ação registrada.
#[derive(Debug, Clone)]
pub struct Record {
    pub seq: u64,
    /// Segundos Unix (UTC), pelo relógio do computador.
    pub time: i64,
    pub event: String,
    pub data: Value,
    pub hash: String,
}

/// Confere a corrente inteira. O erro diz a primeira linha (a partir de 1) que não confere.
pub fn verify(text: &[u8]) -> Result<Vec<Record>, String> {
    let mut out: Vec<Record> = Vec::new();
    let mut prev = "0".repeat(64);
    let mut rest = text;
    while !rest.is_empty() {
        let n = out.len().saturating_add(1);
        let broken = |why: &str| format!("registro alterado ou danificado na linha {n}: {why}");
        let end = rest.iter().position(|&b| b == b'\n').ok_or_else(|| broken("linha incompleta"))?;
        let (line, tail) = rest.split_at_checked(end).ok_or_else(|| broken("linha incompleta"))?;
        rest = tail.get(1..).unwrap_or_default();
        if line.len() > MAX_LINE {
            return Err(broken("linha grande demais"));
        }
        // O fim da linha tem tamanho fixo: ,"hash":"<64 hex>"}
        let cut = line.len().checked_sub(MARK.len().saturating_add(66)).ok_or_else(|| broken("formato"))?;
        let (body, seal) = line.split_at_checked(cut).ok_or_else(|| broken("formato"))?;
        let hash = std::str::from_utf8(seal)
            .ok()
            .and_then(|s| s.strip_prefix(MARK)?.strip_suffix("\"}"))
            .filter(|h| is_sha256(h))
            .ok_or_else(|| broken("formato"))?;
        if hex(&Sha256::digest(body)) != hash {
            return Err(broken("o hash não confere"));
        }
        let v: Value = serde_json::from_slice(line).map_err(|_| broken("formato"))?;
        if v.get("seq").and_then(Value::as_u64) != Some(n as u64) {
            return Err(broken("numeração fora de ordem"));
        }
        if v.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(broken("não continua a linha anterior"));
        }
        prev = hash.to_string();
        out.push(Record {
            seq: n as u64,
            time: v.get("time").and_then(Value::as_i64).ok_or_else(|| broken("formato"))?,
            event: v.get("event").and_then(Value::as_str).ok_or_else(|| broken("formato"))?.to_string(),
            data: v.get("data").cloned().unwrap_or(Value::Null),
            hash: prev.clone(),
        });
    }
    Ok(out)
}

/// Registro aberto para acrescentar ações.
pub struct Log {
    file: File,
    dir: PathBuf,
    len: u64,
    seq: u64,
    prev: String,
    owner: Option<Owner>,
}

impl Log {
    /// Cria o registro em `dir` ou, se já existe, confere a corrente e continua nele.
    /// Devolve as ações já registradas. `dir` precisa ter sido conferido pelo chamador.
    pub fn open(dir: &Path, owner: Option<Owner>) -> Result<(Log, Vec<Record>), ExportError> {
        let md = fs::symlink_metadata(dir)?;
        if !md.is_dir() {
            return Err(ExportError::UnsafeDestination(dir.to_path_buf()));
        }
        let path = dir.join(LOG_NAME);
        if fs::symlink_metadata(&path).is_ok() {
            let file = open_existing(&path, &ImageOptions { owner: owner.clone() })?;
            let mut log = Log { file, dir: dir.to_path_buf(), len: 0, seq: 0, prev: "0".repeat(64), owner };
            log.len = log.file.metadata()?.len();
            let old = log.records()?;
            log.seq = old.len() as u64;
            if let Some(r) = old.last() {
                log.prev.clone_from(&r.hash);
            }
            return Ok((log, old));
        }
        let file = crate::imaging::open_new(&path)?;
        give_to_owner(&path, &ExportOptions { owner: owner.clone(), ..Default::default() })?;
        Ok((Log { file, dir: dir.to_path_buf(), len: 0, seq: 0, prev: "0".repeat(64), owner }, Vec::new()))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(LOG_NAME)
    }

    /// Último hash da corrente.
    pub fn last_hash(&self) -> &str {
        &self.prev
    }

    /// Relê do disco e confere tudo.
    pub fn records(&mut self) -> Result<Vec<Record>, ExportError> {
        if self.file.metadata()?.len() > MAX_LOG {
            return Err(invalid("registro grande demais"));
        }
        self.file.seek(SeekFrom::Start(0))?;
        let mut v = Vec::new();
        Read::by_ref(&mut self.file).take(MAX_LOG).read_to_end(&mut v)?;
        verify(&v).map_err(invalid)
    }

    /// Acrescenta uma ação e só volta com ela gravada no disco.
    pub fn append(&mut self, event: &str, data: &Value) -> Result<(), ExportError> {
        // Outro programa mexeu no arquivo desde a última gravação: não continua por cima.
        if self.file.metadata()?.len() != self.len {
            return Err(invalid("o registro pericial foi modificado por outro programa"));
        }
        let seq = self.seq.saturating_add(1);
        let t = now();
        let body = format!(
            "{{\"seq\":{seq},\"time\":{t},\"utc\":\"{}Z\",\"event\":{},\"data\":{data},\"prev\":\"{}\"",
            utc(t).replace(' ', "T"),
            Value::from(event),
            self.prev
        );
        let hash = hex(&Sha256::digest(body.as_bytes()));
        let line = format!("{body}{MARK}{hash}\"}}\n");
        if line.len() > MAX_LINE {
            return Err(invalid("ação grande demais para o registro"));
        }
        self.file.seek(SeekFrom::Start(self.len))?;
        self.file.write_all(line.as_bytes())?;
        self.file.sync_data()?;
        self.len = self.len.saturating_add(line.len() as u64);
        self.seq = seq;
        self.prev = hash;
        Ok(())
    }

    /// Cria um arquivo novo na pasta do caso (nunca sobrescreve) com o conteúdo que `fill`
    /// escrever; devolve o nome e o SHA-256.
    pub fn create(&self, name: &str, fill: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<(String, String), ExportError> {
        let (p, f) = create_unique(&self.dir, &sanitize_component(name))?;
        give_to_owner(&p, &ExportOptions { owner: self.owner.clone(), ..Default::default() })?;
        let mut w = HashWriter::new(BufWriter::new(f));
        fill(&mut w)?;
        let (w, sum) = w.finish();
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok((p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), sum))
    }
}

/// Repassa a gravação e calcula o SHA-256 do que passou.
pub struct HashWriter<W: Write> {
    inner: W,
    h: Sha256,
}

impl<W: Write> HashWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, h: Sha256::new() }
    }
    pub fn finish(self) -> (W, String) {
        (self.inner, hex(&self.h.finalize()))
    }
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.h.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// SHA-256 de uma fonte inteira.
#[derive(Debug, Clone, Default)]
pub struct SourceHash {
    pub sha256: String,
    /// Bytes ilegíveis, que entraram na conta como zeros.
    pub unreadable: u64,
    /// Primeiros trechos ilegíveis (posição, tamanho).
    pub ranges: Vec<(u64, u64)>,
}

/// Lê a fonte do começo ao fim. Setor ilegível conta como zeros (como na cópia para
/// imagem) e é informado. `progress(feito, total)` devolve `false` para parar (`None`).
pub fn hash_source(src: &dyn BlockSource, mut progress: impl FnMut(u64, u64) -> bool) -> Option<SourceHash> {
    let total = src.len_bytes();
    let sector = u64::from(src.sector_size()).clamp(512, 65536);
    let mut buf = vec![0u8; 1 << 20];
    let mut h = Sha256::new();
    let mut out = SourceHash::default();
    let mut pos = 0u64;
    while pos < total {
        if !progress(pos, total) {
            return None;
        }
        let n = usize::try_from(total.saturating_sub(pos)).unwrap_or(usize::MAX).min(buf.len());
        let part = buf.get_mut(..n)?;
        if src.read_exact_at(pos, part).is_err() {
            let mut at = pos;
            for s in part.chunks_mut(usize::try_from(sector).unwrap_or(512)) {
                let len = s.len() as u64;
                if src.read_exact_at(at, s).is_err() {
                    s.fill(0);
                    out.unreadable = out.unreadable.saturating_add(len);
                    let room = out.ranges.len() < 1000;
                    match out.ranges.last_mut() {
                        Some(r) if r.0.saturating_add(r.1) == at => r.1 = r.1.saturating_add(len),
                        _ if room => out.ranges.push((at, len)),
                        _ => {}
                    }
                    // Cada setor ruim pode levar segundos: a parada continua respondendo.
                    if !progress(at, total) {
                        return None;
                    }
                }
                at = at.saturating_add(len);
            }
        }
        h.update(part);
        pos = pos.saturating_add(n as u64);
    }
    let _ = progress(total, total);
    out.sha256 = hex(&h.finalize());
    Some(out)
}

/// Abre um arquivo da pasta do caso citado pelo registro: só o nome, sem pastas nem links.
fn case_file(dir: &Path, name: &str, owner: Option<&Owner>) -> Result<File, ExportError> {
    if name.is_empty() || sanitize_component(name) != name {
        return Err(invalid("nome de arquivo inválido no registro"));
    }
    open_existing(&dir.join(name), &ImageOptions { owner: owner.cloned() })
}

fn hash_reader(mut r: impl Read) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(hex(&h.finalize())),
            Ok(n) => h.update(buf.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// SHA-256 de uma imagem já copiada, com as mesmas conferências da retomada da cópia.
pub fn hash_image(path: &Path, owner: Option<&Owner>, mut progress: impl FnMut(u64, u64) -> bool) -> Result<Option<String>, ExportError> {
    let mut f = open_existing(path, &ImageOptions { owner: owner.cloned() })?;
    let total = f.metadata()?.len();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    loop {
        if !progress(done, total) {
            return Ok(None);
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(Some(hex(&h.finalize())));
        }
        h.update(buf.get(..n).unwrap_or_default());
        done = done.saturating_add(n as u64);
    }
}

/// Uma linha do manifesto de uma exportação.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Exported {
    pub sha256: String,
    pub size: u64,
    /// Onde foi gravado.
    pub file: String,
    /// Caminho dentro da fonte.
    pub evidence: String,
    pub origin: String,
    pub mtime: Option<i64>,
}

/// Lê o manifesto `name` e confere o SHA-256 dele com o do registro.
fn manifest(dir: &Path, name: &str, sha: &str, owner: Option<&Owner>, max: usize) -> Result<Vec<Exported>, String> {
    let mut f = case_file(dir, name, owner).map_err(|e| format!("{name}: {e}"))?;
    if hash_reader(&mut f).map_err(|e| format!("{name}: {e}"))? != sha {
        return Err(format!("{name}: o hash não confere"));
    }
    f.seek(SeekFrom::Start(0)).map_err(|e| format!("{name}: {e}"))?;
    let mut out = Vec::new();
    let mut r = BufReader::new(f);
    while out.len() < max {
        let mut line = Vec::new();
        let n = Read::by_ref(&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut line).map_err(|e| format!("{name}: {e}"))?;
        if n == 0 {
            break;
        }
        out.push(serde_json::from_slice(&line).map_err(|_| format!("{name}: formato"))?);
    }
    Ok(out)
}

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Arquivo da pasta do caso citado por uma ação: (nome, SHA-256).
fn attached(r: &Record) -> Option<(&str, &str)> {
    let key = match r.event.as_str() {
        "export_end" => "manifest",
        "case_report" => "file",
        _ => return None,
    };
    let (n, s) = (field(&r.data, key), field(&r.data, &format!("{key}_sha256")));
    (!n.is_empty()).then_some((n, s))
}

/// Resultado da conferência de uma pasta de caso.
#[derive(Debug, Default)]
pub struct Check {
    pub records: usize,
    pub last_hash: String,
    /// Arquivos exportados conferidos e iguais ao manifesto.
    pub files_ok: usize,
    pub problems: Vec<String>,
}

/// Confere a corrente, os manifestos, os relatórios e, com `files`, cada arquivo exportado.
pub fn check_case(dir: &Path, files: bool) -> Result<Check, ExportError> {
    let (mut log, recs) = match fs::symlink_metadata(dir.join(LOG_NAME)) {
        Ok(_) => Log::open(dir, None)?,
        Err(e) => return Err(e.into()),
    };
    let _ = log.records()?;
    let mut c = Check { records: recs.len(), last_hash: log.prev.clone(), ..Default::default() };
    for w in recs.windows(2) {
        if let [a, b] = w {
            if b.time < a.time {
                c.problems.push(format!("o relógio do computador voltou entre as ações {} e {}", a.seq, b.seq));
            }
        }
    }
    for r in &recs {
        let Some((name, sha)) = attached(r) else { continue };
        if r.event == "case_report" {
            match case_file(dir, name, None).map_err(|e| e.to_string()).and_then(|f| hash_reader(f).map_err(|e| e.to_string())) {
                Ok(s) if s == sha => {}
                Ok(_) => c.problems.push(format!("{name}: o hash não confere")),
                Err(e) => c.problems.push(format!("{name}: {e}")),
            }
            continue;
        }
        match manifest(dir, name, sha, None, usize::MAX) {
            Err(e) => c.problems.push(e),
            Ok(list) if files => {
                for x in list {
                    match File::open(&x.file).and_then(hash_reader) {
                        Ok(s) if s == x.sha256 => c.files_ok = c.files_ok.saturating_add(1),
                        Ok(_) => c.problems.push(format!("{}: o hash não confere", x.file)),
                        Err(e) => c.problems.push(format!("{}: {e}", x.file)),
                    }
                }
            }
            Ok(_) => {}
        }
    }
    Ok(c)
}

fn event_label(e: &str) -> &str {
    match e {
        "case_open" => "Caso aberto",
        "case_resume" => "Caso retomado",
        "source_open" => "Fonte aberta (somente leitura)",
        "hash_start" => "Cálculo do hash da fonte iniciado",
        "source_hash" => "Hash da fonte calculado",
        "scan_start" => "Varredura iniciada",
        "scan_end" => "Varredura terminada",
        "export_start" => "Recuperação iniciada",
        "export_end" => "Recuperação terminada",
        "image_start" => "Cópia para imagem iniciada",
        "image_end" => "Cópia para imagem terminada",
        "image_hash" => "Hash da imagem calculado",
        "list_report" => "Relatório de arquivos criado",
        "volume_scan" => "Volume analisado num offset",
        "session_save" => "Sessão salva",
        "case_report" => "Relatório de custódia criado",
        other => other,
    }
}

fn key_label(k: &str) -> &str {
    match k {
        "case_id" => "Caso",
        "examiner" => "Responsável",
        "evidence" => "Evidência",
        "notes" => "Observações",
        "app" => "Programa",
        "system" => "Sistema",
        "elevated" => "Com privilégios",
        "path" => "Caminho",
        "model" => "Modelo",
        "serial" => "Número de série",
        "size" => "Tamanho (bytes)",
        "sector" => "Setor (bytes)",
        "fingerprint" => "Identificação (SHA-256 do primeiro e do último MiB)",
        "members" => "Discos membros",
        "raid" => "RAID",
        "lv" => "Volume lógico",
        "unlocked" => "Volume decifrado (início)",
        "sha256" => "SHA-256",
        "unreadable" => "Bytes ilegíveis (contados como zeros)",
        "ranges" => "Trechos ilegíveis",
        "complete" => "Completo",
        "matches_source" => "Igual ao hash da fonte",
        "deep" => "Varredura profunda",
        "files" => "Arquivos",
        "lost" => "Excluídos",
        "requested" => "Pedidos",
        "exported" => "Recuperados",
        "bytes" => "Bytes",
        "failed" => "Falhas",
        "failures" => "Primeiras falhas",
        "dest" => "Destino",
        "manifest" => "Manifesto",
        "manifest_sha256" => "SHA-256 do manifesto",
        "file" => "Arquivo",
        "file_sha256" => "SHA-256 do arquivo",
        "image" => "Imagem",
        "map" => "Mapa",
        "finished" => "Bytes copiados",
        "resumed" => "Retomada",
        "rows" => "Linhas",
        "offset" => "Offset",
        "fs" => "Sistema de arquivos",
        "error" => "Erro",
        other => other,
    }
}

/// Valor para leitura. Só mensagens do programa (`error`) são traduzidas: nomes, caminhos
/// e o que a pessoa digitou aparecem exatamente como estão no registro.
fn show(k: &str, v: &Value) -> String {
    match v {
        Value::String(s) if k == "error" => tr(s),
        Value::String(s) => s.clone(),
        Value::Bool(b) => tr(if *b { "sim" } else { "não" }),
        Value::Null => String::new(),
        Value::Array(a) => a.iter().map(|x| show(k, x)).collect::<Vec<_>>().join("; "),
        Value::Object(o) => o
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| format!("{}: {}", tr(key_label(k)), show(k, v)))
            .collect::<Vec<_>>()
            .join(", "),
        n => n.to_string(),
    }
}

/// Relatório de cadeia de custódia (HTML sem scripts; todo texto escapado). Relê e confere
/// o registro e os manifestos na hora.
pub fn report_html(log: &mut Log, app: &str) -> Result<String, ExportError> {
    let recs = log.records()?;
    let dir = log.dir.clone();
    let owner = log.owner.clone();
    let mut s = String::new();
    let p = |s: &mut String, t: &str| s.push_str(t);
    p(&mut s, &format!("<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\">", crate::i18n::lang().code()));
    p(&mut s, "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
    p(&mut s, &format!("<title>{}</title><style>", esc(&tr("Cadeia de custódia"))));
    p(&mut s, "body{font-family:system-ui,sans-serif;margin:24px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:24px}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f3f3f3;overflow-wrap:normal}td.n{white-space:nowrap}.w{background:#fff4e5;border-left:4px solid #e69500;padding:6px 10px;margin:6px 0}.ok{background:#eaf6ec;border-left:4px solid #2e8b57;padding:6px 10px;margin:6px 0}code{font-size:11px;overflow-wrap:anywhere}.muted{color:#666}dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}.sig{margin-top:48px;display:flex;gap:48px}.sig div{border-top:1px solid #222;flex:1;padding-top:4px}</style></head><body>\n");
    p(&mut s, &format!("<h1>{}</h1>\n<dl>", esc(&tr("Relatório de cadeia de custódia — MasterRecover"))));
    let dl = |s: &mut String, k: &str, v: &str| {
        if !v.is_empty() {
            s.push_str(&format!("<dt>{}</dt><dd>{}</dd>", esc(&tr(k)), esc(v)));
        }
    };
    if let Some(c) = recs.iter().find(|r| r.event == "case_open") {
        for k in ["case_id", "examiner", "evidence", "notes"] {
            dl(&mut s, key_label(k), field(&c.data, k));
        }
        dl(&mut s, "Aberto em", &format!("{} UTC", utc(c.time)));
    }
    dl(&mut s, "Gerado em", &format!("{} UTC", utc(now())));
    dl(&mut s, "Versão", app);
    p(&mut s, "</dl>\n");
    p(&mut s, &format!("<div class=\"ok\">{}</div>\n", esc(&tr("O registro de ações foi relido e a corrente de hashes confere."))));

    p(&mut s, &format!("<h2>{}</h2>\n", esc(&tr("Fontes examinadas"))));
    for r in recs.iter().filter(|r| matches!(r.event.as_str(), "source_open" | "source_hash" | "image_hash")) {
        p(&mut s, &format!("<h3>{} — {} UTC</h3><dl>", esc(&tr(event_label(&r.event))), utc(r.time)));
        for (k, v) in r.data.as_object().into_iter().flatten() {
            dl(&mut s, key_label(k), &show(k, v));
        }
        p(&mut s, "</dl>\n");
    }
    if !recs.iter().any(|r| r.event == "source_hash") {
        p(&mut s, &format!("<div class=\"w\">{}</div>\n", esc(&tr("O hash da fonte inteira não foi calculado neste caso."))));
    }

    let mut files = Vec::new();
    let mut total = 0u64;
    for r in recs.iter().filter(|r| r.event == "export_end") {
        total = total.saturating_add(r.data.get("exported").and_then(Value::as_u64).unwrap_or(0));
        let Some((name, sha)) = attached(r) else { continue };
        match manifest(&dir, name, sha, owner.as_ref(), MAX_FILES.saturating_sub(files.len())) {
            Ok(l) => files.extend(l),
            Err(e) => p(&mut s, &format!("<div class=\"w\">{}</div>\n", esc(&tr(&e)))),
        }
    }
    p(&mut s, &format!("<h2>{}</h2>\n", esc(&tr("Arquivos recuperados"))));
    if files.is_empty() {
        p(&mut s, &format!("<p class=\"muted\">{}</p>\n", esc(&tr("Nenhum arquivo foi recuperado neste caso."))));
    } else {
        p(&mut s, "<table><thead><tr>");
        for h in ["Caminho na fonte", "Arquivo gravado", "Tamanho", "Modificado (UTC)", "Origem", "SHA-256"] {
            p(&mut s, &format!("<th>{}</th>", esc(&tr(h))));
        }
        p(&mut s, "</tr></thead><tbody>\n");
        let shown = files.len() as u64;
        for f in &files {
            p(
                &mut s,
                &format!(
                    "<tr><td>{}</td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                    esc(&f.evidence),
                    esc(&f.file),
                    f.size,
                    esc(&f.mtime.map(utc).unwrap_or_default()),
                    esc(&tr(&f.origin)),
                    esc(&f.sha256)
                ),
            );
        }
        p(&mut s, "</tbody></table>\n");
        if total > shown {
            let note = tr(&format!("Mostrando {shown} de {total} arquivos; os manifestos na pasta do caso têm a lista completa."));
            p(&mut s, &format!("<p class=\"muted\">{}</p>\n", esc(&note)));
        }
    }

    p(&mut s, &format!("<h2>{}</h2>\n<table><thead><tr><th>#</th>", esc(&tr("Ações registradas"))));
    for h in ["Data (UTC)", "Ação", "Detalhes", "Hash"] {
        p(&mut s, &format!("<th>{}</th>", esc(&tr(h))));
    }
    p(&mut s, "</tr></thead><tbody>\n");
    for r in &recs {
        p(
            &mut s,
            &format!(
                "<tr><td>{}</td><td class=\"n\">{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>\n",
                r.seq,
                utc(r.time),
                esc(&tr(event_label(&r.event))),
                esc(&show("", &r.data)),
                r.hash
            ),
        );
    }
    p(&mut s, "</tbody></table>\n");
    p(&mut s, &format!("<h2>{}</h2>\n<p>{}</p>\n<p><code>{}</code></p>\n", esc(&tr("Conferência")), esc(&tr("Anote este hash fora do computador (no laudo impresso, por exemplo). Com ele, qualquer mudança posterior no registro é percebida:")), log.prev));
    for t in [
        "As datas vêm do relógio deste computador.",
        "A fonte foi aberta somente para leitura; isso não substitui um bloqueador de escrita físico, porque o sistema operacional pode acessar o disco por conta própria.",
        "Este relatório documenta o uso do programa. Ele não substitui os procedimentos periciais exigidos pela lei nem a validação da ferramenta por um perito.",
    ] {
        p(&mut s, &format!("<p class=\"muted\">{}</p>\n", esc(&tr(t))));
    }
    p(
        &mut s,
        &format!(
            "<div class=\"sig\"><div>{}</div><div>{}</div></div>\n</body></html>\n",
            esc(&tr("Responsável")),
            esc(&tr("Data e assinatura"))
        ),
    );
    Ok(s)
}

/// Campos do caso vindos da interface: sem caracteres de controle e com tamanho limitado.
pub fn case_fields(req: &Value) -> Value {
    let f = |k: &str, max: usize| req.get(k).and_then(Value::as_str).map(|s| rk_block::util::sanitize_display(s, max)).unwrap_or_default();
    json!({ "case_id": f("case_id", 120), "examiner": f("examiner", 200), "evidence": f("evidence", 300), "notes": f("notes", 2000) })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-custody-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn any_change_breaks_the_chain() {
        let d = dir("chain");
        let (mut log, old) = Log::open(&d, None).unwrap();
        assert!(old.is_empty());
        log.append("case_open", &json!({ "case_id": "1,\"hash\":\"x", "notes": "linha\nnova \u{202e}" })).unwrap();
        log.append("scan_start", &json!({ "deep": true })).unwrap();
        log.append("scan_end", &json!({ "files": 3 })).unwrap();
        let text = fs::read(log.path()).unwrap();
        assert_eq!(verify(&text).unwrap().len(), 3);
        // Qualquer byte trocado é percebido.
        for i in 0..text.len() {
            let mut t = text.clone();
            t[i] ^= 1;
            assert!(verify(&t).is_err(), "byte {i}");
        }
        // Linha tirada do meio ou do começo, trocada de lugar ou cortada.
        let l: Vec<&[u8]> = text.split_inclusive(|&b| b == b'\n').collect();
        for t in [[l[0], l[2]].concat(), [l[1], l[2]].concat(), [l[0], l[2], l[1]].concat(), text[..text.len() - 1].to_vec()] {
            assert!(verify(&t).is_err());
        }
        // Reabrir continua a corrente.
        drop(log);
        let (mut log, old) = Log::open(&d, None).unwrap();
        assert_eq!(old.len(), 3);
        log.append("case_resume", &json!({})).unwrap();
        assert_eq!(log.records().unwrap().len(), 4);
        // Alguém escreve por fora com o registro aberto.
        fs::OpenOptions::new().append(true).open(log.path()).unwrap().write_all(b"x\n").unwrap();
        assert!(log.append("scan_start", &json!({})).is_err());
        assert!(Log::open(&d, None).is_err(), "registro adulterado não é retomado");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn report_escapes_and_manifest_is_checked() {
        let d = dir("report");
        let out = d.join("a.txt");
        fs::write(&out, b"abc").unwrap();
        let (mut log, _) = Log::open(&d, None).unwrap();
        log.append("case_open", &case_fields(&json!({ "case_id": "<script>x</script>", "examiner": "Fulano\u{7}" }))).unwrap();
        let x = Exported {
            sha256: hex(&Sha256::digest(b"abc")),
            size: 3,
            file: out.display().to_string(),
            evidence: "<img src=x>/a.txt".into(),
            origin: "excluído".into(),
            mtime: Some(0),
        };
        let (name, sum) = log.create("exportacao.jsonl", |w| writeln!(w, "{}", serde_json::to_string(&x)?)).unwrap();
        log.append("export_end", &json!({ "exported": 1, "manifest": name, "manifest_sha256": sum })).unwrap();
        let h = report_html(&mut log, "teste").unwrap();
        assert!(!h.contains("<script>") && !h.contains("<img"));
        assert!(h.contains("&lt;img src=x&gt;/a.txt") && h.contains(&x.sha256) && h.contains(log.last_hash()));
        let c = check_case(&d, true).unwrap();
        assert_eq!((c.files_ok, c.problems.len(), c.records), (1, 0, 2), "{c:?}");
        fs::write(&out, b"abd").unwrap();
        assert_eq!(check_case(&d, true).unwrap().problems.len(), 1);
        fs::write(d.join(&name), b"{}\n").unwrap();
        assert_eq!(check_case(&d, false).unwrap().problems.len(), 1);
        assert!(report_html(&mut log, "teste").unwrap().contains("class=\"w\""));
        // Nome de manifesto que tentaria sair da pasta.
        log.append("export_end", &json!({ "exported": 1, "manifest": "../x", "manifest_sha256": sum })).unwrap();
        assert_eq!(check_case(&d, false).unwrap().problems.len(), 2);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unreadable_sectors_count_as_zeros() {
        struct Bad;
        impl BlockSource for Bad {
            fn sector_size(&self) -> u32 {
                512
            }
            fn len_bytes(&self) -> u64 {
                3 << 20
            }
            fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, rk_block::ReadError> {
                let end = off + buf.len() as u64;
                if off < 1_049_600 && end > 1_048_576 + 512 {
                    return Err(rk_block::ReadError::Io { offset: off, source: io::Error::other("ruim") });
                }
                buf.fill(7);
                Ok(buf.len())
            }
            fn info(&self) -> rk_block::SourceInfo {
                unreachable!()
            }
        }
        let h = hash_source(&Bad, |_, _| true).unwrap();
        assert_eq!((h.unreadable, h.ranges.as_slice()), (512, &[(1_049_088, 512)][..]));
        let mut want = vec![7u8; 3 << 20];
        want[1_049_088..1_049_600].fill(0);
        assert_eq!(h.sha256, hex(&Sha256::digest(&want)));
        assert!(hash_source(&Bad, |_, _| false).is_none());
    }
}
