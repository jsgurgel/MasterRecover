//! Modo pericial no motor: abre o caso, registra cada ação e gera o relatório.
//!
//! A ação é registrada ANTES de começar e de novo ao terminar. Se o registro não puder ser
//! gravado, a ação não começa.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};

use rk_block::{BlockSource, SourceInfo};
use rk_core::custody::{self, Log};
use serde_json::{json, Value};

use crate::{display_path, err, owned_by_user, s_str, Engine, PAUSE, RUN, STOP};

/// Caso aberto.
pub struct Case {
    log: Log,
    id: String,
    /// SHA-256 da fonte inteira, se já calculado para a fonte aberta.
    source_sha256: Option<String>,
}

/// Caminho completo de um arquivo ou dispositivo; a descrição de um volume virtual fica igual.
fn full_path(p: &str) -> String {
    let path = Path::new(p);
    match std::path::absolute(path) {
        Ok(a) if path.exists() => display_path(&a),
        _ => p.to_string(),
    }
}

fn describe(i: &SourceInfo) -> Value {
    json!({ "path": full_path(&i.path), "model": i.model, "serial": i.serial, "size": i.len_bytes, "sector": i.logical_sector_size })
}

/// Uma falha de exportação, com textos curtos (o caminho vem do disco e pode ser enorme).
fn brief(f: &Value) -> Value {
    let cut = |k: &str| s_str(f, k).unwrap_or("").chars().take(500).collect::<String>();
    json!({ "path": cut("path"), "error": cut("error") })
}

impl Engine {
    pub(crate) fn lock_case(&self) -> MutexGuard<'_, Option<Case>> {
        self.case.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Registra uma ação; sem caso aberto, não faz nada.
    pub(crate) fn log(&self, event: &str, data: &Value) -> Result<(), String> {
        match self.lock_case().as_mut() {
            Some(c) => c.log.append(event, data).map_err(|e| format!("não foi possível gravar o registro pericial: {e}")),
            None => Ok(()),
        }
    }

    pub(crate) fn case_summary(&self) -> Value {
        self.lock_case()
            .as_ref()
            .map_or(Value::Null, |c| json!({ "id": c.id, "dir": display_path(c.log.dir()), "hashed": c.source_sha256.is_some() }))
    }

    /// Registra o resultado de uma ação que já terminou, com os campos `keys` da resposta.
    pub(crate) fn logged(&self, event: &str, resp: Value, keys: &[&str]) -> Value {
        if resp.get("ok") != Some(&json!(true)) {
            return resp;
        }
        let data: serde_json::Map<String, Value> = keys.iter().filter_map(|k| Some((k.to_string(), resp.get(*k)?.clone()))).collect();
        match self.log(event, &Value::Object(data)) {
            Ok(()) => resp,
            Err(e) => err(e),
        }
    }

    /// Abre (ou retoma) um caso na pasta `dest`, para a fonte aberta.
    pub(crate) fn case_open(&self, req: &Value) -> Value {
        let st = self.lock();
        if st.scanning {
            return err("há uma varredura em andamento");
        }
        let (Some(o), Some(s)) = (&st.opened, &st.session) else { return err("nenhuma fonte aberta") };
        let Some(dest) = s_str(req, "dest") else { return err("destino ausente") };
        let dest = match std::fs::canonicalize(dest) {
            Ok(d) => d,
            Err(e) => return err(format!("destino inválido: {e}")),
        };
        if let Err(e) = owned_by_user(&dest, self.owner.as_ref()) {
            return err(e);
        }
        if let Err(e) = rk_core::export::check_destinations(&o.info, &o.members, &dest) {
            return err(e.to_string());
        }
        let mut data = custody::case_fields(req);
        let id = s_str(&data, "case_id").unwrap_or("").to_string();
        if id.is_empty() || s_str(&data, "examiner").unwrap_or("").is_empty() {
            return err("informe o número do caso e o responsável");
        }
        let (log, old) = match Log::open(&dest, self.owner.clone()) {
            Ok(x) => x,
            Err(e) => return err(e.to_string()),
        };
        let first = old.iter().find(|r| r.event == "case_open");
        if first.is_some_and(|r| s_str(&r.data, "case_id") != Some(id.as_str())) {
            return err("esta pasta já tem o registro de outro caso; escolha outra pasta");
        }
        if let Some(m) = data.as_object_mut() {
            m.insert("app".into(), json!(format!("MasterRecover {}", env!("CARGO_PKG_VERSION"))));
            m.insert("system".into(), json!(format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)));
            m.insert("elevated".into(), json!(self.owner.is_some()));
        }
        let mut src = describe(&o.info);
        if let Some(m) = src.as_object_mut() {
            m.insert("fingerprint".into(), json!(s.fingerprint));
            m.insert("unlocked".into(), json!(s.unlocked));
            m.insert("raid".into(), json!(s.raid));
            m.insert("lv".into(), json!(s.lv));
            if o.members.iter().any(|x| x.path != o.info.path) {
                m.insert("members".into(), o.members.iter().map(describe).collect());
            }
            // Só o que se aplica a esta fonte.
            m.retain(|_, v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
        }
        let mut slot = self.lock_case();
        let mut c = Case { log, id, source_sha256: None };
        let r =
            c.log.append(if first.is_some() { "case_resume" } else { "case_open" }, &data).and_then(|()| c.log.append("source_open", &src));
        if let Err(e) = r {
            return err(format!("não foi possível gravar o registro pericial: {e}"));
        }
        let resp = json!({ "ok": true, "id": c.id, "log": display_path(&c.log.path()), "resumed": first.is_some() });
        *slot = Some(c);
        resp
    }

    /// Relatório de cadeia de custódia, na pasta do caso.
    pub(crate) fn case_report(&self) -> Value {
        let mut slot = self.lock_case();
        let Some(c) = slot.as_mut() else { return err("nenhum caso aberto") };
        let r = custody::report_html(&mut c.log, env!("CARGO_PKG_VERSION")).and_then(|html| {
            let name = format!("{}.html", rk_core::i18n::tr("cadeia-de-custodia"));
            let (file, sum) = c.log.create(&name, |w| w.write_all(html.as_bytes()))?;
            c.log.append("case_report", &json!({ "file": file, "file_sha256": sum }))?;
            Ok(file)
        });
        match r {
            Ok(f) => json!({ "ok": true, "path": display_path(&c.log.dir().join(f)), "last_hash": c.log.last_hash() }),
            Err(e) => err(e.to_string()),
        }
    }

    /// Exportação; no modo pericial, com o SHA-256 de cada arquivo num manifesto.
    pub(crate) fn export_logged(&self, req: &Value) -> Value {
        if self.lock_case().is_none() {
            return self.export(req, &mut None);
        }
        let n = req.get("ids").and_then(Value::as_array).map_or(0, Vec::len);
        if let Err(e) = self.log("export_start", &json!({ "dest": s_str(req, "dest"), "requested": n })) {
            return err(e);
        }
        let mut list = Some(Vec::new());
        let mut resp = self.export(req, &mut list);
        let list = list.unwrap_or_default();
        let failed = resp.get("failed").and_then(Value::as_array);
        let mut data = json!({
            "dest": resp.get("dest"), "exported": list.len(), "bytes": list.iter().map(|x| x.size).sum::<u64>(),
            "failed": failed.map_or(0, Vec::len),
            "failures": failed.map(|f| f.iter().take(100).map(brief).collect::<Vec<_>>()).unwrap_or_default(),
            "error": resp.get("error"),
        });
        let mut slot = self.lock_case();
        let Some(c) = slot.as_mut() else { return resp };
        let r = (|| {
            if !list.is_empty() {
                let (name, sum) = c.log.create("exportacao.jsonl", |w| {
                    for x in &list {
                        serde_json::to_writer(&mut *w, x)?;
                        w.write_all(b"\n")?;
                    }
                    Ok(())
                })?;
                if let Some(m) = data.as_object_mut() {
                    m.insert("manifest".into(), json!(name));
                    m.insert("manifest_sha256".into(), json!(sum));
                }
            }
            if let Some(m) = data.as_object_mut() {
                m.retain(|_, v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
            }
            c.log.append("export_end", &data)
        })();
        if let (Err(e), Some(m)) = (r, resp.as_object_mut()) {
            // Os arquivos já foram gravados: avisa sem esconder o resultado.
            m.insert("case_error".into(), json!(format!("não foi possível gravar o registro pericial: {e}")));
        }
        resp
    }

    /// Fim da cópia para imagem: registra e calcula o hash da imagem gravada.
    pub(crate) fn log_image(&self, rep: &rk_core::imaging::ImageReport, emit: &dyn Fn(Value)) -> Result<Option<String>, String> {
        if self.lock_case().is_none() {
            return Ok(None);
        }
        self.log(
            "image_end",
            &json!({ "complete": !rep.stopped, "image": display_path(&rep.image), "map": display_path(&rep.map),
                     "finished": rep.finished, "unreadable": rep.bad, "resumed": rep.resumed }),
        )?;
        if rep.stopped {
            return Ok(None);
        }
        let sum = custody::hash_image(&rep.image, self.owner.as_ref(), self.ticker(emit)).map_err(|e| e.to_string())?;
        let Some(sum) = sum else { return Ok(None) };
        let same = self.lock_case().as_ref().and_then(|c| c.source_sha256.as_ref().map(|s| *s == sum));
        let mut data = json!({ "image": display_path(&rep.image), "sha256": sum });
        if let (Some(b), Some(m)) = (same, data.as_object_mut()) {
            m.insert("matches_source".into(), json!(b));
        }
        self.log("image_hash", &data)?;
        Ok(Some(sum))
    }

    /// Progresso do cálculo de hash, respeitando pausa e parada.
    fn ticker<'a>(&'a self, emit: &'a dyn Fn(Value)) -> impl FnMut(u64, u64) -> bool + 'a {
        let mut last = std::time::Instant::now();
        move |done, total| {
            loop {
                match self.control.load(Ordering::SeqCst) {
                    STOP => return false,
                    PAUSE => {
                        emit(json!({ "event": "paused", "done": done, "total": total }));
                        std::thread::sleep(std::time::Duration::from_millis(300));
                    }
                    _ => break,
                }
            }
            if last.elapsed().as_millis() > 300 {
                emit(json!({ "event": "hash_progress", "done": done, "total": total }));
                last = std::time::Instant::now();
            }
            true
        }
    }
}

/// SHA-256 da fonte aberta inteira, com eventos. Roda numa thread própria.
pub fn run_hash(engine: &Engine, emit: &dyn Fn(Value)) {
    let fail = |m: String| emit(json!({ "event": "hash_error", "error": m }));
    let src: Arc<dyn BlockSource> = {
        let mut st = engine.lock();
        let Some(o) = st.opened.as_ref() else { return fail("nenhuma fonte aberta".into()) };
        let src = Arc::clone(&o.src);
        if let Err(e) = engine.log("hash_start", &json!({ "path": full_path(&o.info.path), "size": o.info.len_bytes })) {
            return fail(e);
        }
        st.scanning = true;
        src
    };
    engine.control.store(RUN, Ordering::SeqCst);
    let r = custody::hash_source(src.as_ref(), engine.ticker(emit));
    let logged = match &r {
        Some(h) => {
            engine.log("source_hash", &json!({ "complete": true, "sha256": h.sha256, "unreadable": h.unreadable, "ranges": h.ranges }))
        }
        None => engine.log("source_hash", &json!({ "complete": false })),
    };
    if let (Some(h), Some(c)) = (&r, engine.lock_case().as_mut()) {
        c.source_sha256 = Some(h.sha256.clone());
    }
    engine.lock().scanning = false;
    engine.control.store(RUN, Ordering::SeqCst);
    if let Err(e) = logged {
        return fail(e);
    }
    match r {
        Some(h) => emit(json!({ "event": "hash_done", "stopped": false, "sha256": h.sha256, "unreadable": h.unreadable })),
        None => emit(json!({ "event": "hash_done", "stopped": true })),
    }
}

/// Confere uma pasta de caso (linha de comando).
pub fn check(dir: &Path, files: bool) -> Result<custody::Check, String> {
    custody::check_case(dir, files).map_err(|e| e.to_string())
}
