//! Relatório da varredura em HTML (para ler/imprimir) e CSV (para planilhas).
//!
//! Nomes de arquivos vêm do disco e podem ser hostis: no HTML todo texto é escapado e a
//! página não tem script nem recurso externo; no CSV, células que começariam uma
//! fórmula (=, +, -, @, tab, CR) ganham um apóstrofo (injeção de fórmulas no Excel).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::export::{sanitize_component, ExportError, ExportOptions};
use crate::i18n::tr;

/// Uma linha do relatório.
#[derive(Debug, Clone)]
pub struct Row {
    pub path: String,
    pub size: u64,
    pub mtime: Option<i64>,
    /// vivo, excluído, órfão, por assinatura…
    pub origin: String,
    /// ótima, pode estar danificado…
    pub confidence: String,
    pub category: String,
}

/// Cabeçalho do relatório.
#[derive(Debug, Clone, Default)]
pub struct Meta {
    pub source: String,
    pub model: Option<String>,
    pub size: u64,
    /// Segundos Unix (UTC) da geração.
    pub generated: i64,
    /// (rótulo, sistema de arquivos)
    pub volumes: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub app_version: String,
}

/// Teto de linhas no HTML (o CSV não tem teto).
pub const HTML_MAX_ROWS: usize = 100_000;

/// Data e hora UTC "AAAA-MM-DD HH:MM:SS" (sem dependências).
pub fn utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y.saturating_add(1) } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", secs / 3600, secs % 3600 / 60, secs % 60)
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i + 1 < U.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        let t = format!("{v:.1} {}", U.get(i).copied().unwrap_or("B"));
        if crate::i18n::lang() == crate::i18n::Lang::En {
            t
        } else {
            t.replace('.', ",")
        }
    }
}

/// Escapa texto para HTML (conteúdo e atributos).
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if c.is_control() => o.push('\u{FFFD}'),
            c => o.push(c),
        }
    }
    o
}

/// Uma célula CSV: aspas sempre, aspas internas dobradas, fórmulas neutralizadas.
pub fn cell(s: &str) -> String {
    let mut v: String = s.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
    if v.starts_with(['=', '+', '-', '@', '\t']) {
        v.insert(0, '\'');
    }
    format!("\"{}\"", v.replace('"', "\"\""))
}

pub fn csv(rows: &[Row]) -> String {
    // BOM: o Excel abre UTF-8 com acentos corretos; ";" é o separador do Excel em pt-BR.
    let mut s = format!("\u{FEFF}{}\r\n", tr("caminho;tamanho_bytes;modificado_utc;origem;estado;categoria"));
    for r in rows {
        let m = r.mtime.map(utc).unwrap_or_default();
        s.push_str(&format!(
            "{};{};{};{};{};{}\r\n",
            cell(&r.path),
            r.size,
            cell(&m),
            cell(&r.origin),
            cell(&r.confidence),
            cell(&r.category)
        ));
    }
    s
}

pub fn html(meta: &Meta, rows: &[Row]) -> String {
    let mut s = String::new();
    s.push_str(&format!("<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\">", crate::i18n::lang().code()));
    // Sem scripts, sem recursos externos.
    s.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
    s.push_str(&format!("<title>{}</title><style>", esc(&tr("Relatório do MasterRecover"))));
    s.push_str("body{font-family:system-ui,sans-serif;margin:24px;color:#222}h1{font-size:20px}table{border-collapse:collapse;width:100%;font-size:13px}");
    s.push_str("th,td{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f3f3;position:sticky;top:0}");
    s.push_str(
        "td.n{text-align:right;white-space:nowrap}.w{background:#fff4e5;border-left:4px solid #e69500;padding:6px 10px;margin:6px 0}",
    );
    s.push_str(".muted{color:#666}dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px}dt{font-weight:600}");
    s.push_str(&format!("</style></head><body>\n<h1>{}</h1>\n<dl>", esc(&tr("Relatório de recuperação — MasterRecover"))));
    let mut dl = |k: &str, v: &str| s.push_str(&format!("<dt>{}</dt><dd>{}</dd>", esc(&tr(k)), esc(v)));
    dl("Fonte", &meta.source);
    if let Some(m) = &meta.model {
        dl("Modelo", m);
    }
    dl("Tamanho", &format!("{} ({} bytes)", human(meta.size), meta.size));
    dl("Gerado em", &format!("{} UTC", utc(meta.generated)));
    dl("Versão", &meta.app_version);
    dl("Arquivos listados", &rows.len().to_string());
    s.push_str("</dl>\n");
    if !meta.volumes.is_empty() {
        s.push_str("<h2>Volumes</h2><ul>");
        for (l, f) in &meta.volumes {
            s.push_str(&format!("<li>{} — {}</li>", esc(l), esc(f)));
        }
        s.push_str("</ul>\n");
    }
    for w in &meta.warnings {
        s.push_str(&format!("<div class=\"w\">{}</div>\n", esc(w)));
    }
    s.push_str(&format!("<h2>{}</h2>\n<table><thead><tr>", esc(&tr("Arquivos"))));
    for h in ["Caminho", "Tamanho", "Modificado (UTC)", "Origem", "Estado", "Tipo"] {
        s.push_str(&format!("<th>{}</th>", esc(&tr(h))));
    }
    s.push_str("</tr></thead><tbody>\n");
    for r in rows.iter().take(HTML_MAX_ROWS) {
        s.push_str(&format!(
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&r.path),
            esc(&human(r.size)),
            esc(&r.mtime.map(utc).unwrap_or_default()),
            esc(&r.origin),
            esc(&r.confidence),
            esc(&r.category)
        ));
    }
    s.push_str("</tbody></table>\n");
    if rows.len() > HTML_MAX_ROWS {
        let note = tr(&format!("Mostrando {HTML_MAX_ROWS} de {} arquivos. Gere o relatório em CSV para a lista completa.", rows.len()));
        s.push_str(&format!("<p class=\"muted\">{}</p>\n", esc(&note)));
    }
    s.push_str(&format!(
        "<p class=\"muted\">{}</p>\n</body></html>\n",
        esc(&tr("O MasterRecover só leu o disco de origem; nada foi gravado nele."))
    ));
    s
}

/// Grava `content` em `<dest>/<name>` sem sobrescrever (nome livre: "nome (1).ext"…),
/// com as mesmas verificações de destino da exportação.
pub fn write(dest: &Path, name: &str, content: &str, opts: &ExportOptions) -> Result<PathBuf, ExportError> {
    let md = fs::symlink_metadata(dest)?;
    if !md.is_dir() {
        return Err(ExportError::UnsafeDestination(dest.to_path_buf()));
    }
    let (p, mut f) = crate::export::create_unique(dest, &sanitize_component(name))?;
    crate::export::give_to_owner(&p, opts)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    Ok(p)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn row(path: &str) -> Row {
        Row {
            path: path.into(),
            size: 1536,
            mtime: Some(1_710_498_030),
            origin: "excluído".into(),
            confidence: "ótima".into(),
            category: "fotos".into(),
        }
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00");
        assert_eq!(utc(1_710_498_030), "2024-03-15 10:20:30");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(utc(-86_400), "1969-12-31 00:00:00");
    }

    #[test]
    fn html_escapes_hostile_names() {
        let h = html(&Meta::default(), &[row("<script>alert(1)</script>\"'&.jpg")]);
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;.jpg"));
        assert!(h.contains("default-src 'none'"));
    }

    #[test]
    fn csv_neutralizes_formulas_and_quotes() {
        let c = csv(&[row("=HYPERLINK(\"http://x\")"), row("a;b\"c\nd"), row("-2+3"), row("@SUM(A1)"), row("normal.txt")]);
        let lines: Vec<&str> = c.lines().collect();
        assert!(lines.get(1).unwrap().starts_with("\"'=HYPERLINK(\"\"http://x\"\")\""));
        assert!(lines.get(2).unwrap().starts_with("\"a;b\"\"c d\""));
        assert!(lines.get(3).unwrap().starts_with("\"'-2+3\""));
        assert!(lines.get(4).unwrap().starts_with("\"'@SUM(A1)\""));
        assert!(lines.get(5).unwrap().starts_with("\"normal.txt\";1536;\"2024-03-15 10:20:30\""));
        assert_eq!(lines.len(), 6, "quebra de linha no nome não cria linha nova");
    }
}
