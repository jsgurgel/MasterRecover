//! Documentos em ZIP (DOCX, XLSX, PPTX, ODT, ODS, EPUB) com o índice perdido ou partes
//! danificadas. Cada parte tem cabeçalho e CRC próprios: as íntegras são copiadas, e um
//! XML cortado é fechado no último elemento completo para o programa conseguir abrir.

use std::io::Write;

use flate2::{Decompress, FlushDecompress, Status};

use crate::{Error, Notes};

/// Maior documento aceito e maior parte descompactada (contra "bomba" de ZIP).
pub const MAX_DOC: u64 = 1 << 30;
const MAX_PART: usize = 512 << 20;
const MAX_TOTAL: usize = 1 << 30;
const MAX_PARTS: usize = 65_000;

fn le16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

struct Part {
    name: Vec<u8>,
    data: Vec<u8>,
    /// CRC conferido; `false` = conteúdo parcial.
    ok: bool,
}

/// Descompacta o máximo possível: (dados, bytes consumidos, chegou ao fim).
pub(crate) fn inflate(d: &[u8], zlib: bool, max: usize) -> (Vec<u8>, usize, bool) {
    let mut z = Decompress::new(zlib);
    let mut out: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let (i0, o0) = (z.total_in(), z.total_out());
        let input = usize::try_from(i0).ok().and_then(|i| d.get(i..)).unwrap_or_default();
        let st = z.decompress(input, &mut buf, FlushDecompress::None);
        let got = usize::try_from(z.total_out() - o0).unwrap_or(0);
        out.extend_from_slice(buf.get(..got).unwrap_or_default());
        let used = usize::try_from(z.total_in()).unwrap_or(usize::MAX);
        match st {
            Ok(Status::StreamEnd) => return (out, used, true),
            Ok(_) if (z.total_in() > i0 || got > 0) && out.len() < max => {}
            _ => return (out, used, false),
        }
    }
}

fn find(d: &[u8], at: usize, pat: &[u8]) -> Option<usize> {
    d.get(at..)?.windows(pat.len()).position(|w| w == pat).map(|p| p + at)
}

/// Lê as partes pelos cabeçalhos locais, sem usar o índice do fim.
fn parts(d: &[u8]) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut at = 0usize;
    let mut total = 0usize;
    while let Some(p) = find(d, at, b"PK\x03\x04") {
        at = p + 4;
        if out.len() >= MAX_PARTS || total >= MAX_TOTAL {
            break;
        }
        let (Some(flags), Some(method), Some(crc), Some(csize), Some(nl), Some(el)) =
            (le16(d, p + 6), le16(d, p + 8), le32(d, p + 14), le32(d, p + 18), le16(d, p + 26), le16(d, p + 28))
        else {
            break;
        };
        let body = p + 30 + usize::from(nl) + usize::from(el);
        let Some(name) = d.get(p + 30..p + 30 + usize::from(nl)).filter(|n| plausible_name(n)) else { continue };
        let Some(rest) = d.get(body..) else { continue };
        // Cifrado: não há o que reparar sem a senha.
        if flags & 1 != 0 {
            continue;
        }
        let streamed = flags & 8 != 0;
        let (data, used, done) = match method {
            8 => inflate(rest, false, MAX_PART),
            0 => {
                // Guardado sem compressão: o tamanho vem do cabeçalho ou do próximo "PK".
                let next = find(rest, 0, b"PK\x03\x04").or_else(|| find(rest, 0, b"PK\x01\x02")).unwrap_or(rest.len());
                let n = if streamed || csize == u32::MAX { next } else { csize as usize };
                let v = rest.get(..n.min(rest.len())).unwrap_or_default();
                (v.to_vec(), v.len(), n <= rest.len())
            }
            _ => continue,
        };
        let want = if streamed {
            let t = body.saturating_add(used);
            let o = if d.get(t..t + 4) == Some(b"PK\x07\x08") { 4 } else { 0 };
            le32(d, t + o)
        } else {
            Some(crc)
        };
        let ok = done && want == Some(crc32fast::hash(&data));
        if ok {
            at = body.saturating_add(used);
        }
        total = total.saturating_add(data.len());
        let part = Part { name: name.to_vec(), data, ok };
        match out.iter_mut().find(|x| x.name == part.name) {
            Some(old) if part.ok && !old.ok || part.ok == old.ok && part.data.len() > old.data.len() => *old = part,
            Some(_) => {}
            None => out.push(part),
        }
    }
    out
}

/// Nome de parte aceitável: relativo, sem `..` nem caracteres de controle.
fn plausible_name(n: &[u8]) -> bool {
    !n.is_empty()
        && n.len() < 1024
        && n.iter().all(|c| *c >= 0x20 && *c != 0x7F && *c != b'\\')
        && n.first() != Some(&b'/')
        && !n.split(|c| *c == b'/').any(|c| c == b"..")
}

fn ends(n: &[u8], suf: &str) -> bool {
    n.len() >= suf.len() && n.get(n.len() - suf.len()..).is_some_and(|t| t.eq_ignore_ascii_case(suf.as_bytes()))
}

fn is_xml(n: &[u8]) -> bool {
    [".xml", ".rels", ".xhtml", ".opf", ".ncx"].iter().any(|s| ends(n, s))
}

/// Fecha um XML cortado: volta até a última marca completa e fecha o que ficou aberto.
/// Pontos de corte preferidos são os fins de bloco (parágrafo, linha).
fn close_xml(d: &[u8]) -> Option<Vec<u8>> {
    const BLOCKS: [&[u8]; 8] = [b"w:p", b"w:tbl", b"row", b"si", b"a:p", b"text:p", b"table:table-row", b"p:sp"];
    let mut open: Vec<&[u8]> = Vec::new();
    let mut at = 0usize;
    // Melhor corte: (posição, quantos elementos abertos ali).
    let mut cut: Option<(usize, Vec<&[u8]>)> = None;
    let mut last: Option<(usize, usize)> = None;
    let mut any = None;
    while let Some(lt) = d.get(at..).and_then(|r| r.iter().position(|c| *c == b'<')).map(|i| i + at) {
        let rest = d.get(lt..)?;
        let end = if rest.starts_with(b"<!--") {
            find(d, lt + 4, b"-->").map(|e| e + 3)
        } else if rest.starts_with(b"<![CDATA[") {
            find(d, lt + 9, b"]]>").map(|e| e + 3)
        } else {
            // Fim da marca, respeitando aspas.
            let mut q = 0u8;
            rest.iter()
                .position(|&c| {
                    if q != 0 {
                        if c == q {
                            q = 0;
                        }
                        return false;
                    }
                    if c == b'"' || c == b'\'' {
                        q = c;
                    }
                    c == b'>'
                })
                .map(|e| lt + e + 1)
        };
        let Some(end) = end else { break };
        let tag = d.get(lt + 1..end - 1)?;
        // Dado danificado costuma virar lixo binário ou uma marca dentro de outra.
        if std::str::from_utf8(tag).is_err() || !tag.starts_with(b"!") && tag.contains(&b'<') {
            break;
        }
        let name = |t: &'_ [u8]| t.iter().position(|c| c.is_ascii_whitespace() || *c == b'/').unwrap_or(t.len());
        match tag.first()? {
            b'?' | b'!' => {}
            b'/' => {
                let n = tag.get(1..1 + name(tag.get(1..)?))?;
                if open.last() != Some(&n) {
                    break;
                }
                open.pop();
                if open.is_empty() {
                    // Documento completo.
                    return Some(d.get(..end)?.to_vec());
                }
                if BLOCKS.contains(&n) {
                    last = Some((end, open.len()));
                    cut = None;
                }
                any = Some(end);
            }
            _ => {
                let n = tag.get(..name(tag))?;
                if n.is_empty() || open.len() > 4096 {
                    break;
                }
                if tag.last() != Some(&b'/') {
                    open.push(n);
                }
                any = Some(end);
            }
        }
        at = end;
        // Guarda a pilha do último fim de bloco: só encolhe com fechamentos depois dele.
        if let Some((e, depth)) = last {
            if cut.is_none() && e == end {
                cut = Some((e, open.get(..depth)?.to_vec()));
            }
        }
    }
    let (end, stack) = match cut {
        Some(c) => c,
        None => (any?, open),
    };
    if stack.is_empty() {
        return None;
    }
    let mut out = d.get(..end)?.to_vec();
    for n in stack.iter().rev() {
        out.extend(b"</");
        out.extend(*n);
        out.push(b'>');
    }
    Some(out)
}

const TYPES_HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Default Extension="jpeg" ContentType="image/jpeg"/><Default Extension="jpg" ContentType="image/jpeg"/><Default Extension="gif" ContentType="image/gif"/><Default Extension="emf" ContentType="image/x-emf"/><Default Extension="wmf" ContentType="image/x-wmf"/><Default Extension="bin" ContentType="application/octet-stream"/>"#;

/// Tipo de conteúdo das partes conhecidas do OOXML.
fn content_type(n: &str) -> Option<&'static str> {
    let stem = |dir: &str, base: &str| {
        n.strip_prefix(dir).and_then(|r| r.strip_prefix(base)).is_some_and(|r| r.ends_with(".xml") && !r.contains('/'))
    };
    Some(match n {
        "word/document.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        "word/styles.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
        "word/numbering.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml",
        "word/settings.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml",
        "word/fontTable.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml",
        "word/footnotes.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml",
        "word/endnotes.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.endnotes+xml",
        "word/comments.xml" => "application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml",
        "xl/workbook.xml" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "xl/styles.xml" => "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml",
        "xl/sharedStrings.xml" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml",
        "ppt/presentation.xml" => "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        "docProps/core.xml" => "application/vnd.openxmlformats-package.core-properties+xml",
        "docProps/app.xml" => "application/vnd.openxmlformats-officedocument.extended-properties+xml",
        _ if stem("word/", "header") => "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml",
        _ if stem("word/", "footer") => "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml",
        _ if stem("xl/worksheets/", "sheet") => "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
        _ if stem("ppt/slides/", "slide") => "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
        _ if stem("ppt/slideLayouts/", "slideLayout") => "application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml",
        _ if stem("ppt/slideMasters/", "slideMaster") => "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml",
        _ if n.contains("/theme/") => "application/vnd.openxmlformats-officedocument.theme+xml",
        _ => return None,
    })
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;")
}

/// Refaz as partes de ligação que o Office exige, quando se perderam.
fn fill_missing(v: &mut Vec<Part>, notes: &mut Notes) {
    let has = |v: &[Part], n: &str| v.iter().any(|p| p.name == n.as_bytes());
    let uses_strings = v.iter().any(|p| p.name.starts_with(b"xl/worksheets/") && find(&p.data, 0, b"t=\"s\"").is_some());
    if uses_strings && !has(v, "xl/sharedStrings.xml") {
        notes.push("os textos da planilha ficavam no trecho perdido; só números e fórmulas voltaram".into());
    }
    let main = ["word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"].into_iter().find(|m| has(v, m));
    let mut add = |v: &mut Vec<Part>, name: &str, text: String| {
        notes.push(format!("parte {name} refeita"));
        v.insert(0, Part { name: name.into(), data: text.into_bytes(), ok: true });
    };
    let ooxml = v.iter().any(|p| [b"word/" as &[u8], b"xl/", b"ppt/"].iter().any(|d| p.name.starts_with(d)));
    if ooxml && !has(v, "xl/workbook.xml") && main.is_none() && v.iter().any(|p| p.name.starts_with(b"xl/worksheets/")) {
        // Planilha sem a pasta de trabalho: lista as folhas que sobraram.
        let sheets: Vec<String> = v
            .iter()
            .filter(|p| p.name.starts_with(b"xl/worksheets/sheet") && ends(&p.name, ".xml"))
            .map(|p| String::from_utf8_lossy(&p.name).into_owned())
            .collect();
        let (mut book, mut rels) = (String::new(), String::new());
        for (i, s) in sheets.iter().enumerate() {
            let k = i + 1;
            book.push_str(&format!(r#"<sheet name="Planilha{k}" sheetId="{k}" r:id="rId{k}"/>"#));
            let t = escape(s.trim_start_matches("xl/"));
            rels.push_str(&format!(r#"<Relationship Id="rId{k}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="{t}"/>"#));
        }
        for (n, kind) in [("styles", "styles"), ("sharedStrings", "sharedStrings")] {
            if has(v, &format!("xl/{n}.xml")) {
                rels.push_str(&format!(r#"<Relationship Id="{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{n}.xml"/>"#));
            }
        }
        v.retain(|p| p.name != b"xl/_rels/workbook.xml.rels");
        add(
            v,
            "xl/_rels/workbook.xml.rels",
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels}</Relationships>"#
            ),
        );
        add(
            v,
            "xl/workbook.xml",
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{book}</sheets></workbook>"#
            ),
        );
    }
    let main = main.or_else(|| has(v, "xl/workbook.xml").then_some("xl/workbook.xml"));
    if let Some(m) = main {
        if !has(v, "_rels/.rels") {
            add(
                v,
                "_rels/.rels",
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{m}"/></Relationships>"#
                ),
            );
        }
    }
    if main.is_some() && !has(v, "[Content_Types].xml") {
        let mut t = String::from(TYPES_HEAD);
        for p in v.iter() {
            let Ok(n) = std::str::from_utf8(&p.name) else { continue };
            if let Some(ct) = content_type(n) {
                t.push_str(&format!(r#"<Override PartName="/{}" ContentType="{ct}"/>"#, escape(n)));
            }
        }
        t.push_str("</Types>");
        add(v, "[Content_Types].xml", t);
    }
    let odf = ["content.xml", "styles.xml"].iter().any(|n| has(v, n)) && has(v, "mimetype");
    if odf && !has(v, "META-INF/manifest.xml") {
        let mime =
            v.iter().find(|p| p.name == b"mimetype").map(|p| String::from_utf8_lossy(&p.data).trim().to_string()).unwrap_or_default();
        let mut m = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2"><manifest:file-entry manifest:full-path="/" manifest:media-type="{}"/>"#,
            escape(&mime)
        );
        for p in v.iter() {
            let n = String::from_utf8_lossy(&p.name);
            let t = if is_xml(&p.name) { "text/xml" } else { "" };
            m.push_str(&format!(r#"<manifest:file-entry manifest:full-path="{}" manifest:media-type="{t}"/>"#, escape(&n)));
        }
        m.push_str("</manifest:manifest>");
        add(v, "META-INF/manifest.xml", m);
    }
}

fn write_zip(v: &[Part], out: &mut dyn Write) -> Result<(), Error> {
    let mut dir: Vec<u8> = Vec::new();
    let mut at = 0u64;
    let big = || Error::Msg("documento grande demais para reparar");
    // O `mimetype` (ODF, EPUB) tem de ser o primeiro e sem compressão.
    let mut order: Vec<&Part> = v.iter().collect();
    order.sort_by_key(|p| p.name != b"mimetype");
    for p in &order {
        let stored = p.name == b"mimetype" || p.data.is_empty();
        let body = if stored {
            p.data.clone()
        } else {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&p.data)?;
            e.finish()?
        };
        let mut h: Vec<u8> = Vec::with_capacity(30);
        h.extend(20u16.to_le_bytes());
        h.extend(0x0800u16.to_le_bytes());
        h.extend(if stored { 0u16 } else { 8 }.to_le_bytes());
        // 1980-01-01 00:00: a data original não vale mais que o conteúdo.
        h.extend([0, 0, 0x21, 0]);
        h.extend(crc32fast::hash(&p.data).to_le_bytes());
        h.extend(u32::try_from(body.len()).map_err(|_| big())?.to_le_bytes());
        h.extend(u32::try_from(p.data.len()).map_err(|_| big())?.to_le_bytes());
        h.extend(u16::try_from(p.name.len()).map_err(|_| big())?.to_le_bytes());
        h.extend([0, 0]);
        dir.extend(b"PK\x01\x02\x14\x00");
        dir.extend(&h);
        dir.extend([0; 10]);
        dir.extend(u32::try_from(at).map_err(|_| big())?.to_le_bytes());
        dir.extend(&p.name);
        out.write_all(b"PK\x03\x04")?;
        out.write_all(&h)?;
        out.write_all(&p.name)?;
        out.write_all(&body)?;
        at += (4 + h.len() + p.name.len() + body.len()) as u64;
    }
    let n = u16::try_from(order.len()).map_err(|_| big())?.to_le_bytes();
    let mut e: Vec<u8> = b"PK\x05\x06\0\0\0\0".to_vec();
    e.extend(n);
    e.extend(n);
    e.extend(u32::try_from(dir.len()).map_err(|_| big())?.to_le_bytes());
    e.extend(u32::try_from(at).map_err(|_| big())?.to_le_bytes());
    e.extend([0, 0]);
    out.write_all(&dir)?;
    out.write_all(&e)?;
    Ok(())
}

pub fn repair(d: &[u8], out: &mut dyn Write) -> Result<Notes, Error> {
    let mut notes = Notes::default();
    let mut v = Vec::new();
    for mut p in parts(d) {
        if p.ok {
            notes.kept += 1;
            v.push(p);
            continue;
        }
        notes.lost += 1;
        let name = String::from_utf8_lossy(&p.name).into_owned();
        // Sem CRC não se sabe onde o dado estragou: só o XML bem formado até ali vale.
        match is_xml(&p.name).then(|| close_xml(&p.data)).flatten() {
            Some(x) => {
                notes.push(format!("parte {name} recuperada só até o ponto danificado"));
                p.data = x;
                v.push(p);
            }
            None => notes.push(format!("parte {name} perdida")),
        }
    }
    if v.is_empty() {
        return Err(Error::Msg("nenhuma parte do documento pôde ser lida"));
    }
    fill_missing(&mut v, &mut notes);
    write_zip(&v, out)?;
    Ok(notes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn xml_is_closed_at_last_block() {
        let x = br#"<?xml version="1.0"?><w:document a="1>2"><w:body><w:p><w:t>um</w:t></w:p><w:p><w:t>do"#;
        assert_eq!(
            String::from_utf8(close_xml(x).unwrap()).unwrap(),
            r#"<?xml version="1.0"?><w:document a="1>2"><w:body><w:p><w:t>um</w:t></w:p></w:body></w:document>"#
        );
        assert_eq!(close_xml(b"<a><b/><c>x").unwrap(), b"<a><b/><c></c></a>");
        assert_eq!(close_xml(b"<a></a>lixo").unwrap(), b"<a></a>");
        assert_eq!(close_xml(b"\x00\x01"), None);
        assert_eq!(close_xml(b""), None);
    }

    #[test]
    fn rebuilds_without_directory() {
        let v = vec![
            Part { name: b"a.txt".to_vec(), data: b"oi oi oi oi oi oi oi".to_vec(), ok: true },
            Part { name: b"../fora".to_vec(), data: b"x".to_vec(), ok: true },
        ];
        let mut z = Vec::new();
        write_zip(&v, &mut z).unwrap();
        let cut = find(&z, 0, b"PK\x01\x02").unwrap();
        let mut out = Vec::new();
        let n = repair(&z[..cut], &mut out).unwrap();
        assert_eq!((n.kept, n.lost), (1, 0)); // o nome com ".." é descartado
        assert_eq!(parts(&out)[0].data, v[0].data);
    }
}
