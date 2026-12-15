//! Texto de documentos do Office para a pré-visualização (guia, seção 13): DOCX, XLSX,
//! PPTX e ODF (ZIP + XML), e uma extração heurística de texto para DOC/XLS/PPT antigos.
//!
//! O arquivo pode estar danificado ou ser malicioso: o leitor de ZIP confere offsets,
//! limita entradas e o tamanho descompactado (contra "zip bomb") e só lê o que precisa.

/// Teto do texto devolvido.
pub const MAX_TEXT: usize = 256 * 1024;
/// Teto descompactado por parte do ZIP.
const MAX_PART: usize = 32 << 20;
/// Teto descompactado somando todas as partes lidas de um documento (vários slides ou
/// planilhas "bomba" não podem somar gigabytes).
const MAX_TOTAL: usize = 64 << 20;
/// Teto de entradas no diretório central.
const MAX_ZIP_ENTRIES: usize = 20_000;

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?)))
}
fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?)).ok()
}

/// Entrada do diretório central: (nome, método, tamanho compactado, tamanho real, offset local).
type Entry = (String, usize, usize, usize, usize);

fn zip_entries(z: &[u8]) -> Option<Vec<Entry>> {
    // Fim do diretório central: nos últimos 64 KiB + 22 bytes.
    let from = z.len().saturating_sub(65_557);
    let eocd = (from..z.len().saturating_sub(21)).rev().find(|&i| z.get(i..i + 4) == Some(b"PK\x05\x06"))?;
    let count = u16_at(z, eocd + 10)?.min(MAX_ZIP_ENTRIES);
    let mut off = u32_at(z, eocd + 16)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if z.get(off..off.checked_add(4)?)? != b"PK\x01\x02" {
            break;
        }
        let method = u16_at(z, off + 10)?;
        let csize = u32_at(z, off + 20)?;
        let usize_ = u32_at(z, off + 24)?;
        let (nl, el, cl) = (u16_at(z, off + 28)?, u16_at(z, off + 30)?, u16_at(z, off + 32)?);
        let local = u32_at(z, off + 42)?;
        let name = String::from_utf8_lossy(z.get(off + 46..off.checked_add(46)?.checked_add(nl)?)?).into_owned();
        out.push((name, method, csize, usize_, local));
        off = off.checked_add(46)?.checked_add(nl)?.checked_add(el)?.checked_add(cl)?;
    }
    Some(out)
}

/// Conteúdo de uma parte do ZIP (armazenada ou deflate), com teto.
fn zip_read(z: &[u8], entries: &[Entry], name: &str, budget: &mut usize) -> Option<Vec<u8>> {
    let (_, method, csize, real, local) = entries.iter().find(|e| e.0 == name)?;
    let limit = MAX_PART.min(*budget);
    if z.get(*local..local.checked_add(4)?)? != b"PK\x03\x04" || *real > limit {
        return None;
    }
    let start = local.checked_add(30)?.checked_add(u16_at(z, local + 26)?)?.checked_add(u16_at(z, local + 28)?)?;
    let data = z.get(start..start.checked_add(*csize)?)?;
    let out = match method {
        0 => data.to_vec(),
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, limit).ok()?,
        _ => return None,
    };
    // O tamanho declarado pode mentir: desconta o que saiu de verdade.
    *budget = budget.saturating_sub(out.len());
    Some(out)
}

fn entity(e: &str) -> Option<char> {
    Some(match e {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => {
            let n = e.strip_prefix('#')?;
            let v = match n.strip_prefix(['x', 'X']) {
                Some(h) => u32::from_str_radix(h, 16).ok()?,
                None => n.parse().ok()?,
            };
            char::from_u32(v)?
        }
    })
}

/// Texto de um XML: o conteúdo de `text_tags` (todos, se vazio), com quebra de linha
/// depois de cada `break_tags` e tabulação depois de `tab_tags`.
fn xml_text(xml: &[u8], text_tags: &[&str], break_tags: &[&str], tab_tags: &[&str], out: &mut String) {
    let s = String::from_utf8_lossy(xml);
    let mut inside = text_tags.is_empty();
    let mut rest = s.as_ref();
    while !rest.is_empty() && out.len() < MAX_TEXT {
        match rest.find('<') {
            Some(0) => {
                let end = rest.find('>').unwrap_or(rest.len());
                let tag = rest.get(1..end).unwrap_or("");
                let closing = tag.starts_with('/');
                let name = tag.trim_start_matches('/').split([' ', '/', '\t', '\n']).next().unwrap_or("");
                if text_tags.contains(&name) && !tag.ends_with('/') {
                    inside = !closing;
                }
                if closing && break_tags.contains(&name) {
                    out.push('\n');
                }
                if tab_tags.contains(&name) {
                    out.push('\t');
                }
                rest = rest.get(end.saturating_add(1)..).unwrap_or("");
            }
            Some(i) => {
                let chunk = rest.get(..i).unwrap_or("");
                if inside {
                    push_decoded(chunk, out);
                }
                rest = rest.get(i..).unwrap_or("");
            }
            None => {
                if inside {
                    push_decoded(rest, out);
                }
                break;
            }
        }
    }
}

fn push_decoded(mut t: &str, out: &mut String) {
    while let Some(i) = t.find('&') {
        out.push_str(t.get(..i).unwrap_or(""));
        let after = t.get(i + 1..).unwrap_or("");
        match after.find(';').filter(|&j| j <= 10).and_then(|j| Some((j, entity(after.get(..j)?)?))) {
            Some((j, c)) => {
                out.push(c);
                t = after.get(j + 1..).unwrap_or("");
            }
            None => {
                out.push('&');
                t = after;
            }
        }
    }
    out.push_str(t);
}

/// Valor de um atributo (`name="..."`) dentro do texto de uma tag.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let at = tag.find(&format!(" {name}=\""))?.checked_add(name.len())?.checked_add(3)?;
    let rest = tag.get(at..)?;
    rest.get(..rest.find('"')?)
}

/// Planilha XLSX: uma linha por `<row>`, células separadas por tabulação, textos
/// compartilhados resolvidos.
fn sheet_text(xml: &[u8], shared: &[String], out: &mut String) {
    let s = String::from_utf8_lossy(xml);
    for row in s.split("<row").skip(1) {
        let mut cells = Vec::new();
        for cell in row.split("<c").skip(1).filter(|c| c.starts_with([' ', '>', '/'])) {
            let head = cell.get(..cell.find('>').unwrap_or(0)).unwrap_or("");
            let spaced = format!(" {head}");
            let kind = attr(&spaced, "t").unwrap_or("");
            let mut v = String::new();
            if !head.ends_with('/') {
                let body = cell.split("</c>").next().unwrap_or("");
                xml_text(body.as_bytes(), &["v", "t"], &[], &[], &mut v);
            }
            if kind == "s" {
                v = v.trim().parse::<usize>().ok().and_then(|i| shared.get(i)).cloned().unwrap_or_default();
            }
            cells.push(v);
        }
        out.push_str(cells.join("\t").trim_end());
        out.push('\n');
        if out.len() >= MAX_TEXT {
            return;
        }
    }
}

/// Texto de documentos OOXML/ODF. `None` se não for um ZIP desses ou estiver danificado.
fn zipped(ext: &str, data: &[u8]) -> Option<String> {
    let entries = zip_entries(data)?;
    let mut out = String::new();
    let mut budget = MAX_TOTAL;
    let b = &mut budget;
    let mut names: Vec<&String> = entries.iter().map(|e| &e.0).collect();
    names.sort_by_key(|n| (n.len(), n.to_string()));
    match ext {
        "docx" | "docm" | "dotx" => {
            for part in ["word/document.xml", "word/footnotes.xml"] {
                if let Some(x) = zip_read(data, &entries, part, b) {
                    xml_text(&x, &["w:t"], &["w:p"], &["w:tab"], &mut out);
                }
            }
        }
        "xlsx" | "xlsm" => {
            // Células de texto guardam o índice em sharedStrings.xml.
            let mut shared = Vec::new();
            if let Some(x) = zip_read(data, &entries, "xl/sharedStrings.xml", b) {
                let mut all = String::new();
                xml_text(&x, &["t"], &["si"], &[], &mut all);
                shared = all.split('\n').map(str::to_string).collect();
            }
            for n in names.iter().filter(|n| n.starts_with("xl/worksheets/sheet")).take(20) {
                if let Some(x) = zip_read(data, &entries, n, b) {
                    out.push_str(&format!("— {} —\n", n.trim_start_matches("xl/worksheets/").trim_end_matches(".xml")));
                    sheet_text(&x, &shared, &mut out);
                }
            }
        }
        "pptx" | "pptm" => {
            for n in names.iter().filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml")).take(200) {
                if let Some(x) = zip_read(data, &entries, n, b) {
                    out.push_str(&format!("\n— {} —\n", n.trim_start_matches("ppt/slides/").trim_end_matches(".xml")));
                    xml_text(&x, &["a:t"], &["a:p"], &[], &mut out);
                }
            }
        }
        "odt" | "ods" | "odp" | "ott" => {
            let x = zip_read(data, &entries, "content.xml", b)?;
            xml_text(&x, &[], &["text:p", "text:h", "table:table-row"], &["table:table-cell", "text:tab"], &mut out);
        }
        _ => return None,
    }
    Some(out)
}

/// Caractere do Windows-1252 (o "ANSI" dos documentos antigos) ou `None` se não for texto.
fn cp1252(b: u8) -> Option<char> {
    const HIGH: [char; 32] = [
        '€', '\0', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\0', 'Ž', '\0', '\0', '‘', '’', '“', '”', '•', '–', '—', '˜',
        '™', 'š', '›', 'œ', '\0', 'ž', 'Ÿ',
    ];
    match b {
        b'\t' | b'\r' | b'\n' => Some(' '),
        0x20..=0x7E | 0xA0..=0xFF => Some(char::from(b)),
        0x80..=0x9F => HIGH.get(usize::from(b - 0x80)).copied().filter(|&c| c != '\0'),
        _ => None,
    }
}

/// Caractere UTF-16 plausível em texto de documento (latim, pontuação, símbolos comuns).
fn plausible_utf16(c: u16) -> Option<char> {
    match c {
        0x09 | 0x0A | 0x0D => Some(' '),
        0x20..=0x7E | 0xA0..=0x24F | 0x370..=0x52F | 0x2010..=0x206F | 0x20A0..=0x20BF | 0x2100..=0x214F => char::from_u32(u32::from(c)),
        _ => None,
    }
}

/// Junta um trecho se ele tiver ao menos 6 letras/dígitos e não for só um caractere
/// repetido (preenchimento como 0xFF vira "ÿÿÿ…").
fn keep(at: usize, cur: &mut String, found: &mut Vec<(usize, String)>) {
    let alnum: Vec<char> = cur.chars().filter(|c| c.is_alphanumeric()).collect();
    let mut distinct = alnum.clone();
    distinct.sort_unstable();
    distinct.dedup();
    let top = distinct.iter().map(|d| alnum.iter().filter(|c| *c == d).count()).max().unwrap_or(0);
    if alnum.len() >= 6 && distinct.len() >= 4 && top.saturating_mul(2) <= alnum.len() {
        let t = cur.split_whitespace().collect::<Vec<_>>().join(" ");
        found.push((at, t));
    }
    cur.clear();
}

/// DOC/XLS/PPT (OLE2): sem interpretar o formato, junta trechos legíveis em
/// Windows-1252 e em UTF-16LE (como o comando `strings`), na ordem em que aparecem.
fn strings(data: &[u8]) -> String {
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut cur = String::new();
    let mut start = 0;
    for (i, &b) in data.iter().enumerate() {
        match cp1252(b) {
            Some(c) => {
                if cur.is_empty() {
                    start = i;
                }
                cur.push(c);
            }
            None => keep(start, &mut cur, &mut found),
        }
    }
    keep(start, &mut cur, &mut found);
    for align in 0..2 {
        for (k, w) in data.get(align..).unwrap_or(&[]).chunks_exact(2).enumerate() {
            let Ok(pair) = <[u8; 2]>::try_from(w) else { break };
            match plausible_utf16(u16::from_le_bytes(pair)) {
                Some(c) => {
                    if cur.is_empty() {
                        start = align.saturating_add(k.saturating_mul(2));
                    }
                    cur.push(c);
                }
                None => keep(start, &mut cur, &mut found),
            }
        }
        keep(start, &mut cur, &mut found);
    }
    found.sort_by_key(|f| f.0);
    let mut out = String::new();
    for (_, t) in found {
        // Nomes internos do contêiner OLE não interessam.
        if matches!(t.as_str(), "Root Entry" | "WordDocument" | "SummaryInformation" | "DocumentSummaryInformation" | "CompObj") {
            continue;
        }
        out.push_str(&t);
        out.push('\n');
        if out.len() >= MAX_TEXT {
            break;
        }
    }
    out
}

/// Extensões com texto extraível.
pub fn is_office(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    matches!(
        ext.as_str(),
        "docx" | "docm" | "dotx" | "xlsx" | "xlsm" | "pptx" | "pptm" | "odt" | "ods" | "odp" | "ott" | "doc" | "xls" | "ppt"
    )
}

/// Texto para pré-visualização. `None` se o arquivo não for legível como documento.
pub fn extract_text(name: &str, data: &[u8]) -> Option<String> {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let mut t = match ext.as_str() {
        "doc" | "xls" | "ppt" => {
            if data.get(..8) != Some(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1][..]) {
                return None;
            }
            strings(data)
        }
        _ => zipped(&ext, data)?,
    };
    if t.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !t.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        t.truncate(cut);
    }
    Some(t)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// ZIP mínimo com partes armazenadas (método 0).
    fn zip(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = Vec::new();
        let mut central = Vec::new();
        for (name, data) in parts {
            let off = z.len() as u32;
            z.extend(b"PK\x03\x04");
            z.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            z.extend((data.len() as u32).to_le_bytes());
            z.extend((data.len() as u32).to_le_bytes());
            z.extend((name.len() as u16).to_le_bytes());
            z.extend([0, 0]);
            z.extend(name.as_bytes());
            z.extend(*data);
            central.extend(b"PK\x01\x02");
            central.extend([20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes());
            central.extend((name.len() as u16).to_le_bytes());
            central.extend([0u8; 12]);
            central.extend(off.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let cd = z.len() as u32;
        z.extend(&central);
        z.extend(b"PK\x05\x06");
        z.extend([0, 0, 0, 0]);
        z.extend((parts.len() as u16).to_le_bytes());
        z.extend((parts.len() as u16).to_le_bytes());
        z.extend((central.len() as u32).to_le_bytes());
        z.extend(cd.to_le_bytes());
        z.extend([0, 0]);
        z
    }

    #[test]
    fn docx_text_with_entities_and_paragraphs() {
        let doc = br#"<w:document><w:body><w:p><w:r><w:t>Relat&#243;rio &amp; contas</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">2&#xBA; </w:t></w:r><w:r><w:tab/><w:t>trimestre</w:t></w:r></w:p></w:body></w:document>"#;
        let t = extract_text("a.docx", &zip(&[("word/document.xml", doc)])).unwrap();
        assert_eq!(t, "Relatório & contas\n2º \ttrimestre\n");
    }

    #[test]
    fn xlsx_and_odt() {
        let ss = b"<sst><si><t>Nome</t></si><si><t>Jo&#227;o</t></si></sst>";
        let sh = b"<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>";
        let t = extract_text("p.xlsx", &zip(&[("xl/sharedStrings.xml", ss), ("xl/worksheets/sheet1.xml", sh)])).unwrap();
        assert_eq!(t, "— sheet1 —\nNome\t42\n");
        let c = b"<office:document-content><text:p>Ol&#225;</text:p><text:h>T&#237;tulo</text:h></office:document-content>";
        assert_eq!(extract_text("x.odt", &zip(&[("content.xml", c)])).unwrap(), "Olá\nTítulo\n");
    }

    #[test]
    fn pptx_slides_in_order() {
        let s1 = b"<p:sld><a:p><a:r><a:t>Capa</a:t></a:r></a:p></p:sld>";
        let s2 = b"<p:sld><a:p><a:r><a:t>Fim</a:t></a:r></a:p></p:sld>";
        let t = extract_text("s.pptx", &zip(&[("ppt/slides/slide10.xml", s2), ("ppt/slides/slide2.xml", s1)])).unwrap();
        assert_eq!(t, "\n— slide2 —\nCapa\n\n— slide10 —\nFim\n");
    }

    #[test]
    fn damaged_or_hostile_zips_do_not_panic() {
        assert!(extract_text("a.docx", b"nada").is_none());
        let good = zip(&[("word/document.xml", b"<w:p><w:t>x</w:t></w:p>")]);
        for cut in 0..good.len() {
            let _ = extract_text("a.docx", &good[..cut]);
        }
        let mut x: u64 = 5;
        for _ in 0..500 {
            let mut d = good.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x % d.len() as u64) as usize;
                d[i] = x as u8;
            }
            let _ = extract_text("a.docx", &d);
        }
    }

    #[test]
    fn many_parts_share_one_budget() {
        // 200 slides de 1 MiB de espaços: o total lido para em MAX_TOTAL.
        let slide = vec![b' '; 1 << 20];
        let names: Vec<String> = (0..200).map(|i| format!("ppt/slides/slide{i}.xml")).collect();
        let parts: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), slide.as_slice())).collect();
        let z = zip(&parts);
        let t = extract_text("a.pptx", &z).unwrap();
        // Só os slides que couberam no orçamento aparecem.
        assert!(t.matches("— slide").count() <= MAX_TOTAL / (1 << 20), "{}", t.matches("— slide").count());
    }

    #[test]
    fn old_office_strings() {
        let mut d = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        d.extend([0u8; 8]);
        for c in "Contrato de aluguel".encode_utf16() {
            d.extend(c.to_le_bytes());
        }
        d.extend([0u8; 4]);
        assert!(extract_text("c.doc", &d).unwrap().contains("Contrato de aluguel"));
        assert!(extract_text("c.doc", b"sem cabecalho OLE").is_none());
        // Word 97 guarda o texto em Windows-1252 quando cabe.
        let mut d = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0];
        d.extend(b"Relat\xF3rio \x97 a\xE7\xE3o\x00\x00");
        assert!(extract_text("c.doc", &d).unwrap().contains("Relatório — ação"));
    }
}
