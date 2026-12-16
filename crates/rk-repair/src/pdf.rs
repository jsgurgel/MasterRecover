//! PDF com a tabela de referências (xref) perdida ou o fim cortado: os objetos são
//! achados um a um no corpo do arquivo e uma tabela nova é escrita. Cobre também os
//! objetos guardados dentro de fluxos comprimidos (PDF 1.5+).

use std::collections::BTreeMap;
use std::io::Write;

use crate::doc::inflate;
use crate::{Error, Notes};

const MAX_OBJECTS: usize = 4_000_000;
const MAX_NUMBER: u32 = 8_388_607;
const MAX_STREAM: usize = 256 << 20;

#[derive(Clone, Copy, Debug)]
enum Loc {
    /// Offset no arquivo e geração.
    At(usize, u16),
    /// Dentro do fluxo de objetos `n`, na posição `i`.
    In(u32, u16),
}

fn white(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

fn find(d: &[u8], at: usize, end: usize, pat: &[u8]) -> Option<usize> {
    d.get(at..end)?.windows(pat.len()).position(|w| w == pat).map(|p| p + at)
}

/// Procura que reaproveita o último achado: sem isso, um arquivo com milhões de objetos
/// sem fim obrigaria a reler tudo a cada um.
struct Next {
    pat: &'static [u8],
    from: usize,
    hit: Option<Option<usize>>,
}

impl Next {
    fn new(pat: &'static [u8]) -> Next {
        Next { pat, from: 0, hit: None }
    }

    fn find(&mut self, d: &[u8], at: usize) -> Option<usize> {
        match self.hit {
            Some(None) if at >= self.from => None,
            Some(Some(h)) if at >= self.from && at <= h => Some(h),
            _ => {
                self.from = at;
                let h = find(d, at, d.len(), self.pat);
                self.hit = Some(h);
                h
            }
        }
    }
}

/// Número que termina em `end` (exclusivo), andando para trás: (valor, início).
fn number_before(d: &[u8], end: usize) -> Option<(u32, usize)> {
    let mut s = end;
    while s > 0 && d.get(s - 1).is_some_and(u8::is_ascii_digit) && end - s < 10 {
        s -= 1;
    }
    let v = std::str::from_utf8(d.get(s..end)?).ok()?.parse().ok()?;
    Some((v, s))
}

fn skip_white_back(d: &[u8], mut at: usize) -> usize {
    while at > 0 && d.get(at - 1).is_some_and(|c| white(*c)) {
        at -= 1;
    }
    at
}

/// Valor depois de `key` no dicionário (só o texto, do primeiro byte útil em diante).
fn value<'a>(dict: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut at = 0;
    while let Some(p) = find(dict, at, dict.len(), key) {
        at = p + key.len();
        let rest = dict.get(at..)?;
        // `/Type` não pode casar com `/Type1`.
        if rest.first().is_some_and(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let n = rest.iter().position(|c| !white(*c))?;
        return rest.get(n..);
    }
    None
}

fn int(v: &[u8]) -> Option<usize> {
    let n = v.iter().take_while(|c| c.is_ascii_digit()).count();
    std::str::from_utf8(v.get(..n)?).ok()?.parse().ok()
}

fn is_name(dict: &[u8], key: &[u8], name: &[u8]) -> bool {
    value(dict, key).is_some_and(|v| v.starts_with(name) && !v.get(name.len()).is_some_and(u8::is_ascii_alphanumeric))
}

/// Trecho do dicionário de um objeto (até `stream` ou o fim), limitado.
fn dict(body: &[u8]) -> &[u8] {
    let n = body.len().min(64 << 10);
    let cut = find(body, 0, n, b"stream").unwrap_or(n);
    let cut = find(body, 0, cut, b"endobj").unwrap_or(cut);
    body.get(..cut).unwrap_or_default()
}

/// `N G R` no começo do valor.
fn reference(v: &[u8]) -> Option<(u32, u16)> {
    let mut it = v.split(|c| white(*c)).filter(|t| !t.is_empty());
    let n = std::str::from_utf8(it.next()?).ok()?.parse().ok()?;
    let g = std::str::from_utf8(it.next()?).ok()?.parse().ok()?;
    it.next()?.starts_with(b"R").then_some((n, g))
}

/// Dados do fluxo de um objeto.
fn stream(body: &[u8]) -> Option<&[u8]> {
    let p = find(body, 0, body.len().min(64 << 10), b"stream")? + 6;
    let p = p + match body.get(p..)? {
        [13, 10, ..] => 2,
        [10 | 13, ..] => 1,
        _ => 0,
    };
    body.get(p..)
}

/// O objeto é usado só para guardar a estrutura antiga.
fn structural(dict: &[u8]) -> bool {
    is_name(dict, b"/Type", b"/XRef")
}

pub fn repair(d: &[u8], out: &mut dyn Write) -> Result<Notes, Error> {
    let mut notes = Notes::default();
    let mut objs: BTreeMap<u32, Loc> = BTreeMap::new();
    let mut trailer: Vec<&[u8]> = Vec::new();
    let (mut root, mut pages, mut page_list) = (None, None, Vec::new());
    let mut encrypted = None;
    let mut containers: Vec<(u32, usize, usize)> = Vec::new();
    let mut end_of_last = 0usize;
    let mut patch: Option<&str> = None;
    let (mut next_end, mut next_obj) = (Next::new(b"endstream"), Next::new(b"endobj"));
    let (mut next_stream, mut next_word) = (Next::new(b"stream"), Next::new(b"obj"));

    // Objetos de primeiro nível. A versão mais nova (a última) vale.
    let mut at = 0usize;
    while let Some(p) = find(d, at, d.len(), b"obj") {
        at = p + 3;
        if p >= 3 && d.get(p - 3..p) == Some(b"end") {
            continue;
        }
        let g_end = skip_white_back(d, p);
        let Some((gn, gs)) = number_before(d, g_end) else { continue };
        let n_end = skip_white_back(d, gs);
        if n_end == gs {
            continue;
        }
        let Some((num, start)) = number_before(d, n_end) else { continue };
        if num == 0 || num > MAX_NUMBER || objs.len() >= MAX_OBJECTS {
            continue;
        }
        let Ok(gen) = u16::try_from(gn) else { continue };
        // Corpo: até o `endobj`. O dado binário de um fluxo pode conter "obj" por acaso,
        // então ele é pulado, pelo tamanho declarado quando confere.
        // O dicionário acaba no `stream`, no `endobj` ou, se algo se perdeu, no próximo
        // objeto: assim a soma dos trechos lidos não passa do tamanho do arquivo.
        let data_at = next_stream.find(d, at).unwrap_or(d.len());
        let cut = data_at.min(next_word.find(d, at).unwrap_or(d.len())).min(at + (64 << 10));
        let dic = d.get(at..cut).unwrap_or_default();
        let end;
        if cut == data_at && cut < d.len() {
            let data = at + dic.len() + 6;
            let len = value(dic, b"/Length").filter(|v| reference(v).is_none()).and_then(int);
            let sized =
                len.and_then(|n| data.checked_add(n)).filter(|g| find(d, *g, g.saturating_add(32).min(d.len()), b"endstream").is_some());
            let Some(es) = next_end.find(d, sized.unwrap_or(data)) else {
                // Cortado no meio do fluxo: ainda serve, o leitor usa o que decodificar.
                patch = Some("\nendstream\nendobj\n");
                end_of_last = d.len();
                objs.insert(num, Loc::At(start, gen));
                break;
            };
            let after = es + 9;
            end = match find(d, after, (after + 64).min(d.len()), b"endobj") {
                Some(e) => e + 6,
                None => after,
            };
            if after + 64 > d.len() && end == after {
                patch = Some("\nendobj\n");
            }
            // Tamanho declarado que não confere: pode haver objetos engolidos no caminho.
            at = if sized.is_some() || len.is_none() { end } else { data };
        } else {
            match next_obj.find(d, at) {
                Some(e) => end = e + 6,
                None => {
                    notes.lost += 1;
                    break;
                }
            }
        }
        end_of_last = end_of_last.max(end);
        if structural(dic) {
            // Fluxo de referências: guarda o dicionário como se fosse um trailer.
            trailer.push(dic);
            continue;
        }
        objs.insert(num, Loc::At(start, gen));
        if is_name(dic, b"/Type", b"/Catalog") {
            root = Some((num, gen));
        } else if is_name(dic, b"/Type", b"/Pages") && value(dic, b"/Parent").is_none() {
            pages = Some((num, gen));
        } else if is_name(dic, b"/Type", b"/Page") {
            page_list.push((num, gen));
        } else if is_name(dic, b"/Type", b"/ObjStm") {
            containers.push((num, start, end));
        }
    }
    // Trailers antigos: criptografia e identificador.
    let mut t = 0;
    while let Some(p) = find(d, t, d.len(), b"trailer") {
        t = p + 7;
        let e = find(d, t, (t + (64 << 10)).min(d.len()), b"startxref").unwrap_or((t + 4096).min(d.len()));
        trailer.push(d.get(t..e).unwrap_or_default());
    }
    for t in &trailer {
        if let Some((n, g)) = value(t, b"/Encrypt").and_then(reference) {
            encrypted = Some(format!("/Encrypt {n} {g} R"));
        }
    }
    if encrypted.is_some() && !containers.is_empty() {
        notes.push("PDF protegido: os objetos comprimidos não puderam ser verificados".into());
    }
    // Objetos dentro de fluxos. Com criptografia, só o leitor do PDF consegue abri-los.
    let mut inner: BTreeMap<u32, (u32, u16)> = BTreeMap::new();
    if encrypted.is_none() {
        for &(num, start, end) in &containers {
            let Some(body) = d.get(start..end) else { continue };
            let dic = dict(body);
            let (Some(n), Some(first)) = (value(dic, b"/N").and_then(int), value(dic, b"/First").and_then(int)) else { continue };
            let Some(raw) = stream(body) else { continue };
            let data = if find(dic, 0, dic.len(), b"/FlateDecode").is_some() {
                if value(dic, b"/Predictor").is_some() {
                    continue;
                }
                inflate(raw, true, MAX_STREAM).0
            } else {
                raw.to_vec()
            };
            let nums: Vec<usize> = data
                .get(..first.min(data.len()))
                .unwrap_or_default()
                .split(|c| white(*c))
                .filter(|t| !t.is_empty())
                .map_while(|t| std::str::from_utf8(t).ok()?.parse().ok())
                .collect();
            for (i, pair) in nums.chunks_exact(2).take(n).enumerate() {
                let &[k, off] = pair else { continue };
                let (Ok(k), Ok(i)) = (u32::try_from(k), u16::try_from(i)) else { continue };
                let Some(body) = first.checked_add(off).and_then(|o| data.get(o..)).filter(|b| !b.is_empty()) else { continue };
                if k == 0 || k > MAX_NUMBER {
                    continue;
                }
                inner.insert(k, (num, i));
                // Dicionário do objeto: até o começo do próximo.
                let next = nums.get(2 * usize::from(i) + 3).copied().filter(|n| *n > off).map_or(body.len(), |n| n - off);
                let b = body.get(..next.min(body.len()).min(64 << 10)).unwrap_or_default();
                if is_name(b, b"/Type", b"/Catalog") {
                    root = Some((k, 0));
                } else if is_name(b, b"/Type", b"/Pages") && value(b, b"/Parent").is_none() {
                    pages = Some((k, 0));
                } else if is_name(b, b"/Type", b"/Page") {
                    page_list.push((k, 0));
                }
            }
        }
    }
    for (k, (c, i)) in inner {
        objs.entry(k).or_insert(Loc::In(c, i));
    }
    if root.is_none() {
        root = trailer.iter().filter_map(|t| value(t, b"/Root").and_then(reference)).find(|(n, _)| objs.contains_key(n));
    }
    if objs.is_empty() || root.is_none() && pages.is_none() && page_list.is_empty() {
        return Err(Error::Msg("nenhuma página do PDF pôde ser encontrada"));
    }

    // Corpo: os bytes originais até o último objeto, sem mudar nenhum offset.
    let has_header = d.starts_with(b"%PDF-");
    let mut shift = 0usize;
    if !has_header {
        out.write_all(b"%PDF-1.7\n")?;
        shift = 9;
        notes.push("cabeçalho do PDF refeito".into());
    }
    let body = d.get(..end_of_last).unwrap_or(d);
    out.write_all(body)?;
    let mut pos = shift + body.len();
    let put = |out: &mut dyn Write, pos: &mut usize, b: &[u8]| -> Result<(), Error> {
        out.write_all(b)?;
        *pos += b.len();
        Ok(())
    };
    if let Some(p) = patch {
        put(out, &mut pos, p.as_bytes())?;
        notes.push("o último objeto estava cortado e foi fechado".into());
    }
    put(out, &mut pos, b"\n")?;
    let mut next = objs.keys().next_back().copied().unwrap_or(0) + 1;
    let mut fresh: Vec<(u32, usize)> = Vec::new();
    let root = match root {
        Some(r) => r,
        None => {
            // Sem catálogo: refaz a partir da árvore de páginas ou da lista de páginas.
            let p = match pages {
                Some(p) => p,
                None => {
                    let kids: Vec<String> = page_list.iter().map(|(n, g)| format!("{n} {g} R")).collect();
                    let id = next;
                    next += 1;
                    fresh.push((id, pos));
                    let o = format!("{id} 0 obj\n<</Type/Pages/Count {}/Kids[{}]>>\nendobj\n", kids.len(), kids.join(" "));
                    put(out, &mut pos, o.as_bytes())?;
                    (id, 0)
                }
            };
            let id = next;
            next += 1;
            fresh.push((id, pos));
            put(out, &mut pos, format!("{id} 0 obj\n<</Type/Catalog/Pages {} {} R>>\nendobj\n", p.0, p.1).as_bytes())?;
            notes.push("catálogo do PDF refeito".into());
            (id, 0)
        }
    };
    notes.kept = objs.len() as u64;
    // Tabela nova, como fluxo (aceita objetos comprimidos): tipo, 8 bytes, 2 bytes.
    let xref = next;
    let mut rows: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let row = |t: u8, a: u64, b: u16| {
        let mut r = vec![t];
        r.extend(a.to_be_bytes());
        r.extend(b.to_be_bytes());
        r
    };
    rows.insert(0, row(0, 0, u16::MAX));
    for (k, l) in &objs {
        rows.insert(
            *k,
            match l {
                Loc::At(o, g) => row(1, (*o + shift) as u64, *g),
                Loc::In(c, i) => row(2, u64::from(*c), *i),
            },
        );
    }
    for (k, o) in fresh.iter().copied().chain([(xref, pos)]) {
        rows.insert(k, row(1, o as u64, 0));
    }
    let (mut index, mut data) = (Vec::<(u32, u32)>::new(), Vec::new());
    for (k, r) in &rows {
        match index.last_mut() {
            Some((a, n)) if *a + *n == *k => *n += 1,
            _ => index.push((*k, 1)),
        }
        data.extend(r);
    }
    let index: Vec<String> = index.iter().map(|(a, n)| format!("{a} {n}")).collect();
    let id = trailer.iter().rev().find_map(|t| {
        let v = value(t, b"/ID")?;
        let e = v.iter().position(|c| *c == b']')?;
        v.starts_with(b"[").then(|| v.get(..=e)).flatten()
    });
    let start = pos;
    let mut o = format!(
        "{xref} 0 obj\n<</Type/XRef/Size {}/W[1 8 2]/Index[{}]/Root {} {} R/Length {}{}",
        xref + 1,
        index.join(" "),
        root.0,
        root.1,
        data.len(),
        encrypted.unwrap_or_default()
    )
    .into_bytes();
    if let Some(id) = id {
        o.extend(b"/ID");
        o.extend(id);
    }
    o.extend(b">>\nstream\n");
    o.extend(&data);
    o.extend(format!("\nendstream\nendobj\nstartxref\n{start}\n%%EOF\n").as_bytes());
    out.write_all(&o)?;
    Ok(notes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const DOC: &[u8] = b"%PDF-1.4\n1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n3 0 obj\n<</Type/Page/Parent 2 0 R>>\nendobj\n";

    #[test]
    fn writes_new_table() {
        let mut o = Vec::new();
        let n = repair(DOC, &mut o).unwrap();
        assert_eq!(n.kept, 3);
        let s = String::from_utf8_lossy(&o);
        assert!(s.contains("/Root 1 0 R") && s.ends_with("%%EOF\n"), "{s}");
    }

    #[test]
    fn rebuilds_catalog() {
        let cut = find(DOC, 0, DOC.len(), b"3 0 obj").unwrap();
        let mut o = Vec::new();
        repair(DOC.get(cut..).unwrap(), &mut o).unwrap();
        let s = String::from_utf8_lossy(&o);
        assert!(s.contains("/Kids[3 0 R]") && s.contains("/Type/Catalog/Pages 4 0 R"), "{s}");
        assert!(repair(b"nada aqui", &mut Vec::new()).is_err());
        assert!(repair(b"", &mut Vec::new()).is_err());
    }
}
