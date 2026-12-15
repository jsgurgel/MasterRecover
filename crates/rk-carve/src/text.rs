//! Formatos de texto no carving (guia, seção 10: "heurística de texto"): HTML, XML, e-mail
//! (EML e MBOX), vCard e iCalendar.
//!
//! Texto não tem tamanho no cabeçalho. O fim é onde o texto acaba: o primeiro byte que não
//! pode estar num arquivo de texto (NUL ou caractere de controle). Funciona porque os
//! sistemas de arquivos zeram o resto do último cluster ao gravar. Depois disso, cada formato
//! confere a própria estrutura (cabeçalhos de e-mail, `</html>`, `END:VCARD`…), e o achado
//! nunca é "forte": não há checksum.

use std::cell::Cell;

use crate::{Hit, Layout, Reader};

const CHUNK: u64 = 64 * 1024;
/// Começo lido para validar (16 KiB; cabeçalhos de e-mail podem crescer até 64 KiB).
const HEAD: u64 = 16 * 1024;
const HEAD_MAX: u64 = 64 * 1024;
/// Fim lido para achar o fechamento (`</html>`, último `>`).
const EDGE: u64 = 256 * 1024;

/// Byte possível num arquivo de texto (UTF-8, Latin-1, Windows-1252).
fn texty(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B) || (b >= 0x20 && b != 0x7F)
}

thread_local! {
    /// Último trecho de texto medido: (fonte, início, fim, se o fim é de verdade ou só o
    /// limite da janela). Num texto enorme com assinaturas no começo de vários setores, cada
    /// candidato reaproveita a medida e o trecho é lido uma vez só.
    static RUN: Cell<(usize, u64, u64, bool)> = const { Cell::new((0, 0, 0, false)) };
}

/// Esquece o trecho medido (início de cada varredura).
pub(crate) fn reset() {
    RUN.with(|c| c.set((0, 0, 0, false)));
}

fn src_id(r: &Reader<'_>) -> usize {
    std::ptr::from_ref(r.src).cast::<()>() as usize
}

/// Primeira posição a partir de `from` que não é texto (ou o fim da janela).
fn text_end(r: &Reader<'_>, from: u64) -> Option<u64> {
    let linear = r.layout == Layout::Linear;
    let abs_from = r.base.checked_add(from)?;
    let mut p = from;
    let mut start = abs_from;
    if linear {
        let (id, s, e, real) = RUN.with(Cell::get);
        if id == src_id(r) && s <= abs_from && abs_from <= e {
            let rel = e.checked_sub(r.base)?;
            if real || rel >= r.max {
                return Some(rel.min(r.max));
            }
            // Sabe-se que é texto até `e`: continua dali.
            p = rel;
            start = s;
        }
    }
    let end = loop {
        if p >= r.max {
            break r.max;
        }
        let n = usize::try_from((r.max - p).min(CHUNK)).ok()?;
        let chunk = r.bytes(p, n)?;
        if let Some(i) = chunk.iter().position(|&b| !texty(b)) {
            break p.checked_add(i as u64)?;
        }
        p = p.checked_add(n as u64)?;
    };
    if linear {
        let id = src_id(r);
        let abs_end = r.base.checked_add(end)?;
        RUN.with(|c| c.set((id, start, abs_end, end < r.max)));
    }
    Some(end)
}

/// O texto todo (até `text_end`), para formatos pequenos.
fn whole(r: &Reader<'_>) -> Option<Vec<u8>> {
    let end = text_end(r, 0)?;
    if end == 0 {
        return None;
    }
    r.bytes(0, usize::try_from(end).ok()?)
}

/// Começo do texto (até `n` bytes, cortado no primeiro byte que não é texto). Os formatos
/// validam por ele ANTES de medir o tamanho: um candidato falso no meio de um texto enorme
/// custa só esta leitura.
fn head_n(r: &Reader<'_>, n: u64) -> Option<Vec<u8>> {
    let mut h = r.bytes(0, usize::try_from(r.max.min(n)).ok()?)?;
    if let Some(i) = h.iter().position(|&b| !texty(b)) {
        h.truncate(i);
    }
    (!h.is_empty()).then_some(h)
}

fn head(r: &Reader<'_>) -> Option<Vec<u8>> {
    head_n(r, HEAD)
}

/// O começo cobre o texto inteiro (acabou antes do limite lido).
fn complete(r: &Reader<'_>, head: &[u8], n: u64) -> bool {
    (head.len() as u64) < n.min(r.max)
}

/// Tamanho do texto que começa com `head` e o fim dele (até 256 KiB): (fim, cauda, início da cauda).
fn tail(r: &Reader<'_>, head: &[u8], n: u64) -> Option<(u64, Vec<u8>, u64)> {
    let end = if complete(r, head, n) { head.len() as u64 } else { text_end(r, head.len() as u64)? };
    let tail_at = end.saturating_sub(EDGE);
    let tail = r.bytes(tail_at, usize::try_from(end - tail_at).ok()?)?;
    Some((end, tail, tail_at))
}

/// Só o tamanho do texto que começa com `head`.
fn len_of(r: &Reader<'_>, head: &[u8], n: u64) -> Option<u64> {
    if complete(r, head, n) {
        Some(head.len() as u64)
    } else {
        text_end(r, head.len() as u64)
    }
}

fn find_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let h = hay.get(from..)?;
    h.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)).and_then(|i| i.checked_add(from))
}

fn rfind_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w.eq_ignore_ascii_case(needle))
}

/// Inclui a quebra de linha final, se houver.
fn with_newline(t: &[u8], mut end: usize) -> usize {
    for _ in 0..2 {
        match t.get(end) {
            Some(b'\r' | b'\n') => end = end.saturating_add(1),
            _ => break,
        }
    }
    end
}

/// Fim do arquivo depois do fechamento em `close` (posição logo após o `>`, relativa a
/// `tail`): se até o fim do texto só há espaço em branco, ele faz parte do arquivo;
/// senão, corta no fechamento (mais a quebra de linha).
fn after_close(tail: &[u8], tail_at: u64, close: usize, end: u64) -> Option<u64> {
    let rest = tail.get(close..)?;
    if rest.iter().all(u8::is_ascii_whitespace) {
        return Some(end);
    }
    tail_at.checked_add(with_newline(tail, close) as u64)
}

pub(crate) fn html(r: &Reader<'_>) -> Option<Hit> {
    let head = head(r)?;
    // Uma página tem <head> ou <body> logo no começo; sem isso, só uma página pequena
    // (inteira no começo lido) que feche com </html>.
    let structured = find_ci(&head, b"<head", 0).or_else(|| find_ci(&head, b"<body", 0)).is_some();
    let small_page = complete(r, &head, HEAD) && rfind_ci(&head, b"</html").is_some();
    if !(structured || small_page) {
        return None;
    }
    let (end, tail, tail_at) = tail(r, &head, HEAD)?;
    // "</html>" (ou "</HTML\n>"): o fechamento é o próximo ">".
    let close = rfind_ci(&tail, b"</html").and_then(|i| tail.get(i..)?.iter().position(|&b| b == b'>')?.checked_add(i + 1));
    let len = match close {
        Some(c) => after_close(&tail, tail_at, c, end)?,
        // Página sem </html>: vai até o fim do texto (o resto do cluster vem zerado).
        None => end,
    };
    Some(Hit { len, ext: "html", strong: false })
}

pub(crate) fn xml(r: &Reader<'_>) -> Option<Hit> {
    let head = head(r)?;
    // Declaração fechada e depois um elemento, comentário, DOCTYPE ou instrução.
    let decl = find_ci(&head, b"?>", 0)?.checked_add(2)?;
    let root = head.get(decl..)?.iter().position(|&b| b == b'<')?;
    let after = *head.get(decl.checked_add(root)?.checked_add(1)?)?;
    if !(after.is_ascii_alphabetic() || matches!(after, b'_' | b'!' | b'?')) {
        return None;
    }
    let (end, tail, tail_at) = tail(r, &head, HEAD)?;
    let last = tail.iter().rposition(|&b| b == b'>')?;
    if tail_at.checked_add(last as u64)? < decl as u64 {
        return None;
    }
    let ext = if find_ci(&head, b"<svg", 0).is_some() {
        "svg"
    } else if find_ci(&head, b"<html", 0).is_some() {
        "html"
    } else {
        "xml"
    };
    Some(Hit { len: after_close(&tail, tail_at, last.checked_add(1)?, end)?, ext, strong: false })
}

/// Cabeçalhos de e-mail a partir de `start`: linhas "Nome: valor" (ou continuação com
/// espaço) até uma linha vazia. Exige From e Date/Subject/Message-ID. `None` também quando
/// o texto acaba antes da linha vazia (o chamador pode tentar com um começo maior).
fn mail_headers(t: &[u8], start: usize) -> Option<usize> {
    let (mut from, mut other) = (false, false);
    let mut p = start;
    let mut lines = 0;
    loop {
        let rest = t.get(p..)?;
        let nl = rest.iter().position(|&b| b == b'\n')?;
        let line = rest.get(..nl)?.strip_suffix(b"\r").unwrap_or(rest.get(..nl)?);
        p = p.checked_add(nl)?.checked_add(1)?;
        lines += 1;
        if lines > 2000 {
            return None;
        }
        if line.is_empty() {
            return (from && other).then_some(p);
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            continue;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = line.get(..colon)?;
        if name.is_empty() || !name.iter().all(|&b| b > 0x20 && b < 0x7F) {
            return None;
        }
        from |= name.eq_ignore_ascii_case(b"From");
        other |= [&b"Date"[..], b"Subject", b"Message-ID"].iter().any(|h| name.eq_ignore_ascii_case(h));
    }
}

/// Começo com os cabeçalhos inteiros: 16 KiB e, se não couberem, até 64 KiB.
fn mail_head(r: &Reader<'_>, start: impl Fn(&[u8]) -> Option<usize>) -> Option<(Vec<u8>, u64)> {
    let t = head(r)?;
    if mail_headers(&t, start(&t)?).is_some() {
        return Some((t, HEAD));
    }
    if complete(r, &t, HEAD) {
        return None;
    }
    let t = head_n(r, HEAD_MAX)?;
    mail_headers(&t, start(&t)?)?;
    Some((t, HEAD_MAX))
}

pub(crate) fn eml(r: &Reader<'_>) -> Option<Hit> {
    let (t, n) = mail_head(r, |_| Some(0))?;
    Some(Hit { len: len_of(r, &t, n)?, ext: "eml", strong: false })
}

pub(crate) fn mbox(r: &Reader<'_>) -> Option<Hit> {
    let t = head(r)?;
    // "From remetente dia mês ..." e, na linha seguinte, cabeçalhos de e-mail.
    let first = t.iter().position(|&b| b == b'\n')?;
    let line = t.get(..first)?;
    if line.len() < 20 || line.split(|&b| b == b' ').filter(|w| !w.is_empty()).count() < 4 {
        return None;
    }
    let (t, n) = mail_head(r, |t| t.iter().position(|&b| b == b'\n')?.checked_add(1))?;
    Some(Hit { len: len_of(r, &t, n)?, ext: "mbox", strong: false })
}

/// Blocos BEGIN:X … END:X em sequência (um .vcf pode ter vários contatos).
fn blocks(r: &Reader<'_>, begin: &[u8], end: &[u8], ext: &'static str) -> Option<Hit> {
    // O primeiro bloco precisa fechar no começo lido; só então lê o texto inteiro.
    find_ci(&head(r)?, end, 0)?;
    let t = whole(r)?;
    let mut p = 0usize;
    let mut last = None;
    for _ in 0..100_000 {
        let rest = t.get(p..)?;
        let skip = rest.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(rest.len());
        let at = p.checked_add(skip)?;
        if !t.get(at..).is_some_and(|s| s.len() >= begin.len() && s.get(..begin.len()).is_some_and(|b| b.eq_ignore_ascii_case(begin))) {
            break;
        }
        // Bloco sem fim: o arquivo acaba no último bloco completo.
        let Some(e) = find_ci(&t, end, at).and_then(|i| i.checked_add(end.len())) else { break };
        let e = with_newline(&t, e);
        last = Some(e);
        p = e;
    }
    Some(Hit { len: last? as u64, ext, strong: false })
}

pub(crate) fn vcard(r: &Reader<'_>) -> Option<Hit> {
    blocks(r, b"BEGIN:VCARD", b"END:VCARD", "vcf")
}

pub(crate) fn ical(r: &Reader<'_>) -> Option<Hit> {
    blocks(r, b"BEGIN:VCALENDAR", b"END:VCALENDAR", "ics")
}
