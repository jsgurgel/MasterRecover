//! Busca instantânea por nome e pasta (guia, seção 14: filtros com "busca instantânea").
//!
//! Em vez de um FTS5 em SQLite (que exigiria compilar SQLite em C para cada sistema), um
//! índice em memória com os nomes já normalizados (minúsculas, sem acentos) num único
//! buffer. Cada consulta é uma varredura com `memchr::memmem` sobre texto contíguo: com 2
//! milhões de itens leva dezenas de milissegundos e não aloca por item.
//!
//! Sintaxe: palavras separadas por espaço (todas precisam aparecer no nome ou no caminho da
//! pasta), `"trecho com espaço"`, `-palavra` para excluir e `*` como curinga
//! (`ferias*2023`, `*.jpg`). Maiúsculas e acentos não importam.

use crate::model::ScanResult;
use std::sync::{Arc, Mutex};

/// Minúsculas e sem acentos: "Relatório Ação.DOCX" → "relatorio acao.docx".
pub fn fold(s: &str, out: &mut String) {
    for c in s.chars() {
        for l in c.to_lowercase() {
            let base = match l {
                'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
                'ç' | 'ć' | 'č' => 'c',
                'ď' | 'đ' => 'd',
                'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' | 'ě' => 'e',
                'ì' | 'í' | 'î' | 'ï' | 'ī' | 'į' | 'ı' => 'i',
                'ñ' | 'ń' | 'ň' => 'n',
                'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' => 'o',
                'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'ų' => 'u',
                'ý' | 'ÿ' => 'y',
                'ś' | 'š' | 'ş' => 's',
                'ź' | 'ż' | 'ž' => 'z',
                'ł' => 'l',
                'ř' => 'r',
                'ť' | 'ţ' => 't',
                'ß' => {
                    out.push_str("ss");
                    continue;
                }
                // Marcas combinantes (acento escrito à parte, NFD do macOS).
                '\u{300}'..='\u{36f}' => continue,
                c if c.is_control() => ' ',
                other => other,
            };
            out.push(base);
        }
    }
}

/// Um termo: pedaços que precisam aparecer nesta ordem (separados por `*`), com o
/// buscador de cada um já montado.
type Term = Vec<memchr::memmem::Finder<'static>>;

/// Consulta já interpretada.
#[derive(Debug, Default, Clone)]
pub struct Query {
    must: Vec<Term>,
    not: Vec<Term>,
}

impl Query {
    pub fn parse(text: &str) -> Query {
        let mut q = Query::default();
        let mut rest = text.trim();
        while !rest.is_empty() {
            let (neg, r) = match rest.strip_prefix('-') {
                Some(r) if !r.is_empty() && !r.starts_with(' ') => (true, r),
                _ => (false, rest),
            };
            let (word, after) = match r.strip_prefix('"') {
                Some(inner) => match inner.find('"') {
                    Some(end) => (inner.get(..end).unwrap_or(""), inner.get(end.saturating_add(1)..).unwrap_or("")),
                    None => (inner, ""),
                },
                None => match r.find(char::is_whitespace) {
                    Some(end) => (r.get(..end).unwrap_or(""), r.get(end..).unwrap_or("")),
                    None => (r, ""),
                },
            };
            let mut folded = String::new();
            fold(word, &mut folded);
            let term: Term =
                folded.split('*').filter(|p| !p.is_empty()).map(|p| memchr::memmem::Finder::new(p.as_bytes()).into_owned()).collect();
            if !term.is_empty() {
                if neg {
                    q.not.push(term)
                } else {
                    q.must.push(term)
                }
            }
            rest = after.trim_start();
        }
        q
    }

    pub fn is_empty(&self) -> bool {
        self.must.is_empty() && self.not.is_empty()
    }
}

/// Os pedaços aparecem em `hay` (até o fim do item, `\n`) nesta ordem, sem se sobrepor.
fn term_in(term: &Term, hay: &[u8]) -> bool {
    let hay = hay.get(..memchr::memchr(b'\n', hay).unwrap_or(hay.len())).unwrap_or(hay);
    let mut at = 0usize;
    for part in term {
        let Some(rest) = hay.get(at..) else { return false };
        match part.find(rest) {
            Some(i) => at = at.saturating_add(i).saturating_add(part.needle().len()),
            None => return false,
        }
    }
    true
}

/// Teto do caminho guardado por pasta (fica o fim, as pastas mais próximas) e da soma de
/// todos: uma cadeia hostil de milhares de pastas aninhadas não pode ocupar gigabytes.
const MAX_DIR_PATH: usize = 2048;
const MAX_PATHS_TOTAL: usize = 256 << 20;

/// Nomes normalizados de um resultado, num buffer contíguo para varrer de uma vez:
/// primeiro os nomes de todos os itens, depois o caminho completo de cada pasta (uma vez só,
/// compartilhado pelos filhos), cada um terminado por `\n` para que nenhuma ocorrência
/// atravesse dois itens.
#[derive(Debug, Default)]
pub struct Index {
    buf: Vec<u8>,
    /// Início do nome de cada item em `buf`.
    name_start: Vec<usize>,
    names_end: usize,
    /// (início em `buf`, item) do caminho de cada pasta, em ordem de início.
    dirs: Vec<(usize, usize)>,
    /// Pasta de cada item cujo caminho está em `dirs`.
    parent: Vec<Option<usize>>,
}

impl Index {
    pub fn build(res: &ScanResult) -> Index {
        let n = res.entries.len();
        let mut ix = Index { name_start: Vec::with_capacity(n), parent: vec![None; n], ..Index::default() };
        let mut tmp = String::new();
        for e in &res.entries {
            ix.name_start.push(ix.buf.len());
            tmp.clear();
            fold(&e.name, &mut tmp);
            ix.buf.extend(tmp.bytes());
            ix.buf.push(b'\n');
        }
        ix.names_end = ix.buf.len();
        let name = |ix: &Index, i: usize| -> (usize, usize) {
            let a = ix.name_start.get(i).copied().unwrap_or(0);
            let b = ix.name_start.get(i.saturating_add(1)).copied().unwrap_or(ix.names_end).saturating_sub(1);
            (a, b.max(a))
        };
        // Caminho completo de cada pasta, calculado uma vez (memo), com proteção contra ciclos.
        let mut full: Vec<Option<(usize, usize)>> = vec![None; n];
        let mut chain = Vec::new();
        for i in 0..n {
            let Some(p) = res.entries.get(i).and_then(|e| e.parent) else { continue };
            // Sobe até um ancestral já calculado ou a raiz.
            chain.clear();
            let mut cur = Some(p);
            while let Some(c) = cur {
                if c >= n || full.get(c).copied().flatten().is_some() || chain.len() > 4096 || chain.contains(&c) {
                    break;
                }
                chain.push(c);
                cur = res.entries.get(c).and_then(|e| e.parent);
            }
            let mut base = cur.and_then(|c| full.get(c).copied().flatten());
            for &c in chain.iter().rev() {
                let a = ix.buf.len();
                let (x, y) = name(&ix, c);
                let own = y.saturating_sub(x);
                // Do caminho da pasta-mãe, só o que cabe no teto (o fim dele).
                let room = if a.saturating_sub(ix.names_end) > MAX_PATHS_TOTAL { 0 } else { MAX_DIR_PATH.saturating_sub(own + 1) };
                if let Some((px, py)) = base {
                    if room > 0 {
                        ix.buf.extend_from_within(py.saturating_sub(room).max(px)..py);
                        ix.buf.push(b'/');
                    }
                }
                ix.buf.extend_from_within(x..y);
                let span = (a, ix.buf.len());
                ix.buf.push(b'\n');
                ix.dirs.push((a, c));
                if let Some(slot) = full.get_mut(c) {
                    *slot = Some(span);
                }
                base = Some(span);
            }
            if full.get(p).copied().flatten().is_some() {
                if let Some(slot) = ix.parent.get_mut(i) {
                    *slot = Some(p);
                }
            }
        }
        ix
    }

    /// Marca os itens (pelo nome, `by_name`) e as pastas (pelo caminho, `by_dir`) em que o
    /// termo aparece.
    fn term_hits(&self, t: &Term) -> Vec<bool> {
        let n = self.name_start.len();
        let mut hits = vec![false; n];
        let Some(first) = t.first() else { return hits };
        let mut dir_hit = vec![false; n];
        let names = self.buf.get(..self.names_end).unwrap_or(&[]);
        // As ocorrências vêm em ordem: um cursor anda pelos itens junto com elas.
        let (mut item, mut last) = (0usize, usize::MAX);
        for pos in first.find_iter(names) {
            while self.name_start.get(item.saturating_add(1)).is_some_and(|&s| s <= pos) {
                item = item.saturating_add(1);
            }
            if item == last {
                continue;
            }
            // Busca gulosa: se não casar a partir da 1ª ocorrência, não casa a partir das outras.
            last = item;
            let end = self.name_start.get(item.saturating_add(1)).copied().unwrap_or(self.names_end);
            if term_in(t, self.buf.get(pos..end).unwrap_or(&[])) {
                if let Some(h) = hits.get_mut(item) {
                    *h = true;
                }
            }
        }
        let paths = self.buf.get(self.names_end..).unwrap_or(&[]);
        let (mut k, mut last) = (0usize, usize::MAX);
        for rel in first.find_iter(paths) {
            let pos = rel.saturating_add(self.names_end);
            while self.dirs.get(k.saturating_add(1)).is_some_and(|d| d.0 <= pos) {
                k = k.saturating_add(1);
            }
            if k == last {
                continue;
            }
            last = k;
            let end = self.dirs.get(k.saturating_add(1)).map_or(self.buf.len(), |d| d.0);
            if let Some(&(_, dir)) = self.dirs.get(k) {
                if term_in(t, self.buf.get(pos..end).unwrap_or(&[])) {
                    if let Some(h) = dir_hit.get_mut(dir) {
                        *h = true;
                    }
                }
            }
        }
        for (h, p) in hits.iter_mut().zip(&self.parent) {
            if let Some(p) = p {
                *h = *h || dir_hit.get(*p).copied().unwrap_or(false);
            }
        }
        hits
    }

    /// Para cada item, se ele atende à consulta: cada termo no nome ou no caminho da pasta
    /// onde está, e nenhum termo excluído.
    pub fn search(&self, q: &Query) -> Vec<bool> {
        let mut out = vec![true; self.name_start.len()];
        for t in &q.must {
            for (o, h) in out.iter_mut().zip(self.term_hits(t)) {
                *o = *o && h;
            }
        }
        for t in &q.not {
            for (o, h) in out.iter_mut().zip(self.term_hits(t)) {
                *o = *o && !h;
            }
        }
        out
    }
}

/// Índice guardado junto do resultado, refeito quando o número de itens muda.
#[derive(Default)]
pub struct Cache(Mutex<Option<(usize, Arc<Index>)>>);

impl Cache {
    pub fn get(&self, res: &ScanResult) -> Arc<Index> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some((len, ix)) if *len == res.entries.len() => Arc::clone(ix),
            _ => {
                let ix = Arc::new(Index::build(res));
                *g = Some((res.entries.len(), Arc::clone(&ix)));
                ix
            }
        }
    }
}

impl Clone for Cache {
    /// Uma cópia do resultado pode ser alterada: começa sem índice.
    fn clone(&self) -> Self {
        Cache::default()
    }
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cache")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Content, Entry, Origin};

    fn e(id: usize, parent: Option<usize>, name: &str, is_dir: bool) -> Entry {
        Entry {
            id,
            parent,
            name: name.into(),
            is_dir,
            size: 0,
            mtime: None,
            origin: Origin::Live,
            confidence: Confidence::High,
            content: Content::None,
            source: "t".into(),
        }
    }

    fn res() -> ScanResult {
        ScanResult {
            entries: vec![
                e(0, None, "raiz", true),
                e(1, Some(0), "Fotos Férias", true),
                e(2, Some(1), "Praia 2023.JPG", false),
                e(3, Some(0), "Relatório Ação.docx", false),
                // Filho antes do pai na lista e um ciclo entre 6 e 7.
                e(4, Some(5), "contrato.pdf", false),
                e(5, Some(1), "Documentos", true),
                e(6, Some(7), "a", true),
                e(7, Some(6), "b", true),
                e(8, Some(7), "laço.txt", false),
            ],
            ..Default::default()
        }
    }

    fn hits(q: &str) -> Vec<usize> {
        let r = res();
        let hits = Index::build(&r).search(&Query::parse(q));
        (0..r.entries.len()).filter(|&i| !r.entries[i].is_dir && hits[i]).collect()
    }

    #[test]
    fn folding_and_terms() {
        let mut s = String::new();
        fold("Relatório AÇÃO Straße e\u{301}", &mut s);
        assert_eq!(s, "relatorio acao strasse e");
        assert_eq!(hits("relatorio"), vec![3]);
        assert_eq!(hits("ACAO docx"), vec![3]);
        assert_eq!(hits("*.jpg"), vec![2]);
        assert_eq!(hits("praia*jpg"), vec![2]);
        assert_eq!(hits("jpg*praia"), Vec::<usize>::new());
        assert_eq!(hits("\"praia 2023\""), vec![2]);
    }

    #[test]
    fn folder_path_and_exclusion() {
        // "ferias" está no caminho da pasta, não no nome.
        assert_eq!(hits("ferias"), vec![2, 4]);
        assert_eq!(hits("ferias/documentos"), vec![4]);
        assert_eq!(hits("ferias -pdf"), vec![2]);
        assert_eq!(hits("laco"), vec![8]);
        assert!(Query::parse("  - ").must.len() <= 1);
        // Um termo não casa atravessando dois nomes nem nome e pasta.
        assert_eq!(hits("jpg*relatorio"), Vec::<usize>::new());
        assert_eq!(hits("documentos*contrato"), Vec::<usize>::new());
    }

    #[test]
    fn deep_chain_memory_is_bounded() {
        // 20 000 pastas aninhadas com nomes de 100 bytes: sem teto seriam ~20 GB de caminhos.
        let n = 20_000;
        let r = ScanResult { entries: (0..n).map(|i| e(i, i.checked_sub(1), &format!("{i:0>100}"), true)).collect(), ..Default::default() };
        let ix = Index::build(&r);
        assert!(ix.buf.len() < n * (MAX_DIR_PATH + 110), "{}", ix.buf.len());
        // A pasta mais funda ainda acha pelo nome da mãe.
        let hits = ix.search(&Query::parse(&format!("{:0>100}", n - 2)));
        assert!(hits[n - 1]);
    }

    #[test]
    fn cache_follows_growth() {
        let mut r = res();
        let c = Cache::default();
        let q = Query::parse("novo");
        assert!(!c.get(&r).search(&q).iter().any(|&h| h));
        r.entries.push(e(9, Some(0), "novo.txt", false));
        assert_eq!(c.get(&r).search(&q), [vec![false; 9], vec![true]].concat());
    }
}
