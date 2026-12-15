//! Modelo unificado de resultados: todo arquivo recuperado é uma lista de trechos.

use serde::{Deserialize, Serialize};

/// Um trecho do conteúdo de um arquivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Run {
    /// `len` bytes a partir de `offset` (absoluto na fonte analisada).
    Data { offset: u64, len: u64 },
    /// `len` bytes de zeros (arquivo esparso).
    Zero { len: u64 },
    /// Bloco comprimido (Btrfs): `disk_len` bytes em `offset`, descomprimidos com `codec`;
    /// o trecho são `len` bytes a partir de `skip` no resultado.
    Compressed { offset: u64, disk_len: u64, codec: Codec, skip: u64, len: u64 },
}

/// Algoritmo de compressão de um trecho.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Codec {
    Zlib,
    Lzo,
    Zstd,
}

impl Run {
    pub fn len(&self) -> u64 {
        match self {
            Run::Data { len, .. } | Run::Zero { len } | Run::Compressed { len, .. } => *len,
        }
    }
    /// Faixa de bytes da fonte ocupada pelo trecho (início, fim), se houver.
    pub fn disk_range(&self) -> Option<(u64, u64)> {
        match self {
            Run::Data { offset, len } => Some((*offset, offset.saturating_add(*len))),
            Run::Compressed { offset, disk_len, .. } => Some((*offset, offset.saturating_add(*disk_len))),
            Run::Zero { .. } => None,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Onde estão os bytes do arquivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Content {
    /// Conteúdo guardado dentro dos metadados (ex.: atributo residente do NTFS).
    Inline(Vec<u8>),
    /// Conteúdo em trechos do disco.
    Runs(Vec<Run>),
    /// Diretório ou conteúdo desconhecido.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Origin {
    Live,
    Deleted,
    /// Excluído e a pasta-pai também se perdeu.
    Orphan,
    /// Encontrado por assinatura (sem metadados).
    Carved,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Origin::Live => "vivo",
            Origin::Deleted => "excluído",
            Origin::Orphan => "órfão",
            Origin::Carved => "carving",
        }
    }
}

/// Confiança de que o conteúdo recuperado está íntegro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "ótima",
            Confidence::Medium => "pode estar danificado",
            Confidence::Low => "provavelmente sobrescrito",
        }
    }
}

/// Um item encontrado por um analisador.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// Identificador único dentro do resultado da varredura (índice no vetor).
    pub id: usize,
    pub parent: Option<usize>,
    /// Nome como lido do disco (NÃO confiável; sanear antes de usar em caminhos).
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Data de modificação em segundos Unix, se conhecida.
    pub mtime: Option<i64>,
    pub origin: Origin,
    pub confidence: Confidence,
    pub content: Content,
    /// Analisador de origem: "ntfs", "fat32", "exfat", "carve"...
    pub source: String,
}

/// Resultado de uma varredura: lista plana, com `parent` formando a árvore.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub entries: Vec<Entry>,
    /// Avisos para o usuário (estruturas inválidas ignoradas etc.).
    pub warnings: Vec<String>,
    /// Se a varredura foi interrompida, onde parou (para retomar).
    #[serde(default)]
    pub stopped_at: Option<u64>,
    /// Índice da busca por nome, montado na primeira busca.
    #[serde(skip)]
    pub search: crate::search::Cache,
}

impl ScanResult {
    /// Índice de busca atualizado (refeito se a lista cresceu).
    pub fn search_index(&self) -> std::sync::Arc<crate::search::Index> {
        self.search.get(self)
    }

    /// Caminho virtual (nomes saneados) de uma entrada, com proteção contra ciclos.
    pub fn path_of(&self, id: usize) -> Vec<String> {
        let mut parts = Vec::new();
        let mut cur = Some(id);
        let mut steps = 0usize;
        while let Some(i) = cur {
            let Some(e) = self.entries.get(i) else { break };
            parts.push(e.name.clone());
            cur = e.parent;
            steps = steps.saturating_add(1);
            if steps > 4096 {
                parts.push("[ciclo]".into());
                break;
            }
        }
        parts.reverse();
        parts
    }
}
