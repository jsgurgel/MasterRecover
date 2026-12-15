//! A abstração central: uma fonte de blocos SOMENTE LEITURA.

use crate::error::ReadError;

/// Tipo físico/lógico da fonte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// Arquivo de imagem (dd/raw).
    ImageFile,
    /// Dispositivo de bloco / disco físico.
    BlockDevice,
}

/// Descrição de uma fonte, segura para exibir (strings já saneadas).
#[derive(Debug, Clone)]
pub struct SourceInfo {
    pub path: String,
    pub kind: SourceKind,
    pub len_bytes: u64,
    pub logical_sector_size: u32,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// `Some(true)` = disco rotacional (HDD), `Some(false)` = SSD/flash, `None` = desconhecido.
    pub rotational: Option<bool>,
}

/// Qualquer coisa que forneça bytes de um disco: dispositivo, imagem, cache...
///
/// **Invariante de segurança:** esta trait não tem nenhum método de escrita.
/// Implementações devem abrir a mídia exclusivamente em modo leitura.
pub trait BlockSource: Send + Sync {
    /// Tamanho do setor lógico em bytes (512 ou 4096 normalmente).
    fn sector_size(&self) -> u32;
    /// Tamanho total em bytes.
    fn len_bytes(&self) -> u64;
    /// Lê até `buf.len()` bytes a partir de `offset`.
    ///
    /// Retorna o número de bytes lidos; só é menor que `buf.len()` no fim da fonte.
    /// `offset == len_bytes()` retorna `Ok(0)`; `offset > len_bytes()` é erro.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError>;
    /// Descrição da fonte.
    fn info(&self) -> SourceInfo;

    /// Lê exatamente `buf.len()` bytes ou retorna erro.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadError> {
        let got = self.read_at(offset, buf)?;
        if got != buf.len() {
            return Err(ReadError::ShortRead { offset, wanted: buf.len(), got });
        }
        Ok(())
    }
}

/// Valida um pedido de leitura e devolve quantos bytes podem ser lidos.
pub(crate) fn clamp_request(offset: u64, want: usize, len: u64) -> Result<usize, ReadError> {
    if offset > len {
        return Err(ReadError::OutOfRange { offset, len });
    }
    let remaining = len.checked_sub(offset).ok_or(ReadError::Overflow)?;
    let want_u64 = u64::try_from(want).map_err(|_| ReadError::Overflow)?;
    let n = want_u64.min(remaining);
    usize::try_from(n).map_err(|_| ReadError::Overflow)
}
