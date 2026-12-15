//! Janela (partição) sobre outra fonte: offsets relativos ao início da partição.

use std::sync::Arc;

use rk_block::{BlockSource, ReadError, SourceInfo};

pub struct SubSource {
    inner: Arc<dyn BlockSource>,
    start: u64,
    len: u64,
}

impl SubSource {
    /// Cria a janela; o tamanho é cortado para não passar do fim da fonte.
    pub fn new(inner: Arc<dyn BlockSource>, start: u64, len: u64) -> Option<Self> {
        let total = inner.len_bytes();
        if start >= total {
            return None;
        }
        let len = len.min(total.checked_sub(start)?);
        Some(Self { inner, start, len })
    }
    pub fn start(&self) -> u64 {
        self.start
    }
}

impl BlockSource for SubSource {
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn len_bytes(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        if offset > self.len {
            return Err(ReadError::OutOfRange { offset, len: self.len });
        }
        let remaining = self.len.checked_sub(offset).ok_or(ReadError::Overflow)?;
        let n =
            usize::try_from(remaining.min(u64::try_from(buf.len()).map_err(|_| ReadError::Overflow)?)).map_err(|_| ReadError::Overflow)?;
        let abs = self.start.checked_add(offset).ok_or(ReadError::Overflow)?;
        let dst = buf.get_mut(..n).ok_or(ReadError::Overflow)?;
        self.inner.read_at(abs, dst)
    }
    fn info(&self) -> SourceInfo {
        let mut i = self.inner.info();
        i.len_bytes = self.len;
        i
    }
}
