//! Buffer alinhado em memória, sem `unsafe`.
//!
//! I/O direto (`O_DIRECT` no Linux; disco físico no Windows) exige que o endereço do
//! buffer, o offset e o tamanho sejam múltiplos do tamanho do setor. Alocamos um
//! `Vec` com folga e usamos a fatia alinhada dentro dele.

/// Alinhamento de endereço usado para todos os buffers (cobre setores de 512 e 4096).
pub const ADDR_ALIGN: usize = 4096;

pub struct AlignedBuf {
    storage: Vec<u8>,
    start: usize,
    len: usize,
}

impl AlignedBuf {
    /// Cria um buffer zerado de `len` bytes com endereço alinhado a [`ADDR_ALIGN`].
    /// Retorna `None` se o tamanho estourar.
    pub fn new(len: usize) -> Option<Self> {
        let total = len.checked_add(ADDR_ALIGN)?;
        let storage = vec![0u8; total];
        let addr = storage.as_ptr() as usize;
        let rem = addr.checked_rem(ADDR_ALIGN)?;
        let start = if rem == 0 { 0 } else { ADDR_ALIGN.checked_sub(rem)? };
        // start < ADDR_ALIGN, logo start + len <= total.
        Some(Self { storage, start, len })
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let end = self.start.saturating_add(self.len);
        self.storage.get_mut(self.start..end).unwrap_or_default()
    }

    pub fn as_slice(&self) -> &[u8] {
        let end = self.start.saturating_add(self.len);
        self.storage.get(self.start..end).unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn buffer_is_aligned_and_sized() {
        for len in [0usize, 1, 511, 512, 4096, 1 << 20] {
            let mut b = AlignedBuf::new(len).unwrap_or_else(|| panic!("alloc {len}"));
            assert_eq!(b.as_mut_slice().len(), len);
            assert_eq!(b.as_slice().as_ptr() as usize % ADDR_ALIGN, 0);
        }
    }
}
