//! Leitor de bits (mais significativo primeiro) com fim seguro.

pub(crate) struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Bits { d, pos: 0 }
    }

    pub fn bit(&mut self) -> Option<u32> {
        let b = *self.d.get(self.pos / 8)?;
        let v = (b >> (7 - self.pos % 8)) & 1;
        self.pos += 1;
        Some(u32::from(v))
    }

    pub fn flag(&mut self) -> Option<bool> {
        self.bit().map(|b| b == 1)
    }

    /// Até 32 bits.
    pub fn get(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Some(v)
    }

    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.pos = self.pos.checked_add(n).filter(|p| *p <= self.d.len().saturating_mul(8))?;
        Some(())
    }

    /// Exp-Golomb sem sinal.
    pub fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        u32::try_from((1u64 << zeros) - 1 + u64::from(self.get(zeros)?)).ok()
    }

    /// Exp-Golomb com sinal.
    pub fn se(&mut self) -> Option<i32> {
        let k = i64::from(self.ue()?);
        i32::try_from(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) }).ok()
    }

    /// Avança até o próximo byte; `None` se os bits pulados não forem zero.
    pub fn align_zero(&mut self) -> Option<()> {
        while !self.pos.is_multiple_of(8) {
            if self.bit()? != 0 {
                return None;
            }
        }
        Some(())
    }

    pub fn byte_pos(&self) -> usize {
        self.pos.div_ceil(8)
    }
}
