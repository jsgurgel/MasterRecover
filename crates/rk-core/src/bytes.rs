//! Leitura segura de inteiros little-endian de fatias vindas do disco.
//! Todas as funções retornam `None` em vez de entrar em pânico.

#[inline]
pub fn u8_at(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}
#[inline]
pub fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off.checked_add(2)?)?.try_into().ok()?))
}
#[inline]
pub fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off.checked_add(4)?)?.try_into().ok()?))
}
#[inline]
pub fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off.checked_add(8)?)?.try_into().ok()?))
}
#[inline]
pub fn bytes_at(b: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    b.get(off..off.checked_add(len)?)
}

/// Inteiro little-endian sem sinal de 1..=8 bytes.
pub fn le_uint(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let mut v = [0u8; 8];
    v.get_mut(..b.len())?.copy_from_slice(b);
    Some(u64::from_le_bytes(v))
}

/// Inteiro little-endian COM sinal de 1..=8 bytes (extensão de sinal).
pub fn le_int(b: &[u8]) -> Option<i64> {
    let last = *b.last()?;
    if b.len() > 8 {
        return None;
    }
    let fill = if last & 0x80 != 0 { 0xFF } else { 0x00 };
    let mut v = [fill; 8];
    v.get_mut(..b.len())?.copy_from_slice(b);
    Some(i64::from_le_bytes(v))
}

/// Decodifica UTF-16LE com substituição de unidades inválidas.
pub fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).filter_map(|c| c.try_into().ok().map(u16::from_le_bytes)).collect();
    char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_and_unsigned() {
        assert_eq!(le_int(&[0xFF]), Some(-1));
        assert_eq!(le_int(&[0x00, 0x80]), Some(-32768));
        assert_eq!(le_uint(&[0x34, 0x12]), Some(0x1234));
        assert_eq!(le_uint(&[]), None);
        assert_eq!(le_int(&[0; 9]), None);
        assert_eq!(u32_at(&[1, 2, 3], 0), None);
        assert_eq!(u16_at(&[1, 2], usize::MAX), None);
    }
}
