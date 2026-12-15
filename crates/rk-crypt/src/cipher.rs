//! Cifras de setor do dm-crypt usadas pelo LUKS: AES-XTS (plain64/plain) e AES-CBC
//! (essiv:sha256, plain64, plain). Só decifram.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use sha2::{Digest, Sha256};

/// AES com o tamanho de chave que vier.
#[derive(Clone)]
pub(crate) enum Aes {
    A128(Box<Aes128>),
    A192(Box<Aes192>),
    A256(Box<Aes256>),
}

pub(crate) type Block = GenericArray<u8, aes::cipher::consts::U16>;

impl Aes {
    pub(crate) fn new(key: &[u8]) -> Option<Aes> {
        Some(match key.len() {
            16 => Aes::A128(Box::new(Aes128::new_from_slice(key).ok()?)),
            24 => Aes::A192(Box::new(Aes192::new_from_slice(key).ok()?)),
            32 => Aes::A256(Box::new(Aes256::new_from_slice(key).ok()?)),
            _ => return None,
        })
    }
    pub(crate) fn encrypt(&self, b: &mut Block) {
        match self {
            Aes::A128(c) => c.encrypt_block(b),
            Aes::A192(c) => c.encrypt_block(b),
            Aes::A256(c) => c.encrypt_block(b),
        }
    }
    pub(crate) fn decrypt_many(&self, blocks: &mut [Block]) {
        match self {
            Aes::A128(c) => c.decrypt_blocks(blocks),
            Aes::A192(c) => c.decrypt_blocks(blocks),
            Aes::A256(c) => c.decrypt_blocks(blocks),
        }
    }
}

/// Como o vetor de inicialização (IV) sai do número do setor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Iv {
    /// Número do setor em 64 bits (little-endian).
    Plain64,
    /// Só os 32 bits de baixo.
    Plain,
}

#[derive(Clone)]
enum Mode {
    Xts { data: Aes, tweak: Aes, iv: Iv },
    Cbc { data: Aes, essiv: Option<Box<Aes256>>, iv: Iv },
}

/// Cifra de setor pronta para decifrar.
#[derive(Clone)]
pub struct SectorCipher {
    mode: Mode,
}

/// Erro ao montar a cifra: nome não suportado ou tamanho de chave errado.
#[derive(Debug)]
pub struct Unsupported(pub String);

impl SectorCipher {
    /// `name` = "aes", `mode` = "xts-plain64" etc. (como no cabeçalho do LUKS1 ou no
    /// `encryption` do LUKS2 depois do primeiro `-`).
    pub fn new(name: &str, mode: &str, key: &[u8]) -> Result<SectorCipher, Unsupported> {
        let bad = || Unsupported(format!("{name}-{mode} com chave de {} bits", key.len() * 8));
        if !name.eq_ignore_ascii_case("aes") {
            return Err(Unsupported(format!("cifra {name}-{mode}")));
        }
        let iv_of = |s: &str| match s {
            "plain64" => Some(Iv::Plain64),
            "plain" => Some(Iv::Plain),
            _ => None,
        };
        let mode = if let Some(ivs) = mode.strip_prefix("xts-") {
            let iv = iv_of(ivs).ok_or_else(bad)?;
            if !key.len().is_multiple_of(2) {
                return Err(bad());
            }
            let (a, b) = key.split_at(key.len() / 2);
            Mode::Xts { data: Aes::new(a).ok_or_else(bad)?, tweak: Aes::new(b).ok_or_else(bad)?, iv }
        } else if let Some(ivs) = mode.strip_prefix("cbc-") {
            let data = Aes::new(key).ok_or_else(bad)?;
            if ivs == "essiv:sha256" {
                let salt = Sha256::digest(key);
                let essiv = Aes256::new_from_slice(&salt).map_err(|_| bad())?;
                Mode::Cbc { data, essiv: Some(Box::new(essiv)), iv: Iv::Plain64 }
            } else {
                Mode::Cbc { data, essiv: None, iv: iv_of(ivs).ok_or_else(bad)? }
            }
        } else {
            return Err(Unsupported(format!("modo {name}-{mode}")));
        };
        Ok(SectorCipher { mode })
    }

    /// Decifra uma unidade (setor de dados) no lugar. `sector` é o número usado no IV.
    /// O tamanho precisa ser múltiplo de 16 (sempre: 512 a 4096).
    pub fn decrypt_unit(&self, sector: u64, data: &mut [u8]) {
        let iv_bytes = |iv: Iv| {
            let mut b = Block::default();
            let n = if iv == Iv::Plain { sector & 0xFFFF_FFFF } else { sector };
            for (d, x) in b.iter_mut().zip(n.to_le_bytes()) {
                *d = x;
            }
            b
        };
        let mut blocks: Vec<Block> = data.chunks_exact(16).map(|c| *Block::from_slice(c)).collect();
        match &self.mode {
            Mode::Xts { data: k1, tweak: k2, iv } => {
                let mut t = iv_bytes(*iv);
                k2.encrypt(&mut t);
                let mut tweaks: Vec<Block> = Vec::with_capacity(blocks.len());
                for b in &mut blocks {
                    tweaks.push(t);
                    xor(b, &t);
                    gf_double(&mut t);
                }
                k1.decrypt_many(&mut blocks);
                for (b, t) in blocks.iter_mut().zip(&tweaks) {
                    xor(b, t);
                }
            }
            Mode::Cbc { data: k, essiv, iv } => {
                let mut prev = iv_bytes(*iv);
                if let Some(e) = essiv {
                    e.encrypt_block(&mut prev);
                }
                let saved: Vec<Block> = blocks.clone();
                k.decrypt_many(&mut blocks);
                for (b, c) in blocks.iter_mut().zip(&saved) {
                    xor(b, &prev);
                    prev = *c;
                }
            }
        }
        for (dst, b) in data.chunks_exact_mut(16).zip(&blocks) {
            dst.copy_from_slice(b);
        }
    }
}

pub(crate) fn xor(a: &mut Block, b: &Block) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
}

/// Multiplica o tweak por x no GF(2^128) (convenção little-endian do XTS).
fn gf_double(t: &mut Block) {
    let mut carry = 0u8;
    for b in t.iter_mut() {
        let next = *b >> 7;
        *b = (*b << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        if let Some(b) = t.first_mut() {
            *b ^= 0x87;
        }
    }
}
