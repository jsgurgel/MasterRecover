//! Cache de blocos com política LRU simples, para leituras pequenas e repetidas
//! (metadados). Leituras grandes e sequenciais devem ir direto à fonte.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::ReadError;
use crate::source::{clamp_request, BlockSource, SourceInfo};

pub struct CachedSource<S: BlockSource> {
    inner: S,
    chunk: u64,
    capacity: usize,
    state: Mutex<State>,
}

struct State {
    tick: u64,
    map: HashMap<u64, (Arc<Vec<u8>>, u64)>,
}

impl<S: BlockSource> CachedSource<S> {
    /// `chunk_size` é arredondado para múltiplo do setor (mínimo 1 setor);
    /// `capacity` é o número máximo de pedaços em memória (mínimo 1).
    pub fn new(inner: S, chunk_size: u64, capacity: usize) -> Self {
        let sector = u64::from(inner.sector_size().max(1));
        let chunk = chunk_size.checked_div(sector).unwrap_or(1).max(1).saturating_mul(sector);
        Self { inner, chunk, capacity: capacity.max(1), state: Mutex::new(State { tick: 0, map: HashMap::new() }) }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Um panic em outra thread não deve inutilizar o cache: os dados são imutáveis.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get_chunk(&self, idx: u64) -> Result<Arc<Vec<u8>>, ReadError> {
        {
            let mut st = self.lock();
            st.tick = st.tick.wrapping_add(1);
            let t = st.tick;
            if let Some(entry) = st.map.get_mut(&idx) {
                entry.1 = t;
                return Ok(Arc::clone(&entry.0));
            }
        }
        let start = idx.checked_mul(self.chunk).ok_or(ReadError::Overflow)?;
        let len = clamp_request(start, usize::try_from(self.chunk).map_err(|_| ReadError::Overflow)?, self.inner.len_bytes())?;
        let mut data = vec![0u8; len];
        let got = self.inner.read_at(start, &mut data)?;
        data.truncate(got);
        let data = Arc::new(data);
        let mut st = self.lock();
        if st.map.len() >= self.capacity {
            if let Some(oldest) = st.map.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
                st.map.remove(&oldest);
            }
        }
        let t = st.tick;
        st.map.insert(idx, (Arc::clone(&data), t));
        Ok(data)
    }
}

impl<S: BlockSource> BlockSource for CachedSource<S> {
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn len_bytes(&self) -> u64 {
        self.inner.len_bytes()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let n = clamp_request(offset, buf.len(), self.inner.len_bytes())?;
        let mut done = 0usize;
        while done < n {
            let pos = offset.checked_add(u64::try_from(done).map_err(|_| ReadError::Overflow)?).ok_or(ReadError::Overflow)?;
            let idx = pos.checked_div(self.chunk).ok_or(ReadError::Overflow)?;
            let within = usize::try_from(pos.checked_rem(self.chunk).ok_or(ReadError::Overflow)?).map_err(|_| ReadError::Overflow)?;
            let data = match self.get_chunk(idx) {
                Ok(d) => d,
                // Erro no pedaço inteiro (ex.: setor ruim): lê só o pedido, direto,
                // para que o erro (ou o sucesso) seja preciso.
                Err(_) => {
                    let rest = buf.get_mut(done..n).ok_or(ReadError::Overflow)?;
                    let got = self.inner.read_at(pos, rest)?;
                    return Ok(done.saturating_add(got));
                }
            };
            let avail = data.len().saturating_sub(within);
            if avail == 0 {
                break;
            }
            let take = avail.min(n.saturating_sub(done));
            let src = data.get(within..within.saturating_add(take)).ok_or(ReadError::Overflow)?;
            buf.get_mut(done..done.saturating_add(take)).ok_or(ReadError::Overflow)?.copy_from_slice(src);
            done = done.saturating_add(take);
        }
        Ok(done)
    }

    fn info(&self) -> SourceInfo {
        self.inner.info()
    }
}
