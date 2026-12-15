//! Leitura antecipada com perfil por tipo de mídia (HDD, SSD, NVMe, imagem).
//!
//! Enquanto o chamador processa um trecho, os próximos já estão sendo lidos por
//! threads com leituras posicionais (`read_at`). No HDD, uma leitura por vez, sempre
//! adiante (a cabeça não salta); em SSD e NVMe, várias ao mesmo tempo, o que enche a
//! fila do dispositivo como o io_uring/IoRing faria, mas com o mesmo código no Linux e
//! no Windows e sem `unsafe`. Se o chamador pular para outro lugar, as leituras
//! pendentes são descartadas e a fila recomeça dali.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

use crate::{BlockSource, ReadError, SourceInfo};

/// Perfil de leitura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    /// Threads de leitura.
    pub workers: usize,
    /// Trechos pedidos adiante (inclui o atual).
    pub depth: usize,
}

pub const HDD: Profile = Profile { name: "HDD", workers: 1, depth: 2 };
pub const SSD: Profile = Profile { name: "SSD", workers: 4, depth: 4 };
pub const NVME: Profile = Profile { name: "NVMe", workers: 8, depth: 8 };
/// Arquivo de imagem (mídia desconhecida): paralelismo moderado.
pub const IMAGE: Profile = Profile { name: "imagem", workers: 2, depth: 3 };

/// Escolhe o perfil pela descrição da fonte.
pub fn profile_for(info: &SourceInfo) -> Profile {
    let nvme = info.path.contains("nvme") || info.model.as_deref().is_some_and(|m| m.to_ascii_lowercase().contains("nvme"));
    match info.rotational {
        Some(true) => HDD,
        Some(false) if nvme => NVME,
        Some(false) => SSD,
        None if nvme => NVME,
        None => IMAGE,
    }
}

struct Req {
    gen: u64,
    pos: u64,
    len: usize,
}

type Resp = (u64, u64, Result<Vec<u8>, ReadError>);

/// Fila de leituras adiante; criada por [`with_read_ahead`].
pub struct ReadAhead {
    tx: Option<Sender<Req>>,
    rx: Receiver<Resp>,
    gen: u64,
    /// Offsets pedidos, em ordem.
    pending: VecDeque<u64>,
    ready: HashMap<u64, Result<Vec<u8>, ReadError>>,
    len: usize,
    depth: usize,
    total: u64,
    /// Buffers devolvidos pelo chamador, reaproveitados pelas threads.
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ReadAhead {
    /// Devolve um buffer já usado (evita alocar 4 MiB a cada leitura).
    pub fn recycle(&mut self, v: Vec<u8>) {
        if let Ok(mut p) = self.pool.lock() {
            if p.len() < self.depth.saturating_add(2) {
                p.push(v);
            }
        }
    }

    /// Lê `len` bytes (ou até o fim) a partir de `pos`; `step` é o avanço esperado da
    /// próxima leitura (para pedir as seguintes já agora).
    pub fn read(&mut self, pos: u64, step: u64) -> Result<Vec<u8>, ReadError> {
        if self.pending.front() != Some(&pos) {
            // Pulo: o que estava pedido não serve mais.
            self.gen = self.gen.wrapping_add(1);
            self.pending.clear();
            self.ready.clear();
        }
        let step = step.max(1);
        let mut next = self.pending.back().map_or(pos, |&b| b.saturating_add(step));
        while self.pending.len() < self.depth && next < self.total {
            if let Some(tx) = &self.tx {
                if tx.send(Req { gen: self.gen, pos: next, len: self.len }).is_err() {
                    break;
                }
            }
            self.pending.push_back(next);
            next = next.saturating_add(step);
        }
        if self.pending.front() != Some(&pos) {
            // Fora da fonte: deixa a fonte responder (erro ou 0 bytes).
            return Err(ReadError::OutOfRange { offset: pos, len: self.total });
        }
        loop {
            if let Some(r) = self.ready.remove(&pos) {
                self.pending.pop_front();
                return r;
            }
            match self.rx.recv() {
                Ok((g, p, r)) if g == self.gen => {
                    self.ready.insert(p, r);
                }
                Ok(_) => {}
                Err(_) => return Err(ReadError::Overflow),
            }
        }
    }
}

/// Roda `f` com uma fila de leitura adiante sobre `src` (trechos de `len` bytes).
pub fn with_read_ahead<R>(src: &dyn BlockSource, len: usize, prof: Profile, f: impl FnOnce(&mut ReadAhead) -> R) -> R {
    std::thread::scope(|sc| {
        let (tx, req_rx) = channel::<Req>();
        let (resp_tx, rx) = channel::<Resp>();
        let req_rx = Arc::new(Mutex::new(req_rx));
        let pool: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        for _ in 0..prof.workers.max(1) {
            let req_rx = Arc::clone(&req_rx);
            let resp_tx = resp_tx.clone();
            let pool = Arc::clone(&pool);
            sc.spawn(move || loop {
                let req = match req_rx.lock() {
                    Ok(g) => g.recv(),
                    Err(_) => return,
                };
                let Ok(req) = req else { return };
                let mut buf = pool.lock().ok().and_then(|mut p| p.pop()).unwrap_or_default();
                buf.resize(req.len, 0);
                let r = src.read_at(req.pos, &mut buf).map(|n| {
                    buf.truncate(n);
                    buf
                });
                if resp_tx.send((req.gen, req.pos, r)).is_err() {
                    return;
                }
            });
        }
        drop(resp_tx);
        let mut ra = ReadAhead {
            tx: Some(tx),
            rx,
            gen: 0,
            pending: VecDeque::new(),
            ready: HashMap::new(),
            len,
            depth: prof.depth.max(1),
            total: src.len_bytes(),
            pool,
        };
        let out = f(&mut ra);
        // Fecha a fila: as threads terminam a leitura em curso e saem.
        ra.tx = None;
        drop(ra);
        out
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::SourceKind;
    use std::time::{Duration, Instant};

    /// Fonte em memória com latência fixa por leitura (como um disco).
    struct Slow(Vec<u8>, Duration);
    impl BlockSource for Slow {
        fn sector_size(&self) -> u32 {
            512
        }
        fn len_bytes(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
            std::thread::sleep(self.1);
            let o = (off as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - o);
            buf[..n].copy_from_slice(&self.0[o..o + n]);
            Ok(n)
        }
        fn info(&self) -> SourceInfo {
            SourceInfo {
                path: "x".into(),
                kind: SourceKind::ImageFile,
                len_bytes: 0,
                logical_sector_size: 512,
                model: None,
                serial: None,
                rotational: None,
            }
        }
    }

    #[test]
    fn same_bytes_with_jumps_and_overlap() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let src = Slow(data.clone(), Duration::ZERO);
        with_read_ahead(&src, 4096 + 16, NVME, |ra| {
            let mut pos = 0u64;
            let mut k = 0;
            while pos < data.len() as u64 {
                let b = ra.read(pos, 4096).unwrap();
                let end = (pos as usize + 4096 + 16).min(data.len());
                assert_eq!(&b[..], &data[pos as usize..end]);
                k += 1;
                // De vez em quando pula para frente (como o carving depois de achar um arquivo).
                pos += if k % 17 == 0 { 4096 * 5 + 512 } else { 4096 };
            }
        });
    }

    #[test]
    fn overlaps_latency() {
        let src = Slow(vec![0u8; 64 * 4096], Duration::from_millis(20));
        let run = |p: Profile| {
            let t = Instant::now();
            with_read_ahead(&src, 4096, p, |ra| {
                let mut pos = 0;
                while pos < 64 * 4096 {
                    ra.read(pos, 4096).unwrap();
                    // "Processamento" de cada trecho.
                    std::thread::sleep(Duration::from_millis(5));
                    pos += 4096;
                }
            });
            t.elapsed()
        };
        let hdd = run(HDD);
        let nvme = run(NVME);
        // Sem nada adiante: 64 × 25 ms = 1,6 s. HDD sobrepõe leitura e processamento
        // (~64 × 20 ms); NVMe lê 8 de cada vez (~64 × 5 ms).
        assert!(hdd < Duration::from_millis(1500), "{hdd:?}");
        assert!(nvme < Duration::from_millis(700), "{nvme:?}");
    }

    #[test]
    fn profile_choice() {
        let mut i = Slow(Vec::new(), Duration::ZERO).info();
        assert_eq!(profile_for(&i), IMAGE);
        i.rotational = Some(true);
        assert_eq!(profile_for(&i), HDD);
        i.rotational = Some(false);
        assert_eq!(profile_for(&i), SSD);
        i.path = "/dev/nvme0n1".into();
        assert_eq!(profile_for(&i), NVME);
    }
}
