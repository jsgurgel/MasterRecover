//! `rk` — CLI do MasterRecover. Todas as operações são somente leitura.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use std::sync::Arc;

use rk_block::{list_disks, AnySource, BlockSource, SourceKind};
use rk_core::{Origin, SubSource};
use sha2::{Digest, Sha256};

/// Limite do hexdump para não despejar gigabytes no terminal por engano.
const HEXDUMP_MAX: u64 = 16 * 1024 * 1024;

#[derive(Parser)]
#[command(name = "rk", version, about = "MasterRecover — ferramentas de leitura de disco (somente leitura)")]
struct Cli {
    /// Senha de volume criptografado (LUKS1/LUKS2): arquivo com a senha, usado byte a
    /// byte como no cryptsetup; `-` lê uma linha da entrada padrão. Abre o volume (disco
    /// inteiro ou partição) que a senha desbloquear; a análise passa a ser dos dados
    /// decifrados. `image` e `info` sempre usam a mídia como está (cifrada).
    #[arg(long, global = true)]
    key_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

/// Lê a senha de `--key-file`.
fn read_key(p: &std::path::Path) -> Result<zeroize::Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    if p.as_os_str() == "-" {
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        let k = line.trim_end_matches(['\n', '\r']);
        return Ok(zeroize::Zeroizing::new(k.as_bytes().to_vec()));
    }
    let m = std::fs::metadata(p)?;
    if !m.is_file() || m.len() > 8192 {
        return Err("arquivo de senha inválido (máx. 8 KiB)".into());
    }
    Ok(zeroize::Zeroizing::new(std::fs::read(p)?))
}

/// Abre a fonte; com senha, devolve o volume criptografado já decifrado. Sem senha,
/// avisa se houver volume criptografado.
fn open_source(path: &std::path::Path, key: Option<&[u8]>) -> Result<Arc<dyn BlockSource>, Box<dyn std::error::Error>> {
    let src: Arc<dyn BlockSource> = Arc::new(AnySource::open(path)?);
    match key {
        Some(k) => {
            let (s, start) = rk_engine::unlock_source(&src, k, None)?;
            eprintln!("volume criptografado desbloqueado (início em {start})");
            Ok(s)
        }
        None => {
            for e in rk_engine::encrypted_volumes(&src) {
                eprintln!("aviso: {} é {} (criptografado): use --key-file para abrir", e.label, e.kind.label());
            }
            Ok(src)
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Lista os discos do sistema.
    ListDisks {
        /// Inclui dispositivos virtuais (loop) usados por snaps/imagens montadas.
        #[arg(long)]
        all: bool,
    },
    /// Mostra informações de um disco ou imagem.
    Info { source: PathBuf },
    /// Exibe bytes em hexadecimal.
    Hexdump {
        source: PathBuf,
        /// Offset inicial em bytes (aceita 0x para hexadecimal).
        #[arg(short, long, default_value = "0", value_parser = parse_u64)]
        offset: u64,
        /// Quantidade de bytes (máx. 16 MiB).
        #[arg(short, long, default_value = "512", value_parser = parse_u64)]
        length: u64,
    },
    /// Calcula o SHA-256 de toda a fonte.
    Hash { source: PathBuf },
    /// Mostra a tabela de partições.
    Partitions { source: PathBuf },
    /// Procura arquivos (vivos e excluídos) nos sistemas de arquivos.
    Scan {
        source: PathBuf,
        /// Só esta partição (número mostrado em `partitions`).
        #[arg(short, long)]
        partition: Option<u32>,
        /// Mostra só excluídos/órfãos.
        #[arg(long)]
        deleted: bool,
    },
    /// Procura arquivos por assinatura (carving), sem depender do sistema de arquivos.
    Carve {
        source: PathBuf,
        /// Se informado, recupera os arquivos encontrados para esta pasta (em OUTRO disco).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Varredura completa, como a do app: sistemas de arquivos, assinaturas e pastas
    /// de volumes formatados. Lista os arquivos perdidos (excluídos, órfãos, de
    /// formatações e por assinatura) e, com `--out`, recupera todos.
    Deep {
        source: PathBuf,
        /// Pasta de destino (precisa existir e estar em outro disco).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Copia o disco (ou imagem) para um arquivo .img em OUTRO disco, tolerando setores
    /// ruins, com mapa no formato do ddrescue (.map). Rodar de novo retoma a cópia.
    Image {
        source: PathBuf,
        /// Pasta de destino (precisa existir e estar em outro disco).
        #[arg(short, long)]
        out: PathBuf,
        /// Nome dos arquivos (sem extensão).
        #[arg(short, long, default_value = "disco")]
        name: String,
    },
    /// Recupera arquivos para uma pasta em OUTRO disco.
    Recover {
        source: PathBuf,
        /// Pasta de destino (precisa existir e estar em outro disco).
        #[arg(short, long)]
        out: PathBuf,
        #[arg(short, long)]
        partition: Option<u32>,
        /// Só excluídos/órfãos.
        #[arg(long)]
        deleted: bool,
    },
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let r = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|e| format!("número inválido '{s}': {e}"))
}

fn human(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i < U.len().saturating_sub(1) {
        v /= 1024.0;
        i = i.saturating_add(1);
    }
    format!("{v:.1} {}", U.get(i).copied().unwrap_or("B"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("erro: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let key = cli.key_file.as_deref().map(read_key).transpose()?;
    let key = key.as_ref().map(|k| k.as_slice());
    match cli.cmd {
        Cmd::ListDisks { all } => {
            let disks: Vec<_> = list_disks()?.into_iter().filter(|d| all || !d.path.starts_with("/dev/loop")).collect();
            if disks.is_empty() {
                println!("Nenhum disco encontrado.");
            }
            for d in disks {
                let kind = match d.rotational {
                    Some(true) => "HDD",
                    Some(false) => "SSD/flash",
                    None => "?",
                };
                let access = if d.opened.is_some() { "leitura OK" } else { "sem acesso (precisa de privilégios)" };
                println!(
                    "{:<20} {:>12}  {:<9} {:<10} {}  [{}]",
                    d.path,
                    human(d.len_bytes),
                    kind,
                    if d.removable == Some(true) { "removível" } else { "" },
                    d.model.as_deref().unwrap_or("-"),
                    access
                );
            }
        }
        Cmd::Info { source } => {
            let src = AnySource::open(&source)?;
            let i = src.info();
            println!("Fonte:        {}", i.path);
            println!(
                "Tipo:         {}",
                match i.kind {
                    SourceKind::ImageFile => "arquivo de imagem",
                    SourceKind::BlockDevice => "dispositivo de bloco",
                }
            );
            println!("Tamanho:      {} ({} bytes)", human(i.len_bytes), i.len_bytes);
            println!("Setor lógico: {} bytes", i.logical_sector_size);
            if let Some(m) = &i.model {
                println!("Modelo:       {m}");
            }
            if let Some(s) = &i.serial {
                println!("Serial:       {s}");
            }
            if let Some(r) = i.rotational {
                println!("Mídia:        {}", if r { "rotacional (HDD)" } else { "não rotacional (SSD/flash)" });
            }
            if let Some(h) = src.health() {
                let opt = |v: Option<u64>| v.map_or("—".to_string(), |x| x.to_string());
                println!(
                    "SMART ({}):   {}; ligado {} h; temperatura {}",
                    h.protocol,
                    match h.failing {
                        Some(true) => "FALHANDO",
                        Some(false) => "OK",
                        None => "sem veredito",
                    },
                    opt(h.power_on_hours),
                    h.temperature_c.map_or("—".to_string(), |t| format!("{t} °C"))
                );
                for w in &h.warnings {
                    println!("  aviso: {w}");
                }
            } else if i.kind == SourceKind::BlockDevice {
                println!("SMART:        indisponível (sem privilégio, ou o disco/adaptador não responde)");
            }
            let mut s0 = vec![0u8; 512];
            if src.read_exact_at(0, &mut s0).is_ok() {
                let sig = s0.get(510..512) == Some(&[0x55, 0xAA][..]);
                println!("Setor 0:      assinatura 55AA {}", if sig { "presente" } else { "ausente" });
            }
        }
        Cmd::Hexdump { source, offset, length } => {
            if length > HEXDUMP_MAX {
                return Err(format!("length máximo é {HEXDUMP_MAX} bytes").into());
            }
            let src = open_source(&source, key)?;
            let mut buf = vec![0u8; usize::try_from(length)?];
            let n = src.read_at(offset, &mut buf)?;
            print!("{}", hexdump(offset, buf.get(..n).unwrap_or_default()));
        }
        Cmd::Hash { source } => {
            let src = open_source(&source, key)?;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 4 * 1024 * 1024];
            let mut off = 0u64;
            while off < src.len_bytes() {
                let n = src.read_at(off, &mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(buf.get(..n).unwrap_or_default());
                off = off.checked_add(u64::try_from(n)?).ok_or("estouro de offset")?;
            }
            let digest = h.finalize();
            let hex = digest.iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
            println!("{hex}  {}", src.info().path);
        }
        Cmd::Partitions { source } => {
            let src = open_source(&source, key)?;
            let t = rk_part::read_table(src.as_ref());
            println!("Esquema: {:?}  (setor {} bytes)", t.scheme, t.sector_size);
            for p in &t.partitions {
                println!(
                    "  #{:<3} início {:>14}  tamanho {:>10}  {}{}{}",
                    p.number,
                    p.start,
                    human(p.len),
                    p.type_desc,
                    p.name.as_deref().map(|n| format!("  \"{n}\"")).unwrap_or_default(),
                    if p.logical { "  (lógica)" } else { "" }
                );
            }
            for w in &t.warnings {
                println!("  aviso: {w}");
            }
        }
        Cmd::Scan { source, partition, deleted } => {
            let src = open_source(&source, key)?;
            for vol in volumes(&src, partition)? {
                let (kind, res) = rk_fs::scan(&vol.src);
                println!("== {}: {} ==", vol.label, kind.label());
                let Some(res) = res else {
                    println!("  (sistema de arquivos não reconhecido)");
                    continue;
                };
                let mut shown = 0usize;
                for e in &res.entries {
                    if e.is_dir || (deleted && e.origin == Origin::Live) {
                        continue;
                    }
                    shown += 1;
                    println!(
                        "  {:<9} {:<26} {:>10}  {}",
                        e.origin.label(),
                        e.confidence.label(),
                        human(e.size),
                        res.path_of(e.id).join("/")
                    );
                }
                println!("  {shown} arquivo(s)");
                for w in &res.warnings {
                    println!("  aviso: {w}");
                }
            }
        }
        Cmd::Carve { source, out } => {
            let fsrc = open_source(&source, key)?;
            let info = fsrc.info();
            let mut last = 0u64;
            let res = rk_carve::carve(fsrc.as_ref(), &rk_carve::CarveOptions::default(), |done, total| {
                let pct = if total == 0 { 100 } else { done.saturating_mul(100) / total };
                if pct >= last.saturating_add(10) || done == total {
                    eprint!("\r  carving: {pct}%   ");
                    last = pct;
                }
                true
            });
            eprintln!();
            let files: Vec<&rk_core::Entry> = res.entries.iter().filter(|e| !e.is_dir).collect();
            for e in &files {
                println!("  {:<26} {:>10}  {}", e.confidence.label(), human(e.size), res.path_of(e.id).join("/"));
            }
            println!("  {} arquivo(s) por assinatura", files.len());
            for w in &res.warnings {
                println!("  aviso: {w}");
            }
            if let Some(out) = out {
                let out = std::fs::canonicalize(&out)?;
                let ids: Vec<usize> = files.iter().map(|e| e.id).collect();
                let rep = rk_core::export::export(fsrc.as_ref(), &info, &res, &ids, &out)?;
                println!("Recuperados: {}; falhas: {}; destino: {}", rep.exported.len(), rep.failed.len(), out.display());
                for (id, err) in &rep.failed {
                    println!("falha {}: {err}", res.path_of(*id).join("/"));
                }
            }
        }
        Cmd::Deep { source, out } => deep(&source, out.as_deref(), key)?,
        Cmd::Image { source, out, name } => {
            let src = AnySource::open(&source)?;
            let info = src.info();
            let out = std::fs::canonicalize(&out)?;
            let mut last = 0u64;
            let rep = rk_core::imaging::create_image(&src, &info, &out, &name, &Default::default(), |p| {
                let pct = if p.total == 0 { 100 } else { p.pos.saturating_mul(100) / p.total };
                if pct != last {
                    eprint!("\r  passada {}: {pct}%  copiados {}  ilegíveis {}   ", p.pass, human(p.finished), human(p.bad));
                    last = pct;
                }
                true
            })?;
            eprintln!();
            println!(
                "Imagem: {}\nMapa:   {}\nCopiados {} de {}; ilegíveis {}{}",
                rep.image.display(),
                rep.map.display(),
                human(rep.finished),
                human(rep.total),
                human(rep.bad),
                if rep.resumed { " (retomada)" } else { "" }
            );
        }
        Cmd::Recover { source, out, partition, deleted } => {
            let out = std::fs::canonicalize(&out)?;
            let src = open_source(&source, key)?;
            let info = src.info();
            let (mut ok, mut fail) = (0usize, 0usize);
            for vol in volumes(&src, partition)? {
                let (_, res) = rk_fs::scan(&vol.src);
                let Some(res) = res else { continue };
                let ids: Vec<usize> =
                    res.entries.iter().filter(|e| !(e.is_dir || deleted && e.origin == Origin::Live)).map(|e| e.id).collect();
                let rep = rk_core::export::export(&vol.src, &info, &res, &ids, &out)?;
                for (id, path, n) in &rep.exported {
                    let c = res.entries.get(*id).map(|e| e.confidence.label()).unwrap_or("");
                    println!("ok    {} ({}, {})", path.display(), human(*n), c);
                }
                for (id, err) in &rep.failed {
                    println!("falha {}: {err}", res.path_of(*id).join("/"));
                }
                ok += rep.exported.len();
                fail += rep.failed.len();
            }
            println!("Recuperados: {ok}; falhas: {fail}; destino: {}", out.display());
        }
    }
    Ok(())
}

struct Volume {
    label: String,
    src: SubSource,
}

/// Volumes a analisar: as partições da tabela, ou a fonte inteira se não houver tabela.
fn volumes(src: &Arc<dyn BlockSource>, only: Option<u32>) -> Result<Vec<Volume>, Box<dyn std::error::Error>> {
    let t = rk_part::read_table(src.as_ref());
    let mut v = Vec::new();
    if t.partitions.is_empty() {
        let s = SubSource::new(Arc::clone(src), 0, src.len_bytes()).ok_or("fonte vazia")?;
        v.push(Volume { label: "volume inteiro".into(), src: s });
    }
    for p in &t.partitions {
        if only.is_some_and(|n| n != p.number) {
            continue;
        }
        if let Some(s) = SubSource::new(Arc::clone(src), p.start, p.len) {
            v.push(Volume { label: format!("partição #{} ({})", p.number, p.type_desc), src: s });
        }
    }
    if v.is_empty() {
        return Err("partição não encontrada".into());
    }
    Ok(v)
}

/// Formata bytes como hexdump. Somente ASCII imprimível vai para a coluna de texto,
/// para que bytes do disco nunca injetem sequências de escape no terminal.
fn hexdump(base: u64, data: &[u8]) -> String {
    let mut out = String::new();
    for (i, row) in data.chunks(16).enumerate() {
        let addr = base.saturating_add(u64::try_from(i).unwrap_or(u64::MAX).saturating_mul(16));
        let _ = write!(out, "{addr:016x}  ");
        for j in 0..16usize {
            match row.get(j) {
                Some(b) => {
                    let _ = write!(out, "{b:02x} ");
                }
                None => out.push_str("   "),
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in row {
            out.push(if (0x20..0x7f).contains(&b) { char::from(b) } else { '.' });
        }
        out.push_str("|\n");
    }
    out
}

/// `rk deep`: usa o mesmo motor do app.
fn deep(source: &std::path::Path, out: Option<&std::path::Path>, key: Option<&[u8]>) -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::{json, Value};
    let engine = rk_engine::Engine::new(None);
    let check = |v: Value| -> Result<Value, Box<dyn std::error::Error>> {
        if v.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(v)
        } else {
            Err(v.get("error").and_then(Value::as_str).unwrap_or("erro").to_string().into())
        }
    };
    let req = match key {
        // A interface manda a senha como texto; aqui também.
        Some(k) => json!({ "cmd": "open", "path": source.to_string_lossy(),
            "key": std::str::from_utf8(k).map_err(|_| "a senha precisa ser texto UTF-8 em `deep`")? }),
        None => json!({ "cmd": "open", "path": source.to_string_lossy() }),
    };
    let opened = check(engine.handle(&req))?;
    eprintln!("perfil de leitura: {}", field(&opened, "io_profile").as_str().unwrap_or("?"));
    for e in opened.get("encrypted").and_then(Value::as_array).into_iter().flatten() {
        eprintln!(
            "aviso: {} é {} (criptografado): use --key-file para abrir",
            field(e, "label").as_str().unwrap_or(""),
            field(e, "kind").as_str().unwrap_or("")
        );
    }
    let last = std::sync::Mutex::new(0u64);
    rk_engine::run_scan(&engine, true, &|ev: Value| {
        if let (Some(d), Some(t)) = (ev.get("done").and_then(Value::as_u64), ev.get("total").and_then(Value::as_u64)) {
            let pct = if t == 0 { 100 } else { d.saturating_mul(100) / t };
            if let Ok(mut l) = last.lock() {
                if pct >= l.saturating_add(10) {
                    eprint!("\r  varredura profunda: {pct}%   ");
                    *l = pct;
                }
            }
        }
    });
    eprintln!();
    let status = check(engine.handle(&json!({ "cmd": "status" })))?;
    for v in status.get("volumes").and_then(Value::as_array).into_iter().flatten() {
        println!("== {} — {} ==", field(v, "label").as_str().unwrap_or(""), field(v, "fs").as_str().unwrap_or(""));
        for w in v.get("warnings").and_then(Value::as_array).into_iter().flatten() {
            println!("  aviso: {}", w.as_str().unwrap_or(""));
        }
    }
    // Volumes de partições perdidas: tudo neles está perdido, inclusive o que lá era "vivo".
    let lost: Vec<String> = status
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, v)| field(v, "lost").as_bool() == Some(true))
        .map(|(i, _)| format!("v{i}:"))
        .collect();
    let mut ids = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = check(engine.handle(&json!({ "cmd": "query", "offset": offset, "limit": 2000 })))?;
        let items = page.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        for it in &items {
            let id = field(it, "id").as_str().unwrap_or("");
            if field(it, "origin").as_str() == Some("live") && !lost.iter().any(|p| id.starts_with(p.as_str())) {
                continue;
            }
            println!(
                "  {:<26} {:>10}  {}",
                field(it, "confidence").as_str().unwrap_or(""),
                human(field(it, "size").as_u64().unwrap_or(0)),
                field(it, "path").as_str().unwrap_or("")
            );
            ids.push(field(it, "id").clone());
        }
        offset = offset.saturating_add(items.len() as u64);
    }
    println!("  {} arquivo(s) perdido(s) encontrados", ids.len());
    if let Some(out) = out {
        let r = check(engine.handle(&json!({ "cmd": "export", "dest": out.to_string_lossy(), "ids": ids })))?;
        println!("Recuperados: {}; destino: {}", field(&r, "exported"), field(&r, "dest").as_str().unwrap_or(""));
        for f in r.get("failed").and_then(Value::as_array).into_iter().flatten() {
            println!("falha {}: {}", field(f, "path").as_str().unwrap_or(""), field(f, "error").as_str().unwrap_or(""));
        }
    }
    Ok(())
}

/// Campo de um objeto JSON (Null se ausente).
fn field<'a>(v: &'a serde_json::Value, k: &str) -> &'a serde_json::Value {
    v.get(k).unwrap_or(&serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexdump_never_emits_control_bytes() {
        let data: Vec<u8> = (0u8..=255).collect();
        let s = hexdump(0, &data);
        assert!(!s.chars().any(|c| c.is_control() && c != '\n'));
    }

    #[test]
    fn parse_numbers() {
        assert_eq!(parse_u64("0x200"), Ok(512));
        assert_eq!(parse_u64("4096"), Ok(4096));
        assert!(parse_u64("-1").is_err());
    }
}
