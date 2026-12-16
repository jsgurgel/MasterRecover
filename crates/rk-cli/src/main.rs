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

/// Modo pericial: registra cada ação numa pasta de caso.
#[derive(clap::Args)]
struct CaseArgs {
    /// Modo pericial: pasta (existente, em OUTRO disco) do registro de ações encadeado por
    /// hash, dos manifestos e do relatório de custódia. Usar de novo a mesma pasta continua
    /// o caso.
    #[arg(long, requires = "case_id", requires = "examiner")]
    case: Option<PathBuf>,
    /// Número do caso.
    #[arg(long, requires = "case")]
    case_id: Option<String>,
    /// Responsável pelo exame.
    #[arg(long, requires = "case")]
    examiner: Option<String>,
    /// Descrição da evidência.
    #[arg(long, requires = "case")]
    evidence: Option<String>,
    /// Não calcula o SHA-256 da fonte inteira (disco com defeito: calcule da imagem).
    #[arg(long, requires = "case")]
    no_source_hash: bool,
}

#[derive(Parser)]
#[command(name = "rk", version, about = "MasterRecover — ferramentas de leitura de disco (somente leitura)")]
struct Cli {
    /// Senha de volume criptografado (LUKS1/LUKS2): arquivo com a senha, usado byte a
    /// byte como no cryptsetup; `-` lê uma linha da entrada padrão. Abre o volume (disco
    /// inteiro ou partição) que a senha desbloquear; a análise passa a ser dos dados
    /// decifrados. `image` e `info` sempre usam a mídia como está (cifrada).
    #[arg(long, global = true)]
    key_file: Option<PathBuf>,
    /// Outro disco/imagem do mesmo RAID ou VG do LVM (repetível; a fonte é o primeiro
    /// membro). `missing` marca um membro ausente (só com `--raid` informado). Com md, os
    /// superblocos dizem a ordem; sem metadados, os parâmetros são deduzidos.
    #[arg(long = "member", global = true)]
    members: Vec<PathBuf>,
    /// Parâmetros do RAID na ordem dos membros: `nível[,chunk[,layout]]` ou
    /// `level=5,chunk=64K,layout=ls,offset=1M,copies=2,q_last`. `auto` (padrão) usa os
    /// superblocos md ou deduz.
    #[arg(long, global = true)]
    raid: Option<String>,
    /// Volume lógico do LVM a abrir (`vg/lv`); `--lv ""` ignora o LVM.
    #[arg(long, global = true)]
    lv: Option<String>,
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

/// Como abrir: membros extras, RAID e LVM (opções globais).
struct OpenOpts {
    members: Vec<PathBuf>,
    raid: Option<serde_json::Value>,
    lv: Option<String>,
}

/// `--raid`: "5,64K,ls" ou "level=5,chunk=64K,...".
fn parse_raid(s: &str) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    if s.trim().eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    let mut m = serde_json::Map::new();
    for (i, tok) in s.split(',').map(str::trim).filter(|t| !t.is_empty()).enumerate() {
        let (k, v) = match tok.split_once('=') {
            Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
            None if tok == "q_last" => ("q_last".into(), "true".into()),
            None => (["level", "chunk", "layout"].get(i).ok_or("--raid: valor a mais")?.to_string(), tok.to_string()),
        };
        let val = match k.as_str() {
            "q_last" => serde_json::Value::Bool(v != "false"),
            "copies" => serde_json::Value::from(v.parse::<u64>()?),
            "level" | "chunk" | "layout" | "offset" => serde_json::Value::from(v),
            other => return Err(format!("--raid: parâmetro desconhecido {other}").into()),
        };
        m.insert(if k == "offset" { "offsets".into() } else { k }, val);
    }
    Ok(Some(serde_json::Value::Object(m)))
}

/// Abre a fonte com a mesma pilha do app (RAID, LVM, senha). Sem senha, avisa se houver
/// volume criptografado.
fn open_source(o: &OpenOpts, path: &std::path::Path, key: Option<&[u8]>) -> Result<rk_engine::stack::Stack, Box<dyn std::error::Error>> {
    let mut paths = vec![Some(path.to_string_lossy().into_owned())];
    for m in &o.members {
        paths.push(if m.as_os_str() == "missing" { None } else { Some(m.to_string_lossy().into_owned()) });
    }
    let spec = rk_engine::stack::Spec { paths, raid: o.raid.as_ref(), lv: o.lv.clone(), key, unlock_at: None, block_only: false };
    let st = match rk_engine::stack::open(&spec) {
        Ok(s) => s,
        Err(f) => {
            if f.code == Some("needs_lv") {
                for l in &f.lvs {
                    eprintln!("  {}/{}  {}  {}", l.vg, l.name, human(l.size), l.kind);
                }
                return Err(format!("{}: use --lv vg/lv (ou --lv \"\" para ignorar o LVM)", f.error).into());
            }
            return Err(f.error.into());
        }
    };
    if let Some(r) = &st.raid {
        eprintln!(
            "RAID: {} ({})",
            r.get("desc").and_then(|v| v.as_str()).unwrap_or(""),
            r.get("method").and_then(|v| v.as_str()).unwrap_or("")
        );
    }
    if let Some(l) = &st.lv {
        eprintln!("LVM: volume lógico {l}");
    }
    if let Some(start) = st.unlocked {
        eprintln!("volume criptografado desbloqueado (início em {start})");
    }
    for w in &st.warnings {
        eprintln!("aviso: {w}");
    }
    for e in &st.encrypted {
        eprintln!("aviso: {} é {} (criptografado): use --key-file para abrir", e.label, e.kind.label());
    }
    Ok(st)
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
        #[command(flatten)]
        case: CaseArgs,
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
        #[command(flatten)]
        case: CaseArgs,
    },
    /// Confere uma pasta de caso do modo pericial: a corrente de hashes do registro, os
    /// manifestos e os relatórios.
    CaseCheck {
        dir: PathBuf,
        /// Confere também o SHA-256 de cada arquivo recuperado.
        #[arg(long)]
        files: bool,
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
    /// Repara um arquivo recuperado com defeito, gravando um arquivo novo: vídeo MP4/MOV
    /// sem índice, documento do Office/LibreOffice ou PDF com a estrutura quebrada.
    Repair {
        file: PathBuf,
        /// Arquivo a criar (não pode existir).
        #[arg(short, long)]
        out: PathBuf,
        /// Vídeo íntegro gravado pela mesma câmera, no mesmo modo (obrigatório para vídeo).
        #[arg(short, long)]
        reference: Option<PathBuf>,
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
    let oo =
        OpenOpts { members: cli.members.clone(), raid: cli.raid.as_deref().map(parse_raid).transpose()?.flatten(), lv: cli.lv.clone() };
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
        Cmd::Repair { file, out, reference } => {
            let (kind, n) = rk_repair::repair_file(&file, reference.as_deref(), &out, &mut |_, _| true)?;
            match kind {
                rk_repair::Kind::Video => {
                    let t: Vec<String> = n.tracks.iter().map(|(c, k)| format!("{c}: {k} quadros")).collect();
                    println!("Vídeo reparado: {:.1} s; {}", n.seconds.unwrap_or(0.0), t.join("; "));
                    if n.skipped > 0 {
                        println!("Dados não reconhecidos: {}", human(n.skipped));
                    }
                }
                rk_repair::Kind::Document => println!("Documento reparado: {} partes íntegras, {} danificadas", n.kept, n.lost),
                rk_repair::Kind::Pdf => println!("PDF reparado: {} objetos", n.kept),
            }
            for w in &n.list {
                println!("aviso: {w}");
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
            let src = open_source(&oo, &source, key)?.src;
            let mut buf = vec![0u8; usize::try_from(length)?];
            let n = src.read_at(offset, &mut buf)?;
            print!("{}", hexdump(offset, buf.get(..n).unwrap_or_default()));
        }
        Cmd::Hash { source } => {
            let src = open_source(&oo, &source, key)?.src;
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
            let src = open_source(&oo, &source, key)?.src;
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
            let src = open_source(&oo, &source, key)?.src;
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
            let fsrc = open_source(&oo, &source, key)?.src;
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
        Cmd::Deep { source, out, case } => deep(&oo, &source, out.as_deref(), key, &case)?,
        Cmd::CaseCheck { dir, files } => {
            let c = rk_engine::case::check(&dir, files)?;
            println!("Registro íntegro: {} ações; último hash {}", c.records, c.last_hash);
            if files {
                println!("Arquivos recuperados conferidos: {}", c.files_ok);
            }
            for p in &c.problems {
                println!("PROBLEMA: {p}");
            }
            if !c.problems.is_empty() {
                return Err(format!("{} problema(s) na conferência", c.problems.len()).into());
            }
        }
        Cmd::Image { source, out, name, case } if case.case.is_some() => image_case(&source, &out, &name, &case)?,
        Cmd::Image { source, out, name, case: _ } => {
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
            let st = open_source(&oo, &source, key)?;
            let src = st.src;
            let info = src.info();
            let opts = rk_core::export::ExportOptions { sources: st.members, ..Default::default() };
            let (mut ok, mut fail) = (0usize, 0usize);
            for vol in volumes(&src, partition)? {
                let (_, res) = rk_fs::scan(&vol.src);
                let Some(res) = res else { continue };
                let ids: Vec<usize> =
                    res.entries.iter().filter(|e| !(e.is_dir || deleted && e.origin == Origin::Live)).map(|e| e.id).collect();
                let rep = rk_core::export::export_with(&vol.src, &info, &res, &ids, &out, &opts)?;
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

/// Resposta do motor: o próprio valor, ou o erro dela.
fn check(v: serde_json::Value) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    if field(&v, "ok").as_bool() == Some(true) {
        Ok(v)
    } else {
        Err(field(&v, "error").as_str().unwrap_or("erro").to_string().into())
    }
}

/// Abre o caso (se pedido) e calcula o hash da fonte.
fn case_open(engine: &rk_engine::Engine, a: &CaseArgs) -> Result<(), Box<dyn std::error::Error>> {
    let Some(dir) = &a.case else { return Ok(()) };
    let r = check(engine.handle(&serde_json::json!({
        "cmd": "case_open", "dest": dir.to_string_lossy(), "case_id": a.case_id, "examiner": a.examiner, "evidence": a.evidence,
    })))?;
    eprintln!("registro pericial: {}", field(&r, "log").as_str().unwrap_or(""));
    if !a.no_source_hash {
        let last = std::sync::Mutex::new(serde_json::Value::Null);
        rk_engine::case::run_hash(engine, &|ev| keep_last(&last, ev));
        let ev = last.into_inner()?;
        if let Some(e) = field(&ev, "error").as_str() {
            return Err(e.to_string().into());
        }
        eprintln!("SHA-256 da fonte: {}", field(&ev, "sha256").as_str().unwrap_or(""));
        if let Some(n) = field(&ev, "unreadable").as_u64().filter(|&n| n > 0) {
            eprintln!("aviso: {} ilegíveis, contados como zeros no hash", human(n));
        }
    }
    Ok(())
}

/// Guarda o último evento que não é de andamento.
fn keep_last(slot: &std::sync::Mutex<serde_json::Value>, ev: serde_json::Value) {
    if field(&ev, "event").as_str().is_some_and(|e| !e.ends_with("progress")) {
        if let Ok(mut l) = slot.lock() {
            *l = ev;
        }
    }
}

/// Relatório de custódia no fim (sem caso aberto, nada).
fn case_close(engine: &rk_engine::Engine, a: &CaseArgs) -> Result<(), Box<dyn std::error::Error>> {
    if a.case.is_some() {
        let r = check(engine.handle(&serde_json::json!({ "cmd": "case_report" })))?;
        println!(
            "Relatório de custódia: {}\nÚltimo hash do registro (anote): {}",
            field(&r, "path").as_str().unwrap_or(""),
            field(&r, "last_hash").as_str().unwrap_or("")
        );
    }
    Ok(())
}

/// `rk image --case`: a mesma cópia, com registro e hash da imagem.
fn image_case(source: &std::path::Path, out: &std::path::Path, name: &str, a: &CaseArgs) -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    let engine = rk_engine::Engine::new(None);
    // A mídia como está: sem montar LVM nem decifrar.
    check(engine.handle(&json!({ "cmd": "open", "path": source.to_string_lossy(), "lv": "" })))?;
    case_open(&engine, a)?;
    let last = std::sync::Mutex::new(serde_json::Value::Null);
    rk_engine::run_image(&engine, &json!({ "dest": out.to_string_lossy(), "name": name }), &|ev| keep_last(&last, ev));
    let ev = last.into_inner()?;
    for k in ["error", "case_error"] {
        if let Some(e) = field(&ev, k).as_str() {
            return Err(e.to_string().into());
        }
    }
    println!(
        "Imagem: {}\nMapa:   {}\nCopiados {} de {}; ilegíveis {}\nSHA-256 da imagem: {}",
        field(&ev, "image").as_str().unwrap_or(""),
        field(&ev, "map").as_str().unwrap_or(""),
        human(field(&ev, "finished").as_u64().unwrap_or(0)),
        human(field(&ev, "total").as_u64().unwrap_or(0)),
        human(field(&ev, "bad").as_u64().unwrap_or(0)),
        field(&ev, "sha256").as_str().unwrap_or("-")
    );
    case_close(&engine, a)
}

/// `rk deep`: usa o mesmo motor do app.
fn deep(
    oo: &OpenOpts,
    source: &std::path::Path,
    out: Option<&std::path::Path>,
    key: Option<&[u8]>,
    case: &CaseArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::{json, Value};
    let engine = rk_engine::Engine::new(None);
    let mut paths = vec![json!(source.to_string_lossy())];
    paths.extend(oo.members.iter().map(|m| if m.as_os_str() == "missing" { Value::Null } else { json!(m.to_string_lossy()) }));
    let mut m = serde_json::Map::new();
    m.insert("cmd".into(), json!("open"));
    m.insert("paths".into(), json!(paths));
    if let Some(k) = key {
        // A interface manda a senha como texto; aqui também.
        m.insert("key".into(), json!(std::str::from_utf8(k).map_err(|_| "a senha precisa ser texto UTF-8 em `deep`")?));
    }
    if let Some(r) = &oo.raid {
        m.insert("raid".into(), r.clone());
    }
    if let Some(l) = &oo.lv {
        m.insert("lv".into(), json!(l));
    }
    let req = Value::Object(m);
    let opened = engine.handle(&req);
    if opened.get("code").and_then(Value::as_str) == Some("needs_lv") {
        for l in opened.get("lvs").and_then(Value::as_array).into_iter().flatten() {
            eprintln!("  {}  {}", field(l, "id").as_str().unwrap_or(""), field(l, "kind").as_str().unwrap_or(""));
        }
        return Err("escolha o volume lógico (LVM): use --lv vg/lv (ou --lv \"\" para ignorar o LVM)".into());
    }
    let opened = check(opened)?;
    if let Some(r) = opened.get("raid").filter(|r| !r.is_null()) {
        eprintln!("RAID: {} ({})", field(r, "desc").as_str().unwrap_or(""), field(r, "method").as_str().unwrap_or(""));
    }
    if let Some(l) = opened.get("lv").and_then(Value::as_str) {
        eprintln!("LVM: volume lógico {l}");
    }
    eprintln!("perfil de leitura: {}", field(&opened, "io_profile").as_str().unwrap_or("?"));
    for e in opened.get("encrypted").and_then(Value::as_array).into_iter().flatten() {
        eprintln!(
            "aviso: {} é {} (criptografado): use --key-file para abrir",
            field(e, "label").as_str().unwrap_or(""),
            field(e, "kind").as_str().unwrap_or("")
        );
    }
    case_open(&engine, case)?;
    let last = std::sync::Mutex::new(0u64);
    let failure = std::sync::Mutex::new(Value::Null);
    rk_engine::run_scan(&engine, true, &|ev: Value| {
        keep_last(&failure, ev.clone());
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
    let ev = failure.into_inner()?;
    for k in ["error", "case_error"] {
        if let Some(e) = field(&ev, k).as_str() {
            return Err(e.to_string().into());
        }
    }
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
        if let Some(e) = field(&r, "case_error").as_str() {
            return Err(e.to_string().into());
        }
    }
    case_close(&engine, case)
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
