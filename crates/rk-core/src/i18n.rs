//! Tradução das mensagens do motor (pt-BR → inglês e espanhol).
//!
//! O código escreve as mensagens em português, como sempre. Na saída para a interface, o
//! helper passa cada mensagem por [`tr`], que procura um modelo na tabela abaixo. Um modelo
//! pode ter partes variáveis (`{}`): "não foi possível abrir: {}" casa com "não foi possível
//! abrir: acesso negado", e a parte variável também é traduzida (mensagens aninhadas). O que
//! não estiver na tabela sai como veio.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    Pt,
    En,
    Es,
}

impl Lang {
    /// "en", "en-US", "es-419"… → idioma; o resto é português.
    pub fn parse(s: &str) -> Lang {
        let s = s.trim().to_ascii_lowercase();
        if s.starts_with("en") {
            Lang::En
        } else if s.starts_with("es") {
            Lang::Es
        } else {
            Lang::Pt
        }
    }
    pub fn code(self) -> &'static str {
        match self {
            Lang::Pt => "pt-BR",
            Lang::En => "en",
            Lang::Es => "es",
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Idioma das mensagens deste processo (o helper atende uma interface só).
pub fn set_lang(l: Lang) {
    CURRENT.store(l as u8, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::En,
        2 => Lang::Es,
        _ => Lang::Pt,
    }
}

/// (português, inglês, espanhol). `{}` no português marca uma parte variável; `{0}`, `{1}`
/// nas traduções dizem onde ela entra.
const TABLE: &[(&str, &str, &str)] = &[
    // ---- engine
    ("nenhuma fonte aberta", "no source is open", "no hay ninguna fuente abierta"),
    ("comando desconhecido", "unknown command", "comando desconocido"),
    ("caminho ausente", "path missing", "falta la ruta"),
    ("caminho inválido", "invalid path", "ruta no válida"),
    ("destino ausente", "destination missing", "falta el destino"),
    ("destino inválido: {}", "invalid destination: {0}", "destino no válido: {0}"),
    ("pasta inválida: {}", "invalid folder: {0}", "carpeta no válida: {0}"),
    ("é uma pasta", "it is a folder", "es una carpeta"),
    ("fonte não abriu", "the source did not open", "la fuente no se abrió"),
    ("item inválido", "invalid item", "elemento no válido"),
    ("item não encontrado", "item not found", "elemento no encontrado"),
    ("lista de itens ausente", "item list missing", "falta la lista de elementos"),
    ("nada para salvar", "nothing to save", "nada que guardar"),
    ("nó inválido", "invalid node", "nodo no válido"),
    ("volume inválido", "invalid volume", "volumen no válido"),
    ("sem carving", "no carving", "sin carving"),
    ("há uma varredura em andamento", "a scan is in progress", "hay un análisis en curso"),
    ("há uma varredura ou cópia em andamento", "a scan or copy is in progress", "hay un análisis o una copia en curso"),
    ("varredura já em andamento", "a scan is already running", "ya hay un análisis en curso"),
    ("erro interno", "internal error", "error interno"),
    ("erro interno durante a varredura", "internal error during the scan", "error interno durante el análisis"),
    ("erro interno durante a cópia", "internal error during the copy", "error interno durante la copia"),
    ("pedido grande demais", "request too large", "solicitud demasiado grande"),
    ("JSON inválido", "invalid JSON", "JSON no válido"),
    ("versão de sessão não suportada", "unsupported session version", "versión de sesión no compatible"),
    ("sessão corrompida: {}", "corrupted session: {0}", "sesión dañada: {0}"),
    ("arquivo de sessão inválido ou grande demais", "invalid or too large session file", "archivo de sesión no válido o demasiado grande"),
    (
        "a fonte atual não é a mesma da sessão salva (tamanho ou conteúdo diferente)",
        "the current source is not the one in the saved session (different size or content)",
        "la fuente actual no es la de la sesión guardada (tamaño o contenido diferente)",
    ),
    (
        "o destino existe e não é um arquivo comum",
        "the destination exists and is not a regular file",
        "el destino existe y no es un archivo normal",
    ),
    ("não foi possível abrir: {}", "could not open: {0}", "no se pudo abrir: {0}"),
    // ---- modo avançado
    ("MBR: código de boot", "MBR: boot code", "MBR: código de arranque"),
    (
        "MBR: partição {} (tipo {}, início LBA {}, {} setores)",
        "MBR: partition {0} (type {1}, start LBA {2}, {3} sectors)",
        "MBR: partición {0} (tipo {1}, inicio LBA {2}, {3} sectores)",
    ),
    ("MBR: entrada {} vazia", "MBR: entry {0} empty", "MBR: entrada {0} vacía"),
    ("assinatura 55 AA", "55 AA signature", "firma 55 AA"),
    ("GPT: assinatura \"EFI PART\"", "GPT: \"EFI PART\" signature", "GPT: firma \"EFI PART\""),
    ("GPT: CRC32 do cabeçalho", "GPT: header CRC32", "GPT: CRC32 del encabezado"),
    ("GPT: LBA deste cabeçalho ({})", "GPT: LBA of this header ({0})", "GPT: LBA de este encabezado ({0})"),
    ("GPT: LBA do cabeçalho reserva ({})", "GPT: LBA of the backup header ({0})", "GPT: LBA del encabezado de respaldo ({0})"),
    ("GPT: GUID do disco", "GPT: disk GUID", "GPT: GUID del disco"),
    ("GPT: LBA das entradas ({})", "GPT: entries LBA ({0})", "GPT: LBA de las entradas ({0})"),
    ("GPT: número de entradas ({})", "GPT: number of entries ({0})", "GPT: número de entradas ({0})"),
    ("GPT: entrada {} \"{}\" (LBA {} a {})", "GPT: entry {0} \"{1}\" (LBA {2} to {3})", "GPT: entrada {0} \"{1}\" (LBA {2} a {3})"),
    ("NTFS: salto", "NTFS: jump", "NTFS: salto"),
    ("NTFS: OEM \"NTFS\"", "NTFS: OEM \"NTFS\"", "NTFS: OEM \"NTFS\""),
    ("NTFS: bytes por setor ({})", "NTFS: bytes per sector ({0})", "NTFS: bytes por sector ({0})"),
    ("NTFS: setores por cluster ({})", "NTFS: sectors per cluster ({0})", "NTFS: sectores por clúster ({0})"),
    ("NTFS: total de setores ({})", "NTFS: total sectors ({0})", "NTFS: total de sectores ({0})"),
    ("NTFS: cluster da MFT ({})", "NTFS: MFT cluster ({0})", "NTFS: clúster de la MFT ({0})"),
    ("NTFS: cluster da MFTMirr ({})", "NTFS: MFTMirr cluster ({0})", "NTFS: clúster de la MFTMirr ({0})"),
    ("NTFS: número de série", "NTFS: serial number", "NTFS: número de serie"),
    ("exFAT: OEM \"EXFAT\"", "exFAT: OEM \"EXFAT\"", "exFAT: OEM \"EXFAT\""),
    ("exFAT: tamanho do volume ({} setores)", "exFAT: volume length ({0} sectors)", "exFAT: tamaño del volumen ({0} sectores)"),
    ("exFAT: início da FAT (setor {})", "exFAT: FAT start (sector {0})", "exFAT: inicio de la FAT (sector {0})"),
    ("exFAT: início dos clusters (setor {})", "exFAT: cluster heap start (sector {0})", "exFAT: inicio de los clústeres (sector {0})"),
    ("exFAT: cluster da raiz ({})", "exFAT: root cluster ({0})", "exFAT: clúster raíz ({0})"),
    ("FAT: OEM", "FAT: OEM", "FAT: OEM"),
    ("FAT: bytes por setor ({})", "FAT: bytes per sector ({0})", "FAT: bytes por sector ({0})"),
    ("FAT: setores por cluster ({})", "FAT: sectors per cluster ({0})", "FAT: sectores por clúster ({0})"),
    ("FAT: setores reservados ({})", "FAT: reserved sectors ({0})", "FAT: sectores reservados ({0})"),
    ("FAT: número de FATs ({})", "FAT: number of FATs ({0})", "FAT: número de FAT ({0})"),
    ("FAT32: setores por FAT ({})", "FAT32: sectors per FAT ({0})", "FAT32: sectores por FAT ({0})"),
    ("FAT32: cluster da raiz ({})", "FAT32: root cluster ({0})", "FAT32: clúster raíz ({0})"),
    ("FAT32: tipo \"FAT32\"", "FAT32: type \"FAT32\"", "FAT32: tipo \"FAT32\""),
    ("FAT12/16: tipo", "FAT12/16: type", "FAT12/16: tipo"),
    ("BitLocker: assinatura do volume", "BitLocker: volume signature", "BitLocker: firma del volumen"),
    ("BitLocker: GUID", "BitLocker: GUID", "BitLocker: GUID"),
    ("LUKS: assinatura", "LUKS: signature", "LUKS: firma"),
    ("LUKS: versão {}", "LUKS: version {0}", "LUKS: versión {0}"),
    ("XFS: superbloco \"XFSB\"", "XFS: \"XFSB\" superblock", "XFS: superbloque \"XFSB\""),
    ("XFS: tamanho do bloco", "XFS: block size", "XFS: tamaño de bloque"),
    ("XFS: total de blocos", "XFS: total blocks", "XFS: total de bloques"),
    ("ext: total de inodes ({})", "ext: inode count ({0})", "ext: total de inodos ({0})"),
    ("ext: total de blocos ({})", "ext: block count ({0})", "ext: total de bloques ({0})"),
    ("ext: tamanho do bloco (1024 << {})", "ext: block size (1024 << {0})", "ext: tamaño de bloque (1024 << {0})"),
    ("ext: assinatura EF53", "ext: EF53 signature", "ext: firma EF53"),
    ("ext: nome do volume", "ext: volume name", "ext: nombre del volumen"),
    ("HFS+: assinatura", "HFS+: signature", "HFS+: firma"),
    ("HFS+: tamanho do bloco", "HFS+: block size", "HFS+: tamaño de bloque"),
    ("Btrfs: assinatura do superbloco", "Btrfs: superblock signature", "Btrfs: firma del superbloque"),
    ("Btrfs: raiz da árvore ({})", "Btrfs: tree root ({0})", "Btrfs: raíz del árbol ({0})"),
    ("MFT: registro {} ({})", "MFT: record {0} ({1})", "MFT: registro {0} ({1})"),
    ("livre/excluído", "free/deleted", "libre/eliminado"),
    ("arquivo", "file", "archivo"),
    ("MFT: {} ({})", "MFT: {0} ({1})", "MFT: {0} ({1})"),
    ("residente", "resident", "residente"),
    ("não residente", "non-resident", "no residente"),
    ("NTFS: bloco de índice INDX (VCN {})", "NTFS: INDX index block (VCN {0})", "NTFS: bloque de índice INDX (VCN {0})"),
    ("dados de {} ({})", "data of {0} ({1})", "datos de {0} ({1})"),
    ("por assinatura", "by signature", "por firma"),
    ("zeros", "zeros", "ceros"),
    ("texto", "text", "texto"),
    ("dados de JPEG", "JPEG data", "datos de JPEG"),
    ("alta entropia (comprimido ou cifrado)", "high entropy (compressed or encrypted)", "alta entropía (comprimido o cifrado)"),
    ("outro", "other", "otro"),
    (
        "offset além do fim da fonte ({} bytes)",
        "offset past the end of the source ({0} bytes)",
        "offset más allá del final de la fuente ({0} bytes)",
    ),
    (
        "nenhum sistema de arquivos reconhecido no offset {}",
        "no file system recognized at offset {0}",
        "ningún sistema de archivos reconocido en el offset {0}",
    ),
    ("volume vazio", "empty volume", "volumen vacío"),
    ("Volume manual (início em {})", "Manual volume (starting at {0})", "Volumen manual (inicio en {0})"),
    ("não foi possível desbloquear: {}", "could not unlock: {0}", "no se pudo desbloquear: {0}"),
    ("Volume inteiro ({}): {}", "Whole volume ({0}): {1}", "Volumen entero ({0}): {1}"),
    ("Partição {} ({}): {}", "Partition {0} ({1}): {2}", "Partición {0} ({1}): {2}"),
    ("senha incorreta (nenhum keyslot abriu)", "wrong password (no keyslot opened)", "contraseña incorrecta (ningún keyslot se abrió)"),
    ("não suportado: {}", "not supported: {0}", "no soportado: {0}"),
    ("cabeçalho LUKS danificado: {}", "damaged LUKS header: {0}", "encabezado LUKS dañado: {0}"),
    (
        "o volume não é criptografado (LUKS ou BitLocker)",
        "the volume is not encrypted (LUKS or BitLocker)",
        "el volumen no está cifrado (LUKS o BitLocker)",
    ),
    (
        "volume BitLocker com a proteção suspensa: aberto sem senha",
        "BitLocker volume with protection suspended: opened without a password",
        "volumen BitLocker con la protección suspendida: abierto sin contraseña",
    ),
    ("método de criptografia BitLocker {}", "BitLocker encryption method {0}", "método de cifrado BitLocker {0}"),
    ("BitLocker do Windows Vista", "Windows Vista BitLocker", "BitLocker de Windows Vista"),
    (
        "nenhum volume criptografado (LUKS) nesta fonte",
        "no encrypted (LUKS) volume in this source",
        "ningún volumen cifrado (LUKS) en esta fuente",
    ),
    ("volume criptografado não encontrado", "encrypted volume not found", "volumen cifrado no encontrado"),
    // RAID e LVM
    ("número de discos inválido", "invalid number of disks", "número de discos no válido"),
    ("não foi possível abrir {}: {}", "could not open {0}: {1}", "no se pudo abrir {0}: {1}"),
    (
        "RAID 0 com discos de tamanhos diferentes: o trecho final, que só existe nos discos maiores, não será lido",
        "RAID 0 with disks of different sizes: the final part, which only exists on the larger disks, will not be read",
        "RAID 0 con discos de tamaños diferentes: el tramo final, que solo existe en los discos mayores, no se leerá",
    ),
    ("volumes lógicos internos demais", "too many internal logical volumes", "demasiados volúmenes lógicos internos"),
    (
        "faltam membros demais: partes do volume serão lidas como zeros",
        "too many members are missing: parts of the volume will read as zeros",
        "faltan demasiados miembros: partes del volumen se leerán como ceros",
    ),
    (
        "membro ausente: informe os parâmetros do RAID",
        "missing member: enter the RAID parameters",
        "miembro ausente: indique los parámetros del RAID",
    ),
    (
        "não foi possível deduzir os parâmetros do RAID (amostras: {}); informe-os",
        "could not work out the RAID parameters (samples: {0}); enter them",
        "no se pudieron deducir los parámetros del RAID (muestras: {0}); indíquelos",
    ),
    (
        "a dedução do RAID ficou empatada entre montagens; confira os arquivos ou informe os parâmetros",
        "the RAID detection tied between layouts; check the files or enter the parameters",
        "la detección del RAID empató entre montajes; revise los archivos o indique los parámetros",
    ),
    ("escolha o volume lógico (LVM) a analisar", "choose the logical volume (LVM) to analyze", "elija el volumen lógico (LVM) a analizar"),
    ("volume lógico {} não encontrado", "logical volume {0} not found", "volumen lógico {0} no encontrado"),
    ("grupo de volumes {} não encontrado", "volume group {0} not found", "grupo de volúmenes {0} no encontrado"),
    (
        "nível de RAID inválido (linear, 0, 1, 4, 5, 6 ou 10)",
        "invalid RAID level (linear, 0, 1, 4, 5, 6 or 10)",
        "nivel de RAID no válido (linear, 0, 1, 4, 5, 6 o 10)",
    ),
    ("tamanho de chunk inválido", "invalid chunk size", "tamaño de chunk no válido"),
    ("layout de RAID inválido", "invalid RAID layout", "disposición de RAID no válida"),
    ("início dos dados inválido", "invalid data start", "inicio de los datos no válido"),
    ("nenhum superbloco md nos discos escolhidos", "no md superblock on the chosen disks", "ningún superbloque md en los discos elegidos"),
    (
        "{} disco(s) escolhido(s) não pertence(m) a este array e foi(ram) ignorado(s)",
        "{0} chosen disk(s) do not belong to this array and were ignored",
        "{0} disco(s) elegido(s) no pertenece(n) a este array y se ignoró(aron)",
    ),
    ("membro {} ausente", "member {0} missing", "miembro {0} ausente"),
    (
        "membro {} desatualizado (eventos {} de {}) ignorado",
        "member {0} out of date (events {1} of {2}) ignored",
        "miembro {0} desactualizado (eventos {1} de {2}) ignorado",
    ),
    (
        "membro {} desatualizado (eventos {} de {}) usado porque falta disco",
        "member {0} out of date (events {1} of {2}) used because a disk is missing",
        "miembro {0} desactualizado (eventos {1} de {2}) usado porque falta un disco",
    ),
    ("nível md {} não suportado", "md level {0} not supported", "nivel md {0} no soportado"),
    ("layout md {} não suportado", "md layout {0} not supported", "disposición md {0} no soportada"),
    (
        "RAID 10 com layout \"far\" ou \"offset\" não suportado (só \"near\")",
        "RAID 10 with \"far\" or \"offset\" layout not supported (only \"near\")",
        "RAID 10 con disposición \"far\" u \"offset\" no soportado (solo \"near\")",
    ),
    ("{} precisa de pelo menos {} membros", "{0} needs at least {1} members", "{0} necesita al menos {1} miembros"),
    ("chunk inválido ({} bytes)", "invalid chunk ({0} bytes)", "chunk no válido ({0} bytes)"),
    (
        "membro {}: início dos dados além do fim",
        "member {0}: data start past the end",
        "miembro {0}: inicio de los datos más allá del final",
    ),
    (
        "volume físico {} ausente: partes de {} serão lidas como zeros",
        "physical volume {0} missing: parts of {1} will read as zeros",
        "volumen físico {0} ausente: partes de {1} se leerán como ceros",
    ),
    (
        "{}: segmento do tipo \"{}\" não suportado (thin, cache, snapshot e VDO ficam de fora)",
        "{0}: segment type \"{1}\" not supported (thin, cache, snapshot and VDO are left out)",
        "{0}: segmento de tipo \"{1}\" no soportado (thin, cache, snapshot y VDO quedan fuera)",
    ),
    ("{}: RAID do tipo \"{}\" não suportado", "{0}: RAID type \"{1}\" not supported", "{0}: RAID de tipo \"{1}\" no soportado"),
    (
        "{}: faltam imagens RAID demais; partes serão lidas como zeros",
        "{0}: too many RAID images missing; parts will read as zeros",
        "{0}: faltan demasiadas imágenes RAID; partes se leerán como ceros",
    ),
    ("{}: nenhuma cópia do espelho disponível", "{0}: no mirror copy available", "{0}: ninguna copia del espejo disponible"),
    (
        "a dedução automática funciona com 2 a {} discos; informe os parâmetros",
        "automatic detection works with 2 to {0} disks; enter the parameters",
        "la detección automática funciona con 2 a {0} discos; indique los parámetros",
    ),
    (
        "esta sessão é de um volume criptografado: informe a senha",
        "this session is from an encrypted volume: enter the password",
        "esta sesión es de un volumen cifrado: indique la contraseña",
    ),
    ("não foi possível ler: {}", "could not read: {0}", "no se pudo leer: {0}"),
    ("não foi possível listar discos: {}", "could not list disks: {0}", "no se pudieron listar los discos: {0}"),
    ("não foi possível salvar: {}", "could not save: {0}", "no se pudo guardar: {0}"),
    (
        "no modo administrador só discos podem ser abertos; abra imagens sem elevação",
        "in administrator mode only disks can be opened; open images without elevation",
        "en modo administrador solo se pueden abrir discos; abra las imágenes sin elevación",
    ),
    (
        "por segurança, use uma pasta/arquivo seu (o dono de {} é outro usuário)",
        "for safety, use a folder/file of your own (the owner of {0} is another user)",
        "por seguridad, use una carpeta/archivo suyo (el dueño de {0} es otro usuario)",
    ),
    ("Volume inteiro", "Whole volume", "Volumen completo"),
    ("Partição perdida (início em {})", "Lost partition (starts at {0})", "Partición perdida (empieza en {0})"),
    ("Partição {} — {} ({})", "Partition {0} — {1} ({2})", "Partición {0} — {1} ({2})"),
    ("Partição {} ({})", "Partition {0} ({1})", "Partición {0} ({1})"),
    ("NTFS anterior à formatação (início em {})", "NTFS before formatting (starts at {0})", "NTFS anterior al formateo (empieza en {0})"),
    ("{} anterior à formatação", "{0} before formatting", "{0} anterior al formateo"),
    ("desconhecido", "unknown", "desconocido"),
    // ---- leitura / abertura (rk-block)
    (
        "offset {} fora dos limites da fonte ({} bytes)",
        "offset {0} outside the source ({1} bytes)",
        "offset {0} fuera de la fuente ({1} bytes)",
    ),
    (
        "offset ou tamanho inválido (estouro aritmético)",
        "invalid offset or size (arithmetic overflow)",
        "offset o tamaño no válido (desbordamiento aritmético)",
    ),
    ("erro de E/S no offset {}: {}", "I/O error at offset {0}: {1}", "error de E/S en el offset {0}: {1}"),
    (
        "leitura curta no offset {}: pedidos {} bytes, lidos {}",
        "short read at offset {0}: {1} bytes requested, {2} read",
        "lectura corta en el offset {0}: {1} bytes pedidos, {2} leídos",
    ),
    ("tipo de arquivo não suportado: {}", "unsupported file type: {0}", "tipo de archivo no compatible: {0}"),
    ("a fonte está vazia (0 bytes)", "the source is empty (0 bytes)", "la fuente está vacía (0 bytes)"),
    ("não é arquivo regular", "not a regular file", "no es un archivo normal"),
    ("diretório", "directory", "directorio"),
    ("dispositivo de caractere", "character device", "dispositivo de caracteres"),
    (
        "o arquivo mudou entre a verificação e a abertura",
        "the file changed between the check and the opening",
        "el archivo cambió entre la verificación y la apertura",
    ),
    (
        "caminho não permitido (só discos, volumes e arquivos locais)",
        "path not allowed (only disks, volumes and local files)",
        "ruta no permitida (solo discos, volúmenes y archivos locales)",
    ),
    ("a fonte não é um disco", "the source is not a disk", "la fuente no es un disco"),
    (
        "a pasta está em um disco virtual; use um disco físico comum",
        "the folder is on a virtual disk; use a regular physical disk",
        "la carpeta está en un disco virtual; use un disco físico normal",
    ),
    ("tamanho negativo", "negative size", "tamaño negativo"),
    // ---- SMART
    (
        "O próprio disco informa que está FALHANDO. {}",
        "The disk itself reports that it is FAILING. {0}",
        "El propio disco informa que está FALLANDO. {0}",
    ),
    ("O SSD registrou {} erro(s) de mídia. {}", "The SSD logged {0} media error(s). {1}", "El SSD registró {0} error(es) de medio. {1}"),
    (
        "O SSD passou da vida útil estimada pelo fabricante.",
        "The SSD is past the lifetime estimated by the manufacturer.",
        "El SSD superó la vida útil estimada por el fabricante.",
    ),
    (
        "Temperatura alta: {} °C. Deixe o disco esfriar e ventile.",
        "High temperature: {0} °C. Let the disk cool down and ventilate it.",
        "Temperatura alta: {0} °C. Deje que el disco se enfríe y ventílelo.",
    ),
    (
        "Copie o disco para uma imagem (botão \"Copiar para imagem…\") antes de varrê-lo: cada leitura pode piorar o estado.",
        "Copy the disk to an image (\"Copy to image…\" button) before scanning it: every read can make it worse.",
        "Copie el disco a una imagen (botón \"Copiar a imagen…\") antes de analizarlo: cada lectura puede empeorar su estado.",
    ),
    (
        "O disco tem setores com defeito (realocados: {}, pendentes: {}, incorrigíveis: {}). {}",
        "The disk has bad sectors (reallocated: {0}, pending: {1}, uncorrectable: {2}). {3}",
        "El disco tiene sectores defectuosos (reasignados: {0}, pendientes: {1}, incorregibles: {2}). {3}",
    ),
    // ---- modo pericial
    ("Cadeia de custódia", "Chain of custody", "Cadena de custodia"),
    ("cadeia-de-custodia", "chain-of-custody", "cadena-de-custodia"),
    ("Relatório de cadeia de custódia — MasterRecover", "Chain-of-custody report — MasterRecover", "Informe de cadena de custodia — MasterRecover"),
    ("Aberto em", "Opened on", "Abierto el"),
    ("O registro de ações foi relido e a corrente de hashes confere.", "The action log was read back and the hash chain is valid.", "El registro de acciones se releyó y la cadena de hashes es correcta."),
    ("Fontes examinadas", "Examined sources", "Fuentes examinadas"),
    ("O hash da fonte inteira não foi calculado neste caso.", "The hash of the whole source was not computed in this case.", "El hash de toda la fuente no se calculó en este caso."),
    ("Arquivos recuperados", "Recovered files", "Archivos recuperados"),
    ("Nenhum arquivo foi recuperado neste caso.", "No file was recovered in this case.", "No se recuperó ningún archivo en este caso."),
    ("Caminho na fonte", "Path in the source", "Ruta en la fuente"),
    ("Arquivo gravado", "File written", "Archivo escrito"),
    ("Mostrando {} de {} arquivos; os manifestos na pasta do caso têm a lista completa.", "Showing {0} of {1} files; the manifests in the case folder have the full list.", "Mostrando {0} de {1} archivos; los manifiestos en la carpeta del caso tienen la lista completa."),
    ("Ações registradas", "Logged actions", "Acciones registradas"),
    ("Data (UTC)", "Date (UTC)", "Fecha (UTC)"),
    ("Ação", "Action", "Acción"),
    ("Detalhes", "Details", "Detalles"),
    ("Conferência", "Verification", "Verificación"),
    ("Anote este hash fora do computador (no laudo impresso, por exemplo). Com ele, qualquer mudança posterior no registro é percebida:", "Write this hash down outside the computer (in the printed report, for example). With it, any later change to the log is noticed:", "Anote este hash fuera del ordenador (en el dictamen impreso, por ejemplo). Con él se percibe cualquier cambio posterior en el registro:"),
    ("As datas vêm do relógio deste computador.", "Dates come from this computer's clock.", "Las fechas vienen del reloj de este ordenador."),
    ("A fonte foi aberta somente para leitura; isso não substitui um bloqueador de escrita físico, porque o sistema operacional pode acessar o disco por conta própria.", "The source was opened read-only; this does not replace a hardware write blocker, because the operating system may access the disk on its own.", "La fuente se abrió solo para lectura; esto no sustituye un bloqueador de escritura físico, porque el sistema operativo puede acceder al disco por su cuenta."),
    ("Este relatório documenta o uso do programa. Ele não substitui os procedimentos periciais exigidos pela lei nem a validação da ferramenta por um perito.", "This report documents how the program was used. It does not replace the forensic procedures required by law or the validation of the tool by an expert.", "Este informe documenta el uso del programa. No sustituye los procedimientos periciales exigidos por la ley ni la validación de la herramienta por un perito."),
    ("Responsável", "Examiner", "Responsable"),
    ("Data e assinatura", "Date and signature", "Fecha y firma"),
    ("Caso aberto", "Case opened", "Caso abierto"),
    ("Caso retomado", "Case resumed", "Caso reanudado"),
    ("Fonte aberta (somente leitura)", "Source opened (read-only)", "Fuente abierta (solo lectura)"),
    ("Cálculo do hash da fonte iniciado", "Source hash started", "Cálculo del hash de la fuente iniciado"),
    ("Hash da fonte calculado", "Source hash computed", "Hash de la fuente calculado"),
    ("Varredura iniciada", "Scan started", "Análisis iniciado"),
    ("Varredura terminada", "Scan finished", "Análisis terminado"),
    ("Recuperação iniciada", "Recovery started", "Recuperación iniciada"),
    ("Recuperação terminada", "Recovery finished", "Recuperación terminada"),
    ("Cópia para imagem iniciada", "Copy to image started", "Copia a imagen iniciada"),
    ("Cópia para imagem terminada", "Copy to image finished", "Copia a imagen terminada"),
    ("Hash da imagem calculado", "Image hash computed", "Hash de la imagen calculado"),
    ("Relatório de arquivos criado", "File report created", "Informe de archivos creado"),
    ("Volume analisado num offset", "Volume analyzed at an offset", "Volumen analizado en un offset"),
    ("Sessão salva", "Session saved", "Sesión guardada"),
    ("Relatório de custódia criado", "Custody report created", "Informe de custodia creado"),
    ("Caso", "Case", "Caso"),
    ("Evidência", "Evidence", "Evidencia"),
    ("Observações", "Notes", "Observaciones"),
    ("Programa", "Program", "Programa"),
    ("Sistema", "System", "Sistema"),
    ("Com privilégios", "Elevated", "Con privilegios"),
    ("Número de série", "Serial number", "Número de serie"),
    ("Tamanho (bytes)", "Size (bytes)", "Tamaño (bytes)"),
    ("Setor (bytes)", "Sector (bytes)", "Sector (bytes)"),
    ("Identificação (SHA-256 do primeiro e do último MiB)", "Identification (SHA-256 of the first and last MiB)", "Identificación (SHA-256 del primer y del último MiB)"),
    ("Discos membros", "Member disks", "Discos miembros"),
    ("Volume lógico", "Logical volume", "Volumen lógico"),
    ("Volume decifrado (início)", "Decrypted volume (start)", "Volumen descifrado (inicio)"),
    ("Bytes ilegíveis (contados como zeros)", "Unreadable bytes (counted as zeros)", "Bytes ilegibles (contados como ceros)"),
    ("Trechos ilegíveis", "Unreadable ranges", "Tramos ilegibles"),
    ("Completo", "Complete", "Completo"),
    ("Igual ao hash da fonte", "Same as the source hash", "Igual al hash de la fuente"),
    ("Varredura profunda", "Deep scan", "Análisis profundo"),
    ("Excluídos", "Deleted", "Eliminados"),
    ("Pedidos", "Requested", "Solicitados"),
    ("Recuperados", "Recovered", "Recuperados"),
    ("Falhas", "Failures", "Fallos"),
    ("Primeiras falhas", "First failures", "Primeros fallos"),
    ("Destino", "Destination", "Destino"),
    ("Manifesto", "Manifest", "Manifiesto"),
    ("SHA-256 do manifesto", "Manifest SHA-256", "SHA-256 del manifiesto"),
    ("Arquivo", "File", "Archivo"),
    ("SHA-256 do arquivo", "File SHA-256", "SHA-256 del archivo"),
    ("Imagem", "Image", "Imagen"),
    ("Mapa", "Map", "Mapa"),
    ("Bytes copiados", "Bytes copied", "Bytes copiados"),
    ("Retomada", "Resumed", "Reanudada"),
    ("Linhas", "Rows", "Filas"),
    ("Sistema de arquivos", "File system", "Sistema de archivos"),
    ("Erro", "Error", "Error"),
    ("sim", "yes", "sí"),
    ("não", "no", "no"),
    ("registro alterado ou danificado na linha {}: {}", "log altered or damaged at line {0}: {1}", "registro alterado o dañado en la línea {0}: {1}"),
    ("linha incompleta", "incomplete line", "línea incompleta"),
    ("linha grande demais", "line too long", "línea demasiado grande"),
    ("formato", "format", "formato"),
    ("o hash não confere", "the hash does not match", "el hash no coincide"),
    ("{}: o hash não confere", "{0}: the hash does not match", "{0}: el hash no coincide"),
    ("numeração fora de ordem", "numbering out of order", "numeración fuera de orden"),
    ("não continua a linha anterior", "does not continue the previous line", "no continúa la línea anterior"),
    ("registro grande demais", "log too large", "registro demasiado grande"),
    ("o registro pericial foi modificado por outro programa", "the forensic log was modified by another program", "el registro pericial fue modificado por otro programa"),
    ("ação grande demais para o registro", "action too large for the log", "acción demasiado grande para el registro"),
    ("nome de arquivo inválido no registro", "invalid file name in the log", "nombre de archivo no válido en el registro"),
    ("não foi possível gravar o registro pericial: {}", "could not write the forensic log: {0}", "no se pudo escribir el registro pericial: {0}"),
    ("informe o número do caso e o responsável", "enter the case number and the examiner", "indique el número del caso y el responsable"),
    ("esta pasta já tem o registro de outro caso; escolha outra pasta", "this folder already has the log of another case; choose another folder", "esta carpeta ya tiene el registro de otro caso; elija otra carpeta"),
    ("nenhum caso aberto", "no case is open", "no hay ningún caso abierto"),
    ("erro interno durante o cálculo do hash", "internal error while computing the hash", "error interno durante el cálculo del hash"),
    // ---- contêineres
    ("estrutura grande demais", "structure too large", "estructura demasiado grande"),
    ("leitura do contêiner: {}", "container read: {0}", "lectura del contenedor: {0}"),
    ("não é VHDX", "not a VHDX", "no es VHDX"),
    ("VHDX: versão não suportada", "VHDX: unsupported version", "VHDX: versión no compatible"),
    (
        "o VHDX tem um log pendente (não foi fechado direito); os últimos dados gravados podem faltar",
        "the VHDX has a pending log (it was not closed properly); the last data written may be missing",
        "el VHDX tiene un registro pendiente (no se cerró bien); pueden faltar los últimos datos escritos",
    ),
    ("VHDX: região fora do arquivo", "VHDX: region outside the file", "VHDX: región fuera del archivo"),
    ("VHDX: região obrigatória desconhecida", "VHDX: unknown required region", "VHDX: región obligatoria desconocida"),
    ("VHDX: metadados corrompidos", "VHDX: corrupted metadata", "VHDX: metadatos dañados"),
    (
        "VHDX diferencial (depende de outro arquivo): abra o VHDX pai ou mescle os discos antes",
        "differencing VHDX (depends on another file): open the parent VHDX or merge the disks first",
        "VHDX diferencial (depende de otro archivo): abra el VHDX padre o combine los discos antes",
    ),
    ("VHDX: parâmetros inválidos", "VHDX: invalid parameters", "VHDX: parámetros no válidos"),
    ("VHDX: BAT menor que o disco", "VHDX: BAT smaller than the disk", "VHDX: BAT menor que el disco"),
    ("Imagem VHDX — atenção: {}", "VHDX image — warning: {0}", "Imagen VHDX — atención: {0}"),
    ("Imagem VHDX", "VHDX image", "Imagen VHDX"),
    ("E01: falta o segmento {}", "E01: segment {0} is missing", "E01: falta el segmento {0}"),
    (
        "não é E01 (EWF); o formato Ex01 (EWF2) não é suportado",
        "not an E01 (EWF); the Ex01 (EWF2) format is not supported",
        "no es E01 (EWF); el formato Ex01 (EWF2) no es compatible",
    ),
    ("E01: segmentos fora de ordem", "E01: segments out of order", "E01: segmentos fuera de orden"),
    ("E01: seções corrompidas", "E01: corrupted sections", "E01: secciones dañadas"),
    ("E01: tabela grande demais", "E01: table too large", "E01: tabla demasiado grande"),
    ("E01: tabela de chunks inválida", "E01: invalid chunk table", "E01: tabla de chunks no válida"),
    ("E01: sem a seção final", "E01: missing the final section", "E01: falta la sección final"),
    ("E01: geometria inválida", "E01: invalid geometry", "E01: geometría no válida"),
    (
        "E01: faltam chunks para o tamanho declarado",
        "E01: chunks missing for the declared size",
        "E01: faltan chunks para el tamaño declarado",
    ),
    ("AFF4 sem o índice do ZIP", "AFF4 without the ZIP index", "AFF4 sin el índice ZIP"),
    ("AFF4 sem o tamanho da imagem", "AFF4 without the image size", "AFF4 sin el tamaño de la imagen"),
    ("bloco do AFF4 inválido", "invalid AFF4 block", "bloque AFF4 no válido"),
    ("bloco corrompido na imagem AFF4", "corrupted block in the AFF4 image", "bloque dañado en la imagen AFF4"),
    ("compressão não suportada no AFF4", "unsupported compression in the AFF4", "compresión no compatible en el AFF4"),
    (
        "faltam arquivos desta imagem AFF4 dividida; deixe todos na mesma pasta",
        "files of this split AFF4 image are missing; keep them all in the same folder",
        "faltan archivos de esta imagen AFF4 dividida; déjelos todos en la misma carpeta",
    ),
    ("fluxo do AFF4 grande demais", "AFF4 stream too large", "flujo AFF4 demasiado grande"),
    ("índice do mapa do AFF4 ausente", "AFF4 map index missing", "falta el índice del mapa AFF4"),
    ("índice do ZIP inválido", "invalid ZIP index", "índice ZIP no válido"),
    (
        "mapa do AFF4 aponta para um fluxo inexistente",
        "the AFF4 map points to a stream that does not exist",
        "el mapa AFF4 apunta a un flujo inexistente",
    ),
    ("mapa do AFF4 ausente", "AFF4 map missing", "falta el mapa AFF4"),
    ("mapa do AFF4 inválido", "invalid AFF4 map", "mapa AFF4 no válido"),
    ("metadados do AFF4 inválidos", "invalid AFF4 metadata", "metadatos AFF4 no válidos"),
    ("o AFF4 não contém imagem de disco", "the AFF4 does not contain a disk image", "el AFF4 no contiene una imagen de disco"),
    ("parte do AFF4 ausente", "AFF4 part missing", "falta una parte del AFF4"),
    ("parte do AFF4 corrompida", "corrupted AFF4 part", "parte del AFF4 dañada"),
    ("parte do AFF4 fora do arquivo", "AFF4 part outside the file", "parte del AFF4 fuera del archivo"),
    ("parte do AFF4 grande demais", "AFF4 part too large", "parte del AFF4 demasiado grande"),
    ("tamanho de bloco inválido no AFF4", "invalid block size in the AFF4", "tamaño de bloque no válido en el AFF4"),
    ("volume AFF4 ausente", "AFF4 volume missing", "falta el volumen AFF4"),
    ("Imagem E01 ({} segmento(s))", "E01 image ({0} segment(s))", "Imagen E01 ({0} segmento(s))"),
    ("chunk comprimido corrompido", "corrupted compressed chunk", "chunk comprimido dañado"),
    // ---- partições
    ("não foi possível ler o setor 0", "could not read sector 0", "no se pudo leer el sector 0"),
    ("GPT encontrada sem MBR protetora", "GPT found without a protective MBR", "GPT encontrada sin MBR protectora"),
    (
        "MBR protetora presente, mas nenhuma GPT válida (primária ou reserva)",
        "protective MBR present, but no valid GPT (primary or backup)",
        "MBR protectora presente, pero ninguna GPT válida (primaria o de respaldo)",
    ),
    ("tipo 0x{}", "type 0x{0}", "tipo 0x{0}"),
    ("Dados básicos (Windows: NTFS/FAT/exFAT)", "Basic data (Windows: NTFS/FAT/exFAT)", "Datos básicos (Windows: NTFS/FAT/exFAT)"),
    ("Linux (sistema de arquivos)", "Linux (file system)", "Linux (sistema de archivos)"),
    ("Partição de sistema EFI", "EFI system partition", "Partición de sistema EFI"),
    ("Recuperação do Windows", "Windows recovery", "Recuperación de Windows"),
    ("Reservada da Microsoft", "Microsoft reserved", "Reservada de Microsoft"),
    ("partição {} fora do disco; ignorada", "partition {0} outside the disk; ignored", "partición {0} fuera del disco; ignorada"),
    (
        "partição {} passa do fim do disco; tamanho cortado",
        "partition {0} goes past the end of the disk; size trimmed",
        "partición {0} pasa del final del disco; tamaño recortado",
    ),
    (
        "ciclo na cadeia de partições lógicas; interrompido",
        "loop in the logical partition chain; stopped",
        "ciclo en la cadena de particiones lógicas; interrumpido",
    ),
    (
        "EBR inválida na cadeia de partições lógicas",
        "invalid EBR in the logical partition chain",
        "EBR no válida en la cadena de particiones lógicas",
    ),
    // ---- sistemas de arquivos e carving
    ("diretório (inode {}) ilegível", "unreadable directory (inode {0})", "directorio ilegible (inodo {0})"),
    (
        "journal não usado ({}): excluídos podem aparecer sem conteúdo",
        "journal not used ({0}): deleted files may appear without content",
        "journal no usado ({0}): los eliminados pueden aparecer sin contenido",
    ),
    (
        "o volume XFS é maior que a fonte: parte do conteúdo pode faltar",
        "the XFS volume is larger than the source: some content may be missing",
        "el volumen XFS es mayor que el origen: puede faltar parte del contenido",
    ),
    (
        "log do XFS não lido: excluídos só pelas sobras nas pastas, sem conteúdo",
        "XFS log not read: deleted files only from directory leftovers, without content",
        "registro de XFS no leído: eliminados solo por los restos de los directorios, sin contenido",
    ),
    (
        "{} arquivo(s) excluído(s) do XFS sem cópia no log: aparecem só com o nome (use a varredura profunda)",
        "{0} deleted XFS file(s) without a copy in the log: shown by name only (use the deep scan)",
        "{0} archivo(s) eliminado(s) de XFS sin copia en el registro: aparecen solo con el nombre (use el análisis profundo)",
    ),
    (
        "Btrfs com vários discos (RAID0/10/5/6) ou outro dispositivo: parte dos dados está fora desta fonte",
        "Btrfs with several disks (RAID0/10/5/6) or another device: part of the data is outside this source",
        "Btrfs con varios discos (RAID0/10/5/6) u otro dispositivo: parte de los datos está fuera de este origen",
    ),
    ("árvore de arquivos do Btrfs não encontrada", "Btrfs file tree not found", "árbol de archivos de Btrfs no encontrado"),
    (
        "Btrfs: metadados grandes demais; a busca de excluídos parou em 2 GiB",
        "Btrfs: metadata too large; the search for deleted files stopped at 2 GiB",
        "Btrfs: metadatos demasiado grandes; la búsqueda de eliminados se detuvo en 2 GiB",
    ),
    (
        "{} arquivo(s) do Btrfs com compressão desconhecida: sem conteúdo",
        "{0} Btrfs file(s) with unknown compression: no content",
        "{0} archivo(s) de Btrfs con compresión desconocida: sin contenido",
    ),
    (
        "catálogo do HFS+ com tamanho de nó inválido",
        "HFS+ catalog with an invalid node size",
        "catálogo de HFS+ con tamaño de nodo no válido",
    ),
    (
        "journal do HFS+ ilegível: excluídos só pelas sobras do catálogo",
        "unreadable HFS+ journal: deleted files only from catalog leftovers",
        "diario de HFS+ ilegible: eliminados solo por los restos del catálogo",
    ),
    (
        "{} arquivo(s) com compressão do HFS+ (decmpfs): sem conteúdo nesta versão",
        "{0} file(s) with HFS+ compression (decmpfs): no content in this version",
        "{0} archivo(s) con compresión de HFS+ (decmpfs): sin contenido en esta versión",
    ),
    ("bitmap de alocação do exFAT ilegível", "unreadable exFAT allocation bitmap", "bitmap de asignación de exFAT ilegible"),
    (
        "diretório exFAT no cluster {} com cadeia inválida",
        "exFAT directory at cluster {0} with an invalid chain",
        "directorio exFAT en el clúster {0} con cadena no válida",
    ),
    (
        "diretório no cluster {} ilegível ou com cadeia inválida",
        "directory at cluster {0} unreadable or with an invalid chain",
        "directorio en el clúster {0} ilegible o con cadena no válida",
    ),
    (
        "erro interno no analisador {}: varredura interrompida (bug a reportar)",
        "internal error in the {0} analyzer: scan stopped (please report the bug)",
        "error interno en el analizador {0}: análisis interrumpido (informe el error)",
    ),
    (
        "$Bitmap ilegível: a confiança dos excluídos não pode ser estimada",
        "unreadable $Bitmap: the condition of deleted files cannot be estimated",
        "$Bitmap ilegible: no se puede estimar el estado de los eliminados",
    ),
    (
        "{} registros da MFT estavam rasgados (fixup inválido) e foram ignorados",
        "{0} MFT records were torn (invalid fixup) and were ignored",
        "{0} registros de la MFT estaban rotos (fixup no válido) y se ignoraron",
    ),
    (
        "registro $MFT rasgado; tentando $MFTMirr não implementado nesta versão",
        "torn $MFT record; falling back to $MFTMirr is not implemented in this version",
        "registro $MFT roto; usar $MFTMirr no está implementado en esta versión",
    ),
    ("bloco comprimido danificado", "damaged compressed block", "bloque comprimido dañado"),
    ("leitura falhou em {}: {}; pulando 4 MiB", "read failed at {0}: {1}; skipping 4 MiB", "la lectura falló en {0}: {1}; saltando 4 MiB"),
    (
        "muitos candidatos fragmentados: parte não foi reconstruída",
        "too many fragmented candidates: some were not rebuilt",
        "demasiados candidatos fragmentados: parte no se reconstruyó",
    ),
    ("[Órfãos]", "[Orphans]", "[Huérfanos]"),
    ("[Histórico do $UsnJrnl]", "[$UsnJrnl history]", "[Historial de $UsnJrnl]"),
    ("[exFAT anterior]", "[previous exFAT]", "[exFAT anterior]"),
    ("[FAT anterior]", "[previous FAT]", "[FAT anterior]"),
    ("[NTFS anterior]", "[previous NTFS]", "[NTFS anterior]"),
    ("pasta sem nome (cluster {})", "unnamed folder (cluster {0})", "carpeta sin nombre (clúster {0})"),
    // ---- conteúdo e exportação
    ("leitura: {}", "read: {0}", "lectura: {0}"),
    ("gravação: {}", "write: {0}", "escritura: {0}"),
    ("conteúdo não localizado no disco", "content not found on the disk", "contenido no encontrado en el disco"),
    (
        "conteúdo incompleto: esperado {} bytes, obtido {}",
        "incomplete content: {0} bytes expected, {1} obtained",
        "contenido incompleto: se esperaban {0} bytes, se obtuvieron {1}",
    ),
    (
        "o destino está no MESMO disco que você quer recuperar; escolha outro disco para não sobrescrever os dados",
        "the destination is on the SAME disk you want to recover; choose another disk so the data is not overwritten",
        "el destino está en el MISMO disco que quiere recuperar; elija otro disco para no sobrescribir los datos",
    ),
    (
        "não foi possível confirmar que o destino é outro disco ({})",
        "could not confirm that the destination is another disk ({0})",
        "no se pudo confirmar que el destino sea otro disco ({0})",
    ),
    (
        "destino inseguro (link simbólico ou não é pasta): {}",
        "unsafe destination (symbolic link or not a folder): {0}",
        "destino inseguro (enlace simbólico o no es carpeta): {0}",
    ),
    ("hierarquia de dispositivos muito profunda", "device hierarchy too deep", "jerarquía de dispositivos demasiado profunda"),
    ("disco não identificado", "unidentified disk", "disco no identificado"),
    ("fonte: {}", "source: {0}", "fuente: {0}"),
    ("destino: {}", "destination: {0}", "destino: {0}"),
    ("nomes esgotados no destino", "no free names left in the destination", "no quedan nombres libres en el destino"),
    // ---- relatório
    ("Relatório do MasterRecover", "MasterRecover report", "Informe de MasterRecover"),
    ("Relatório de recuperação — MasterRecover", "Recovery report — MasterRecover", "Informe de recuperación — MasterRecover"),
    ("relatorio-masterrecover", "masterrecover-report", "informe-masterrecover"),
    ("Fonte", "Source", "Fuente"),
    ("Modelo", "Model", "Modelo"),
    ("Tamanho", "Size", "Tamaño"),
    ("Gerado em", "Generated at", "Generado el"),
    ("Versão", "Version", "Versión"),
    ("Arquivos listados", "Files listed", "Archivos listados"),
    ("Arquivos", "Files", "Archivos"),
    ("Caminho", "Path", "Ruta"),
    ("Modificado (UTC)", "Modified (UTC)", "Modificado (UTC)"),
    ("Origem", "Origin", "Origen"),
    ("Estado", "Condition", "Estado"),
    ("Tipo", "Type", "Tipo"),
    (
        "caminho;tamanho_bytes;modificado_utc;origem;estado;categoria",
        "path;size_bytes;modified_utc;origin;condition;category",
        "ruta;tamaño_bytes;modificado_utc;origen;estado;categoría",
    ),
    (
        "Mostrando {} de {} arquivos. Gere o relatório em CSV para a lista completa.",
        "Showing {0} of {1} files. Create the report as CSV for the full list.",
        "Mostrando {0} de {1} archivos. Genere el informe en CSV para la lista completa.",
    ),
    (
        "O MasterRecover só leu o disco de origem; nada foi gravado nele.",
        "MasterRecover only read the source disk; nothing was written to it.",
        "MasterRecover solo leyó el disco de origen; no se escribió nada en él.",
    ),
    ("vivo", "existing", "existente"),
    ("excluído", "deleted", "eliminado"),
    ("órfão", "orphan", "huérfano"),
    ("carving", "found by content", "encontrado por contenido"),
    ("ótima", "excellent", "excelente"),
    ("pode estar danificado", "may be damaged", "puede estar dañado"),
    ("provavelmente sobrescrito", "probably overwritten", "probablemente sobrescrito"),
    ("fotos", "photos", "fotos"),
    ("documentos", "documents", "documentos"),
    ("videos", "videos", "vídeos"),
    ("audio", "audio", "audio"),
    ("compactados", "archives", "comprimidos"),
    ("emails", "e-mails", "correos"),
    ("outros", "other", "otros"),
    ("pasta", "folder", "carpeta"),
    // ---- cópia para imagem
    ("mapa: {}", "map: {0}", "mapa: {0}"),
    ("linha inválida: {}", "invalid line: {0}", "línea no válida: {0}"),
    ("estado inválido: {}", "invalid status: {0}", "estado no válido: {0}"),
    ("trechos fora de ordem ou com buracos", "ranges out of order or with gaps", "tramos fuera de orden o con huecos"),
    ("mapa grande demais", "map too large", "mapa demasiado grande"),
    (
        "o mapa cobre {} bytes, mas a fonte tem {}",
        "the map covers {0} bytes, but the source has {1}",
        "el mapa cubre {0} bytes, pero la fuente tiene {1}",
    ),
    ("gravação parou", "writing stopped", "la escritura se detuvo"),
    (
        "a imagem existente é maior que a fonte",
        "the existing image is larger than the source",
        "la imagen existente es mayor que la fuente",
    ),
];

/// Casa `msg` com o modelo `pat` e devolve as partes variáveis.
fn capture<'a>(pat: &str, msg: &'a str) -> Option<Vec<&'a str>> {
    let lits: Vec<&str> = pat.split("{}").collect();
    let (first, rest) = lits.split_first()?;
    let mut s = msg.strip_prefix(first)?;
    let mut caps = Vec::new();
    for (k, lit) in rest.iter().enumerate() {
        let last = k.saturating_add(1) == rest.len();
        if last {
            // A última parte variável vai até o sufixo final.
            let cap = s.strip_suffix(lit)?;
            caps.push(cap);
            s = "";
        } else {
            let at = if lit.is_empty() { return None } else { s.find(lit)? };
            caps.push(s.get(..at)?);
            s = s.get(at.saturating_add(lit.len())..)?;
        }
    }
    s.is_empty().then_some(caps)
}

fn tr_depth(msg: &str, l: Lang, depth: u8) -> String {
    if l == Lang::Pt || msg.is_empty() {
        return msg.to_string();
    }
    for (pt, en, es) in TABLE {
        let Some(caps) = capture(pt, msg) else { continue };
        let mut out = String::from(if l == Lang::En { *en } else { *es });
        for (i, c) in caps.iter().enumerate() {
            let inner = if depth < 3 { tr_depth(c, l, depth.saturating_add(1)) } else { (*c).to_string() };
            out = out.replace(&format!("{{{i}}}"), &inner);
        }
        return out;
    }
    msg.to_string()
}

/// Mensagem no idioma `l`.
pub fn tr_in(msg: &str, l: Lang) -> String {
    tr_depth(msg, l, 0)
}

/// Mensagem no idioma atual do processo.
pub fn tr(msg: &str) -> String {
    tr_in(msg, lang())
}

/// Traduz, numa resposta JSON, os textos de mensagem: `error`, `warnings`, `label`, `model`
/// e nomes de pastas virtuais (`[Órfãos]`…). Nomes de arquivos não são tocados.
pub fn localize(v: &mut serde_json::Value) {
    localize_in(v, lang());
}

pub fn localize_in(v: &mut serde_json::Value, l: Lang) {
    if l != Lang::Pt {
        walk(v, l, 0);
    }
}

fn walk(v: &mut serde_json::Value, l: Lang, depth: u8) {
    use serde_json::Value;
    if depth > 8 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, x) in map.iter_mut() {
                match (k.as_str(), &mut *x) {
                    ("error" | "label" | "model" | "fs" | "class", Value::String(s)) => *s = tr_in(s, l),
                    ("warnings", Value::Array(a)) => {
                        for w in a.iter_mut() {
                            if let Value::String(s) = w {
                                *s = tr_in(s, l);
                            }
                        }
                    }
                    ("name", Value::String(s)) if s.starts_with('[') && s.ends_with(']') => *s = tr_in(s, l),
                    _ => walk(x, l, depth.saturating_add(1)),
                }
            }
        }
        Value::Array(a) if depth < 4 => {
            for x in a.iter_mut() {
                walk(x, l, depth.saturating_add(1));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_nesting() {
        assert_eq!(tr_in("nenhuma fonte aberta", Lang::En), "no source is open");
        assert_eq!(tr_in("nenhuma fonte aberta", Lang::Pt), "nenhuma fonte aberta");
        assert_eq!(
            tr_in("não foi possível abrir: tipo de arquivo não suportado: diretório", Lang::Es),
            "no se pudo abrir: tipo de archivo no compatible: directorio"
        );
        assert_eq!(tr_in("Partição 2 — DADOS (NTFS)", Lang::En), "Partition 2 — DADOS (NTFS)");
        assert_eq!(tr_in("Partição 1 (Linux)", Lang::Es), "Partición 1 (Linux)");
        assert_eq!(
            tr_in("leitura curta no offset 5: pedidos 9 bytes, lidos 2", Lang::En),
            "short read at offset 5: 9 bytes requested, 2 read"
        );
        assert_eq!(tr_in("mensagem nova sem tradução", Lang::En), "mensagem nova sem tradução");
        assert_eq!(Lang::parse("es-419"), Lang::Es);
        assert_eq!(Lang::parse("fr"), Lang::Pt);
    }

    #[test]
    fn every_template_has_its_placeholders() {
        for (pt, en, es) in TABLE {
            let n = pt.matches("{}").count();
            for t in [en, es] {
                for i in 0..n {
                    assert!(t.contains(&format!("{{{i}}}")), "{pt} → {t}");
                }
                assert!(!t.contains(&format!("{{{n}}}")), "{pt} → {t}");
            }
            // Nenhum modelo tem duas partes variáveis coladas (ambíguo).
            assert!(!pt.contains("{}{}"), "{pt}");
        }
    }

    #[test]
    fn json_walk_only_touches_messages() {
        let mut v = serde_json::json!({
            "ok": false, "error": "item não encontrado",
            "volumes": [{ "label": "Volume inteiro", "warnings": ["GPT encontrada sem MBR protetora"] }],
            "items": [{ "name": "[Órfãos]" }, { "name": "nenhuma fonte aberta" }],
        });
        localize_in(&mut v, Lang::En);
        assert_eq!(v["error"], "item not found");
        assert_eq!(v["volumes"][0]["label"], "Whole volume");
        assert_eq!(v["volumes"][0]["warnings"][0], "GPT found without a protective MBR");
        assert_eq!(v["items"][0]["name"], "[Orphans]");
        // Nome de arquivo comum nunca é traduzido.
        assert_eq!(v["items"][1]["name"], "nenhuma fonte aberta");
    }
}
