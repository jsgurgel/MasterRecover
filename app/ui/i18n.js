// MasterRecover — idiomas da interface (pt-BR, en, es).
// O texto em português é a chave; DICT[chave] = [inglês, espanhol]. "{nome}" marca um valor
// trocado em t(); "{}" (só em mensagens de erro do aplicativo) é uma parte variável.
// As mensagens do motor (erros, avisos, nomes de volume) já chegam traduzidas pelo helper.
"use strict";

const LANGS = { "pt-BR": "Português", en: "English", es: "Español" };

function detectLang() {
  let saved = null;
  try { saved = localStorage.getItem("lang"); } catch { /* sem armazenamento */ }
  if (saved && LANGS[saved]) return saved;
  const nav = (navigator.language || "pt-BR").toLowerCase();
  if (nav.startsWith("en")) return "en";
  if (nav.startsWith("es")) return "es";
  return "pt-BR";
}

let LANG = detectLang();

function setLang(code) {
  LANG = LANGS[code] ? code : "pt-BR";
  try { localStorage.setItem("lang", LANG); } catch { /* sem armazenamento */ }
}

function locale() { return LANG === "en" ? "en-US" : LANG === "es" ? "es-ES" : "pt-BR"; }

const DICT = {
  // ---- tela inicial (index.html)
  "Etapas": ["Steps", "Pasos"],
  "1 · Escolher local": ["1 · Choose location", "1 · Elegir ubicación"],
  "2 · Procurar": ["2 · Search", "2 · Buscar"],
  "3 · Escolher e salvar": ["3 · Choose and save", "3 · Elegir y guardar"],
  "Salvar sessão…": ["Save session…", "Guardar sesión…"],
  "Nova recuperação": ["New recovery", "Nueva recuperación"],
  "Sobre": ["About", "Acerca de"],
  "Idioma": ["Language", "Idioma"],
  "Onde estavam os arquivos que você perdeu?": ["Where were the files you lost?", "¿Dónde estaban los archivos que perdió?"],
  "Escolha o disco, pendrive ou cartão. Nada será gravado nele: o MasterRecover só lê.":
    ["Choose the disk, USB drive or memory card. Nothing will be written to it: MasterRecover only reads.",
      "Elija el disco, pendrive o tarjeta. No se escribirá nada en él: MasterRecover solo lee."],
  "Importante:": ["Important:", "Importante:"],
  "até terminar, não copie, instale nem salve nada no disco que você quer recuperar. Cada gravação pode apagar de vez os arquivos perdidos.":
    ["until you are done, do not copy, install or save anything on the disk you want to recover. Every write can erase the lost files for good.",
      "hasta terminar, no copie, instale ni guarde nada en el disco que quiere recuperar. Cada escritura puede borrar para siempre los archivos perdidos."],
  "Discos e unidades": ["Disks and drives", "Discos y unidades"],
  "Procurando discos…": ["Looking for disks…", "Buscando discos…"],
  "Arquivo de imagem de disco": ["Disk image file", "Archivo de imagen de disco"],
  ".img, .dd, .raw, .iso, .vhdx, .E01, .aff4 — a forma mais segura para discos com defeito":
    [".img, .dd, .raw, .iso, .vhdx, .E01, .aff4 — the safest way for failing disks", ".img, .dd, .raw, .iso, .vhdx, .E01, .aff4 — la forma más segura para discos con fallos"],
  "Continuar uma recuperação salva": ["Continue a saved recovery", "Continuar una recuperación guardada"],
  "Abra um arquivo .mrsession": ["Open a .mrsession file", "Abra un archivo .mrsession"],
  "Fazer também a varredura profunda (procura arquivos pelo conteúdo; mais demorada)":
    ["Also run the deep scan (finds files by their content; takes longer)", "Hacer también el análisis profundo (busca archivos por su contenido; tarda más)"],
  "Modo pericial (registra cada ação, calcula hashes e gera o relatório de cadeia de custódia)":
    ["Forensic mode (logs every action, computes hashes and produces the chain-of-custody report)", "Modo pericial (registra cada acción, calcula hashes y genera el informe de cadena de custodia)"],
  "Relatório de custódia": ["Custody report", "Informe de custodia"],
  "Gera, na pasta do caso, o relatório com a fonte, os hashes, os arquivos recuperados e todas as ações":
    ["Creates, in the case folder, the report with the source, the hashes, the recovered files and every action", "Genera, en la carpeta del caso, el informe con la fuente, los hashes, los archivos recuperados y todas las acciones"],
  "Caso {id}": ["Case {id}", "Caso {id}"],
  "Cada ação fica num registro em que uma linha confirma a anterior por hash. Escolha uma pasta em OUTRO disco; usar a mesma pasta continua o caso.":
    ["Every action goes into a log where each line confirms the previous one by hash. Choose a folder on ANOTHER disk; using the same folder continues the case.", "Cada acción queda en un registro en el que cada línea confirma la anterior por hash. Elija una carpeta en OTRO disco; usar la misma carpeta continúa el caso."],
  "Número do caso": ["Case number", "Número del caso"],
  "Responsável": ["Examiner", "Responsable"],
  "Descrição da evidência": ["Evidence description", "Descripción de la evidencia"],
  "Observações": ["Notes", "Observaciones"],
  "Calcular o SHA-256 da fonte inteira antes (lê o disco todo; em disco com defeito, prefira copiar para imagem)":
    ["Compute the SHA-256 of the whole source first (reads the entire disk; for a failing disk, prefer copying to an image)", "Calcular antes el SHA-256 de toda la fuente (lee el disco entero; en un disco con fallos, es mejor copiarlo a una imagen)"],
  "Pasta do caso…": ["Case folder…", "Carpeta del caso…"],
  "nenhuma pasta escolhida": ["no folder chosen", "ninguna carpeta elegida"],
  "Isto documenta o uso do programa; não substitui um bloqueador de escrita nem os procedimentos periciais exigidos pela lei.":
    ["This documents how the program was used; it does not replace a write blocker or the forensic procedures required by law.", "Esto documenta el uso del programa; no sustituye un bloqueador de escritura ni los procedimientos periciales exigidos por la ley."],
  "Modo pericial": ["Forensic mode", "Modo pericial"],
  "Abrir caso": ["Open case", "Abrir caso"],
  "Informe o número do caso, o responsável e a pasta.": ["Enter the case number, the examiner and the folder.", "Indique el número del caso, el responsable y la carpeta."],
  "Calculando o SHA-256 da fonte…": ["Computing the SHA-256 of the source…", "Calculando el SHA-256 de la fuente…"],
  "“Parar” pula esta etapa e segue para a varredura.": ["“Stop” skips this step and goes on.", "“Detener” omite este paso y continúa."],
  "SHA-256 da fonte: {h}": ["Source SHA-256: {h}", "SHA-256 de la fuente: {h}"],
  "SHA-256 da imagem: {h}": ["Image SHA-256: {h}", "SHA-256 de la imagen: {h}"],
  "O hash da fonte não foi calculado até o fim.": ["The source hash was not computed to the end.", "El hash de la fuente no se calculó hasta el final."],
  "{n} ilegíveis, contados como zeros no hash.": ["{n} unreadable, counted as zeros in the hash.", "{n} ilegibles, contados como ceros en el hash."],
  "Calculando SHA-256: {done} de {total}": ["Computing SHA-256: {done} of {total}", "Calculando SHA-256: {done} de {total}"],
  "Anote o último hash do registro fora do computador; com ele, qualquer mudança posterior é percebida:":
    ["Write down the last hash of the log outside this computer; with it, any later change is noticed:", "Anote el último hash del registro fuera del ordenador; con él se percibe cualquier cambio posterior:"],
  "Relatório de custódia criado": ["Custody report created", "Informe de custodia creado"],
  "Registro pericial": ["Forensic log", "Registro pericial"],
  "Procurando arquivos…": ["Searching for files…", "Buscando archivos…"],
  "Pausar": ["Pause", "Pausar"],
  "Parar": ["Stop", "Detener"],
  "Ver resultados": ["See results", "Ver resultados"],
  "Por tipo": ["By type", "Por tipo"],
  "Por pasta": ["By folder", "Por carpeta"],
  "Buscar por nome ou pasta…": ["Search by name or folder…", "Buscar por nombre o carpeta…"],
  "Buscar por nome ou pasta": ["Search by name or folder", "Buscar por nombre o carpeta"],
  "Palavras em qualquer ordem; maiúsculas e acentos não importam. \"trecho exato\", -excluir, * como curinga (ex.: ferias *.jpg -tmp)":
    ["Words in any order; case and accents do not matter. \"exact phrase\", -exclude, * as wildcard (e.g. holiday *.jpg -tmp)",
      "Palabras en cualquier orden; mayúsculas y acentos no importan. \"frase exacta\", -excluir, * como comodín (ej.: vacaciones *.jpg -tmp)"],
  "Só excluídos": ["Deleted only", "Solo eliminados"],
  "Qualquer estado": ["Any condition", "Cualquier estado"],
  "Ótima ou parcial": ["Excellent or partial", "Excelente o parcial"],
  "Só ótima": ["Excellent only", "Solo excelente"],
  "Selecionar todos visíveis": ["Select all visible", "Seleccionar todos los visibles"],
  "Nome": ["Name", "Nombre"],
  "Tamanho": ["Size", "Tamaño"],
  "Data": ["Date", "Fecha"],
  "Estado": ["Condition", "Estado"],
  "Arquivos encontrados": ["Files found", "Archivos encontrados"],
  "Pré-visualização": ["Preview", "Vista previa"],
  "Selecione um arquivo para ver aqui.": ["Select a file to see it here.", "Seleccione un archivo para verlo aquí."],
  "Lista dos arquivos encontrados (com os filtros atuais) em HTML ou CSV":
    ["List of the files found (with the current filters) as HTML or CSV", "Lista de los archivos encontrados (con los filtros actuales) en HTML o CSV"],
  "Relatório…": ["Report…", "Informe…"],
  "Recuperar…": ["Recover…", "Recuperar…"],
  "OK": ["OK", "Aceptar"],
  "Versão": ["Version", "Versión"],
  "Recupera arquivos excluídos em Windows e Linux e, pela varredura profunda, arquivos de discos formatados ou com partições perdidas.":
    ["Recovers deleted files on Windows and Linux and, with the deep scan, files from formatted disks or lost partitions.",
      "Recupera archivos eliminados en Windows y Linux y, con el análisis profundo, archivos de discos formateados o con particiones perdidas."],
  "Somente leitura: nada é gravado no disco que você quer recuperar.":
    ["Read-only: nothing is written to the disk you want to recover.", "Solo lectura: no se escribe nada en el disco que quiere recuperar."],
  "Sistemas de arquivos: NTFS, FAT12/16/32, exFAT e ext2/3/4.": ["File systems: NTFS, FAT12/16/32, exFAT and ext2/3/4.", "Sistemas de archivos: NTFS, FAT12/16/32, exFAT y ext2/3/4."],
  "Varredura profunda: encontra fotos, vídeos, documentos e outros arquivos pelo conteúdo.":
    ["Deep scan: finds photos, videos, documents and other files by their content.", "Análisis profundo: encuentra fotos, vídeos, documentos y otros archivos por su contenido."],
  "Analista / Desenvolvedor": ["Analyst / Developer", "Analista / Desarrollador"],
  "© 2026 Jairo dos Santos Gurgel. Software livre sob a Licença MIT.": ["© 2026 Jairo dos Santos Gurgel. Free software under the MIT License.", "© 2026 Jairo dos Santos Gurgel. Software libre bajo la Licencia MIT."],
  "Fechar": ["Close", "Cerrar"],

  // ---- categorias, origem e estado
  "Todos": ["All", "Todos"],
  "Fotos": ["Photos", "Fotos"],
  "Documentos": ["Documents", "Documentos"],
  "Vídeos": ["Videos", "Vídeos"],
  "Áudio": ["Audio", "Audio"],
  "Compactados": ["Archives", "Comprimidos"],
  "E-mails": ["E-mails", "Correos"],
  "Outros": ["Other", "Otros"],
  "Existente": ["Existing", "Existente"],
  "Excluído": ["Deleted", "Eliminado"],
  "Excluído (pasta perdida)": ["Deleted (lost folder)", "Eliminado (carpeta perdida)"],
  "Achado pelo conteúdo": ["Found by content", "Encontrado por contenido"],
  "Ótima chance": ["Excellent chance", "Muy probable"],
  "Pode estar danificado": ["May be damaged", "Puede estar dañado"],
  "Provavelmente sobrescrito": ["Probably overwritten", "Probablemente sobrescrito"],
  "Caminho": ["Path", "Ruta"],
  "Origem": ["Origin", "Origen"],

  // ---- passo 1
  "Nenhum disco encontrado.": ["No disks found.", "No se encontraron discos."],
  "Removível": ["Removable", "Extraíble"],
  "Pedirá permissão de administrador": ["Will ask for administrator permission", "Pedirá permiso de administrador"],
  "Copiar para imagem…": ["Copy to image…", "Copiar a imagen…"],
  "Para discos com defeito: copia tudo para um arquivo, pulando setores ruins, e recupera da cópia":
    ["For failing disks: copies everything to a file, skipping bad sectors, and recovers from the copy",
      "Para discos con fallos: copia todo a un archivo, saltando los sectores dañados, y recupera desde la copia"],
  "Não foi possível listar os discos: {e}": ["Could not list the disks: {e}", "No se pudieron listar los discos: {e}"],
  "Escolha uma pasta em OUTRO disco, com pelo menos {size} livres. Se a cópia for interrompida, escolha a mesma pasta depois para continuar de onde parou.":
    ["Choose a folder on ANOTHER disk with at least {size} free. If the copy is interrupted, choose the same folder later to continue where it stopped.",
      "Elija una carpeta en OTRO disco con al menos {size} libres. Si la copia se interrumpe, elija la misma carpeta después para continuar donde se quedó."],
  "disco": ["disk", "disco"],
  "Imagens de disco": ["Disk images", "Imágenes de disco"],
  "Todos os arquivos": ["All files", "Todos los archivos"],
  "Sessão do MasterRecover": ["MasterRecover session", "Sesión de MasterRecover"],
  "recuperacao": ["recovery", "recuperacion"],

  // ---- passo 2
  "Copiando o disco para uma imagem…": ["Copying the disk to an image…", "Copiando el disco a una imagen…"],
  "{n} volume(s)": ["{n} volume(s)", "{n} volumen(es)"],
  "Este é um SSD ou memória flash. Se o TRIM estiver ativo, o próprio disco pode ter apagado o conteúdo dos arquivos excluídos. Os nomes podem aparecer, mas o conteúdo pode vir zerado.":
    ["This is an SSD or flash memory. If TRIM is active, the disk itself may have erased the content of deleted files. The names may show up, but the content may come back as zeros.",
      "Es un SSD o memoria flash. Si TRIM está activo, el propio disco puede haber borrado el contenido de los archivos eliminados. Los nombres pueden aparecer, pero el contenido puede venir en ceros."],
  "{n} h ligado": ["{n} h powered on", "{n} h encendido"],
  "{n}% da vida útil usada": ["{n}% of lifetime used", "{n}% de la vida útil usada"],
  "Saúde do disco (SMART): sem problemas aparentes": ["Disk health (SMART): no apparent problems", "Salud del disco (SMART): sin problemas aparentes"],
  "Varredura rápida: volume {i} de {n}": ["Quick scan: volume {i} of {n}", "Análisis rápido: volumen {i} de {n}"],
  "Remontando pastas de volumes formatados…": ["Rebuilding folders of formatted volumes…", "Reconstruyendo carpetas de volúmenes formateados…"],
  "Varredura profunda: {pct}% ({done} de {total})": ["Deep scan: {pct}% ({done} of {total})", "Análisis profundo: {pct}% ({done} de {total})"],
  "leitura rápida": ["fast read", "lectura rápida"],
  "áreas puladas": ["skipped areas", "áreas saltadas"],
  "setor a setor": ["sector by sector", "sector a sector"],
  "Passada {n} ({pass}): copiados {done} de {total}": ["Pass {n} ({pass}): copied {done} of {total}", "Pasada {n} ({pass}): copiados {done} de {total}"],
  "ilegíveis {n}": ["unreadable {n}", "ilegibles {n}"],
  "Cópia interrompida": ["Copy interrupted", "Copia interrumpida"],
  "Cópia concluída": ["Copy finished", "Copia terminada"],
  "Copiados {done} de {total}.": ["Copied {done} of {total}.", "Copiados {done} de {total}."],
  "{n} ilegíveis (ficaram zerados na imagem).": ["{n} unreadable (left as zeros in the image).", "{n} ilegibles (quedaron en ceros en la imagen)."],
  "Imagem: {p}": ["Image: {p}", "Imagen: {p}"],
  "Mapa: {p}": ["Map: {p}", "Mapa: {p}"],
  "escolha a mesma pasta para continuar a cópia.": ["choose the same folder to continue the copy.", "elija la misma carpeta para continuar la copia."],
  "Agora a recuperação será feita a partir da imagem, sem mexer mais no disco.":
    ["The recovery will now be done from the image, without touching the disk again.", "Ahora la recuperación se hará desde la imagen, sin tocar más el disco."],
  "Não foi possível copiar o disco": ["Could not copy the disk", "No se pudo copiar el disco"],
  "erro desconhecido": ["unknown error", "error desconocido"],
  "Pausado. Você pode salvar a sessão e continuar depois.": ["Paused. You can save the session and continue later.", "En pausa. Puede guardar la sesión y continuar después."],
  "Continuar": ["Continue", "Continuar"],
  "Varredura interrompida": ["Scan interrupted", "Análisis interrumpido"],
  "Varredura concluída": ["Scan finished", "Análisis terminado"],
  "Os resultados até aqui estão disponíveis. Salve a sessão para continuar depois.":
    ["The results so far are available. Save the session to continue later.", "Los resultados hasta ahora están disponibles. Guarde la sesión para continuar después."],
  "Erro na varredura": ["Scan error", "Error en el análisis"],
  "O processo de leitura foi encerrado": ["The reading process ended", "El proceso de lectura terminó"],
  "Abra o disco novamente. Se salvou a sessão, você pode continuar dela.":
    ["Open the disk again. If you saved the session, you can continue from it.", "Abra el disco de nuevo. Si guardó la sesión, puede continuar desde ella."],

  // ---- passo 3
  "Erro: {e}": ["Error: {e}", "Error: {e}"],
  "Selecionar {name}": ["Select {name}", "Seleccionar {name}"],
  "{n} arquivo(s)": ["{n} file(s)", "{n} archivo(s)"],
  "{n} arquivo(s) selecionado(s) · {size}": ["{n} file(s) selected · {size}", "{n} archivo(s) seleccionado(s) · {size}"],
  "Nenhum arquivo selecionado": ["No file selected", "Ningún archivo seleccionado"],
  "Carregando…": ["Loading…", "Cargando…"],
  "Pré-visualização de {name}": ["Preview of {name}", "Vista previa de {name}"],
  "A imagem não pôde ser exibida: o conteúdo pode estar danificado.": ["The image could not be shown: the content may be damaged.", "No se pudo mostrar la imagen: el contenido puede estar dañado."],
  "Este conteúdo não pôde ser reproduzido: formato sem suporte no visualizador ou arquivo danificado.":
    ["This content could not be played: format not supported by the viewer or damaged file.", "No se pudo reproducir este contenido: formato no compatible con el visor o archivo dañado."],
  "Arquivo grande: só o início (16 MiB) é reproduzido na pré-visualização.":
    ["Large file: only the beginning (16 MiB) is played in the preview.", "Archivo grande: solo se reproduce el inicio (16 MiB) en la vista previa."],
  "Texto extraído do documento (sem formatação).": ["Text extracted from the document (no formatting).", "Texto extraído del documento (sin formato)."],
  "Texto extraído do documento (sem formatação), parcial.": ["Text extracted from the document (no formatting), partial.", "Texto extraído del documento (sin formato), parcial."],
  "(o documento não tem texto legível)": ["(the document has no readable text)", "(el documento no tiene texto legible)"],
  "Sem pré-visualização para este tipo. Primeiros bytes:": ["No preview for this type. First bytes:", "Sin vista previa para este tipo. Primeros bytes:"],
  "O conteúdo está todo zerado (comum em SSD com TRIM).": ["The content is all zeros (common on SSDs with TRIM).", "El contenido está todo en ceros (común en SSD con TRIM)."],
  "Não foi possível ler: {e}": ["Could not read: {e}", "No se pudo leer: {e}"],
  "Recuperando… não desligue o computador.": ["Recovering… do not turn off the computer.", "Recuperando… no apague el equipo."],
  "{n} arquivo(s) recuperado(s) ({size}) em:": ["{n} file(s) recovered ({size}) to:", "{n} archivo(s) recuperado(s) ({size}) en:"],
  "{n} arquivo(s) não puderam ser recuperados:": ["{n} file(s) could not be recovered:", "{n} archivo(s) no se pudieron recuperar:"],
  "Recuperação concluída": ["Recovery finished", "Recuperación terminada"],
  "Não foi possível recuperar": ["Could not recover", "No se pudo recuperar"],
  "Gera a lista dos arquivos encontrados, com os filtros atuais, numa pasta à sua escolha.":
    ["Creates the list of the files found, with the current filters, in a folder of your choice.", "Genera la lista de los archivos encontrados, con los filtros actuales, en una carpeta a su elección."],
  "HTML (para ler ou imprimir)": ["HTML (to read or print)", "HTML (para leer o imprimir)"],
  "CSV (para planilha)": ["CSV (for spreadsheets)", "CSV (para hojas de cálculo)"],
  "Relatório": ["Report", "Informe"],
  "Cancelar": ["Cancel", "Cancelar"],
  "Volume criptografado": ["Encrypted volume", "Volumen cifrado"],
  // ---- vários discos (RAID/LVM)
  "Vários discos (RAID ou LVM)": ["Several disks (RAID or LVM)", "Varios discos (RAID o LVM)"],
  "Monta o volume a partir dos discos ou imagens de um RAID, NAS ou grupo LVM": ["Builds the volume from the disks or images of a RAID, NAS or LVM group", "Monta el volumen a partir de los discos o imágenes de un RAID, NAS o grupo LVM"],
  "Abertura cancelada.": ["Opening cancelled.", "Apertura cancelada."],
  "Este disco tem volumes lógicos do LVM. Escolha qual analisar.": ["This disk has LVM logical volumes. Choose which one to analyze.", "Este disco tiene volúmenes lógicos de LVM. Elija cuál analizar."],
  "O disco em si, sem o LVM": ["The disk itself, without LVM", "El disco en sí, sin LVM"],
  "Volume lógico (LVM)": ["Logical volume (LVM)", "Volumen lógico (LVM)"],
  "Abrir": ["Open", "Abrir"],
  "Adicione os discos ou imagens do RAID ou do grupo LVM. Com superblocos do md (RAID do Linux) ou LVM, a ordem não importa; nos demais, use a ordem dos discos na controladora, ou deixe o MasterRecover deduzir.": ["Add the disks or images of the RAID or LVM group. With md superblocks (Linux RAID) or LVM the order does not matter; otherwise use the order of the disks on the controller, or let MasterRecover work it out.", "Añada los discos o imágenes del RAID o del grupo LVM. Con superbloques md (RAID de Linux) o LVM el orden no importa; en los demás, use el orden de los discos en la controladora, o deje que MasterRecover lo deduzca."],
  "Nenhum membro ainda.": ["No members yet.", "Ningún miembro todavía."],
  "— membro ausente —": ["— missing member —", "— miembro ausente —"],
  "Subir": ["Move up", "Subir"],
  "Remover": ["Remove", "Quitar"],
  "Disco": ["Disk", "Disco"],
  "Adicionar disco…": ["Add disk…", "Añadir disco…"],
  "Adicionar imagem…": ["Add image…", "Añadir imagen…"],
  "Membro ausente": ["Missing member", "Miembro ausente"],
  "Um disco do RAID que não está disponível (só com parâmetros informados)": ["A RAID disk that is not available (only with parameters entered)", "Un disco del RAID que no está disponible (solo con parámetros indicados)"],
  "Detectar automaticamente (superblocos md, LVM ou dedução)": ["Detect automatically (md superblocks, LVM or deduction)", "Detectar automáticamente (superbloques md, LVM o deducción)"],
  "Informar os parâmetros do RAID": ["Enter the RAID parameters", "Indicar los parámetros del RAID"],
  "Nível": ["Level", "Nivel"],
  "Linear (JBOD)": ["Linear (JBOD)", "Lineal (JBOD)"],
  "Tamanho do bloco (chunk)": ["Block size (chunk)", "Tamaño del bloque (chunk)"],
  "Distribuição da paridade": ["Parity layout", "Distribución de la paridad"],
  "paridade no primeiro": ["parity on the first", "paridad en el primero"],
  "paridade no último": ["parity on the last", "paridad en el último"],
  "Início dos dados em cada disco": ["Data start on each disk", "Inicio de los datos en cada disco"],
  "Início dos dados em cada disco (ex.: 0, 1M, 0x100000)": ["Data start on each disk (e.g. 0, 1M, 0x100000)", "Inicio de los datos en cada disco (p. ej.: 0, 1M, 0x100000)"],
  "Adicione pelo menos dois membros.": ["Add at least two members.", "Añada al menos dos miembros."],
  "Membro ausente só com os parâmetros informados.": ["A missing member only works with the parameters entered.", "Un miembro ausente solo funciona con los parámetros indicados."],
  "pelos superblocos md": ["from the md superblocks", "por los superbloques md"],
  "parâmetros deduzidos": ["parameters worked out", "parámetros deducidos"],
  "parâmetros informados": ["parameters entered", "parámetros indicados"],
  "RAID montado: {d} ({how})": ["RAID assembled: {d} ({how})", "RAID montado: {d} ({how})"],
  "Volume lógico (LVM): {lv}": ["Logical volume (LVM): {lv}", "Volumen lógico (LVM): {lv}"],
  "{label} está criptografado ({kind}). Digite a senha (no BitLocker também serve a chave de recuperação de 48 dígitos) para analisar o conteúdo. Ela não é gravada em lugar nenhum.": ["{label} is encrypted ({kind}). Type the password (for BitLocker, the 48-digit recovery key also works) to analyze its contents. It is not stored anywhere.", "{label} está cifrado ({kind}). Escriba la contraseña (en BitLocker también sirve la clave de recuperación de 48 dígitos) para analizar el contenido. No se guarda en ningún lugar."],
  "Sem a senha, os dados do volume criptografado continuam cifrados: quase nada será encontrado.": ["Without the password, the encrypted volume's data stays encrypted: almost nothing will be found.", "Sin la contraseña, los datos del volumen cifrado siguen cifrados: casi nada será encontrado."],
  "Senha": ["Password", "Contraseña"],
  "Modo avançado": ["Advanced mode", "Modo avanzado"],
  "Mapa do disco, bytes em hexadecimal com as estruturas marcadas e análise de volume num offset escolhido": ["Disk map, hexadecimal bytes with structures highlighted and volume analysis at a chosen offset", "Mapa del disco, bytes en hexadecimal con las estructuras marcadas y análisis de volumen en un offset elegido"],
  "Voltar aos arquivos": ["Back to files", "Volver a los archivos"],
  "Mapa do disco": ["Disk map", "Mapa del disco"],
  "Amostrar conteúdo": ["Sample contents", "Muestrear contenido"],
  "Lê uma amostra de cada trecho para mostrar se é zeros, texto ou dados. Em HDD pode demorar.": ["Reads a sample of each area to show whether it is zeros, text or data. May be slow on HDDs.", "Lee una muestra de cada zona para mostrar si son ceros, texto o datos. En HDD puede tardar."],
  "Mapa do disco: clique para ver os bytes daquele ponto": ["Disk map: click to see the bytes at that point", "Mapa del disco: haga clic para ver los bytes de ese punto"],
  "Offset": ["Offset", "Offset"],
  "Em bytes (decimal ou 0x…) ou em setores com s no fim (ex.: 2048s)": ["In bytes (decimal or 0x…) or in sectors with a trailing s (e.g. 2048s)", "En bytes (decimal o 0x…) o en sectores con s al final (ej.: 2048s)"],
  "Ir": ["Go", "Ir"],
  "Trecho anterior": ["Previous block", "Bloque anterior"],
  "Próximo trecho": ["Next block", "Bloque siguiente"],
  "Analisar volume aqui": ["Analyze volume here", "Analizar volumen aquí"],
  "Procura um sistema de arquivos começando neste offset e acrescenta o que achar aos resultados": ["Looks for a file system starting at this offset and adds what it finds to the results", "Busca un sistema de archivos que empiece en este offset y añade lo que encuentre a los resultados"],
  "Bytes em hexadecimal": ["Bytes in hexadecimal", "Bytes en hexadecimal"],
  "Sem arquivo conhecido": ["No known file", "Sin archivo conocido"],
  "Estruturas (partição, boot)": ["Structures (partition, boot)", "Estructuras (partición, arranque)"],
  "Arquivos existentes": ["Existing files", "Archivos existentes"],
  "Arquivos excluídos": ["Deleted files", "Archivos eliminados"],
  "Achados por assinatura": ["Found by signature", "Encontrados por firma"],
  "zeros": ["zeros", "ceros"],
  "texto": ["text", "texto"],
  "dados de JPEG": ["JPEG data", "datos de JPEG"],
  "alta entropia": ["high entropy", "alta entropía"],
  "outro": ["other", "otro"],
  "ilegível": ["unreadable", "ilegible"],
  "cada célula: {size}": ["each cell: {size}", "cada celda: {size}"],
  "setor {s} · {pct}% do disco · conteúdo: {c}": ["sector {s} · {pct}% of the disk · contents: {c}", "sector {s} · {pct}% del disco · contenido: {c}"],
  "Nenhuma estrutura conhecida neste trecho.": ["No known structure in this block.", "Ninguna estructura conocida en este bloque."],
  "Offset inválido": ["Invalid offset", "Offset no válido"],
  "Volume analisado": ["Volume analyzed", "Volumen analizado"],
  "{fs} no offset {off}: {n} arquivo(s). Eles aparecem na lista de arquivos.": ["{fs} at offset {off}: {n} file(s). They appear in the file list.", "{fs} en el offset {off}: {n} archivo(s). Aparecen en la lista de archivos."],
  "Nada encontrado": ["Nothing found", "Nada encontrado"],
  "leitura otimizada para {p}": ["reading tuned for {p}", "lectura optimizada para {p}"],
  "imagem": ["image", "imagen"],
  "Continuar sem a senha": ["Continue without the password", "Continuar sin la contraseña"],
  "Desbloquear": ["Unlock", "Desbloquear"],
  "Esta sessão é de um volume criptografado. Digite a senha para continuar.": ["This session is from an encrypted volume. Type the password to continue.", "Esta sesión es de un volumen cifrado. Escriba la contraseña para continuar."],
  "Sessão não aberta: falta a senha do volume criptografado.": ["Session not opened: the encrypted volume's password is missing.", "Sesión no abierta: falta la contraseña del volumen cifrado."],
  "Relatório criado": ["Report created", "Informe creado"],
  "{n} arquivo(s) listado(s) em {path}": ["{n} file(s) listed in {path}", "{n} archivo(s) listado(s) en {path}"],
  "Não foi possível criar o relatório": ["Could not create the report", "No se pudo crear el informe"],
  "Sessão salva": ["Session saved", "Sesión guardada"],
  "Você pode fechar o programa e continuar depois pelo passo 1, em “Continuar uma recuperação salva”.":
    ["You can close the program and continue later from step 1, in “Continue a saved recovery”.", "Puede cerrar el programa y continuar después desde el paso 1, en “Continuar una recuperación guardada”."],
  "Não foi possível salvar a sessão": ["Could not save the session", "No se pudo guardar la sesión"],
  "A varredura profunda desta sessão não terminou. Continuar de onde parou?":
    ["The deep scan of this session did not finish. Continue where it stopped?", "El análisis profundo de esta sesión no terminó. ¿Continuar donde se quedó?"],
  "Agora não": ["Not now", "Ahora no"],
  "Continuar?": ["Continue?", "¿Continuar?"],

  // ---- erros do próprio aplicativo (início do helper)
  "no AppImage, discos físicos não podem ser lidos com elevação; instale o pacote .deb ou use uma imagem de disco":
    ["in the AppImage, physical disks cannot be read with elevation; install the .deb package or use a disk image",
      "en el AppImage no se pueden leer discos físicos con elevación; instale el paquete .deb o use una imagen de disco"],
  "não foi possível iniciar o helper: {}": ["could not start the helper: {0}", "no se pudo iniciar el helper: {0}"],
  "sem canais com o helper": ["no channels to the helper", "sin canales con el helper"],
  "pasta do aplicativo desconhecida": ["unknown application folder", "carpeta de la aplicación desconocida"],
  "componente rk-helper não encontrado em {}": ["rk-helper component not found in {0}", "componente rk-helper no encontrado en {0}"],
  "já há um pedido de acesso em andamento; responda à janela de senha":
    ["an access request is already in progress; answer the password window", "ya hay una solicitud de acceso en curso; responda a la ventana de contraseña"],
  "helper reiniciado": ["helper restarted", "helper reiniciado"],
  "não foi possível criar o canal com o helper: {}": ["could not create the channel to the helper: {0}", "no se pudo crear el canal con el helper: {0}"],
  "acesso negado: o pedido de permissão de administrador foi recusado":
    ["access denied: the administrator permission request was refused", "acceso denegado: se rechazó la solicitud de permiso de administrador"],
  "o Windows não informou o processo do helper": ["Windows did not report the helper process", "Windows no informó el proceso del helper"],
  "o helper não conectou: {}": ["the helper did not connect: {0}", "el helper no se conectó: {0}"],
  "o helper terminou antes de conectar": ["the helper ended before connecting", "el helper terminó antes de conectarse"],
  "outro processo tentou se conectar ao helper; operação cancelada":
    ["another process tried to connect to the helper; operation cancelled", "otro proceso intentó conectarse al helper; operación cancelada"],
  // ---- reparo de arquivos
  "Reparar um arquivo que não abre": ["Repair a file that will not open", "Reparar un archivo que no abre"],
  "Vídeo MP4/MOV sem índice, documento do Office ou LibreOffice, PDF": ["MP4/MOV video without its index, Office or LibreOffice document, PDF", "Vídeo MP4/MOV sin índice, documento de Office o LibreOffice, PDF"],
  "O reparo grava um arquivo novo; o original não é alterado. Salve em outro disco se ainda for recuperar arquivos deste.": ["The repair writes a new file; the original is not changed. Save to another disk if you still need to recover files from this one.", "La reparación graba un archivo nuevo; el original no se modifica. Guarde en otro disco si aún va a recuperar archivos de este."],
  "nenhum arquivo escolhido": ["no file chosen", "ningún archivo elegido"],
  "Arquivo com defeito…": ["Damaged file…", "Archivo dañado…"],
  "Vídeo de referência…": ["Reference video…", "Vídeo de referencia…"],
  "Vídeos": ["Videos", "Vídeos"],
  "A referência é um vídeo que abre normalmente, gravado pela mesma câmera ou celular, na mesma resolução. Dele vêm só os parâmetros de gravação.": ["The reference is a video that opens normally, recorded by the same camera or phone at the same resolution. Only the recording parameters come from it.", "La referencia es un vídeo que abre normalmente, grabado por la misma cámara o móvil, en la misma resolución. De él solo se toman los parámetros de grabación."],
  "Escolha o arquivo com defeito.": ["Choose the damaged file.", "Elija el archivo dañado."],
  "Escolha o vídeo de referência.": ["Choose the reference video.", "Elija el vídeo de referencia."],
  "reparado": ["repaired", "reparado"],
  "Reparar": ["Repair", "Reparar"],
  "Vídeo refeito com {t} de duração.": ["Video rebuilt, {t} long.", "Vídeo rehecho, con {t} de duración."],
  "{n} de dados não foram reconhecidos (trechos danificados ou de outra trilha).": ["{n} of data was not recognized (damaged parts or another track).", "{n} de datos no se reconocieron (partes dañadas o de otra pista)."],
  "Partes íntegras: {a}. Partes danificadas: {b}.": ["Intact parts: {a}. Damaged parts: {b}.", "Partes íntegras: {a}. Partes dañadas: {b}."],
  "Objetos do PDF reaproveitados: {n}.": ["PDF objects reused: {n}.", "Objetos del PDF reutilizados: {n}."],
  "Salvo em: {p}": ["Saved to: {p}", "Guardado en: {p}"],
  "Reparo concluído": ["Repair finished", "Reparación terminada"],
  "o vídeo de referência também está sem índice; escolha um que abra normalmente": ["the reference video has no index either; choose one that opens normally", "el vídeo de referencia tampoco tiene índice; elija uno que abra normalmente"],
  "o índice do vídeo de referência está danificado": ["the index of the reference video is damaged", "el índice del vídeo de referencia está dañado"],
  "formato de vídeo não suportado no reparo: {}": ["video format not supported by the repair: {0}", "formato de vídeo no admitido en la reparación: {0}"],
  "reparo cancelado": ["repair cancelled", "reparación cancelada"],
  "tipo de arquivo não suportado no reparo (vídeo MP4/MOV, documento do Office/LibreOffice ou PDF)": ["file type not supported by the repair (MP4/MOV video, Office/LibreOffice document or PDF)", "tipo de archivo no admitido en la reparación (vídeo MP4/MOV, documento de Office/LibreOffice o PDF)"],
  "este vídeo já tem o índice; o defeito é outro": ["this video already has its index; the problem is something else", "este vídeo ya tiene el índice; el defecto es otro"],
  "escolha também um vídeo de referência: um que abra normalmente, gravado pela mesma câmera": ["also choose a reference video: one that opens normally, recorded by the same camera", "elija también un vídeo de referencia: uno que abra normalmente, grabado por la misma cámara"],
  "documento grande demais para reparar": ["document too large to repair", "documento demasiado grande para reparar"],
  "já existe um arquivo com esse nome; escolha outro": ["a file with that name already exists; choose another", "ya existe un archivo con ese nombre; elija otro"],
  "nenhum quadro reconhecido: a referência precisa ser da mesma câmera e no mesmo modo de gravação": ["no frames recognized: the reference must come from the same camera and recording mode", "ningún fotograma reconocido: la referencia debe ser de la misma cámara y modo de grabación"],
  "o arquivo mudou durante a leitura": ["the file changed while being read", "el archivo cambió durante la lectura"],
  "nenhuma parte do documento pôde ser lida": ["no part of the document could be read", "no se pudo leer ninguna parte del documento"],
  "nenhuma página do PDF pôde ser encontrada": ["no page of the PDF could be found", "no se encontró ninguna página del PDF"],
  "já há um reparo em andamento": ["a repair is already running", "ya hay una reparación en curso"],
  "erro interno durante o reparo": ["internal error during the repair", "error interno durante la reparación"],
  "trilha {} não reconstruída": ["track {0} was not rebuilt", "pista {0} no reconstruida"],
  "o ritmo dos quadros foi ajustado pela duração do áudio": ["the frame rate was adjusted to the length of the audio", "el ritmo de los fotogramas se ajustó a la duración del audio"],
  "parte {} refeita": ["part {0} rebuilt", "parte {0} rehecha"],
  "parte {} perdida": ["part {0} lost", "parte {0} perdida"],
  "parte {} recuperada só até o ponto danificado": ["part {0} recovered only up to the damaged point", "parte {0} recuperada solo hasta el punto dañado"],
  "os textos da planilha ficavam no trecho perdido; só números e fórmulas voltaram": ["the spreadsheet texts were in the lost part; only numbers and formulas came back", "los textos de la hoja estaban en la parte perdida; solo volvieron números y fórmulas"],
  "PDF protegido: os objetos comprimidos não puderam ser verificados": ["protected PDF: the compressed objects could not be checked", "PDF protegido: no se pudieron verificar los objetos comprimidos"],
  "cabeçalho do PDF refeito": ["PDF header rebuilt", "encabezado del PDF rehecho"],
  "o último objeto estava cortado e foi fechado": ["the last object was cut off and has been closed", "el último objeto estaba cortado y se cerró"],
  "catálogo do PDF refeito": ["PDF catalog rebuilt", "catálogo del PDF rehecho"],
};

/** Texto no idioma atual, com valores trocados ({nome}). */
function t(pt, vars) {
  let s = pt;
  if (LANG !== "pt-BR") {
    const tr = DICT[pt];
    if (tr) s = tr[LANG === "en" ? 0 : 1];
  }
  if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
  return s;
}

/** Mensagem de erro do aplicativo: casa com os modelos que têm "{}". */
function tm(msg) {
  msg = String(msg == null ? "" : msg);
  if (LANG === "pt-BR") return msg;
  if (DICT[msg]) return t(msg);
  for (const [pt, tr] of Object.entries(DICT)) {
    const i = pt.indexOf("{}");
    if (i < 0) continue;
    const head = pt.slice(0, i), tail = pt.slice(i + 2);
    if (msg.length >= head.length + tail.length && msg.startsWith(head) && msg.endsWith(tail)) {
      const part = msg.slice(head.length, msg.length - tail.length);
      return tr[LANG === "en" ? 0 : 1].replace("{0}", part);
    }
  }
  return msg;
}

/**
 * Textos fixos do index.html: elementos com data-i18n (texto) e data-i18n-attr (lista de
 * atributos). O português original fica guardado no próprio elemento para trocar de novo.
 */
function applyStatic() {
  document.documentElement.lang = LANG;
  for (const e of document.querySelectorAll("[data-i18n]")) {
    if (!e.dataset.i18nKey) e.dataset.i18nKey = e.textContent.trim().replace(/\s+/g, " ");
    e.textContent = t(e.dataset.i18nKey);
  }
  for (const e of document.querySelectorAll("[data-i18n-attr]")) {
    for (const a of e.dataset.i18nAttr.split(",")) {
      const k = "i18nOrig" + a.replace(/(^|-)(\w)/g, (_, __, c) => c.toUpperCase());
      if (!(k in e.dataset)) e.dataset[k] = e.getAttribute(a) || "";
      e.setAttribute(a, t(e.dataset[k]));
    }
  }
}
