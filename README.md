# MasterRecover

Software de recuperação de dados para Windows e Linux, construído conforme o
`guia-software-recuperacao-de-dados.md` (pasta acima).

**Estado:** motor, interface e pacotes prontos para **Windows e Linux, com o mesmo comportamento**:
a interface roda sem privilégios e só o `rk-helper` é elevado quando se escolhe um disco
(`pkexec` no Linux, UAC no Windows). Imagens de disco nunca pedem elevação.

## Compilar e testar

```bash
cargo build --workspace            # funciona num clone limpo
cargo test --workspace
./testdata/gen_all.sh              # gera imagens de teste (sem root; usa udisks e ntfs-3g)
./testdata/measure_recovery.sh     # taxa de recuperação dos excluídos (hash idêntico)
./testdata/measure_carving.sh      # taxa de acerto e falsos positivos do carving
./testdata/measure_carving_text.sh # carving de HTML, XML, e-mail, vCard e iCalendar
./testdata/measure_carve_frag.sh   # JPEG partido em dois pedaços (gera a imagem com gen_carve_frag.py; requer python3-pil)
./testdata/check_readonly.sh       # prova por SHA-256 que nada é gravado nas imagens
./testdata/gen_formatted.sh        # cópias formatadas (NTFS/FAT32/exFAT, mesmo FS e FS diferente)
./testdata/gen_lostparts.sh        # disco com 4 partições e a tabela de partições apagada
./testdata/gen_containers.sh       # a mesma imagem em VHDX (dinâmico/fixo) e E01 (zlib/segmentos)
./testdata/measure_formatted.sh    # quantos arquivos voltam com nome e hash (formatados e partições perdidas)
./testdata/gen_fs3.sh              # XFS e Btrfs com exclusões feitas pelo kernel (udisks, sem root)
./testdata/measure_xfs_hard.sh     # XFS v5 e v4: pasta com 600 arquivos e arquivo com 300 extents
./testdata/measure_btrfs_hard.sh   # Btrfs sem compressão e com zlib/lzo/zstd, subvolume e pasta grande
./testdata/measure_hfsplus.sh      # HFS+: 600 arquivos e arquivo com extents extras (volume de make_hfsplus.py)
./testdata/gen_luks.sh             # LUKS1/LUKS2 com excluídos (cryptsetup em modo offline, sem root)
./testdata/measure_luks.sh         # excluídos de dentro dos volumes LUKS, com a senha
./testdata/get_bitlocker.sh        # baixa imagens BitLocker reais (Windows 7/8/10) do projeto BitCracker
python3 -I testdata/gen_raid.py    # conjuntos RAID 0/1/4/5/6/10, linear e LVM (com e sem metadados)
./testdata/gen_repair.sh && ./testdata/measure_repair.sh   # vídeos e documentos danificados (ffmpeg, LibreOffice)
./testdata/measure_raid.sh         # volume montado idêntico à origem, inclusive com discos faltando
```

Requer Rust 1.87 ou mais novo. No Linux, a interface precisa de `libwebkit2gtk-4.1-dev`
(veja `.github/workflows/ci.yml`).

## Pacotes

| Sistema | Pacote | Como gerar |
|---|---|---|
| Linux | `.deb` (instala em `/usr/bin`, com política polkit) | `app/build-packages.sh` |
| Windows | instalador NSIS, por máquina (Arquivos de Programas) | job `package` da CI, ou `cargo tauri build --bundles nsis --config tauri.bundle.conf.json` em `app/src-tauri` com `binaries/rk-helper-<triplo>.exe` |

Os dois instalam em pasta protegida, gravável só pelo administrador. Por isso o helper elevado
não pode ser trocado por um programa sem privilégios. O AppImage deixou de ser gerado: ele
roda de um arquivo do próprio usuário e, por segurança, não poderia ler discos.

O `tauri.bundle.conf.json` acrescenta o `rk-helper` ao pacote. Ele fica fora do
`tauri.conf.json` para que `cargo build` funcione sem o helper pré-compilado.

## CLI `rk` (somente leitura)

```bash
rk list-disks [--all]                         # discos do sistema (loops só com --all)
rk info <disco-ou-imagem>                     # tamanho, setor, modelo, tipo de mídia
rk hexdump <fonte> -o 0x1BE -l 64             # bytes em hexadecimal (máx. 16 MiB)
rk hash <fonte>                               # SHA-256 da fonte inteira
rk partitions <fonte>                         # tabela MBR/GPT
rk scan <fonte> [--deleted] [-p N]            # arquivos vivos e excluídos (NTFS, FAT, exFAT, ext, XFS, Btrfs, HFS+)
rk recover <fonte> --out <pasta> [--deleted]  # recupera para uma pasta em OUTRO disco
rk carve <fonte> [--out <pasta>]              # busca por assinatura
rk deep <fonte> [--out <pasta>]               # varredura completa do app: excluídos, formatados e assinaturas
rk image <fonte> --out <pasta> [--name N]     # copia para N.img + N.map (setores ruins tolerados; retoma)
rk scan <fonte> --key-file <arquivo>          # LUKS/BitLocker: analisa os dados decifrados (`-` lê a senha da entrada)
rk scan <disco1> --member <disco2> --member <disco3>   # RAID: md reconhecido, ou parâmetros deduzidos
rk scan <disco1> --member missing --member <disco3> --raid 5,64K,ls   # RAID informado, com um disco ausente
rk repair <arquivo> --out <novo> [--reference <video>]  # vídeo sem índice, documento ou PDF com defeito
rk scan <disco> --lv <grupo>/<volume>         # volume lógico do LVM
```

`--member`, `--raid` e `--lv` valem em todos os comandos que leem uma fonte.

Na CLI, ler discos físicos exige privilégio: `sudo` no Linux e um terminal "como administrador" no Windows.

## Formatação rápida

A varredura profunda lê o disco inteiro uma vez. Na mesma leitura ela guarda os registros
`FILE` do NTFS e os começos de pasta FAT (`.` e `..`) e exFAT (conjuntos de entradas com
checksum) que estão fora das estruturas atuais. No fim, remonta a árvore antiga e a mostra
como um volume à parte: "NTFS anterior à formatação" ou "FAT/exFAT anterior à formatação".
A geometria antiga (tamanho do cluster e início dos dados) vem do setor de boot atual ou da
cópia dele. Se a formatação trocou essa geometria, ela é deduzida dos próprios registros e
pastas. Arquivos cujos clusters caíram em área usada pelo sistema novo ficam com confiança
baixa.

| Cenário (`measure_formatted.sh`) | Nome + SHA-256 |
|---|---|
| NTFS → NTFS, NTFS → exFAT | 15/15 |
| FAT32 → FAT32, FAT32 → exFAT | 15/15 |
| exFAT → exFAT, exFAT → FAT32 | 15/15 |
| NTFS → FAT32 | 0/15: a FAT nova sobrescreve a MFT inteira; sobra o carving |

Pastas que ficavam na raiz aparecem como "pasta sem nome (cluster N)", porque a formatação
zera a raiz. Os arquivos e subpastas dentro delas mantêm os nomes.

## Carving (varredura profunda)

Acha arquivos pelo conteúdo, sem depender do sistema de arquivos. Cada achado passa por um
validador da estrutura do formato, que também dá o tamanho exato; com checksum (CRC) o
estado é "ótima". Como o PhotoRec, segue os blocos indiretos do ext2/3 no meio dos dados.
33 famílias:

- **Fotos e imagens:** JPEG, PNG, GIF, BMP, TIFF e RAW de câmera (CR2, NEF, ARW, DNG),
  HEIC/AVIF/CR3, WebP, PSD, SVG.
- **Documentos:** PDF, DOCX/XLSX/PPTX/ODF/EPUB, DOC/XLS/PPT (OLE2), RTF, HTML, XML, SQLite,
  vCard, iCalendar.
- **Áudio e vídeo:** MP3, WAV, FLAC, Ogg (Vorbis/Opus), MIDI, MP4/MOV/M4A/3GP, AVI,
  MKV/WebM, WMV/WMA, FLV.
- **Compactados:** ZIP (e APK/JAR), RAR, 7z, gzip, bzip2, xz, tar.
- **E-mail:** PST/OST, EML, MBOX, MSG.

Formatos de texto acabam onde o texto acaba (o resto do último cluster vem zerado do
sistema de arquivos) e precisam fechar a estrutura (`</html>`, cabeçalhos de e-mail,
`END:VCARD`…). Medido com 138 páginas HTML/XML reais de `/usr/share/doc`: 138 com hash
idêntico e nenhum falso positivo.

**JPEG fragmentado.** Todo JPEG achado é conferido decodificando os dados comprimidos
(Huffman, sem montar a imagem): assim se sabe o ponto exato em que os bytes deixam de ser
do arquivo. Se a foto foi gravada em dois pedaços com outra coisa no meio, o app volta a
cortes candidatos antes desse ponto e procura adiante, até 16 MiB, o bloco em que a
decodificação continua e termina no fim do arquivo com o número certo de blocos de imagem
("bifragment gap carving", Garfinkel 2007). Um classificador de blocos (zeros, texto, dados
de JPEG, dados de alta entropia) descarta de cara o que não pode ser continuação. Medido com
42 JPEGs partidos (lacuna de bytes aleatórios, zeros, texto, miolo de outro JPEG ou um JPEG
inteiro) e 14 inteiros: 42/42 e 14/14 com hash idêntico, nenhum extra. JPEG progressivo
(raro em câmeras) ainda não é reparado: volta só o primeiro pedaço.

## Formatos de imagem

Além de discos e imagens cruas (.img, .dd, .raw, .iso), o app abre **VHDX** (Hyper-V e
Backup do Windows; dinâmico e fixo) e **E01** (EnCase/libewf, com ou sem compressão, em
vários segmentos .E01, .E02…) e **AFF4** (padrão 1.0: snappy, LZ4, deflate; imagens
esparsas e divididas em vários arquivos na mesma pasta). O formato é reconhecido pelo conteúdo do arquivo, não pela
extensão. VHDX diferencial e Ex01 (EWF2) são recusados com uma mensagem clara. O teste
compara, byte a byte, o disco virtual com a imagem crua de origem; no AFF4, com as imagens
de referência do padrão (`testdata/get_aff4.sh`), cada fluxo confere com o SHA-1 gravado
nos metadados. Áreas que o AFF4 registra como ilegíveis aparecem com a marca do padrão
("UNREADABLEDATA"). AFF4 lógico (só arquivos) e AFF4 cifrado não são abertos.

## Relatório

Na tela de resultados, "Relatório…" gera a lista dos arquivos encontrados, com os filtros
atuais, em **HTML** (para ler ou imprimir) ou **CSV** (para planilha; separador `;` e
UTF-8 com BOM, como o Excel em pt-BR espera). Nomes vindos do disco são tratados como
hostis: no HTML todo texto é escapado e a página proíbe scripts (CSP); no CSV, células que
começariam uma fórmula recebem um apóstrofo.

## Idiomas

Português (Brasil), inglês e espanhol. O idioma segue o do sistema e pode ser trocado no
seletor do topo, a qualquer momento (a escolha fica salva). Datas, números e tamanhos usam
o formato do idioma. As mensagens do motor (erros, avisos, nomes de volumes e partições) e
o relatório HTML/CSV também saem no idioma escolhido: o motor escreve em português e o
helper traduz na saída pela tabela de `crates/rk-core/src/i18n.rs`; os textos da interface
ficam em `app/ui/i18n.js`.

## Busca

A busca da lista procura no nome do arquivo e no caminho da pasta, sem diferenciar
maiúsculas nem acentos (`ferias` acha "Férias"). Várias palavras precisam aparecer todas;
`"trecho exato"` busca com espaço, `-palavra` exclui e `*` é curinga (`*.jpg`,
`praia*2023`). Um índice em memória é montado na primeira busca: com 2 milhões de itens,
cerca de 0,6 s para montar e de 10 a 150 ms por busca
(`cargo run --release -p rk-core --example search_bench`).

## Pré-visualização

Ao clicar num arquivo, o painel mostra imagens, texto, áudio e vídeo (MP3, WAV, OGG/Opus,
FLAC, M4A, MP4, MOV, WebM), com o início do arquivo quando ele é grande. Documentos do
Office mostram o texto, sem formatação: DOCX, XLSX (células por linha), PPTX (por slide) e
ODT/ODS/ODP. DOC/XLS/PPT antigos mostram os trechos legíveis encontrados no arquivo. Outros
tipos mostram os primeiros bytes em hexadecimal.

## Cópia de discos com defeito

No app, cada disco tem o botão "Copiar para imagem…". A cópia funciona como no GNU
ddrescue. Primeiro copia tudo o que lê sem esforço, em blocos de 1 MiB, e salta adiante a
cada erro. Depois volta às áreas puladas. Por fim, lê setor a setor o que falhou. Os
setores ilegíveis ficam zerados na imagem. O mapa (`.map`, no formato do ddrescue) guarda o
estado: escolher a mesma pasta continua a cópia de onde parou. Terminada a cópia, a
recuperação é feita a partir da imagem, sem desgastar mais o disco.

## Saúde do disco (SMART)

Ao abrir um disco, o app lê o SMART, que é só leitura: no ATA, o SMART READ DATA; no
NVMe, a página de log 02h. Se o disco prevê falha, tem setores realocados, pendentes ou
incorrigíveis, ou se o SSD registrou erros de mídia, aparece um aviso em vermelho
recomendando copiar o disco para uma imagem antes de varrê-lo. `rk info` mostra o mesmo.
A leitura exige privilégio, e alguns adaptadores USB não repassam o comando; nesses casos
não há informação.

## Histórico do NTFS ($UsnJrnl)

Se o volume NTFS tem o diário de alterações ativo (o padrão no Windows), as exclusões
registradas nele cujos arquivos já não estão na MFT aparecem em "[Histórico do $UsnJrnl]".
Elas vêm com nome, pasta de origem e data. Não há conteúdo localizável, e a exportação
desses itens falha com uma mensagem clara em vez de gerar um arquivo vazio.

## XFS

Lê XFS v4 e v5: pastas em todos os formatos (local, block, leaf, node) e arquivos com lista
de extents ou árvore B+. O Linux atual zera o inode de um arquivo excluído e compacta as
pastas pequenas, então os excluídos vêm do **log** do XFS (cópias de inodes, da árvore de
extents e de blocos de pasta de antes da exclusão) e das **sobras nas pastas grandes**
(nome e número do inode ficam no espaço livre). Resultados com exclusões feitas pelo kernel:
11/11 no corpus padrão e 301/301 (v5 e v4) com 300 excluídos numa pasta grande e um
arquivo de 300 extents, todos com hash idêntico. Se o log já foi reaproveitado, o arquivo
aparece só com o nome, e o conteúdo fica para a varredura por assinatura.

## Btrfs

Lê volumes Btrfs de um disco (perfis single, DUP e espelhados), com subvolumes e arquivos
comprimidos em zlib, LZO ou zstd (descomprimidos só na leitura, bloco a bloco). Como o Btrfs
nunca grava por cima de metadados em uso, a folha antiga da árvore com o arquivo excluído
continua no disco até o espaço ser reaproveitado: a varredura procura essas folhas nos
chunks de metadados e usa a versão mais nova de cada inode que saiu da árvore. Resultados
com exclusões feitas pelo kernel: 11/11 no corpus padrão e, sem compressão e com zlib, LZO e
zstd, 321/321 excluídos (pasta com 600 arquivos, subvolume e arquivo de 200 partes) e
320/320 vivos, todos com hash idêntico. RAID0/10/5/6 com vários discos não é lido (aviso).

## HFS+

Lê HFS+ e HFSX (também dentro de um invólucro HFS): catálogo completo e arquivos com mais
de 8 trechos (árvore de extents extras). Os excluídos vêm de cópias de registros do
catálogo que sobram nos nós (o driver desloca os registros ao remover e não apaga o fim),
dos nós livres e, nos volumes do macOS, da área do journal, que guarda cópias de nós de
antes da exclusão. Medido com um volume gravado e excluído pelo driver do Linux (sem journal):
vivos 302/302 com hash idêntico, inclusive o arquivo fragmentado. Dos excluídos, só 42/300
voltam inteiros pelos metadados, porque as cópias que sobram são de antes de o arquivo
receber dados. Os demais aparecem com o nome e ficam para a varredura por assinatura. O
caminho do journal tem teste sintético; **falta medir com um disco real do macOS**.
Arquivos com a compressão do HFS+ (decmpfs) aparecem sem conteúdo.

## Volumes criptografados (LUKS e BitLocker)

Volumes **LUKS1 e LUKS2** (o padrão do Linux) abrem com a senha do usuário, direto da
imagem ou do disco: o app interpreta o cabeçalho, deriva a chave (PBKDF2 ou Argon2i/id),
confere a chave mestra e decifra os setores na leitura (AES-XTS e AES-CBC-ESSIV, chaves de
128 e 256 bits, setores de 512 a 4096). Não usa o dm-crypt do sistema, então funciona
igual no Windows e no Linux, sem privilégio extra. O volume pode ocupar o disco inteiro ou
uma partição. Ao abrir uma fonte com volume LUKS, a interface pede a senha; depois, tudo
(sistemas de arquivos, excluídos, varredura por assinatura, recuperação) trabalha sobre os
dados decifrados. A senha não é gravada em lugar nenhum, nem na sessão salva (ao continuar
uma sessão, ela é pedida de novo); as chaves derivadas dela são apagadas da memória depois do uso.

Medido com volumes criados pelo cryptsetup (`gen_luks.sh`: LUKS2 com PBKDF2 e com Argon2id e
setor de 4096, LUKS2 AES-128, LUKS1 XTS e LUKS1 CBC-ESSIV, e um disco GPT com o LUKS na
partição 1): os dados decifrados são idênticos byte a byte à imagem original, e os
excluídos voltam 11/11 em cada um (ext4, Btrfs, NTFS, exFAT e FAT32 dentro do LUKS).
Ficam de fora: reencriptação em andamento, cifras que não sejam AES e tokens
(TPM/FIDO2).

**BitLocker** (Windows 7 em diante, inclusive BitLocker To Go em pendrives) abre com a
senha ou com a chave de recuperação de 48 dígitos, digitadas no mesmo campo. Com a
proteção suspensa (chave em claro no disco), abre sozinho. Métodos: AES-CBC 128/256 com o
difusor "Elephant" (Windows 7), AES-CBC (Windows 8) e AES-XTS 128/256 (Windows 10 em
diante); o MAC do AES-CCM confere cada chave antes de usar. Os blocos de metadados leem
como zeros e o início do volume vem da cópia guardada pelo BitLocker, como no Windows;
volume com a criptografia pela metade é lido em claro a partir de onde ela parou.
Testado com as cinco imagens públicas do projeto BitCracker (`get_bitlocker.sh`): Windows 7
(CBC com difusor), Windows 8 (CBC) e Windows 10 (CBC compatível e XTS, senha curta e
longa), todas abrem com a senha e decifram em FAT32/NTFS válidos; a chave de recuperação
publicada abre a do Windows 10. Ficam de fora: BitLocker do Vista, TPM e chave de
inicialização (.BEK). As **Volume Shadow Copies** ainda não são lidas.

## RAID e LVM

O app monta o volume em memória a partir dos discos (ou imagens) de um conjunto e trabalha
sobre ele como se fosse um disco só. Nada é gravado nos discos e nada é montado no sistema,
por isso funciona igual no Windows e no Linux. Na tela inicial, **Vários discos (RAID ou LVM)** escolhe os
discos, marca os ausentes e define a ordem. Há três caminhos:

- **RAID por software do Linux (md)**: os superblocos (0.90, 1.0, 1.1 e 1.2) informam tudo.
  A ordem em que os discos são escolhidos não importa, e um disco desatualizado fica de
  fora quando os outros bastam.
- **Sem metadados** (controladora de hardware, superbloco apagado): com 2 a 6 discos, o app
  deduz nível (0, 1, 4, 5, 6 ou 10), tamanho da faixa, ordem dos discos e rotação da
  paridade. Ele testa as combinações e fica com a que faz o sistema de arquivos conferir
  (registros da MFT, pastas, FATs, superblocos reserva, começo dos arquivos). Se duas
  empatarem, avisa. É preciso ter todos os discos.
- **Manual**: nível, faixa, rotação e início dos dados informados pelo usuário.

Com disco faltando, o conteúdo é recalculado: um disco no RAID 4 e 5, até dois no RAID 6, e
pelas cópias no RAID 1 e 10. O que não dá para recalcular é lido como zeros, com aviso.

No **LVM**, o app lista os volumes lógicos e abre o escolhido: lineares, em faixas,
espelhados e RAID, com um ou vários discos, também dentro de LUKS ou de um RAID md.

A recuperação, o relatório e a sessão são recusados se o destino estiver em **qualquer** dos
discos do conjunto.

| Cenário (`measure_raid.sh`) | Volume idêntico à origem |
|---|---|
| md 0.90, 1.0 e 1.2, com RAID 0/1/4/5/6/10 e linear | 10/10 |
| Parâmetros deduzidos (RAID 0, 5, 6 e 10) | 6/6 |
| RAID 6 sem dois discos | 14/14 |
| LVM linear, em faixas e RAID 5 | 3/3 |
| LVM real, criado pelo LVM2 (`lvm.raw` do dfvfs) | 2/2 |

De um RAID 5 sem um disco, os excluídos voltam 11/11 com hash idêntico.

Os conjuntos md foram gerados pelos scripts deste repositório, seguindo o formato do kernel;
**falta medir com arrays criados pelo `mdadm` e por controladoras reais**. Ficam de fora:
Storage Spaces e discos dinâmicos do Windows, RAID 10 "far" e "offset", o trecho final de
md RAID 0 com discos de tamanhos diferentes (há aviso), e volumes LVM thin, cache, snapshot e VDO.

## Reparo de arquivos

**Reparar um arquivo que não abre** (tela inicial, ou `rk repair`) grava um arquivo novo e
não altera o original.

- **Vídeo MP4/MOV sem índice** (gravação interrompida, bateria que acabou, fim do arquivo
  perdido): o índice é refeito a partir dos próprios dados. É preciso um **vídeo de
  referência**, que abra normalmente, da mesma câmera e no mesmo modo; dele vêm só os
  parâmetros de gravação. Vídeo em H.264, HEVC, ProRes e Motion JPEG; som em AAC-LC e PCM.
- **DOCX, XLSX, PPTX, ODT, ODS, ODP e EPUB**: as partes íntegras são copiadas, e o texto
  cortado é fechado no último parágrafo ou linha completa. As partes de ligação que o
  Office exige são refeitas se faltarem.
- **PDF**: a tabela de referências é refeita a partir dos objetos achados no arquivo,
  inclusive os comprimidos (PDF 1.5 em diante). Se o catálogo se perdeu, é refeito.

| Cenário (`measure_repair.sh`) | Resultado |
|---|---|
| Vídeo sem índice: H.264 (3 variações), H.264 com PCM, HEVC, ProRes, Motion JPEG | 7/7: todos os quadros e o som idênticos e no instante certo |
| Vídeo sem índice e com 64 KiB de lixo no meio | 341/360 quadros e 535/564 blocos de som |
| Vídeo sem índice e sem os primeiros 100 KB (7%) | 331/360 quadros e 521/564 blocos de som |
| DOCX, ODT e XLSX sem o índice do ZIP | 1500/1500 linhas |
| DOCX, ODT e XLSX danificados ou cortados a 60% do texto | 888 a 906 de 1500 linhas, as anteriores ao dano |
| PDF sem a tabela, ou sem os 30% finais | 1500/1500 linhas |
| PDF sem os primeiros 200 bytes | 1480/1500 linhas |

Os vídeos de teste foram gerados com o `ffmpeg`; **falta medir com gravações interrompidas
de câmeras e celulares reais**. Ficam de fora: trilhas de metadados (GPS, telemetria),
a segunda trilha de áudio, som em AC-3, arquivos do Office 97-2003
(DOC, XLS, PPT) e PDF cortado em que a lista de páginas estava no trecho perdido.

## Modo pericial

Marque "Modo pericial" no passo 1 (ou use `--case` em `rk deep` e `rk image`). O app pede o
número do caso, o responsável e uma pasta em outro disco, e grava nela:

- **`registro-pericial.jsonl`**: uma linha por ação (fonte aberta, hash, varredura,
  recuperação, cópia, relatório), registrada antes de começar e de novo ao terminar. Cada
  linha traz o SHA-256 dela mesma e o da anterior; mudar, tirar ou reordenar uma linha
  quebra a corrente. Se o registro não puder ser gravado, a ação não começa.
- **`exportacao*.jsonl`**: SHA-256, tamanho, caminho na fonte e destino de cada arquivo
  recuperado.
- **`cadeia-de-custodia*.html`**: relatório para imprimir, com a fonte (modelo, número de
  série, hash), os arquivos, todas as ações e o último hash do registro.

```bash
rk image /dev/sdb --out /mnt/hd --case /mnt/hd/caso --case-id 2026/15 --examiner "Fulano"
rk deep /mnt/hd/disco.img --out /mnt/hd/saida --case /mnt/hd/caso --case-id 2026/15 --examiner "Fulano"
rk case-check /mnt/hd/caso --files     # confere registro, manifestos e cada arquivo
```

Usar a mesma pasta continua o caso. Depois de copiar um disco, o app abre a imagem no
mesmo caso e compara o hash da cópia com o da fonte. Setor ilegível conta como zeros e é
informado. O `hash` de cada linha é o SHA-256 dos bytes antes de `,"hash":"`, então dá para
conferir com qualquer ferramenta.

**Limites:** a corrente acusa uma mudança, mas quem controla o computador pode refazer o
registro inteiro; por isso, anote o último hash fora dele. As datas vêm do relógio do
computador. Nada disto substitui um bloqueador de escrita, nem procedimentos periciais
validados.

## Modo avançado

Na tela de resultados, **Modo avançado** mostra:

- **Mapa do disco**: o disco inteiro em células coloridas por quem ocupa cada trecho
  (estruturas de partição e boot, arquivos existentes, excluídos, achados por assinatura)
  e, a pedido, uma amostra do conteúdo de cada célula (zeros, texto, dados de JPEG, alta
  entropia). Clicar numa célula abre os bytes daquele ponto.
- **Hexadecimal com estruturas marcadas**: MBR (entradas e assinatura), cabeçalho e
  entradas da GPT, setor de boot do NTFS, FAT e exFAT, superblocos do ext, XFS, Btrfs e
  HFS+, cabeçalhos LUKS e BitLocker, registros da MFT com cada atributo e blocos INDX, e de
  qual arquivo (existente, excluído ou por assinatura) são os dados daquele trecho. Passar o
  mouse mostra o campo; a lista ao lado leva a cada estrutura.
- **Offsets manuais**: ir para um offset em bytes (decimal ou `0x…`) ou em setores
  (`2048s`) e **analisar um volume a partir dali**, para tabela de partições errada ou
  volume guardado dentro de outro; o que for achado entra na lista de arquivos.

## Leitura por tipo de disco

A varredura profunda lê adiante enquanto analisa o trecho atual, com um perfil escolhido
pelo tipo de mídia: **HDD** uma leitura por vez, sempre adiante (a cabeça não salta);
**SSD** 4 e **NVMe** 8 leituras ao mesmo tempo, enchendo a fila do dispositivo; arquivo
de imagem, 2. O perfil aparece na tela da varredura. É o mesmo código no Linux e no
Windows (leituras posicionais em threads, sem `unsafe`), em vez de io_uring/IoRing, que
exigiriam código próprio de cada sistema; o efeito para leitura sequencial (fila cheia e
leitura sobreposta ao processamento) é o mesmo. Num disco simulado com 20 ms por leitura
e 5 ms de análise por trecho, o tempo cai de 1,6 s (sem leitura adiante) para menos de
1,5 s no perfil HDD e menos de 0,7 s no NVMe; com os dados já em cache, não custa nada.

## Partições perdidas

Com a tabela de partições apagada ou corrompida, a varredura profunda procura inícios de
volume em cada setor: boot NTFS, FAT12/16/32 e exFAT, superbloco primário do ext2/3/4, do XFS, do Btrfs e do HFS+.
Cada volume achado fora dos volumes já reconhecidos é analisado como uma partição comum e
aparece como "Partição perdida (início em N MiB)". Ficam de fora as cópias de segurança do
boot (no fim do NTFS e no setor 6 do FAT32) e volumes dentro de outros, como uma imagem de
disco guardada num arquivo. No teste (`gen_lostparts.sh`, GPT com NTFS, FAT32, exFAT e ext4
e a tabela zerada), as quatro partições voltam, com 15 de 15 arquivos em cada.

## Estrutura

- `crates/rk-block`: `BlockSource` (trait sem escrita), `FileSource` (imagens e discos, Linux e Windows), `CachedSource` (LRU) e enumeração de discos.
- `crates/rk-core`: modelo de resultados, janela de partição, leitura de conteúdo e exportação segura.
- `crates/rk-part`: MBR, EBR e GPT (com cabeçalho reserva).
- `crates/rk-fs`: NTFS, FAT12/16/32, exFAT, ext2/3/4, XFS, Btrfs e HFS+.
- `crates/rk-carve`: carving com validação estrutural.
- `crates/rk-crypt`: volumes LUKS1/LUKS2 e BitLocker abertos com a senha (decifra na leitura).
- `crates/rk-raid`: RAID (md, deduzido ou informado) e LVM montados em memória.
- `crates/rk-repair`: reparo de MP4/MOV sem índice, documentos ZIP e PDF.
- `crates/rk-cli`: binário `rk`.
- `testdata/`: gerador de corpus e imagens (ext4 com exclusões, FAT32, exFAT, NTFS, discos MBR e GPT) e a checagem de somente leitura.
- `.github/workflows/ci.yml`: clippy com lints de segurança, testes em Linux e Windows, checagem de imagens, cargo-deny e cargo-audit.

Veja `SECURITY-REVIEW.md` para a verificação de segurança de cada fase.
