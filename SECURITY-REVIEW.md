# Verificação de segurança por fase

> Regra do projeto: nenhuma etapa é concluída sem verificação profunda de bugs e
> vulnerabilidades (guia, seção 18).

## Fase 0: fundação (2026-12-13)

### Verificado
- **Sem escrita na origem:** a trait `BlockSource` não tem métodos de escrita. `FileSource` abre só com `read(true)`. Teste de integração abre imagens com permissão `0444` (abrir com escrita falharia), e `check_readonly.sh` compara o SHA-256 das 6 imagens antes e depois: **0 falhas**.
- **Entradas malformadas:** offsets `u64::MAX` e `MAX-1`, leituras além do fim, tamanhos não alinhados e 2.000 leituras aleatórias comparadas byte a byte com a leitura de referência (com e sem cache): todos passam.
- **Tipos de arquivo perigosos (Linux):** FIFOs, diretórios, sockets e dispositivos de caractere são recusados *antes* de abrir. A abertura usa `O_NONBLOCK`, e depois o objeto aberto é comparado por `dev`/`ino` com o verificado (evita TOCTOU). Há teste com FIFO real: não trava.
- **Caminhos no Windows:** lista fechada (`\\.\PhysicalDriveN`, `\\.\X:`, `\\?\Volume{GUID}`, arquivos locais). Pipes (`\\.\pipe\...`, inclusive com `/`), portas COM, UNC, `\??\`, `GLOBALROOT` e sufixos estranhos são recusados. São 23 casos testados.
- **Injeção de terminal:** o hexdump só imprime ASCII imprimível (teste com os 256 valores de byte). Modelo e serial vindos do firmware passam por `sanitize_display` (remove caracteres de controle e limita o tamanho).
- **Aritmética:** todo offset usa `checked_*`. Divisões e restos usam `checked_div`/`checked_rem`. `overflow-checks = true` também em release. Lints `unwrap_used`, `indexing_slicing`, `arithmetic_side_effects`, `panic` e `cast_possible_truncation` estão como `deny`.
- **Memória limitada:** pedidos ao SO são de no máximo 4 MiB, e o hexdump é limitado a 16 MiB.
- **`unsafe`:** a crate tem `deny(unsafe_code)`. A única exceção é o módulo `ioctl` do Windows (2 chamadas `DeviceIoControl` com saídas de tamanho fixo, documentadas com `SAFETY`). No Linux não há `unsafe`.

### Problemas encontrados e corrigidos nesta revisão
1. O helper elevado do Windows aceitaria qualquer caminho `\\.\...`, inclusive named pipes. **Corrigido** com a lista fechada e testes.
2. Divisões e restos sem verificação, que causariam panic se o tamanho de setor fosse 0 em um dado corrompido. **Corrigido** com `checked_*`.
3. A listagem de discos poluída por dispositivos `loop` de snaps. **Corrigido:** eles só aparecem com `--all`.

### Limitações conhecidas (pendentes, sem impacto de segurança conhecido)
- O código específico de Windows **não foi compilado neste ambiente** (não há toolchain Windows aqui). A CI compila e testa em `windows-latest`, e a parte de validação de caminhos é testada no Linux.
- `cargo clippy`, `cargo fmt`, `cargo deny` e `cargo audit` **não foram executados localmente** porque não estão instalados aqui. Eles rodam na CI.
- `rk list-disks` abre cada disco para testar o acesso. Em leitores de mídia removível isso pode acordar o dispositivo, mas é inofensivo (`O_NONBLOCK`, somente leitura).
- Um setor ilegível faz falhar a leitura do bloco de até 4 MiB que o contém. A leitura tolerante a erro (estilo ddrescue) está prevista na Fase 2.

## Fase 1: motor de recuperação (2026-12-14)

Escopo: `rk-core` (modelo e exportação), `rk-part` (MBR/EBR/GPT), `rk-fs` (NTFS, FAT32, exFAT), `rk-carve` e os comandos `partitions`, `scan`, `recover` e `carve`.

### Verificado
- **Fuzzing por mutação** (`crates/rk-fs/tests/fuzz_images.rs`): bytes aleatórios corrompidos nas áreas de metadados das imagens reais (NTFS, FAT32, exFAT, disco GPT, imagem de carving). Em cada caso rodam todos os analisadores e a leitura do conteúdo. Exige zero pânicos (um *panic hook* conta todos, inclusive os contidos) e no máximo 20 s por caso. Campanha longa: **7.500 execuções (1.500 por imagem), 0 pânicos, 0 travamentos** (86 s em release).
- **Laços e estruturas absurdas:** cadeias FAT, EBRs e árvores de diretório têm detecção de ciclo e limites. Há tetos para registros MFT (50 M), trechos por arquivo (100 k), FAT e bitmap lidos, entradas por volume (5 M), profundidade (64) e tamanho máximo por formato no carving.
- **Exportação com nomes hostis** (`crates/rk-core/tests/export_safety.rs`): testamos `..`, `../../x`, `/etc/passwd`, `CON`, NUL, sequências ESC e nomes duplicados. Todos os arquivos ficam **dentro** do destino (conferido com `canonicalize`) e nada é criado fora dele.
- **Links simbólicos no destino:** um link no lugar de uma pasta faz a exportação ser recusada. Um link no lugar de um arquivo não é seguido: o arquivo é criado com outro nome (`create_new` + `O_NOFOLLOW`), e o alvo do link fica intacto.
- **Mesmo disco:** quando a fonte é um disco, o destino é resolvido até os discos físicos via sysfs, atravessando partições, LVM, dm e md (`slaves/`). Se coincidir, a exportação é recusada. No Windows ela é **recusada por padrão** até a verificação ser implementada (recuperar a partir de imagem funciona).
- **Honestidade da confiança:** um arquivo excluído cujos clusters estão hoje alocados aparece como "provavelmente sobrescrito". Testado simulando reuso de cluster numa imagem FAT32. Conteúdo NTFS comprimido ou EFS não é exportado como lixo: o arquivo aparece com confiança baixa e sem conteúdo.
- **Sem escrita na origem:** `check_readonly.sh` passou nas 10 imagens, e `measure_recovery.sh` confere o hash de cada imagem antes e depois da recuperação.
- **Pânicos contidos:** `rk_fs::scan` e cada parser de carving rodam dentro de `catch_unwind`. Um bug vira aviso e não derruba a sessão (mas o fuzzing exige que nenhum ocorra).

### Problemas encontrados e corrigidos nesta revisão
1. **Carving lia bytes velhos do buffer** no último bloco da fonte. Isso podia gerar um falso positivo com dados do bloco anterior. Corrigido limitando a busca aos bytes realmente lidos.
2. **Desempenho patológico:** o JPEG relia 256 KiB a cada `FF00`, o CRC do PNG carregava chunks inteiros na memória e a classificação de ZIP varria o arquivo todo. Agora tudo é lido em blocos com memória constante.
3. **O gerador de teste do NTFS usava o driver `ntfs3`**, que zera registros da MFT ao excluir (o Windows não faz isso). O teste passava a medir o driver, não o software. Agora usamos `ntfs-3g`, que se comporta como o Windows.
4. **Os PDFs do corpus não tinham `startxref`.** Eram PDFs irreais, e a métrica de carving ficava errada. Agora são PDFs mínimos válidos.

### Métricas (imagens de teste, sem sobrescrita)
| Cenário | Resultado |
|---|---|
| NTFS: 11 excluídos (inclui pasta excluída, residente de 3 bytes) | 11/11 com hash idêntico |
| FAT32: 11 excluídos | 11/11 |
| exFAT: 11 excluídos | 11/11 |
| Carving sem sistema de arquivos: 12 arquivos | 12/12, 0 falsos positivos |
| ext4 | 0/2 (previsto para a Fase 2) |

### Limitações e riscos residuais
- Na CLI rodada com `sudo`, os arquivos recuperados passam ao usuário real via `SUDO_UID` só no helper; a CLI `rk` ainda cria como root (modo 0600).
- Há uma janela TOCTOU entre criar uma pasta no destino e conferir que ela não é link. Só é explorável por quem já pode escrever na pasta de destino. A solução definitiva (`openat`/`mkdirat` relativos a um descritor) fica registrada como pendência.
- O carving percorre a fonte inteira, não só o espaço não alocado. Pode repetir arquivos que também apareceram pelo sistema de arquivos (aparecem em `[Carving]`).
- As imagens de teste são pequenas e sem fragmentação. Ainda falta medir a recuperação em mídias reais e fragmentadas (Fase 2/3).
- `clippy`, `cargo-deny` e `cargo-audit` continuam sem rodar localmente, só na CI.

## Fase 1 — interface gráfica, helper e sessão (2026-12-14)

### Arquitetura verificada
- **Interface sem privilégios** (Tauri 2, HTML/JS puro, sem bibliotecas externas). Ela não lê discos: tudo passa pelo `rk-helper`, um processo filho que conversa **só por stdin/stdout** (JSON por linha, sem sockets).
- **Elevação só para discos:** no Linux o helper é iniciado via `pkexec`, e o sistema pede a senha. Imagens são abertas sem elevação.
- **Lista fechada de comandos** no backend Tauri. Pedidos de até 1 MiB por linha, JSON inválido rejeitado, pânicos contidos. O helper encerra quando a interface fecha o stdin, o que funciona mesmo rodando como root.
- **CSP estrita:** só `'self'`, sem `unsafe-inline`/`eval`, `object-src 'none'`, `freezePrototype`. Capacidades mínimas: só eventos; os diálogos de arquivo são comandos próprios.
- **Conteúdo do disco é dado, não código:** nomes, caminhos e textos só entram na página via `textContent`. A pré-visualização usa `blob:` só para imagem/áudio/vídeo, e SVG/HTML **não** são renderizados (o texto aparece como texto puro).

### Problemas encontrados e corrigidos nesta revisão
1. **Escalada de privilégio pelo helper elevado (grave).** Rodando como root, o helper aceitava qualquer caminho: a interface (ou um bug/XSS nela) poderia abrir `/etc/shadow` e lê-lo pela pré-visualização, exportar para `/etc/cron.d` ou carregar sessões de arquivos do sistema. Correção, aplicada no lado privilegiado:
   - Elevado, `open` só aceita **dispositivos de bloco**.
   - Destino de exportação, pasta da sessão salva e arquivo de sessão carregado precisam **pertencer ao usuário** que pediu (`PKEXEC_UID`/`SUDO_UID`).
   - Testado com elevação simulada: imagem recusada, `/etc/passwd` recusado como sessão, sessão de outro dono recusada.
2. **Arquivo temporário da sessão** era aberto com `create+truncate`. Agora usa `create_new` (com `O_NOFOLLOW`, 0600) e só então `rename`. Um destino que exista e não seja arquivo comum é recusado.
3. **Vazamento de pedidos pendentes** quando o helper não respondia a tempo. A entrada agora é removida no timeout.
4. **Ponte de desenvolvimento** (`app/dev/bridge.py`, só para testar a UI num navegador, nunca distribuída). Ela aceitava POST de qualquer página (CSRF/DNS rebinding em 127.0.0.1). Agora exige `Host` local e o cabeçalho `X-RK-Dev`, que força um preflight que ela não responde.
5. **A interface reaproveitava o helper elevado para abrir imagens.** Agora troca de helper conforme o tipo de fonte.

### Testes ponta a ponta (disco GPT com NTFS + FAT32 + exFAT, 220 MB)
- Fluxo completo na interface (via ponte de desenvolvimento): escolher a imagem, varredura rápida + profunda, resultados por tipo e por pasta, pré-visualização de PNG, selecionar tudo, recuperar. **68/68 arquivos idênticos** (SHA-256) aos originais. Sessão salva com modo 0600.
- **Pausa/parada e retomada:** parado em 56 MB do carving, salvo, carregado num **novo processo** e continuado → 80 itens, igual à varredura sem interrupção.
- O binário Tauri real compila e abre a janela sem erros. Ao fechar, o helper também encerra.

### Não verificado / pendente
- **`pkexec` real (root) não foi testado**, porque exige a senha do usuário. As restrições do modo elevado foram testadas simulando `PKEXEC_UID`. Também falta um arquivo de política polkit próprio no pacote.
- O caminho do helper vem da pasta do executável. Num pacote instalado em pasta só do root, tudo bem. No AppImage, o `pkexec` executaria um binário de um ponto de montagem do usuário: avaliar ao empacotar.
- Windows: a GUI não foi compilada nem testada. Lá o app inteiro precisa rodar como administrador.
- O fluxo dentro da janela Tauri real (WebKitGTK) não foi clicado de ponta a ponta. Foi testado o mesmo HTML/JS num navegador, com o helper real.

## Fase 1 — pacotes (2026-12-14)

### Gerado e verificado
- **.deb** (`app/build-packages.sh deb`): `recuperakit` e `rk-helper` em `/usr/bin`, mais a política polkit `dev.recuperakit.helper`.
  - Todos os arquivos pertencem ao root. Não há setuid nem nada gravável por todos (conferido com `dpkg-deb -c` e `find`).
  - Ambos os binários são **PIE, RELRO completo, BIND_NOW**, com pilha não executável.
- **Política polkit própria:** `exec.path=/usr/bin/rk-helper`, sempre `auth_admin`, nunca `auth_admin_keep`. A senha é pedida a cada início, e a mensagem do pedido explica que a leitura é só leitura. Sem setuid: a elevação existe só enquanto o helper roda.
- O app e o helper extraídos do pacote abrem e respondem ao protocolo.

### Decisões de segurança
- **AppImage não eleva.** O binário de um AppImage vem de um arquivo que o próprio usuário pode alterar. Rodá-lo como root via `pkexec` deixaria um malware sem privilégios trocar o helper e ganhar root quando a senha fosse digitada. No AppImage, só imagens de disco (ou o app rodado pelo próprio administrador). Para ler discos, use o .deb.
- O identificador do app mudou para `dev.recuperakit.desktop` antes de qualquer instalação, para não mudar a pasta de dados depois.

### Não feito / não verificado
- **Instalador e portátil Windows (NSIS) não foram gerados:** exigem compilar no Windows (a CI tem runner Windows; falta o job de empacotamento). **Assinatura de código** exige um certificado do projeto.
- O .deb **não foi instalado no sistema** (exige root). Foi verificado extraindo o pacote. O `pkexec` real com a política instalada continua sem teste.

### AppImage (2026-12-14, com autorização para baixar as ferramentas)
- Gerado (85 MiB, com 198 bibliotecas embutidas). Abre sem erros. Contém `recuperakit` e `rk-helper`, sem setuid.
- **Recusa de elevação** extraída para `check_elevation()`, com teste automático. Com `APPIMAGE` definido, pedir elevação dá erro, e imagens de disco continuam funcionando sem elevação.
- **Cadeia de suprimentos do empacotamento.** O Tauri baixou do GitHub, por HTTPS, sem verificar assinatura:

  | Ferramenta | Origem | SHA-256 |
  |---|---|---|
  | AppRun-x86_64 | tauri-apps/binary-releases, tag `apprun-old` | `f30140a4…73fb4f` |
  | linuxdeploy-x86_64 | tauri-apps/binary-releases, tag `linuxdeploy-07333c6` | `36a2d7e2…7f5c62` |
  | linuxdeploy-plugin-appimage | linuxdeploy/linuxdeploy-plugin-appimage, tag **`continuous`** (não fixada) | `31e9f25d…c1b098` |

  - **Risco:** a tag `continuous` muda com o tempo, então builds futuros podem usar outro binário. **Mitigação pendente:** na CI, baixar essas ferramentas uma vez, conferir com os hashes acima e guardá-las em cache, falhando se mudarem.
- O AppImage herda bibliotecas da máquina de build (WebKitGTK etc.). Atualizações de segurança delas **só chegam ao usuário num novo AppImage**. Por isso o .deb, que usa as bibliotecas do sistema, é o pacote recomendado.

## Fase 2 — ext2/3/4 e FAT12/16 (2026-12-14)

### O que foi verificado
- **Imagens de teste realistas:** a exclusão é feita pelo driver do kernel (montagem via udisks), não pelo `debugfs`. O `debugfs` apaga sem passar pelo journal e sem zerar extents, e a métrica antiga não representava um disco real.
- **Fuzzing por mutação** estendido a FAT12, FAT16, ext2, ext3 e ext4. Nas imagens ext, metade das mutações mira o volume inteiro, onde ficam o journal e as tabelas de inodes.
- **Somente leitura:** o analisador só usa `BlockSource` (sem escrita); `check_readonly.sh` roda sobre as imagens novas.

### Resultado dos testes (código final)
- Suíte completa em release: todos os testes passaram.
- Fuzzing: **10.000 execuções (1.000 por imagem, 10 imagens), 0 pânicos, 0 travamentos** (113 s).
- `check_readonly.sh`: 15 imagens, 0 falhas.

### Problemas encontrados e corrigidos na revisão manual
1. **Laço quase infinito no mapa de blocos (ext2/3).** Um bloco indireto apontando para si mesmo, em posições contíguas, se fundia num único trecho e escapava do teto de trechos. Um inode hostil faria ~10⁹ iterações. Agora o percurso para no tamanho do arquivo e em 2²⁴ ponteiros. Teste hostil (inode com 256 TiB e indiretos autorreferentes): termina em 0,01 s, e o arquivo sai como "provavelmente sobrescrito", sem conteúdo.
2. **Árvore de extents com filhos repetidos** multiplicava as leituras até o limite de profundidade. Agora há um teto de 100 mil blocos de metadados por arquivo.
3. **Superbloco declarando milhões de grupos:** alocava centenas de MB. Agora o número de grupos fica limitado ao tamanho real da fonte.
4. **Conferência de alocação** de arquivos enormes: agora tem teto de 2²² blocos por arquivo (acima disso, confiança "média").

### Riscos residuais
- **Nomes vindos de cópias do journal:** um bloco de diretório pode ter sido reaproveitado por outra pasta. Para o bloco 0, a entrada "." precisa apontar para o próprio diretório. Nos demais blocos não há essa garantia, então um nome pode, raramente, aparecer na pasta errada. O conteúdo continua correto, porque vem do inode.
- **Blocos "escapados" do journal** (flag ESCAPE) são ignorados, em vez de restaurados.
- Inline data maior que 60 bytes (parte num atributo estendido) sai com confiança baixa e conteúdo parcial.
- Os checksums (`metadata_csum`, jbd2 v3) **não são validados**. Uma cópia corrompida do journal pode gerar conteúdo errado; a confiança considera só a alocação.

## Windows e Linux iguais (2026-12-14)

### Corrigido
- **A interface travava ao abrir qualquer seletor de arquivo** (imagem, sessão, pasta de destino). Os comandos usavam a API bloqueante do diálogo na thread principal. Agora são `command(async)`, e `helper_start` espera a senha fora da thread da janela. Verificado com a janela real em tela virtual: os seletores abrem e a thread principal continua livre.
- **Corrida em `helper_start`:** a thread de um helper antigo, ao terminar, podia apagar o helper novo. Agora cada helper tem uma geração. Dois pedidos de elevação simultâneos são recusados (antes abririam duas janelas de senha).
- **Pedido pendente vazava** quando o helper não estava iniciado.
- **Clone limpo não compilava:** o `rk-helper` exigido pelo Tauri está no `.gitignore`. Ele passou para `tauri.bundle.conf.json`, usado só no empacotamento.
- **Fuzz "lento demais" no ext2 era do próprio teste:** buscava no `HashMap` do patch a cada byte lido. Corrigido. A pior iteração caiu para 1,3 s em release, e as 1.650 execuções passam sem pânico. Os analisadores agora compilam com `opt-level=2` também em `cargo test`, mantendo as verificações de overflow.
- **clippy e rustfmt** limpos (eram cerca de 30 erros). O MSRV subiu para 1.87, que o código já exigia.

### Windows agora faz o mesmo que o Linux
- **Elevação só do helper, pelo UAC** (`app/src-tauri/src/elevate_win.rs`), como o `pkexec`. Um processo elevado não herda a entrada/saída, então a interface cria **dois pipes nomeados antes** de pedir a elevação:
  - nome aleatório de 128 bits e `FILE_FLAG_FIRST_PIPE_INSTANCE`: ninguém criou o nome antes;
  - uma instância e `PIPE_REJECT_REMOTE_CLIENTS`: só um cliente, e local;
  - o PID do cliente tem de ser o do processo que o UAC iniciou, senão a conexão é descartada;
  - o helper aceita só `--pipe rk-<32 hex>`.
- **Dono do processo elevado** (`rk_block::Owner`): uid de `PKEXEC_UID`/`SUDO_UID` no Linux e, no Windows, o SID do usuário da interface (o processo servidor do pipe). Destinos, pastas de sessão e sessões carregadas precisam pertencer a ele. Os arquivos criados passam a ele (`lchown` no Linux; `SetSecurityInfo` com `SeRestorePrivilege` no Windows, sem seguir pontos de reparse).
- **Exportar de um disco no Windows** (antes sempre recusado): fonte e destino são resolvidos até os discos físicos (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`; o destino via `GetFinalPathNameByHandleW`, que atravessa junções, `subst` e pontos de montagem). Na dúvida, recusa: pasta de rede, disco virtual (VHD, Espaços de Armazenamento) ou consulta que falhe.
- **Lista de discos sem administrador**, com modelo, série, removível e SSD/HDD, como no Linux (consultas com acesso 0, que não leem dados).
- O helper não abre janela de console. O instalador NSIS é **por máquina**, em pasta protegida (equivalente ao .deb).

### Verificado
- Linux: `cargo test --workspace` todo verde; recuperação 100% em NTFS, exFAT, FAT12/16/32 e ext3/4; carving 12/12 e 18/18; nenhuma imagem alterada.
- Windows (compilação cruzada `x86_64-pc-windows-gnu`, executada no Wine 10): todos os testes unitários e de integração passam, e o `rk.exe` recupera **exatamente o mesmo** que no Linux. A elevação por pipe funcionou de ponta a ponta com o `rk-helper.exe` real: pipes, PID conferido, helper reconhecido como elevado, regra "elevado só abre discos" e encerramento quando a interface fecha o canal.
- clippy (`-D warnings`) limpo para os alvos Linux e Windows.

### Não verificado (exige Windows real)
- Pedido de UAC real, leitura de `\\.\PhysicalDriveN` e a verificação de mesmo disco com discos de verdade. O Wine simula discos, ignora o "runas" e não modela dono de arquivo, então a **recusa de pasta de outro usuário** não pôde ser exercitada.
- A interface (WebView2) no Windows. O instalador foi gerado e inspecionado, mas não executado.
- O instalador não é assinado: o Windows mostrará o aviso do SmartScreen.

## Nome MasterRecover e tela Sobre (2026-12-14)
- Nome do produto, identificador (`dev.masterrecover.desktop`), executável (`masterrecover`), pacote (`master-recover`) e ação polkit (`dev.masterrecover.helper`) trocados **antes de qualquer instalação**, para não haver pasta de dados ou política antigas. A política continua com `exec.path=/usr/bin/rk-helper` e `auth_admin`.
- Sessões salvas passam a usar a extensão `.mrsession`.
- Ícones gerados a partir da arte da marca (só o escudo, legível em 16–32 px). A tela "Sobre" usa a arte completa como marca d'água, carregada do próprio pacote (`img-src 'self'`, sem mudança na CSP). A única permissão nova da janela é `core:app:allow-version`, só leitura da versão.
- Licença alinhada ao repositório: MIT.

## Formatação rápida (2026-12-14)

O que entrou: coleta de registros NTFS e de pastas FAT/exFAT durante a varredura profunda
(`ntfs::find_records`, `fat::find_dirs`, gancho `rk_carve::carve_visit`) e a remontagem
(`ntfs::rebuild`, `fat::rebuild`), ligadas a `rk_engine::run_scan`.

- **Somente leitura:** tudo passa por `BlockSource` (sem escrita). `check_readonly`
  e `measure_formatted.sh` conferem por SHA-256 que as imagens não mudam.
- **Dados hostis:** os registros e as entradas vêm do disco e podem ser forjados. Os
  analisadores são os mesmos já endurecidos (fixup, limites, aritmética verificada). O
  fuzz (`fuzz_images.rs`) passou a corromper também imagens formatadas e a rodar as duas
  remontagens: nenhum pânico, nenhum laço.
- **Memória e tempo limitados:** no máximo 2 milhões de registros e 1 milhão de pastas
  candidatas (`MAX_HITS`, `MAX_DIR_HITS`). Também há teto para a votação de geometria
  (256 × 1024 pares por tamanho de cluster) e para o número de volumes anteriores (8 por
  tipo). Os candidatos ficam na sessão salva, para a retomada.
- **Sem falso "volume anterior":** são ignorados os registros nas $MFT/$MFTMirr atuais e
  dentro de arquivos vivos. Também são ignoradas as pastas que a varredura normal já
  percorre, inclusive as excluídas. Nenhuma das imagens sem formatação gerou volume
  anterior.
- **Confiança honesta:** tudo o que vem de um volume anterior é marcado como perdido, nunca
  como vivo. O que cai em clusters ocupados hoje recebe confiança baixa. O que já estava
  excluído antes da formatação recebe no máximo confiança média.
- **Limite conhecido:** a coleta aproveita a leitura do carving. Por isso não vê os trechos
  que o carving pula, como o miolo de um arquivo grande achado por assinatura. Um registro
  antigo dentro desse trecho não é usado.

## Partições perdidas (2026-12-14)

- `rk_fs::find_volumes` olha só os bytes já lidos pela varredura profunda. `lost_volumes`
  confirma cada candidato relendo o setor (somente leitura) e limita o total: até 100 mil
  candidatos e 64 volumes aceitos.
- Um boot forjado não leva a leituras fora do disco: o tamanho declarado é limitado ao fim
  da fonte, e `SubSource` recusa janelas inválidas. A análise depois é a mesma, já
  endurecida e coberta pelo fuzz, que agora inclui `lost_gpt.img` e as duas funções novas.
- Sem volume falso: as cópias de segurança do boot e o que está dentro de volumes
  reconhecidos são descartados. Nenhuma das 24 imagens de teste normais gerou partição
  perdida.

## $UsnJrnl e exportação sem conteúdo (2026-12-15)

- **Bug corrigido:** um arquivo sem conteúdo localizável (NTFS comprimido ou criptografado)
  era exportado como arquivo vazio e contado como sucesso. Agora a exportação recusa com
  "conteúdo não localizado no disco" e não cria arquivo. O teste de regressão está em
  `export_safety.rs`.
- **$UsnJrnl:** são lidos no máximo os 64 MiB alocados do fim do fluxo `$J` e guardados
  no máximo 200 mil eventos. Cada registro é validado: versão 2 ou 3, tamanho múltiplo de 8
  e até 4 KiB, nome dentro do registro e sem NUL. O que não passa é pulado de 8 em 8 bytes.
  O caminho de origem é montado pelos nomes da MFT, com no máximo 64 níveis (sem laço).
  Os nomes viram componentes de exportação e passam pela mesma higienização dos demais.
- **Não verificado:** os testes usam registros sintéticos. O ntfs-3g não grava o
  `$UsnJrnl`, então falta conferir com um diário gerado pelo Windows.

## Cópia tolerante a erros (2026-12-15)

- **Origem só lida:** a cópia lê pela `BlockSource`, que não tem escrita.
- **Destino:** passa pela mesma `check_destination` da exportação (pasta comum, nunca no
  disco de origem) e, se o helper está elevado, pela checagem de dono da pasta. O nome é
  higienizado.
- **Arquivos novos:** a imagem é criada com `create_new` + `O_NOFOLLOW`, modo 0600, e passa
  ao usuário. O mapa é gravado num `.tmp` novo e trocado com `rename`, que não segue links.
- **Retomada:** quando o helper roda elevado, os arquivos existentes poderiam ser trocados
  por um link para um arquivo do sistema. Por isso a imagem e o mapa são abertos sem seguir
  links (`O_NOFOLLOW` no Linux, `FILE_FLAG_OPEN_REPARSE_POINT` no Windows), e
  `Owner::owns_file` confere pelo próprio handle que o arquivo é comum, tem um único nome
  (sem link físico) e pertence ao usuário. Um mapa inválido, com buracos, fora de ordem,
  com tamanho diferente da fonte ou maior que 64 MiB, é recusado.
- **Testes:** `rk-core/tests/imaging.rs` simula setores ruins isolados e uma área ruim
  cruzando blocos, interrompe e retoma a cópia, e tenta um link no lugar da imagem. Também
  testado de ponta a ponta pelo helper real.
- **Não verificado:** disco físico com defeito real (exige root e hardware).

## SMART (2026-12-15)

- **Só comandos de leitura:** ATA PASS-THROUGH(16) com SMART READ DATA (B0h/D0h, PIO de
  entrada), NVMe Get Log Page 02h e, no Windows, `IOCTL_STORAGE_PREDICT_FAILURE` e
  `IOCTL_STORAGE_QUERY_PROPERTY` (protocolo NVMe, página de log). Nenhum comando grava ou
  muda o disco.
- **`unsafe` restrito:** o código fica em `smart::sys` (Linux) e `windisk.rs`. As
  estruturas são `#[repr(C)]` conforme os cabeçalhos do kernel e do Windows, e os buffers
  têm tamanho fixo (512 bytes) e vivem durante toda a chamada. A resposta só é aceita com
  estado de sucesso e sem resíduo (SG_IO).
- **Dados do disco são hostis:** a interpretação (`parse_ata`, `parse_nvme`) é código
  seguro, com aritmética saturada e índices verificados, coberto por testes.
- **Não verificado:** discos reais (exige root/admin), pontes USB-SATA e o leiaute da
  consulta NVMe no Windows.

## VHDX e E01 (2026-12-15)

- **Mesma barreira de leitura:** o contêiner é lido pela `FileSource` somente leitura, e o
  disco virtual é exposto como outra `BlockSource`, também sem escrita.
- **Campos hostis:** o VHDX confere o CRC-32C do cabeçalho e da tabela de regiões. As
  regiões precisam caber no arquivo, e a BAT tem de cobrir o disco declarado e ter no
  máximo 64 Mi entradas. Região obrigatória desconhecida ou disco diferencial são
  recusados. No E01, os segmentos precisam estar em ordem (até 2000), há teto de seções
  e de entradas de tabela, e cada chunk precisa caber no arquivo. A descompressão zlib
  (miniz_oxide, Rust puro, sem `unsafe`) tem limite de saída igual ao tamanho do chunk.
- **Toda a aritmética do módulo é verificada** (`clippy::arithmetic_side_effects` negado no
  crate).
- **Testes:** o disco virtual dos quatro contêineres é comparado byte a byte com a imagem
  crua, com leituras de tamanhos irregulares. Há 600 variações truncadas ou corrompidas de
  VHDX e E01, sem pânico. `check_readonly.sh` prova que os contêineres não mudam.

## Relatório HTML/CSV (2026-12-15)

- **HTML:** todo texto vindo do disco passa por `esc` (`& < > " '` e caracteres de
  controle). A página não tem script nem recurso externo, e o CSP `default-src 'none'`
  bloqueia qualquer conteúdo ativo, mesmo que um escape falhe. Teste com o nome
  `<script>…`.
- **CSV:** células com aspas; aspas internas dobradas; quebras de linha viram espaço (um
  nome não cria linha nova). Células que começam com `= + - @ tab` recebem `'` contra
  injeção de fórmulas (CWE-1236). Há testes com `=HYPERLINK`, `-2+3` e `@SUM`.
- **Arquivo:** criado com `create_unique` (sem sobrescrever, sem seguir link, 0600), dado
  ao usuário dono, numa pasta que passou pela checagem de dono quando elevado.

## Pré-visualização de Office, áudio e vídeo (2026-12-15)

- **ZIP (DOCX/XLSX/PPTX/ODF):** leitor próprio, sem dependência nova além do
  `miniz_oxide` já usado. Todo offset e tamanho do diretório central e do cabeçalho local
  é conferido com `get`/`checked_add`. Teto de 20 000 entradas, 32 MiB descompactados por
  parte (`decompress_to_vec_with_limit`, contra "zip bomb"), 20 planilhas e 200 slides.
  Só métodos 0 (armazenado) e 8 (deflate). O arquivo lido tem no máximo 16 MiB.
- **XML:** varredura de texto, sem DTD nem entidades externas (XXE impossível); só as cinco
  entidades padrão e referências numéricas. Saída limitada a 256 KiB.
- **DOC/XLS/PPT:** não interpreta o formato OLE; só junta trechos legíveis
  (Windows-1252 e UTF-16LE).
- **Testes:** documentos montados à mão, cada truncamento de um DOCX válido e 500
  mutações aleatórias, sem pânico. Testado com DOCX, XLSX, ODT e DOC gerados pelo
  LibreOffice, lidos de uma imagem ext4 pelo helper.
- **Interface:** o texto é inserido com `textContent` (sem HTML). A mídia é tocada pelo
  `<audio>`/`<video>` do webview a partir de um blob. SVG é exibido só via `<img>`, onde
  scripts não rodam.

## Busca por nome e pasta (2026-12-15)

- Índice em memória (`rk-core/search.rs`) no lugar do FTS5/SQLite do guia, para não trazer
  SQLite em C. Mesmo efeito: busca instantânea com 2 milhões de itens.
- Nomes vindos do disco são só dados: normalizados (minúsculas, sem acento, caracteres de
  controle viram espaço) e separados por `\n`, então uma ocorrência nunca atravessa dois
  itens. Todo acesso ao buffer usa `get`. Ciclos de `parent` (estrutura corrompida) são
  cortados como em `path_of`, com teste.
- A consulta do usuário não vira expressão regular (sem ReDoS): são substrings com
  `memmem` e um `*` que só exige ordem, com tempo linear.
- O índice é refeito se a lista crescer e não é serializado (`serde(skip)`).
- Conferido de ponta a ponta pelo helper em imagens NTFS, FAT32, exFAT, ext4 e de
  carving, comparando com uma busca de referência em Python: resultado idêntico.

## Idiomas (2026-12-15)

- Textos traduzidos entram na página só por `textContent`/`setAttribute`; os valores trocados
  em `t()` (nomes de arquivos, caminhos) continuam sendo texto, nunca HTML.
- `set_lang` entrou na lista fechada de comandos do Tauri (`ALLOWED`); só aceita pt/en/es
  (qualquer outro valor vira português).
- A tradução das mensagens do motor (`i18n::localize`) só toca as chaves `error`,
  `warnings`, `label`, `model`, `fs` e nomes de pastas virtuais entre colchetes; nomes de
  arquivos não são alterados (teste). A busca de modelos é por prefixo/sufixo, sem
  expressões regulares, e a recursão tem limite de profundidade.
- Os textos dos diálogos de arquivo vindos da interface são limitados a 80 caracteres, sem
  caracteres de controle; o nome sugerido para a sessão perde `/`, `\` e `:` (não escolhe
  pasta).
- Relatório: rótulos traduzidos passam pelo mesmo `esc` (HTML) e `cell` (CSV).
- Verificado num navegador headless (Chrome) com o Tauri simulado: os três idiomas na
  carga e a troca ao vivo; e pelo helper: erros, volumes, partições e relatório em es/en.

## Carving de texto e PST (2026-12-15)

- Texto: leitura em blocos de 64 KiB até o primeiro byte que não é texto; para validar, só
  o começo e o fim (até 256 KiB cada) ficam na memória, mesmo num MBOX de vários GiB.
  vCard e iCalendar (teto de 64 MiB) leem o texto inteiro, com no máximo 100 000 blocos.
- Toda busca e fatia usa `get`/`checked_add`; cabeçalhos de e-mail têm teto de 2000 linhas.
- PST/OST: tamanho do cabeçalho (`ibFileEof`) limitado à janela do formato e ao disco;
  só versões conhecidas (14, 15, 23, 36). O CRC do cabeçalho define a confiança e não
  aceita nem recusa sozinho. **Sem PST real para testar** (só cabeçalho sintético).
- Testes: tamanhos exatos com fechamentos tortos (`</HTML\n>`, HTML sem `</html>`, XML
  com instrução antes da raiz), estruturas que não fecham são ignoradas, e as medições
  anteriores do carving não mudaram (12/12 e 18/18, sem extras).

## Verificação da Fase 2 — seção 18.6 (2026-12-15)

Revisão de tudo o que entrou na Fase 2, com foco em entradas hostis (disco, imagem, pedido IPC).

**Correções (negação de serviço):**
- Office: os arquivos DOCX/XLSX/PPTX/ODF agora dividem um orçamento único de 64 MiB de
  descompressão (antes eram 32 MiB *por parte*, e um ZIP com milhares de partes podia
  pedir GiB de memória). Teste `many_parts_share_one_budget`.
- Busca: o índice guardava o caminho completo de cada pasta; uma cadeia de 20 000 pastas
  aninhadas (fácil de forjar num FS danificado) custava O(n²) memória. Agora cada caminho
  guarda no máximo 2048 bytes (o fim, que é o que o usuário digita) e o total tem teto de
  256 MiB. Teste `deep_chain_memory_is_bounded`.
- Carving de texto: um disco cheio de texto com assinaturas a cada linha (MBOX, HTML)
  media o mesmo trecho de texto de novo a cada assinatura (quadrático). Agora o fim do
  trecho é lembrado durante a varredura, e cada formato valida o cabeçalho antes de medir.
  Caso extremo de 32 MiB: 0,4 s. Teste `huge_text_with_signatures_everywhere_is_linear`.

**Fuzzing (mutação aleatória, sem pânico e sem travamento em nenhum caso):**
- Imagens de todos os FS e cenários (31 imagens, inclusive carving de texto): 17 000 execuções.
- Contêineres E01/VHDX (cópia temporária alterada no lugar e reaberta): 14 000 execuções.
- Parsers pequenos (Office, mapfile, $UsnJrnl, SMART ATA/NVMe, consulta de busca,
  índice, traduções, relatório HTML/CSV): 70 000 execuções; a mais lenta, 38 ms.
- IPC do helper (`ipc_fuzz.rs`): 100 000 pedidos malformados ou hostis para todos os
  comandos, antes e depois de abrir uma imagem e varrer; nenhum pânico, nenhum caminho
  fora do permitido aceito.

**Ferramentas:**
- `cargo clippy -D warnings` limpo em Linux e Windows (alvo `x86_64-pc-windows-gnu`).
- `cargo audit`: 0 vulnerabilidades. 3 avisos, todos da pilha GTK do Tauri no Linux e sem
  contato com dados do disco (chrono via serde_with, proc-macro-error via glib-macros,
  glib 0.18 `VariantStrIter`).
- `cargo deny check`: advisories, bans, licenses e sources OK. Crates internos marcados
  `publish = false`; MPL-2.0 aceita só para 5 crates nomeados do Tauri/wry (sem
  modificação); RUSTSEC-2024-0370 ignorado com justificativa em `deny.toml`.
- `testdata/check_readonly.sh`: 31/31 imagens com SHA-256 igual antes e depois de todos os
  comandos.
- Nenhum log com dados do usuário: fora dos testes só há mensagens de erro na inicialização.

**Limites conhecidos:** PST, $UsnJrnl e SMART foram testados só com dados sintéticos; a
leitura SMART em disco real exige root/admin e não foi feita.

## XFS (2026-12-15)

- Superbloco validado antes de tudo (tamanho de bloco e de inode potências de 2 coerentes,
  grupos que cobrem o volume, versão 4 ou 5). Endereços de bloco e de inode passam por
  `fsb_off`/`ino_off`, que recusam grupo ou bloco fora da geometria.
- Inode v5: o número gravado no próprio inode tem de bater com o pedido (descarta lixo).
- Árvore B+ de extents: profundidade até 8, nível de cada bloco conferido, teto de 1 milhão
  de extents por arquivo e de 1 milhão de blocos lidos por varredura.
- Pastas: no máximo 256 MiB lidos por pasta; ciclos (pasta que contém um ancestral) e
  profundidade acima de 4096 são ignorados. Nomes vazios, com `/` ou NUL são descartados.
  Sobras de excluídos só valem quando a tag de fim de entrada confere com a posição.
- Log: lido em blocos de 8 MiB, no máximo 2 GiB; registro de até 2 MiB, com o carimbo de
  ciclo de cada setor conferido (registro rasgado é descartado); até 100 000 operações por
  registro e 100 000 transações abertas; região continuada de até 4 MiB; cópias de blocos
  com teto de 256 MiB; no máximo 2 milhões de inodes e 5 milhões de nomes guardados.
- Pastas excluídas que formam ciclo entre si vão para "[Órfãos]".
- Fuzzing: 3 imagens XFS (v5, v4, pasta grande e árvore B+), com mutações no início, no
  volume todo e dentro do log: 6 000 execuções sem pânico, a mais lenta 37 ms.
- Somente leitura: as imagens XFS entram no `check_readonly.sh` (SHA-256 igual antes e depois).

## Btrfs e blocos comprimidos (2026-12-15)

- Superbloco validado (posição gravada, tamanhos de setor e de nó potências de 2 em faixas
  sãs). Cada nó lido precisa ter o fsid do volume e o próprio endereço lógico no cabeçalho;
  o nível de cada filho é conferido. Teto de 4 milhões de nós lidos, profundidade 8.
- Chunks: só perfis sem distribuição são mapeados (single, DUP, RAID1/1C3/1C4) e só para o
  dispositivo desta fonte; uma faixa de dados precisa caber num único chunk.
- Itens: tamanho e offset de cada item conferidos contra o nó; nomes vazios, com `/`, NUL ou
  acima de 255 bytes descartados; até 20 milhões de itens e 256 MiB de dados embutidos.
- Folhas antigas: varredura de no máximo 2 GiB de metadados (com aviso), só folhas das
  árvores vivas. Pastas excluídas em ciclo vão para "[Órfãos]".
- Descompressão (`rk-core/src/decompress.rs`): saída sempre limitada ao trecho pedido; bloco
  comprimido de até 1 MiB no disco. LZO com decodificador próprio, todas as posições
  conferidas (teste com 20 000 entradas aleatórias em zlib, LZO e zstd).
- **Dependência nova:** `ruzstd` (MIT, sem dependências obrigatórias). O cargo-deny apontou
  o RUSTSEC-2026-0344 (bomba de descompressão) na 0.8; usamos a **0.9.1**, que corrige.
  Mesmo assim a saída é cortada pelo `take`, então um bloco hostil não passa do pedido.
- Fuzzing: 3 imagens Btrfs (sem compressão, zstd e lzo) com mutações dentro dos nós de
  metadados e leitura do conteúdo (inclusive comprimido) de cada entrada: 6 900 execuções
  no total da campanha, sem pânico; a mais lenta, 66 ms.
- Somente leitura: 37/37 imagens com SHA-256 igual antes e depois.

## HFS+ (2026-12-15)

- Cabeçalho do volume validado (assinatura e versão casadas, bloco potência de 2, total de
  blocos > 0); invólucro HFS só quando o HFS+ embutido é anunciado. Todo bloco passa por
  `block_off`, que recusa o que está fora do volume.
- Catálogo: tamanho de nó potência de 2 entre 512 e 32 KiB; só os nós cobertos pelos
  extents do catálogo são lidos (até 4 milhões). A cadeia de folhas da árvore de extents
  extras tem proteção contra ciclos; até 100 000 extents extras.
- Registros achados em sobras precisam de chave coerente (tamanho = 6 + 2 × nome),
  ID de arquivo/pasta válido, extents dentro do volume e, sem extents extras, extents que
  cubram o tamanho. Nomes vazios, com `/` ou NUL são descartados; pastas internas (links
  rígidos) ficam de fora. Até 5 milhões de candidatos; journal varrido até 1 GiB.
- Confiança dos excluídos: até 65 536 blocos conferidos no bitmap por arquivo.
- Fuzzing: as 2 imagens HFS+ entram na campanha (7 500 execuções sem pânico no total). A
  iteração mais lenta (1 s) é uma mutação que liga o journal apontando para a imagem inteira
  de 256 MiB: custo de ler e varrer a área, não travamento.
- Ferramenta de teste: sem `mkfs.hfsplus` no sistema, `testdata/make_hfsplus.py` cria o
  volume vazio e o driver do kernel faz toda a gravação e exclusão.

## JPEG partido e classificador de blocos (2026-12-15)

- O decodificador só lê pela fonte (`Mapped`, com checagem de soma em toda posição) e
  nunca indexa sem `get`; tabelas de Huffman impossíveis são recusadas; coeficiente além
  do 64º, DC fora da faixa, RSTn fora de ordem e bytes sobrando no fim do trecho são erro
  (o decodificador para, não entra em pânico). Progressivo, aritmético e sem perdas são
  "sem suporte".
- Custo limitado: até 4 096 estados salvos por arquivo; lacuna de até 16 MiB; cortes até
  64 KiB antes do erro; até 512 reparos por varredura; bytes decodificados por reparo até
  48 MiB + 128 × o 1º pedaço (máx. 512 MiB) e 8 GiB por varredura. Tentativas que chegam ao
  fim do arquivo antes do último bloco, ou que falham no mesmo ponto do 2º pedaço (dano
  real ali), podam as tentativas que dariam no mesmo resultado.
- Sequências de zeros: até 4 096 bytes zero seguidos são aceitos (JPEG real do sistema com
  976); um bloco inteiro de zeros é lacuna.
- Fuzzing: `crates/rk-carve/tests/fuzz_jpeg.rs` corrompe janelas de 512 KiB em volta dos
  JPEGs partidos (bytes trocados, marcadores no meio dos dados, zeros, cabeçalho mexido).
  600 execuções sem pânico; a mais lenta, 0,47 s (antes da poda, 4,1 s: 2º pedaço
  danificado e toda tentativa ia até o fim).
- Regressão de carving: 12/12, 18/18 (carve2) e 9/9 (texto), sem extras; imagens intactas
  (check_readonly).

## LUKS (2026-12-15)

- Cabeçalho hostil: LUKS2 só é aceito com checksum SHA-256 correto (primário ou uma das
  cópias secundárias nos offsets padrão, com o campo de posição conferido); JSON lido sem
  indexação que entre em pânico (`field`), números como texto ou inteiros. Áreas de
  keyslot e segmento conferidas contra o fim do volume; requisitos obrigatórios
  (reencriptação em andamento) recusados.
- Custo da tentativa de senha limitado contra cabeçalhos feitos para travar ou esgotar a
  memória: PBKDF2 até 50 milhões de iterações; Argon2 até 4 GiB, tempo 1000, 64 threads;
  até 65 536 listras do AF, chave de até 512 bits, 32 keyslots.
- Segredos: senha e chaves derivadas em `Zeroizing` (apagadas ao sair de escopo); a chave
  mestra só vive dentro da cifra AES (crate `aes` com `zeroize`). A senha nunca vai para a
  sessão salva (teste `luks_session.rs` confere o arquivo), nem para logs; na CLI vem de
  arquivo (`--key-file`) ou da entrada padrão, nunca da linha de comando (que outros
  usuários veem em `ps`).
- Somente leitura: a fonte decifrada é outra `BlockSource` (sem escrita) por cima da
  original; `measure_luks.sh` confere o SHA-256 das imagens antes e depois e que a senha
  errada é recusada.
- Testes: vetor IEEE 1619 do XTS; seis volumes do cryptsetup decifrados idênticos ao
  original; fuzzing do cabeçalho (`luks_images.rs`: LUKS1 com bytes trocados e LUKS2 com o
  JSON mexido e o checksum refeito, para chegar ao interpretador): 400 execuções sem
  pânico, a mais lenta 0,17 s.
- Dependências novas (RustCrypto: `aes`, `pbkdf2`, `hmac`, `sha1`, `argon2`, `zeroize`):
  licenças MIT/Apache-2.0; `cargo deny` sem alertas.

## BitLocker (2026-12-15)

- Metadados FVE hostis: até 1 MiB; entradas lidas com tamanho conferido (mínimo 8, dentro
  do bloco, até 4 096); toda leitura de campo com `get`; cabeçalho virtualizado e blocos de
  metadados conferidos contra o fim do volume. Tenta as 3 cópias dos metadados.
- Chaves: o MAC do AES-CCM é conferido (comparação sem desvio antecipado) antes de usar a
  VMK e a FVEK; senha errada não produz chave "quase certa". Senha, hash inicial, estado do
  stretch e chaves intermediárias em `Zeroizing`.
- Custo: o stretch do BitLocker é fixo (1 048 576 SHA-256); no máximo um por protetor e por
  cópia dos metadados. Sem senha, o app tenta só a chave em claro (valor que não é texto
  não passa pelo stretch), então abrir um disco BitLocker não trava a interface.
- Testes: as cinco imagens públicas do BitCracker (SHA-256 fixado no script de download;
  só dados, nada executado), senha errada recusada, chave de recuperação, chave em claro
  (protetor montado a partir da imagem real) e fuzzing dos metadados (100 execuções sem
  pânico; a mais lenta 1,9 s, que são stretches legítimos de várias cópias).

## Leitura adiante (2026-12-15)

- Sem `unsafe` e sem APIs específicas de sistema (io_uring/IoRing ficaram de fora de
  propósito): threads com `read_at` da `BlockSource` (somente leitura) dentro de
  `thread::scope`, que garante que nenhuma leitura sobrevive à varredura.
- Memória limitada: no máximo `depth` trechos de ~4 MiB pedidos e `depth + 2` buffers
  guardados para reuso (NVMe: ~40 MiB). Pulos descartam os pedidos antigos pela geração.
- Erros de leitura continuam por trecho, como antes (aviso e pula 4 MiB); pausa e parada
  funcionam igual (a fila só avança quando o chamador pede).
- Regressão: carving 12/12, 9/9 e 42/42, excluídos iguais por sistema de arquivos,
  imagens intactas.

## Modo avançado (2026-12-15)

- Comandos novos do helper (`hex`, `sector_map`, `scan_at`) entram na lista fechada do
  Tauri e no fuzzing de IPC (com os campos `length`, `cells`, `sample`, `key`,
  `unlock_at`). Todos só leem.
- Limites: hexadecimal até 64 KiB por pedido; mapa até 4 096 células (contagem por vetor
  de diferenças, custo proporcional aos trechos + células); até 4 000 marcações, 256
  entradas GPT, 200 arquivos e 64 atributos por registro MFT; amostragem do conteúdo só a
  pedido (num HDD são milhares de saltos). Offsets fora da fonte são recusados.
- Texto vindo do disco (nomes GPT, caminhos de arquivos) vai para a tela só como texto
  (`textContent`/`title`), nunca como HTML; caracteres de controle dos nomes GPT são
  descartados.

## Verificação da Fase 3 — seção 18.6 (2026-12-15)

Revisão do que entrou na Fase 3 (XFS, Btrfs, HFS+, JPEG partido, LUKS, BitLocker,
leitura adiante, modo avançado), com foco em entradas hostis e custo.

**Correções:**
- LUKS2/Argon2: cada parâmetro tinha limite, mas o produto não. Um cabeçalho com 4 GiB ×
  1000 passadas passava e prendia a tentativa de senha por horas. Agora o trabalho total
  (memória × passadas) tem teto de 64 GiB·passada, dezenas de segundos; o cryptsetup
  calibra ~2 s. Teste `argon2_total_work_is_capped`.
- Argon2: a memória (até 4 GiB) agora é reservada com `try_reserve`. Se faltar memória,
  a tentativa devolve um erro em vez de abortar o processo.
- Decifragem: sem alocação por setor, e o BitLocker lê trechos contíguos de uma vez em vez
  de 512 bytes por leitura. Um disco cifrado grande deixa de ser 2 a 5 vezes mais lento
  que um em claro. LUKS: 4,90 s → 2,12 s (em claro: 2,07 s). BitLocker XTS: 2,80 s →
  1,20 s. Windows 7 com difusor: 5,59 s → 2,33 s. Um teste novo confere, no volume
  inteiro das 5 imagens, que a leitura em lote é idêntica à leitura setor a setor.

**Fuzzing (mutação aleatória; nenhum pânico, nenhum travamento):**

| Alvo | Execuções | Mais lenta | Observação |
|---|---|---|---|
| Imagens de todos os FS, inclusive XFS, Btrfs e HFS+ | 37 500 | — | |
| Contêineres E01/VHDX | 6 000 | — | |
| Parsers pequenos | 30 000 | 72 ms | |
| JPEG partido | 2 000 | 0,52 s | |
| Metadados BitLocker | 500 | 2,6 s | stretch legítimo de várias cópias |
| Cabeçalhos LUKS | 1 500 | 7,6 s | antes do teto do Argon2 |
| IPC do helper | 30 000 pedidos | — | com os comandos novos `hex`, `sector_map` e `scan_at` |

**Ferramentas:**
- `cargo clippy -D warnings` sem avisos em Linux e Windows (`x86_64-pc-windows-gnu`).
- Testes da workspace passando.
- `cargo deny check`: advisories, bans, licenses e sources OK.
- `cargo audit`: 0 vulnerabilidades. Os mesmos 3 avisos de antes, todos da pilha GTK do
  Tauri.
- `check_readonly.sh`: 49/49 imagens com SHA-256 igual antes e depois. A checagem agora
  também desbloqueia e lê inteiras três imagens BitLocker.
- Somente leitura: as fontes decifradas (LUKS e BitLocker) e o modo avançado só implementam
  `BlockSource`, que não tem método de escrita.

**Riscos residuais:**
- O PBKDF2 aceita até 50 milhões de iterações (~1 minuto por tentativa num cabeçalho
  hostil). Esse custo só existe quando o usuário digita uma senha para esse volume.
- HFS+ e BitLocker não foram testados com discos reais do macOS e do Windows: só com
  imagens públicas e as geradas aqui.

## RAID e LVM virtuais (2026-12-15)

Parsers novos de superbloco md e de metadados LVM2, dedução de parâmetros e montagem do
volume em memória (`rk-raid`).

**Problemas achados na revisão e corrigidos:**
- LVM: a montagem limitava a profundidade dos volumes internos (4), mas não o total.
  Listas de 64 imagens que apontam umas para as outras dariam 64^4 montagens e travariam o
  app. Agora há um teto de 1 024 montagens por volume aberto. Teste `lvm_fanout_is_bounded`.
- LVM: `início + tamanho` de um segmento podia passar de 64 bits. Agora é recusado, e o
  volume tem teto de 8 EiB (limite do LVM2).
- md: RAID 6 declarado com 1 disco causava subtração abaixo de zero. Teste
  `raid6_with_one_disk_is_rejected`.
- O relatório era gravado sem conferir se o destino estava no disco de origem. Agora
  relatório, sessão e recuperação usam a mesma checagem (`check_destinations`), contra
  **todos** os discos do conjunto.

**Limites:** 64 membros; faixa de 512 bytes a 64 MiB, múltipla de 512; texto do LVM até
4 MiB, 16 níveis e 200 mil elementos; 65 536 segmentos por volume; dedução com 2 a 6 discos.
CRC do rótulo, do cabeçalho e do texto do LVM, e a soma do superbloco md, são conferidos.

**Somente leitura:** os volumes montados implementam só `BlockSource`, sem método de
escrita. `measure_raid.sh` confere o SHA-256 de todos os membros antes e depois.

**Fuzzing** (`fuzz_meta.rs`): as somas de verificação são refeitas depois de cada mutação,
para o dado hostil chegar à montagem. 60 mil superblocos md (0.90, 1.0 e 1.2) e 30 mil
textos LVM mutados, com leitura do volume quando ele monta: nenhum pânico nem travamento. O
fuzzing de IPC ganhou os campos `paths`, `raid` e `lv`.

**Riscos residuais:**
- Os conjuntos md foram gerados por script, conferido com o código do kernel (ordem da
  síndrome Q, layouts). Não houve teste com arrays do `mdadm` nem de controladoras.
- O `data_offset` do dm-raid só tem teste sintético.

## Reparo de arquivos (2026-12-15)

Código novo (`rk-repair`) que lê arquivos danificados, tratados como hostis, e grava um
arquivo novo.

**Onde roda:** no processo da interface, sem privilégios, e não no helper, que pode estar
elevado. O reparo só alcança o que o próprio usuário alcança. Um pânico é contido e vira
mensagem de erro.

**Gravação:** o original é aberto só para leitura. O destino é criado com `create_new`:
nunca sobrescreve um arquivo nem segue um link existente. Se o reparo falha ou é
cancelado, só o arquivo que ele mesmo criou é apagado.

**Problema achado no fuzzing e corrigido:** um PDF com milhões de objetos sem fim prendia o
reparo por minutos, porque cada objeto relia 64 KiB. A leitura agora é linear no tamanho
do arquivo (de 357 s para poucos segundos). Teste `expensive_inputs_are_bounded`.

**Limites:** índice da referência até 256 MiB; 20 milhões de amostras; quadro até 8 vezes o
maior da referência (mínimo 512 KiB); documento até 1 GiB; parte descompactada até 512 MiB
e 1 GiB no total; 65 mil partes; 8 388 607 objetos de PDF; fluxo de objetos até 256 MiB.

**Nomes de partes do ZIP:** nomes absolutos, com `..`, barra invertida ou caracteres de
controle são descartados. Partes cifradas são ignoradas.

**Fuzzing** (`fuzz_repair.rs`): 1 000 execuções com vídeos e índices de referência mutados e
1 000 com documentos e PDF mutados, sem pânico nem travamento.

**Tabelas do AAC:** valores do padrão ISO/IEC 14496-3, extraídos do vo-aacenc (Apache-2.0).
O gerador conferiu que cada tabela é completa e sem códigos ambíguos (soma de Kraft igual a 1).

**Dependência nova:** nenhuma no projeto; `flate2` já era usada por outra dependência.

## AFF4 (2026-12-15)

**O que entra:** um ZIP/ZIP64 com metadados em Turtle, índices e mapas, tudo não confiável.
O leitor é próprio (`rk-block/src/aff4.rs`), assim como os decodificadores de snappy e LZ4;
nenhuma dependência nova.

**Arquivos vizinhos:** numa imagem dividida, só são abertos arquivos `.aff4` da mesma pasta
(até 256). Nomes vindos dos metadados nunca viram caminho no disco.

**Limites:** 4 milhões de itens no ZIP, índice de 512 MiB, metadados de 16 MiB, mapa de 1 GiB,
bloco de 16 MiB; um bloco comprimido não pode passar do dobro do tamanho do bloco.

**Verificação:** os fluxos das imagens de referência do padrão conferem com o SHA-1 gravado
nos metadados; a imagem dividida em dois arquivos é igual à inteira. Fuzzing
(`fuzz_phase2.rs`): 3 000 mutações em cada uma de 4 imagens, sem pânico nem travamento.

## Modo pericial (2026-12-15)

**Escrita:** só na pasta do caso, que passa pelas mesmas verificações da exportação: nunca
num disco de origem, e só em pasta do próprio usuário quando o helper está elevado. Todo
arquivo é criado com `create_new`, sem seguir links. O registro existente é reaberto sem
seguir links e conferido pelo próprio handle (arquivo comum, um único nome, mesmo dono).

**Outra fonte encerra o caso:** a pasta pode estar no disco recém-aberto, então o registro
só volta a ser gravado depois de nova verificação do destino.

**Registro adulterado:** um registro cuja corrente não confere não é retomado. Se outro
programa mudar o tamanho do arquivo com o caso aberto, a próxima ação é recusada. O teste troca cada byte
do registro, um por um, e todos os casos são percebidos. Uma mudança que mantém o tamanho
é percebida no relatório e em `rk case-check`.

**Nomes citados pelo registro:** manifestos e relatórios são abertos só por nome simples,
dentro da pasta do caso. `rk case-check --files` lê os caminhos dos arquivos recuperados
como estão no manifesto, sem privilégios e só para calcular o hash.

**Relatório:** todo texto é escapado e a página proíbe scripts (CSP).

**O que não garante:** a corrente não tem assinatura nem carimbo de tempo externo. Quem
controla o computador pode refazer o registro inteiro, a não ser que o último hash tenha
sido anotado fora dele. O relatório e o README dizem isso.

**IPC:** `hash`, `case_open` e `case_report` entraram na lista fechada; os dois últimos
estão no fuzzing de pedidos.
