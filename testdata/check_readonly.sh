#!/usr/bin/env bash
# Métrica da Fase 0: roda todos os comandos do `rk` sobre cada imagem e prova,
# por SHA-256, que nenhuma imagem foi alterada. Também confere o `rk hash`.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
fail=0; total=0
for img in out/*.img; do
  total=$((total+1))
  before=$(sha256sum "$img" | cut -d' ' -f1)
  chmod 0444 "$img"                              # abrir com escrita falharia
  "$RK" info "$img" >/dev/null
  "$RK" hexdump "$img" -o 0x1BE -l 66 >/dev/null
  rk_hash=$("$RK" hash "$img" | cut -d' ' -f1)
  chmod 0644 "$img"
  after=$(sha256sum "$img" | cut -d' ' -f1)
  if [[ "$before" != "$after" ]]; then echo "FALHA (modificada): $img"; fail=1
  elif [[ "$rk_hash" != "$before" ]]; then echo "FALHA (hash divergente): $img"; fail=1
  else echo "ok  $img"; fi
done
# Contêineres (gen_containers.sh): o arquivo não muda e o disco virtual tem o hash da
# imagem crua de origem.
want=$(sha256sum out/fat32_delete.img 2>/dev/null | cut -d' ' -f1 || true)
for img in out/cont_*.vhdx out/cont_*.E01; do
  [[ -f "$img" ]] || continue
  total=$((total+1))
  before=$(sha256sum "$img" | cut -d' ' -f1)
  chmod 0444 "$img"
  "$RK" info "$img" >/dev/null
  rk_hash=$("$RK" hash "$img" | cut -d' ' -f1)
  chmod 0644 "$img"
  after=$(sha256sum "$img" | cut -d' ' -f1)
  if [[ "$before" != "$after" ]]; then echo "FALHA (modificada): $img"; fail=1
  elif [[ "$rk_hash" != "$want" ]]; then echo "FALHA (disco virtual diferente da origem): $img"; fail=1
  else echo "ok  $img (disco virtual = fat32_delete.img)"; fi
done
# AFF4 (get_aff4.sh): mesma prova; o disco virtual tem o SHA-256 das imagens conferidas com o
# SHA-1 publicado nos metadados, e a dividida em dois arquivos é igual à inteira.
while IFS='|' read -r img sum; do
  [[ -f "$img" ]] || continue
  total=$((total+1))
  before=$(sha256sum "$img" | cut -d' ' -f1)
  chmod 0444 "$img"
  "$RK" info "$img" >/dev/null
  rk_hash=$("$RK" hash "$img" | cut -d' ' -f1)
  chmod 0644 "$img"
  after=$(sha256sum "$img" | cut -d' ' -f1)
  if [[ "$before" != "$after" ]]; then echo "FALHA (modificada): $img"; fail=1
  elif [[ "$rk_hash" != "$sum"* ]]; then echo "FALHA (disco virtual diferente do esperado): $img"; fail=1
  else echo "ok  $img"; fi
done <<'LIST'
out/aff4/Base-Linear.aff4|d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13
out/aff4/Base-Linear-AllHashes.aff4|d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13
out/aff4/Base-Linear_1.aff4|d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13
out/aff4/Base-Linear_2.aff4|d7d6df4534f06568eb90a06e252592c9b79378b95bb9a7e01db3a388feda6c13
LIST
# BitLocker (get_bitlocker.sh): desbloquear e ler o volume inteiro não muda a imagem.
key=$(mktemp); trap 'rm -f "$key"' EXIT
while IFS='|' read -r img pw; do
  [[ -f "$img" ]] || continue
  total=$((total+1))
  printf '%s' "$pw" > "$key"
  before=$(sha256sum "$img" | cut -d' ' -f1)
  chmod 0444 "$img"
  "$RK" info "$img" >/dev/null
  "$RK" hash "$img" --key-file "$key" >/dev/null
  chmod 0644 "$img"
  after=$(sha256sum "$img" | cut -d' ' -f1)
  if [[ "$before" != "$after" ]]; then echo "FALHA (modificada): $img"; fail=1
  else echo "ok  $img (desbloqueada)"; fi
done <<'LIST'
out/bde/imgWin7|paperinopaperino
out/bde/imgWin8|paperino
out/bde/imgWin10NotCompat.vhd|p!q=r+s?t&4v9Z-0=p'2"4abc
LIST
echo "Imagens verificadas: $total; falhas: $fail"
exit $fail
