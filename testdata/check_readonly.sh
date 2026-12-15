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
