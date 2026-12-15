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
echo "Imagens verificadas: $total; falhas: $fail"
exit $fail
