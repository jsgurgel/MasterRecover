#!/usr/bin/env bash
# Métrica de carving: quantos arquivos de out/carve.img (sem sistema de arquivos)
# são recuperados com hash idêntico, e quantos falsos positivos aparecem.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
dest=$(mktemp -d)
"$RK" carve out/carve.img --out "$dest" >/dev/null
total=$(wc -l < out/carve.truth); ok=0; miss=()
mapfile -t got < <(find "$dest" -type f -exec sha256sum {} + | cut -d' ' -f1)
while read -r off len hash rel; do
  if printf '%s\n' "${got[@]}" | grep -qx "$hash"; then ok=$((ok+1)); else miss+=("$rel"); fi
done < out/carve.truth
extra=$(( ${#got[@]} - ok ))
echo "carving: $ok/$total com hash idêntico; extras (falsos positivos ou duplicatas): $extra${miss:+; faltando: ${miss[*]}}"
rm -rf "$dest"
