#!/usr/bin/env bash
# Métrica do carving de texto: arquivos de out/carve_text.img (gerada por
# gen_carve_text.py) recuperados com hash idêntico, e extras.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
[ -f out/carve_text.img ] || python3 -I gen_carve_text.py
dest=$(mktemp -d)
"$RK" carve out/carve_text.img --out "$dest" >/dev/null
total=$(wc -l < out/carve_text.truth); ok=0; miss=()
mapfile -t got < <(find "$dest" -type f -exec sha256sum {} + | cut -d' ' -f1)
while read -r off len hash rel; do
  if printf '%s\n' "${got[@]}" | grep -qx "$hash"; then ok=$((ok+1)); else miss+=("$rel"); fi
done < out/carve_text.truth
extra=$(( ${#got[@]} - ok ))
echo "carving de texto: $ok/$total com hash idêntico; extras: $extra${miss:+; faltando: ${miss[*]}}"
rm -rf "$dest"
