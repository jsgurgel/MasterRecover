#!/usr/bin/env bash
# Métrica principal da Fase 1: recupera os excluídos de cada imagem e compara o
# SHA-256 com o ground truth. Saída: taxa de recuperação por sistema de arquivos.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
status=0
for img in out/*_delete.img; do
  fs=$(basename "$img" _delete.img)
  [[ -f "out/${fs}_delete.deleted" ]] || continue
  dest=$(mktemp -d)
  before=$(sha256sum "$img" | cut -d' ' -f1)
  "$RK" recover "$img" --out "$dest" --deleted >/dev/null 2>&1 || true
  [[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
  total=0; okc=0; missing=()
  while read -r rel; do
    total=$((total+1))
    want=$(grep "  $rel\$" out/corpus.sha256 | cut -d' ' -f1)
    # o arquivo pode estar sob [NTFS]/, [FAT32]/, [Órfãos]/ etc.
    got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
    if grep -qx "$want" <<<"$got"; then okc=$((okc+1)); else missing+=("$rel"); fi
  done < "out/${fs}_delete.deleted"
  pct=$(( okc * 100 / total ))
  printf '%-7s %d/%d excluídos recuperados com hash idêntico (%d%%)%s\n' "$fs" "$okc" "$total" "$pct" \
    "$( ((${#missing[@]})) && printf '  faltando: %s' "${missing[*]}")"
  rm -rf "$dest"
done
exit $status
