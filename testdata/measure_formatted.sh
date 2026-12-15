#!/usr/bin/env bash
# Mede a recuperação após formatação rápida (gen_formatted.sh) e com a tabela de
# partições apagada (gen_lostparts.sh): quantos
# arquivos do corpus voltam com o NOME e o conteúdo (SHA-256) idênticos.
# Por assinatura o nome se perde; aqui só conta quem volta com o nome certo.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
status=0
for img in out/fmt_*.img out/lost_*.img; do
  [[ -f "$img" ]] || continue
  dest=$(mktemp -d)
  before=$(sha256sum "$img" | cut -d' ' -f1)
  "$RK" deep "$img" --out "$dest" >/dev/null 2>&1 || true
  [[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
  total=0; okc=0; missing=()
  while read -r want rel; do
    total=$((total+1))
    got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
    if grep -qx "$want" <<<"$got"; then okc=$((okc+1)); else missing+=("$rel"); fi
  done < out/corpus.sha256
  printf '%-22s %d/%d com nome e hash idênticos (%d%%)%s\n' "$(basename "$img" .img)" "$okc" "$total" $((okc*100/total)) \
    "$( ((${#missing[@]})) && printf '  faltando: %s' "${missing[*]}")"
  rm -rf "$dest"
done
exit $status
