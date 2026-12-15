#!/usr/bin/env bash
# Recupera os excluídos de dentro dos volumes LUKS (gen_luks.sh) com a senha e compara
# o SHA-256 com o corpus; confere que a imagem não mudou e que a senha errada é
# recusada.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
status=0
bad=$(mktemp); printf 'senha errada' > "$bad"
for img in out/luks_*.img; do
  name=$(basename "$img" .img)
  dest=$(mktemp -d)
  before=$(sha256sum "$img" | cut -d' ' -f1)
  "$RK" recover "$img" --out "$dest" --deleted --key-file out/luks.key >/dev/null 2>&1 || true
  if "$RK" scan "$img" --key-file "$bad" >/dev/null 2>&1; then echo "FALHA: $img abriu com a senha errada"; status=1; fi
  [[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
  total=0; okc=0; missing=()
  while read -r rel; do
    total=$((total+1))
    want=$(grep "  $rel\$" out/corpus.sha256 | cut -d' ' -f1)
    got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
    if grep -qx "$want" <<<"$got"; then okc=$((okc+1)); else missing+=("$rel"); fi
  done < "out/$name.deleted"
  printf '%-16s %d/%d excluídos com hash idêntico%s\n' "$name" "$okc" "$total" \
    "$( ((${#missing[@]})) && printf '  faltando: %s' "${missing[*]}")"
  rm -rf "$dest"
done
rm -f "$bad"
exit $status
