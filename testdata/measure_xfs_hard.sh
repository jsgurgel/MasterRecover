#!/usr/bin/env bash
# XFS difícil: pasta grande (formatos block/leaf/node), arquivo muito fragmentado
# (árvore B+ de extents) e XFS v4 (sem CRC). Exclui metade pelo driver do kernel
# (montagem via udisks, sem sudo) e mede a recuperação por SHA-256.
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
RK="${RK:-../target/debug/rk}"
OUT=out; mkdir -p "$OUT"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Corpus: 600 arquivos pequenos numa pasta e um arquivo esparso em 300 pedaços.
python3 - "$work/src" <<'EOF'
import os, sys, random
root = sys.argv[1]; r = random.Random(7)
os.makedirs(f"{root}/muitos")
for i in range(600):
    with open(f"{root}/muitos/arquivo_{i:04d}_{'x' * (i % 40)}.dat", "wb") as f:
        f.write(r.randbytes(r.randint(100, 9000)))
os.makedirs(f"{root}/frag")
EOF

status=0
for variant in v5 v4; do
  img="$OUT/xfshard_$variant.img"
  rm -f "$img"; truncate -s 320M "$img"
  proto=$(mktemp)
  printf '/dev/null\n0 0\nd--755 %s %s\n$\n' "$(id -u)" "$(id -g)" > "$proto"
  opts=(); [[ $variant == v4 ]] && opts=(-m crc=0,finobt=0,rmapbt=0,reflink=0,bigtime=0,inobtcount=0 -n ftype=0)
  if ! mkfs.xfs -q -f "${opts[@]}" -p "$proto" "$img" 2>/dev/null; then
    echo "$variant: mkfs.xfs não aceita este formato, pulado"; rm -f "$proto" "$img"; continue
  fi
  rm -f "$proto"
  loop=$(udisksctl loop-setup --no-user-interaction -f "$img" | sed -E 's/.* as (\/dev\/loop[0-9]+)\.?/\1/')
  sleep 1
  mnt=$(lsblk -no MOUNTPOINT "$loop" | head -1)
  [[ -n "$mnt" ]] || mnt=$(udisksctl mount --no-user-interaction -b "$loop" | sed -E 's/^Mounted .* at (.*)$/\1/; s/\.$//')
  if [[ -z "$mnt" ]]; then
    echo "$variant: o kernel não montou (XFS v4 desativado?), pulado"
    udisksctl loop-delete --no-user-interaction -b "$loop" >/dev/null 2>&1 || true
    rm -f "$img"; continue
  fi
  cp -r "$work/src/." "$mnt/"
  # Fragmentado: pedaços gravados alternando com um arquivo "tampão".
  python3 - "$mnt/frag" <<'EOF'
import os, sys, random
d = sys.argv[1]; r = random.Random(11)
a = open(f"{d}/fragmentado.bin", "wb"); b = open(f"{d}/tampao.bin", "wb")
# 300 pedaços de 8 KiB com buracos entre eles: 300 extents, árvore com mais de uma folha.
for i in range(300):
    a.seek(i * 16384); a.write(r.randbytes(8192)); a.flush(); os.fsync(a.fileno())
    b.write(r.randbytes(8192)); b.flush(); os.fsync(b.fileno())
a.close(); b.close()
EOF
  sync
  (cd "$mnt" && find . -type f -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$work/all.sha256"
  frag=$(PATH=$PATH:/usr/sbin xfs_bmap "$mnt/frag/fragmentado.bin" 2>/dev/null | grep -c ':' || true)
  # Exclui os arquivos de número par e o fragmentado.
  (cd "$mnt" && find muitos -name 'arquivo_*[02468]_*' -printf '%P\n' | sed 's|^|muitos/|' ) > "$work/deleted"
  echo "frag/fragmentado.bin" >> "$work/deleted"
  while read -r f; do rm -f "$mnt/$f"; done < "$work/deleted"
  sync
  udisksctl unmount --no-user-interaction -b "$loop" >/dev/null
  udisksctl loop-delete --no-user-interaction -b "$loop" >/dev/null

  dest=$(mktemp -d)
  before=$(sha256sum "$img" | cut -d' ' -f1)
  "$RK" recover "$img" --out "$dest" --deleted >/dev/null 2>&1 || true
  [[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
  total=0; okc=0; missing=()
  while read -r rel; do
    total=$((total+1))
    want=$(grep "  $rel\$" "$work/all.sha256" | cut -d' ' -f1)
    got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
    if grep -qx "$want" <<<"$got"; then okc=$((okc+1)); else missing+=("$rel"); fi
  done < "$work/deleted"
  printf 'xfs %s: %d/%d excluídos com hash idêntico (fragmentado em %s extents)%s\n' "$variant" "$okc" "$total" "$frag" \
    "$( ((${#missing[@]})) && printf '  faltando (%d): %s' "${#missing[@]}" "${missing[*]:0:5}")"
  rm -rf "$dest"
  ((${#missing[@]} == 0)) || status=1
done
exit $status
