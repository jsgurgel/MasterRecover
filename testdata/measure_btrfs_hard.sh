#!/usr/bin/env bash
# Btrfs difícil: sem compressão e com zlib, lzo e zstd (opção de montagem), um subvolume,
# uma pasta com 600 arquivos e um arquivo grande gravado em 200 partes. Exclui metade pelo
# driver do kernel (montagem via udisks, sem sudo) e mede a recuperação por SHA-256.
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
RK="${RK:-../target/debug/rk}"
OUT=out; mkdir -p "$OUT"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

status=0
for comp in none zlib lzo zstd; do
  img="$OUT/btrfshard_$comp.img"
  rm -f "$img"; truncate -s 512M "$img"
  mkdir -p "$work/root"
  mkfs.btrfs -q -f --rootdir "$work/root" "$img"
  loop=$(udisksctl loop-setup --no-user-interaction -f "$img" | sed -E 's/.* as (\/dev\/loop[0-9]+)\.?/\1/')
  sleep 1
  # Montagem automática (se houver) sai, para montar com a compressão escolhida.
  udisksctl unmount --no-user-interaction -b "$loop" >/dev/null 2>&1 || true
  opts=(); [[ $comp != none ]] && opts=(-o "compress=$comp")
  mnt=$(udisksctl mount --no-user-interaction "${opts[@]}" -b "$loop" | sed -E 's/^Mounted .* at (.*)$/\1/; s/\.$//')
  btrfs subvolume create "$mnt/sub" >/dev/null
  python3 - "$mnt" <<'EOF'
import os, sys, random
root = sys.argv[1]; r = random.Random(5)
words = [bytes(r.choice(b"abcdefghijklmnopqrstuvwxyz") for _ in range(r.randint(2, 9))) for _ in range(500)]
def text(n):
    out = bytearray()
    while len(out) < n:
        out += r.choice(words) + b" "
    return bytes(out[:n])
os.makedirs(f"{root}/muitos")
for i in range(600):
    data = text(r.randint(100, 20000)) if i % 3 else r.randbytes(r.randint(100, 9000))
    open(f"{root}/muitos/arq_{i:04d}.txt", "wb").write(data)
for i in range(40):
    open(f"{root}/sub/s_{i:02d}.txt", "wb").write(text(r.randint(1000, 300000)))
f = open(f"{root}/grande.log", "wb")
for i in range(200):
    f.write(text(16384)); f.flush(); os.fsync(f.fileno())
f.close()
EOF
  sync
  (cd "$mnt" && find . -type f -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$work/all.sha256"
  (cd "$mnt" && find muitos sub -type f -name '*[02468].txt' | sort) > "$work/deleted"
  echo "grande.log" >> "$work/deleted"
  while read -r f; do rm -f "$mnt/$f"; done < "$work/deleted"
  sync
  udisksctl unmount --no-user-interaction -b "$loop" >/dev/null
  udisksctl loop-delete --no-user-interaction -b "$loop" >/dev/null
  rmdir "$work/root"

  dest=$(mktemp -d)
  before=$(sha256sum "$img" | cut -d' ' -f1)
  "$RK" recover "$img" --out "$dest" >/dev/null 2>&1 || true
  [[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
  total=0; okc=0; missing=()
  while read -r rel; do
    total=$((total+1))
    want=$(grep "  $rel\$" "$work/all.sha256" | cut -d' ' -f1)
    got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
    if grep -qx "$want" <<<"$got"; then okc=$((okc+1)); else missing+=("$rel"); fi
  done < "$work/deleted"
  # Vivos: todos devem sair idênticos.
  live_total=0; live_ok=0
  while read -r sum rel; do
    grep -qx "$rel" "$work/deleted" && continue
    live_total=$((live_total+1))
    f=$(find "$dest" -type f -path "*/$rel" -not -path '*Órfãos*' | head -1)
    [[ -n "$f" && "$(sha256sum "$f" | cut -d' ' -f1)" == "$sum" ]] && live_ok=$((live_ok+1))
  done < "$work/all.sha256"
  printf 'btrfs %-5s excluídos %d/%d, vivos %d/%d com hash idêntico%s\n' "$comp" "$okc" "$total" "$live_ok" "$live_total" \
    "$( ((${#missing[@]})) && printf '  faltando (%d): %s' "${#missing[@]}" "${missing[*]:0:5}")"
  rm -rf "$dest"
  ((${#missing[@]} == 0 && live_ok == live_total)) || status=1
done
exit $status
