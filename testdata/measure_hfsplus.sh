#!/usr/bin/env bash
# HFS+ (volume gerado por make_hfsplus.py, gravado e excluído pelo driver do kernel via
# udisks, sem sudo): 600 arquivos numa pasta (catálogo com índice) e um arquivo gravado em
# 300 partes alternadas com outro (mais de 8 extents: árvore de extents extras).
# Confere os vivos por SHA-256 e conta os excluídos que voltam com hash idêntico.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
OUT=out; mkdir -p "$OUT"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
img="$OUT/hfsplus_hard.img"
python3 make_hfsplus.py "$img" 256 RKHFS2
loop=$(udisksctl loop-setup --no-user-interaction -f "$img" | sed -E 's/.* as (\/dev\/loop[0-9]+)\.?/\1/')
sleep 1
mnt=$(lsblk -no MOUNTPOINT "$loop" | head -1)
[[ -n "$mnt" ]] || mnt=$(udisksctl mount --no-user-interaction -b "$loop" | sed -E 's/^Mounted .* at (.*)$/\1/; s/\.$//')
python3 - "$mnt" <<'EOF'
import os, sys, random
root = sys.argv[1]; r = random.Random(3)
os.makedirs(f"{root}/muitos")
for i in range(600):
    open(f"{root}/muitos/arquivo_{i:04d}.dat", "wb").write(r.randbytes(r.randint(100, 9000)))
a = open(f"{root}/fragmentado.bin", "wb"); b = open(f"{root}/tampao.bin", "wb")
for i in range(300):
    a.write(r.randbytes(4096)); a.flush(); os.fsync(a.fileno())
    b.write(r.randbytes(4096)); b.flush(); os.fsync(b.fileno())
EOF
sync
(cd "$mnt" && find . -type f -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$work/all.sha256"
(cd "$mnt" && find muitos -name '*[02468].dat' | sort) > "$work/deleted"
while read -r f; do rm -f "$mnt/$f"; done < "$work/deleted"
sync
udisksctl unmount --no-user-interaction -b "$loop" >/dev/null
udisksctl loop-delete --no-user-interaction -b "$loop" >/dev/null

dest=$(mktemp -d)
before=$(sha256sum "$img" | cut -d' ' -f1)
"$RK" recover "$img" --out "$dest" >/dev/null 2>&1 || true
status=0
[[ "$(sha256sum "$img" | cut -d' ' -f1)" == "$before" ]] || { echo "FALHA: $img foi modificada"; status=1; }
live_total=0; live_ok=0; okc=0; total=0
while read -r sum rel; do
  f=$(find "$dest" -type f -path "*/$rel" -not -path '*Órfãos*' | head -1)
  same=0; [[ -n "$f" && "$(sha256sum "$f" | cut -d' ' -f1)" == "$sum" ]] && same=1
  if grep -qx "$rel" "$work/deleted"; then total=$((total+1)); okc=$((okc+same)); else live_total=$((live_total+1)); live_ok=$((live_ok+same)); fi
done < "$work/all.sha256"
printf 'hfsplus vivos %d/%d com hash idêntico; excluídos com hash idêntico pelos metadados: %d/%d\n' "$live_ok" "$live_total" "$okc" "$total"
rm -rf "$dest"
((live_ok == live_total)) || status=1
exit $status
