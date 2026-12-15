#!/usr/bin/env bash
# Partições perdidas: disco GPT com NTFS, FAT32, exFAT e ext4 (das imagens de
# gen_deleted.sh) e depois a tabela de partições APAGADA (MBR protetor, GPT primária
# e reserva zerados), como faria um "limpar disco" por engano.
# Saída: out/lost_gpt.img. Ground truth: out/corpus.sha256 (em cada partição).
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
OUT=out
d="$OUT/lost_gpt.img"; rm -f "$d"; truncate -s 300M "$d"
printf 'label: gpt\n,64M\n,64M\n,64M\n,64M\n' | sfdisk -q "$d"
i=0
for fs in ntfs fat32 exfat ext4; do
  [[ -f "$OUT/${fs}_delete.img" ]] || { echo "falta $OUT/${fs}_delete.img (rode gen_deleted.sh)"; exit 1; }
  start=$(sfdisk -J "$d" | python3 -c "import json,sys;print(json.load(sys.stdin)['partitiontable']['partitions'][$i]['start'])")
  dd if="$OUT/${fs}_delete.img" of="$d" bs=512 seek="$start" conv=notrunc status=none
  i=$((i+1))
done
sectors=$(( $(stat -c %s "$d") / 512 ))
dd if=/dev/zero of="$d" bs=512 count=34 conv=notrunc status=none
dd if=/dev/zero of="$d" bs=512 seek=$((sectors-33)) count=33 conv=notrunc status=none
echo "ok $d"
