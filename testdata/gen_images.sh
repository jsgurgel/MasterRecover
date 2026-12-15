#!/usr/bin/env bash
# Gera imagens de disco de teste SEM precisar de root (usa mkfs em arquivo e debugfs).
# Saída: testdata/out/  (ignorada pelo git; nunca versione imagens grandes)
set -euo pipefail
cd "$(dirname "$0")"
OUT=out
rm -rf "$OUT/corpus" "$OUT"/ext4.img "$OUT"/fat32.img "$OUT"/exfat.img "$OUT"/ntfs.img "$OUT"/disk_*.img; mkdir -p "$OUT/corpus"
PATH="$PATH:/usr/sbin:/sbin"

python3 make_corpus.py "$OUT/corpus"

# --- ext4 "limpo" (sem exclusões) para os discos particionados; as imagens com
#     exclusão real (pelo driver do kernel) são feitas em gen_deleted.sh ---
truncate -s 64M "$OUT/ext4.img"
mkfs.ext4 -q -F -b 4096 -L RKTEST -d "$OUT/corpus" -E root_owner=0:0 "$OUT/ext4.img"

# --- sistemas de arquivos vazios (base para os testes de detecção da Fase 1) ---
truncate -s 64M "$OUT/fat32.img";  mkfs.vfat -F 32 -n RKFAT32 "$OUT/fat32.img" >/dev/null
truncate -s 64M "$OUT/exfat.img";  mkfs.exfat -L RKEXFAT "$OUT/exfat.img" >/dev/null
truncate -s 64M "$OUT/ntfs.img";   mkfs.ntfs -F -Q -q -L RKNTFS "$OUT/ntfs.img"

# --- discos particionados: MBR e GPT com os volumes acima dentro ---
for label in dos gpt; do
  d="$OUT/disk_${label}.img"
  truncate -s 300M "$d"
  printf 'label: %s\n,64M\n,64M\n,64M\n' "$label" | sfdisk -q "$d"
  i=0
  for fs in fat32 ntfs ext4; do
    start=$(sfdisk -J "$d" | python3 -c "import json,sys;print(json.load(sys.stdin)['partitiontable']['partitions'][$i]['start'])")
    dd if="$OUT/$fs.img" of="$d" bs=512 seek="$start" conv=notrunc status=none
    i=$((i+1))
  done
done

( cd "$OUT" && sha256sum *.img > images.sha256 )
echo "Imagens geradas em $(pwd)/$OUT:"
ls -lh "$OUT"/*.img
