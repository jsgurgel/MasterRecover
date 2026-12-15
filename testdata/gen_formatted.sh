#!/usr/bin/env bash
# Formatação rápida: copia as imagens *_delete.img (de gen_deleted.sh) e formata de
# novo, como faria o usuário por engano. Os arquivos (vivos e excluídos antes da
# formatação) somem da árvore, mas os dados e boa parte dos metadados antigos ficam.
# Saída: out/fmt_<antes>_<depois>.img. Ground truth: out/corpus.sha256.
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
OUT=out

fmt() { # origem destino-fs
  local from=$1 to=$2 img="$OUT/fmt_${1}_${2}.img"
  [[ -f "$OUT/${from}_delete.img" ]] || { echo "falta $OUT/${from}_delete.img (rode gen_deleted.sh)"; return 1; }
  cp "$OUT/${from}_delete.img" "$img"
  case $to in
    ntfs)  mkfs.ntfs -F -Q -q -L NOVO "$img" 2>/dev/null ;;
    fat32) mkfs.vfat -F 32 -n NOVO "$img" >/dev/null ;;
    exfat) mkfs.exfat -L NOVO "$img" >/dev/null ;;
  esac
  echo "ok $img"
}

fmt ntfs ntfs
fmt ntfs exfat
fmt fat32 fat32
fmt exfat exfat
fmt fat32 exfat
fmt exfat fat32
fmt ntfs fat32
