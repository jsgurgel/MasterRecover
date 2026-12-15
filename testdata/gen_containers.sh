#!/usr/bin/env bash
# Formatos de contêiner: a mesma imagem (out/fat32_delete.img) em E01 (comprimido; e sem
# compressão, em vários segmentos) e VHDX (dinâmico e fixo). O SHA-256 do disco
# virtual lido pelo MasterRecover tem de ser igual ao da imagem crua.
# Precisa de: qemu-img (qemu-utils) e ewfacquire (ewf-tools). EWFACQUIRE=/caminho se
# não estiver no PATH.
set -euo pipefail
cd "$(dirname "$0")"
OUT=out
SRC="$OUT/fat32_delete.img"
EWF="${EWFACQUIRE:-ewfacquire}"
[[ -f "$SRC" ]] || { echo "falta $SRC (rode gen_deleted.sh)"; exit 1; }
rm -f "$OUT"/cont_*
qemu-img convert -f raw -O vhdx "$SRC" "$OUT/cont_dyn.vhdx"
qemu-img convert -f raw -O vhdx -o subformat=fixed "$SRC" "$OUT/cont_fixed.vhdx"
"$EWF" -u -q -t "$OUT/cont_z" -c deflate:best -S 20MiB -f encase6 -C c -D d -e e -E 1 -N n "$SRC" >/dev/null
"$EWF" -u -q -t "$OUT/cont_raw" -c none -S 20MiB -f encase6 -C c -D d -e e -E 1 -N n "$SRC" >/dev/null
ls -l "$OUT"/cont_*
