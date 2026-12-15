#!/usr/bin/env bash
# Gera imagens FAT32, exFAT e NTFS com arquivos EXCLUÍDOS usando os drivers reais
# do kernel, montando via udisks (sem sudo; precisa de uma sessão de desktop com polkit).
# Ground truth: out/corpus.sha256 (conteúdo) e out/<fs>_delete.deleted (o que foi apagado).
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
OUT=out; mkdir -p "$OUT"
rm -rf "$OUT/corpus"; mkdir -p "$OUT/corpus"; python3 make_corpus.py "$OUT/corpus"

DELETED=(fotos/viagem/montanha.png fotos/viagem/rio.png fotos/viagem/praia2.jpg docs/relatorio.pdf dados/aleatorio.bin dados/pequeno.bin docs/planilha/notas.docx docs/planilha/agenda.sqlite midia/bip.wav fotos/quadro.bmp fotos/anim.gif)

make_one() {
  local fs=$1 img="$OUT/$1_delete.img"
  rm -f "$img"; truncate -s 64M "$img"
  case $fs in
    fat32) mkfs.vfat -F 32 -n RKFAT32 "$img" >/dev/null ;;
    fat16) mkfs.vfat -F 16 -n RKFAT16 "$img" >/dev/null ;;
    fat12) rm -f "$img"; truncate -s 12M "$img"; mkfs.vfat -F 12 -s 8 -n RKFAT12 "$img" >/dev/null ;;
    ext2|ext3|ext4) mkfs.$fs -q -F -b 4096 -L RK${fs^^} -E root_owner=$(id -u):$(id -g) "$img" ;;
    exfat) mkfs.exfat -L RKEXFAT "$img" >/dev/null ;;
    ntfs)  mkfs.ntfs -F -Q -q -L RKNTFS "$img" 2>/dev/null ;;
  esac
  local loop mnt
  if [[ $fs == ntfs ]]; then
    # NTFS via ntfs-3g (FUSE, sem root). O driver ntfs3 do kernel ZERA os registros
    # da MFT ao excluir, o que não representa o comportamento do Windows; o ntfs-3g
    # apenas desmarca "em uso", como o Windows faz.
    mnt=$(mktemp -d)
    ntfs-3g "$img" "$mnt"
    cp -r "$OUT/corpus/." "$mnt/"; sync
    for f in "${DELETED[@]}"; do rm -f "$mnt/$f"; done
    rmdir "$mnt/fotos/viagem" "$mnt/docs/planilha"; sync
    fusermount -u "$mnt"; rmdir "$mnt"
    printf '%s\n' "${DELETED[@]}" > "$OUT/${fs}_delete.deleted"
    echo "ok $img (ntfs-3g)"
    return
  fi
  loop=$(udisksctl loop-setup --no-user-interaction -f "$img" | sed -E 's/.* as (\/dev\/loop[0-9]+)\.?/\1/')
  trap 'udisksctl unmount --no-user-interaction -b "$loop" >/dev/null 2>&1 || true; udisksctl loop-delete --no-user-interaction -b "$loop" >/dev/null 2>&1 || true' RETURN
  sleep 1
  mnt=$(lsblk -no MOUNTPOINT "$loop" | head -1)
  if [[ -z "$mnt" ]]; then
    mnt=$(udisksctl mount --no-user-interaction -b "$loop" | sed -E 's/^Mounted .* at (.*)$/\1/; s/\.$//')
  fi
  cp -r "$OUT/corpus/." "$mnt/"
  sync
  for f in "${DELETED[@]}"; do rm -f "$mnt/$f"; done
  rmdir "$mnt/fotos/viagem" "$mnt/docs/planilha"
  sync
  printf '%s\n' "${DELETED[@]}" > "$OUT/${fs}_delete.deleted"
  echo "ok $img"
}

for fs in fat32 exfat ntfs fat16 fat12 ext2 ext3 ext4; do make_one "$fs"; done

# Imagem para carving: arquivos do corpus gravados em offsets alinhados a 4 KiB,
# separados por lixo aleatório, sem nenhum sistema de arquivos.
python3 - "$OUT" <<'PY'
import os, random, sys, hashlib
out = sys.argv[1]; r = random.Random(1234)
files = []
for root, _, names in os.walk(os.path.join(out, "corpus")):
    for n in sorted(names):
        if n.endswith((".png", ".pdf", ".jpg", ".gif", ".bmp", ".docx", ".wav", ".sqlite")):
            files.append(os.path.join(root, n))
img = bytearray(r.randbytes(4096 * 3))
truth = []
for p in sorted(files):
    data = open(p, "rb").read()
    off = len(img)
    img += data
    pad = (-len(img)) % 4096 + 4096 * r.randrange(1, 4)
    img += bytes(r.randrange(1, 256) for _ in range(pad))   # lixo sem zeros nem assinaturas
    truth.append(f"{off} {len(data)} {hashlib.sha256(data).hexdigest()} {os.path.relpath(p, os.path.join(out,'corpus'))}")
open(os.path.join(out, "carve.img"), "wb").write(img)
open(os.path.join(out, "carve.truth"), "w").write("\n".join(truth) + "\n")
print("ok", os.path.join(out, "carve.img"))
PY

# Disco GPT "combo" com as três partições de exclusão (para testar a interface).
d="$OUT/combo_gpt.img"; rm -f "$d"; truncate -s 220M "$d"
printf 'label: gpt\n,64M\n,64M\n,64M\n' | sfdisk -q "$d"
i=0
for fs in ntfs fat32 exfat; do
  start=$(sfdisk -J "$d" | python3 -c "import json,sys;print(json.load(sys.stdin)['partitiontable']['partitions'][$i]['start'])")
  dd if="$OUT/${fs}_delete.img" of="$d" bs=512 seek="$start" conv=notrunc status=none
  i=$((i+1))
done
echo "ok $d"
