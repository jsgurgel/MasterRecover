#!/usr/bin/env bash
# Fase 3: imagens XFS, Btrfs e HFS+ com arquivos EXCLUÍDOS pelo driver do kernel, montando via
# udisks (sem sudo; precisa de uma sessão de desktop com polkit). Mesmo corpus e mesma
# lista de excluídos de gen_deleted.sh, para medir com measure_recovery.sh.
set -euo pipefail
cd "$(dirname "$0")"
PATH="$PATH:/usr/sbin:/sbin"
OUT=out; mkdir -p "$OUT"
[[ -d "$OUT/corpus" ]] || { mkdir -p "$OUT/corpus"; python3 make_corpus.py "$OUT/corpus"; }

DELETED=(fotos/viagem/montanha.png fotos/viagem/rio.png fotos/viagem/praia2.jpg docs/relatorio.pdf dados/aleatorio.bin dados/pequeno.bin docs/planilha/notas.docx docs/planilha/agenda.sqlite midia/bip.wav fotos/quadro.bmp fotos/anim.gif)

make_one() {
  local fs=$1 img="$OUT/$1_delete.img"
  rm -f "$img"
  case $fs in
    xfs)
      # O XFS exige ao menos 300 MiB. A pasta raiz é do usuário (protofile), para gravar sem root.
      truncate -s 320M "$img"
      local proto; proto=$(mktemp)
      printf '/dev/null\n0 0\nd--755 %s %s\n$\n' "$(id -u)" "$(id -g)" > "$proto"
      mkfs.xfs -q -f -L RKXFS -p "$proto" "$img"
      rm -f "$proto"
      ;;
    hfsplus)
      # Sem mkfs.hfsplus no sistema: volume vazio gerado por make_hfsplus.py.
      python3 make_hfsplus.py "$img" 64 RKHFS
      ;;
    btrfs)
      truncate -s 256M "$img"
      local root; root=$(mktemp -d)
      mkfs.btrfs -q -f -L RKBTRFS --rootdir "$root" "$img"
      rmdir "$root"
      ;;
  esac
  local loop mnt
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

for fs in ${FS3:-xfs btrfs hfsplus}; do make_one "$fs"; done
