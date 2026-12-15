#!/usr/bin/env bash
# Volumes LUKS1/LUKS2 com arquivos excluídos, sem root: copia uma imagem *_delete.img
# (gen_deleted.sh), acrescenta 16 MiB e criptografa no lugar com o cryptsetup
# (reencrypt --encrypt, modo offline: não usa dm-crypt). A senha fica em out/luks.key.
# (O LUKS1 sai do LUKS2 com `cryptsetup convert`.)
# Variantes: LUKS2 PBKDF2, LUKS2 Argon2id com setor de 4096, LUKS2 AES-128, LUKS1
# XTS, LUKS1 CBC-ESSIV e um disco GPT com o volume LUKS na partição 1.
set -euo pipefail
cd "$(dirname "$0")"
CS=${CRYPTSETUP:-/usr/sbin/cryptsetup}
out=out
printf 'senha de teste çã 123' > "$out/luks.key"

enc() { # nome origem opções...
  local name=$1 from=$2; shift 2
  local img="$out/luks_$name.img"
  cp "$out/${from}_delete.img" "$img"
  truncate -s +16M "$img"
  "$CS" reencrypt -q --disable-locks --encrypt --reduce-device-size 16M \
    --key-file "$out/luks.key" "$@" "$img"
  cp "$out/${from}_delete.deleted" "$out/luks_$name.deleted"
  echo "ok $img"
}

enc l2_pbkdf2 ext4 --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 20000
enc l2_argon btrfs --type luks2 --pbkdf argon2id --pbkdf-memory 32768 --pbkdf-force-iterations 4 --sector-size 4096
enc l2_aes128 ntfs --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 20000 --key-size 256
# LUKS1: a criptografia offline só existe no LUKS2; converte depois (sem dm-crypt).
enc l1_xts exfat --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 20000 --hash sha256
"$CS" convert -q --type luks1 "$out/luks_l1_xts.img"
enc l1_essiv fat32 --type luks2 --cipher aes-cbc-essiv:sha256 --key-size 256 --pbkdf pbkdf2 --hash sha1 --pbkdf-force-iterations 20000
"$CS" convert -q --type luks1 "$out/luks_l1_essiv.img"

# Disco GPT com o volume LUKS2 (ext4) na partição 1.
vol="$out/luks_l2_pbkdf2.img"
disk="$out/luks_gpt.img"
size=$(stat -c %s "$vol")
rm -f "$disk"
truncate -s $((size + 4 * 1024 * 1024)) "$disk"
printf 'label: gpt\nstart=2048, size=%d, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4\n' $((size / 512)) | sfdisk -q "$disk"
dd if="$vol" of="$disk" bs=1M seek=1 conv=notrunc status=none
cp "$out/luks_l2_pbkdf2.deleted" "$out/luks_gpt.deleted"
echo "ok $disk"
