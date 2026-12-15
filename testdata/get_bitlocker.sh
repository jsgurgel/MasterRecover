#!/usr/bin/env bash
# Baixa as imagens BitLocker de exemplo do projeto BitCracker (GPL-2.0; criadas no
# Windows 7, 8 e 10, com senhas conhecidas) para testdata/out/bde. Não dá para criar
# BitLocker no Linux. Só dados: nada é executado; o SHA-256 de cada arquivo é conferido.
# As imagens não entram no repositório.
set -euo pipefail
cd "$(dirname "$0")"
dir=out/bde
mkdir -p "$dir"
base=https://media.githubusercontent.com/media/e-ago/bitcracker/master/Images
while read -r sha name; do
  f="$dir/$name"
  if [[ ! -f "$f" ]] || [[ "$(sha256sum "$f" | cut -d' ' -f1)" != "$sha" ]]; then
    curl -sfL -o "$f.part" "$base/$name"
    [[ "$(sha256sum "$f.part" | cut -d' ' -f1)" == "$sha" ]] || { rm -f "$f.part"; echo "SHA-256 diferente: $name"; exit 1; }
    mv "$f.part" "$f"
  fi
  echo "ok $f"
done <<'LIST'
acda4a437bcc12eeed1de6a90aca23e6d37ab67d457a425ac397ee538c72bf56 imgWin7
e6c40709656e8c50c2813e1acae2dbaa0828ba2ec1cadb9a11ddb248f04f9570 imgWin8
014c4f77c38252c268bdab45717fae86f74f363e3876db210635dd42a4d1978c imgWin10Compat.vhd
f13dfd86c6d7ff3e604c544dd9c1f9724f1a01bd09c91b329bdb44ee3f524a39 imgWin10NotCompat.vhd
fbe90872f4cc9b8fc5ecf2dc337740ab2c687e19981dc71bf61764227352c483 imgWin10NotCompatLongPsw.vhd
LIST
