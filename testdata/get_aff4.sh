#!/usr/bin/env bash
# Baixa as imagens de referência do padrão AFF4 v1.0 (github.com/aff4/ReferenceImages).
# São só dados de teste: não são redistribuídas com o projeto.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p out/aff4; cd out/aff4
B=https://raw.githubusercontent.com/aff4/ReferenceImages/master
for f in AFF4Std/Base-Allocated.aff4 AFF4Std/Base-Linear-AllHashes.aff4 AFF4Std/Base-Linear-ReadError.aff4 AFF4Std/Base-Linear.aff4 \
         AFF4Std/README.txt AFF4Std/Striped/Base-Linear_1.aff4 AFF4Std/Striped/Base-Linear_2.aff4 Errata/Base-ExabyteSparse.aff4 Errata/Base-ExabyteSparse.aff4.README.txt; do
  [[ -s $(basename "$f") ]] || curl -sSfL -o "$(basename "$f")" "$B/$f"
done
sha256sum *.aff4
