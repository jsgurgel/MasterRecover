#!/usr/bin/env bash
# Gera todas as imagens de teste na ordem certa.
set -euo pipefail
cd "$(dirname "$0")"
./gen_images.sh
./gen_deleted.sh
