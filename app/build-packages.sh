#!/usr/bin/env bash
# Gera o pacote Linux (.deb). Uso: app/build-packages.sh
set -euo pipefail
cd "$(dirname "$0")/.."
TRIPLE=$(rustc -vV | sed -n 's/^host: //p')
cargo build --release -p rk-engine --bin rk-helper
mkdir -p app/src-tauri/binaries
install -m 0755 target/release/rk-helper "app/src-tauri/binaries/rk-helper-$TRIPLE"
cd app/src-tauri
cargo tauri build --bundles deb --config tauri.bundle.conf.json
