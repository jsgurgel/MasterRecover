#!/usr/bin/env bash
# Roda um comando; se falhar, publica o fim da saída como anotação do GitHub.
set -uo pipefail
log=$(mktemp)
"$@" 2>&1 | tee "$log"
code=${PIPESTATUS[0]}
if [[ $code -ne 0 ]]; then
  msg=$( { grep -E -A12 "^error|FAILED|panicked|FALHA|PROBLEMA" "$log" | head -60; echo ...; tail -15 "$log"; } | cut -c1-240 | sed 's/%/%25/g' | awk '{printf "%s%%0A",$0}')
  echo "::error title=Falhou: $*::$msg"
fi
exit "$code"
