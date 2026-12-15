#!/usr/bin/env bash
# Mede o reparo de JPEG partido em dois (gen_carve_frag.py): quantos voltam com hash
# idêntico, por tipo de lacuna, e quantos JPEGs extras (que não existem) aparecem.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
[[ -f out/carve_frag.img ]] || python3 gen_carve_frag.py out
dest=$(mktemp -d)
trap 'rm -rf "$dest"' EXIT
"$RK" carve out/carve_frag.img --out "$dest" >/dev/null 2>&1 || true
find "$dest" -type f -name '*.jpg' -exec sha256sum {} + | cut -d' ' -f1 | sort -u > "$dest/got"
[[ -n "${KEEP:-}" ]] && cp -r "$dest" "$KEEP"
python3 - "$dest/got" out/carve_frag.truth <<'EOF'
import sys, collections
got = set(open(sys.argv[1]).read().split())
total, ok = collections.Counter(), collections.Counter()
want = set()
for line in open(sys.argv[2]):
    sha, kind, name = line.split()[:3]
    want.add(sha)
    total[kind] += 1
    ok[kind] += sha in got
for k in sorted(total):
    print(f"  {k:22s} {ok[k]}/{total[k]}")
frag = [k for k in total if k.startswith("partido/") and k != "partido/progressivo"]
print(f"JPEG partido (sequencial): {sum(ok[k] for k in frag)}/{sum(total[k] for k in frag)}; "
      f"inteiros: {ok['inteiro']}/{total['inteiro']}; extras (hash que não existe): {len(got - want)}")
EOF
