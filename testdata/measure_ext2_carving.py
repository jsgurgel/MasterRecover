#!/usr/bin/env python3
"""ext2 (sem journal): os excluídos só voltam pelo carving. Mede quantos com hash idêntico.
Uso: python3 -I testdata/measure_ext2_carving.py <binário rk>"""
import hashlib, os, subprocess, sys, tempfile
rk = sys.argv[1]; out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
want = {}
for l in open(os.path.join(out, "corpus.sha256")):
    h, p = l.split(None, 1); want[p.strip().lstrip("./")] = h
dele = [l.strip() for l in open(os.path.join(out, "ext2_delete.deleted"))]
with tempfile.TemporaryDirectory() as d:
    subprocess.run([rk, "carve", os.path.join(out, "ext2_delete.img"), "--out", d], check=True, capture_output=True)
    got = {hashlib.sha256(open(os.path.join(r, f), "rb").read()).hexdigest() for r, _, fs in os.walk(d) for f in fs}
ok = [p for p in dele if want.get(p) in got]
print(f"ext2 por carving: {len(ok)}/{len(dele)} com hash idêntico; faltando: {sorted(set(dele) - set(ok))}")
