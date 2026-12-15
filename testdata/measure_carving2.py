#!/usr/bin/env python3
"""Métrica por formato do carving da Fase 2 (out/carve2.img).
Uso: python3 -I testdata/measure_carving2.py <binário rk>"""
import hashlib, os, subprocess, sys, tempfile
rk = sys.argv[1]; here = os.path.dirname(os.path.abspath(__file__))
truth = [l.split(None, 1) for l in open(os.path.join(here, "out/carve2.truth"))]
with tempfile.TemporaryDirectory() as d:
    subprocess.run([rk, "carve", os.path.join(here, "out/carve2.img"), "--out", d], check=True, capture_output=True)
    got = {}
    for root, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(root, f)
            got[hashlib.sha256(open(p, "rb").read()).hexdigest()] = f
ok = 0
for h, name in truth:
    name = name.strip()
    hit = got.get(h)
    ok += bool(hit)
    print(f"  {'OK ' if hit else 'FALTA'} {name:18} {hit or ''}")
extra = len(got) - ok
print(f"carving2: {ok}/{len(truth)} com hash idêntico; extras: {extra}")
sys.exit(0 if ok == len(truth) else 1)
