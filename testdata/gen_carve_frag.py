#!/usr/bin/env python3
"""Imagem de disco com JPEGs partidos em dois pedaços (lacuna entre eles), para medir o
reparo do carving. Uso: gen_carve_frag.py <pasta de saída>

Gera JPEGs variados com o PIL (qualidade, subamostragem 4:4:4/4:2:2/4:2:0, cinza, tabelas
otimizadas, marcadores de reinício, progressivo) e os grava em blocos de 4 KiB:
  - inteiros (controle);
  - partidos num bloco aleatório, com lacuna de: bytes aleatórios, zeros, texto, o miolo
    de outro JPEG (o caso difícil: a lacuna também "parece" JPEG) ou um JPEG inteiro.
Saída: carve_frag.img e carve_frag.truth (sha256, tipo, nome).
"""
import hashlib
import io
import os
import random
import sys

from PIL import Image, ImageDraw, ImageFilter

BS = 4096
r = random.Random(2024)


def picture(w, h, seed):
    rr = random.Random(seed)
    img = Image.new("RGB", (w, h))
    px = img.load()
    a, b, c = rr.random() * 6, rr.random() * 6, rr.random() * 6
    for y in range(h):
        for x in range(w):
            px[x, y] = (int(127 + 120 * ((x * a + y) % 97) / 97) % 256, (x * 3 + y * int(b + 1)) % 256, (int(c * x) ^ y) % 256)
    d = ImageDraw.Draw(img)
    for _ in range(40):
        x0, y0 = rr.randrange(w), rr.randrange(h)
        d.ellipse([x0, y0, x0 + rr.randrange(10, w // 2), y0 + rr.randrange(10, h // 2)],
                  fill=(rr.randrange(256), rr.randrange(256), rr.randrange(256)))
    noise = Image.effect_noise((w, h), 40).convert("RGB")
    return Image.blend(img, noise, 0.25).filter(ImageFilter.SMOOTH)


def jpeg(i):
    w, h = r.choice([(640, 480), (800, 600), (1024, 768), (1280, 960), (500, 375)])
    img = picture(w, h, i)
    opts = {"quality": r.choice([60, 75, 85, 92, 97])}
    kind = i % 6
    if kind == 1:
        opts["subsampling"] = 0  # 4:4:4
    elif kind == 2:
        opts["subsampling"] = 1  # 4:2:2
    elif kind == 3:
        img = img.convert("L")
    elif kind == 4:
        opts["optimize"] = True
    elif kind == 5:
        opts["restart_marker_blocks"] = r.choice([4, 16, 64])
    buf = io.BytesIO()
    try:
        img.save(buf, "JPEG", **opts)
    except TypeError:
        opts.pop("restart_marker_blocks", None)
        img.save(buf, "JPEG", **opts)
    return buf.getvalue()


def pad(b):
    return b + bytes((-len(b)) % BS)


def text_block(n):
    words = ["casa", "dados", "recuperar", "arquivo", "disco", "relatório", "linha", "valor"]
    out = ""
    while len(out) < n:
        out += r.choice(words) + (" " if r.random() < 0.9 else "\n")
    return out.encode()[:n]


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    disk = bytearray(BS * 16)
    truth = []
    fillers = []
    for i in range(48):
        data = jpeg(i)
        fillers.append(data)
        name = f"j{i:02d}.jpg"
        sha = hashlib.sha256(data).hexdigest()
        if i % 8 == 7:
            truth.append((sha, "inteiro", name, len(disk), 0, 0))
            disk += pad(data)
            continue
        blocks = -(-len(data) // BS)
        cut = r.randrange(max(1, blocks // 5), max(2, blocks * 4 // 5)) * BS
        gap_kind = ["aleatorio", "zeros", "texto", "miolo_jpeg", "jpeg_inteiro"][i % 5]
        gap_blocks = r.randrange(1, 64)
        if gap_kind == "aleatorio":
            gap = r.randbytes(gap_blocks * BS)
        elif gap_kind == "zeros":
            gap = bytes(gap_blocks * BS)
        elif gap_kind == "texto":
            gap = text_block(gap_blocks * BS)
        elif gap_kind == "miolo_jpeg" and len(fillers) > 1:
            other = fillers[r.randrange(len(fillers) - 1)]
            mid = other[len(other) // 3:len(other) // 3 + gap_blocks * BS]
            gap = pad(mid)
        else:
            other = jpeg(1000 + i)
            gap = pad(other)
            truth.append((hashlib.sha256(other).hexdigest(), "inteiro", f"lacuna_{i:02d}.jpg", len(disk) + cut, 0, 0))
        truth.append((sha, f"partido/{gap_kind}", name, len(disk), cut, len(pad(gap))))
        disk += data[:cut] + pad(gap) + pad(data[cut:])
    # Progressivo partido: ainda sem suporte (deve aparecer só o que a estrutura permitir).
    buf = io.BytesIO()
    picture(640, 480, 99).save(buf, "JPEG", quality=85, progressive=True)
    data = buf.getvalue()
    cut = (len(data) // BS // 2) * BS
    truth.append((hashlib.sha256(data).hexdigest(), "partido/progressivo", "prog.jpg", len(disk), cut, 8 * BS))
    disk += data[:cut] + r.randbytes(8 * BS) + pad(data[cut:])
    disk += bytes(BS * 16)
    with open(os.path.join(out, "carve_frag.img"), "wb") as f:
        f.write(disk)
    with open(os.path.join(out, "carve_frag.truth"), "w") as f:
        for sha, kind, name, at, cut, gap in truth:
            f.write(f"{sha} {kind} {name} {at} {cut} {gap}\n")


if __name__ == "__main__":
    main()
