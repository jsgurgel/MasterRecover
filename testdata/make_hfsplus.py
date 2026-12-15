#!/usr/bin/env python3
"""Cria um volume HFS+ vazio (sem journal), com a pasta-raiz do usuário atual.

Uso: make_hfsplus.py <imagem> <tamanho em MiB> [rótulo]

Serve só para os testes: o driver hfsplus do Linux monta o volume, grava e exclui os
arquivos. Estrutura (big-endian, blocos de 4 KiB):
  bloco 0          cabeçalho do volume (em 1024)
  bloco 1..        arquivo de alocação (bitmap)
  depois           árvore de extents (4 nós) e catálogo (256 nós)
  último bloco     cabeçalho reserva (em fim - 1024)
"""
import os
import struct
import sys
import time

BS = 4096
NODE = 4096
HFS_EPOCH = 2082844800  # 1904-01-01 -> 1970-01-01


def fork(logical, blocks, start):
    ext = struct.pack(">II", start, blocks) + b"\0" * 8 * 7
    return struct.pack(">QII", logical, BS * blocks, blocks) + ext


def header_node(depth, root, leaf_records, first, last, max_key, total, used_nodes, attrs):
    desc = struct.pack(">IIbBHH", 0, 0, 1, 0, 3, 0)
    hdr = struct.pack(
        ">HIIIIHHIIHIBBI",
        depth, root, leaf_records, first, last, NODE, max_key, total, total - used_nodes, 0,
        NODE * total, 0, 0, attrs,
    ) + b"\0" * 64
    assert len(hdr) == 106
    user = b"\0" * 128
    map_len = NODE - 14 - 106 - 128 - 8
    bitmap = bytearray(map_len)
    for n in range(used_nodes):
        bitmap[n // 8] |= 0x80 >> (n % 8)
    node = bytearray(desc + hdr + user + bitmap)
    node += b"\0" * (NODE - len(node))
    offs = [14, 120, 248, 248 + map_len]
    for i, o in enumerate(offs):
        struct.pack_into(">H", node, NODE - 2 * (i + 1), o)
    return bytes(node)


def name16(s):
    u = s.encode("utf-16-be")
    return struct.pack(">H", len(u) // 2) + u


def cat_key(parent, name):
    body = struct.pack(">I", parent) + name16(name)
    return struct.pack(">H", len(body)) + body


def main():
    path, mib = sys.argv[1], int(sys.argv[2])
    label = sys.argv[3] if len(sys.argv) > 3 else "RKHFS"
    total = mib * 1024 * 1024 // BS
    alloc_blocks = -(-total // (8 * BS))
    ext_nodes, cat_nodes = 4, 256
    alloc_start = 1
    ext_start = alloc_start + alloc_blocks
    cat_start = ext_start + ext_nodes
    first_free = cat_start + cat_nodes
    used = set(range(0, first_free)) | {total - 1}
    now = int(time.time()) + HFS_EPOCH
    uid, gid = os.getuid(), os.getgid()

    img = bytearray(total * BS)
    # Bitmap de alocação.
    for b in used:
        img[alloc_start * BS + b // 8] |= 0x80 >> (b % 8)
    # Árvore de extents vazia.
    img[ext_start * BS:ext_start * BS + NODE] = header_node(0, 0, 0, 0, 0, 10, ext_nodes, 1, 2)
    # Catálogo: cabeçalho + uma folha com a pasta-raiz e a linha (thread) dela.
    img[cat_start * BS:cat_start * BS + NODE] = header_node(1, 1, 2, 1, 1, 516, cat_nodes, 2, 6)
    perms = struct.pack(">IIBBHI", uid, gid, 0, 0, 0o40755, 0)
    folder = struct.pack(">hHII", 1, 0, 0, 2) + struct.pack(">IIIII", now, now, now, now, 0)
    folder += perms + b"\0" * 32 + struct.pack(">II", 0, 0)
    assert len(folder) == 88
    thread = struct.pack(">hhI", 3, 0, 1) + name16(label)
    recs = [cat_key(1, label) + folder, cat_key(2, "") + thread]
    leaf = bytearray(struct.pack(">IIbBHH", 0, 0, -1, 1, len(recs), 0))
    offs = []
    for r in recs:
        offs.append(len(leaf))
        leaf += r
    offs.append(len(leaf))
    leaf += b"\0" * (NODE - len(leaf))
    for i, o in enumerate(offs):
        struct.pack_into(">H", leaf, NODE - 2 * (i + 1), o)
    img[(cat_start + 1) * BS:(cat_start + 2) * BS] = leaf

    vh = bytearray(512)
    struct.pack_into(">HHI4sI", vh, 0, 0x482B, 4, 0x100, b"10.0", 0)
    struct.pack_into(">IIII", vh, 16, now, now, 0, now)
    struct.pack_into(">II", vh, 32, 0, 0)  # arquivos, pastas (sem contar a raiz)
    struct.pack_into(">IIII", vh, 40, BS, total, total - len(used), first_free)
    struct.pack_into(">IIIIQ", vh, 56, 65536, 65536, 16, 0, 1)
    vh[112:192] = fork(alloc_blocks * BS, alloc_blocks, alloc_start)
    vh[192:272] = fork(ext_nodes * NODE, ext_nodes, ext_start)
    vh[272:352] = fork(cat_nodes * NODE, cat_nodes, cat_start)
    img[1024:1536] = vh
    img[total * BS - 1024:total * BS - 512] = vh
    with open(path, "wb") as f:
        f.write(img)


if __name__ == "__main__":
    main()
