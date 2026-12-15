#!/usr/bin/env python3
"""Gera conjuntos de RAID e LVM em out/raid/ a partir de imagens já geradas.

Sem root não dá para usar mdadm/lvcreate, então os membros são escritos aqui seguindo o
formato em disco documentado (md_p.h e raid5.c do kernel; formato texto e rótulo do
LVM2). Os cabeçalhos gerados são conferidos com ferramentas independentes (`file -s`
para o md, `pvck --dump` para o LVM) por measure_raid.sh. O volume montado tem de ser
idêntico, byte a byte, à imagem de origem.

Uso: python3 -I gen_raid.py   (dentro de testdata/)
"""
import hashlib
import os
import struct
import sys
import zlib

OUT = "out/raid"
MAGIC = 0xA92B4EFC


def chunks_of(data, c):
    return [data[i:i + c] for i in range(0, len(data), c)]


def xor(blocks):
    out = bytearray(len(blocks[0]))
    for b in blocks:
        for i, v in enumerate(b):
            out[i] ^= v
    return bytes(out)


def xor_fast(blocks):
    n = len(blocks[0])
    acc = 0
    for b in blocks:
        acc ^= int.from_bytes(b, "little")
    return acc.to_bytes(n, "little")


# GF(2^8) para a síndrome Q do RAID 6 (polinômio 0x11d, gerador 2).
EXP = [0] * 512
LOG = [0] * 256
x = 1
for i in range(255):
    EXP[i] = x
    LOG[x] = i
    x <<= 1
    if x & 0x100:
        x ^= 0x11D
for i in range(255, 512):
    EXP[i] = EXP[i - 255]


import numpy as np  # noqa: E402

# MUL[g][v] = g·v no GF(2^8).
MUL = np.zeros((256, 256), dtype=np.uint8)
for g in range(1, 256):
    for v in range(1, 256):
        MUL[g, v] = EXP[LOG[g] + LOG[v]]


def q_syndrome(blocks):
    out = np.zeros(len(blocks[0]), dtype=np.uint8)
    for k, b in enumerate(blocks):
        out ^= MUL[EXP[k]][np.frombuffer(b, dtype=np.uint8)]
    return out.tobytes()


def stripe_map(level, layout, n, stripe):
    """Para uma faixa: (lista dos discos de dados em ordem, disco P, disco Q)."""
    if level in (4, 5):
        if layout == "pn":
            p = n - 1
            return list(range(n - 1)), p, None
        if layout == "p0":
            return list(range(1, n)), 0, None
        if layout in ("la", "ls"):
            p = n - 1 - (stripe % n)
        else:
            p = stripe % n
        if layout in ("la", "ra"):
            return [d for d in range(n) if d != p], p, None
        return [(p + 1 + i) % n for i in range(n - 1)], p, None
    if level == 6:
        if layout == "la":
            p = n - 1 - (stripe % n)
            if p == n - 1:
                return list(range(1, n - 1)), p, 0
            return [d for d in range(n) if d not in (p, p + 1)], p, p + 1
        if layout == "ls":
            p = n - 1 - (stripe % n)
            q = (p + 1) % n
            return [(p + 2 + i) % n for i in range(n - 2)], p, q
    raise ValueError((level, layout))


def stripe_members(src, level, layout, n, chunk):
    """Distribui `src` nos membros; devolve a lista de bytes de cada membro."""
    par = {0: 0, 4: 1, 5: 1, 6: 2}[level]
    dd = n - par
    cs = chunks_of(src, chunk)
    stripes = (len(cs) + dd - 1) // dd
    disks = [bytearray(stripes * chunk) for _ in range(n)]
    for s in range(stripes):
        data = [cs[s * dd + i] if s * dd + i < len(cs) else bytes(chunk) for i in range(dd)]
        data = [d.ljust(chunk, b"\0") for d in data]
        if level == 0:
            for i, d in enumerate(data):
                disks[i][s * chunk:(s + 1) * chunk] = d
            continue
        order, p, q = stripe_map(level, layout, n, s)
        for disk, d in zip(order, data):
            disks[disk][s * chunk:(s + 1) * chunk] = d
        disks[p][s * chunk:(s + 1) * chunk] = xor_fast(data)
        if q is not None:
            # Ordem da síndrome no md: começa no disco depois de Q (raid6_d0 do kernel).
            by_disk = dict(zip(order, data))
            synd = [by_disk[(q + 1 + i) % n] for i in range(n) if (q + 1 + i) % n not in (p, q)]
            disks[q][s * chunk:(s + 1) * chunk] = q_syndrome(synd)
    return [bytes(d) for d in disks]


def raid10_members(src, n, chunk, copies=2):
    cs = chunks_of(src, chunk)
    rows = (len(cs) * copies + n - 1) // n
    disks = [bytearray(rows * chunk) for _ in range(n)]
    for v, c in enumerate(cs):
        for j in range(copies):
            g = v * copies + j
            disks[g % n][(g // n) * chunk:(g // n + 1) * chunk] = c.ljust(chunk, b"\0")
    return [bytes(d) for d in disks]


def sb1(level, layout, chunk, n, role, used, data_offset, data_size, super_offset, name, uuid, events=10):
    b = bytearray(4096)
    struct.pack_into("<IIII", b, 0, MAGIC, 1, 0, 0)
    b[16:32] = uuid
    b[32:32 + len(name)] = name.encode()
    struct.pack_into("<Q", b, 64, 1700000000)
    struct.pack_into("<iIQII", b, 72, level, layout, used // 512, chunk // 512, n)
    struct.pack_into("<QQQQ", b, 128, data_offset // 512, data_size // 512, super_offset // 512, 0)
    struct.pack_into("<I", b, 160, role)
    b[168:184] = bytes((role * 17 + i) & 0xFF for i in range(16))
    struct.pack_into("<QQQ", b, 192, 1700000001, events, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<I", b, 220, n)
    for i in range(n):
        struct.pack_into("<H", b, 256 + 2 * i, i)
    end = 256 + 2 * n
    s = sum(struct.unpack_from("<%dI" % (end // 4), b, 0))
    if end % 4:
        s += struct.unpack_from("<H", b, end - 2)[0]
    struct.pack_into("<I", b, 216, ((s & 0xFFFFFFFF) + (s >> 32)) & 0xFFFFFFFF)
    return bytes(b)


def sb090(level, layout, chunk, n, role, used, uuid):
    w = [0] * 1024
    w[0], w[1], w[2], w[3] = MAGIC, 0, 90, 0
    u = struct.unpack("<4I", uuid)
    w[5], w[13], w[14], w[15] = u
    w[6] = 1700000000
    w[7] = level & 0xFFFFFFFF
    w[8] = used // 1024
    w[9] = n
    w[10] = n
    w[32] = 1700000001
    w[34] = w[35] = n
    w[39], w[40] = 10, 0
    w[64], w[65] = layout, chunk
    for i in range(n):
        w[128 + 32 * i: 128 + 32 * i + 5] = [i, 8, 16 * i, i, 6]
    w[992:997] = [role, 8, 16 * role, role, 6]
    s = sum(w)
    w[38] = ((s & 0xFFFFFFFF) + (s >> 32)) & 0xFFFFFFFF
    return struct.pack("<1024I", *w)


def write_member(path, size, parts):
    """Arquivo esparso de `size` bytes com `parts` = [(offset, bytes)]."""
    with open(path, "wb") as f:
        f.truncate(size)
        for off, data in parts:
            f.seek(off)
            # Pula blocos de zeros (esparso).
            for i in range(0, len(data), 1 << 16):
                blk = data[i:i + (1 << 16)]
                if blk.strip(b"\0"):
                    f.seek(off + i)
                    f.write(blk)


def expected(d, src, level, n, per):
    """Hash esperado do volume montado: a origem mais os zeros que completam a última faixa."""
    data = {0: n, 4: n - 1, 5: n - 1, 6: n - 2}.get(level)
    virt = data * per if data else len(src)
    if level == 10:
        virt = per * n // 2
    h = hashlib.sha256(src)
    h.update(bytes(max(0, virt - len(src))))
    open(os.path.join(d, "expected.sha256"), "w").write(h.hexdigest() + "\n")


def md_set(name, src_img, level, layout_name, n, chunk, version="1.2", omit=(), stale=()):
    src = open(src_img, "rb").read()
    md_layout = {"la": 0, "ra": 1, "ls": 2, "rs": 3, "p0": 4, "pn": 5}.get(layout_name, 0)
    if level == 10:
        members = raid10_members(src, n, chunk)
        md_layout = 0x102  # near=2, far=1
    elif level == 1:
        members = [src] * n
    elif level == -1:
        half = len(src) // n
        members = [src[i * half:(i + 1) * half] for i in range(n)]
    else:
        members = stripe_members(src, level, layout_name, n, chunk)
    per = max(len(m) for m in members)
    uuid = bytes((i * 31 + len(name)) & 0xFF for i in range(16))
    d = os.path.join(OUT, name)
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        os.remove(os.path.join(d, f))
    for role, data in enumerate(members):
        if role in omit:
            continue
        ev = 5 if role in stale else 10
        if version == "1.2":
            off = 1 << 20
            # Linear usa o membro inteiro: sem sobra no fim.
            size = off + per + (0 if level == -1 else 1 << 20)
            sb = sb1(level, md_layout, chunk, n, role, 0 if level == -1 else per, off, size - off, 4096, "mr:" + name, uuid, ev)
            parts = [(4096, sb), (off, data)]
        elif version == "1.0":
            size = per + (1 << 20)
            sectors = size // 512
            at = ((sectors - 16) & ~7) * 512
            sb = sb1(level, md_layout, chunk, n, role, per, 0, at, at, "mr:" + name, uuid, ev)
            parts = [(0, data), (at, sb)]
        else:
            size = per + (256 << 10)
            at = (size & ~0xFFFF) - 0x10000
            sb = sb090(level, md_layout, chunk, n, role, per, uuid)
            parts = [(0, data), (at, sb)]
        write_member(os.path.join(d, "d%d.img" % role), size, parts)
    open(os.path.join(d, "source"), "w").write(src_img + "\n")
    expected(d, src, level, n, per)
    print("%-16s %s, %d membros%s" % (name, src_img, n, " (sem %s)" % list(omit) if omit else ""))


def raw_set(name, src_img, level, layout_name, n, chunk):
    src = open(src_img, "rb").read()
    if level == 10:
        members = raid10_members(src, n, chunk)
    else:
        members = stripe_members(src, level, layout_name, n, chunk)
    d = os.path.join(OUT, name)
    os.makedirs(d, exist_ok=True)
    for i, m in enumerate(members):
        write_member(os.path.join(d, "d%d.img" % i), len(m), [(0, m)])
    open(os.path.join(d, "source"), "w").write(src_img + "\n")
    expected(d, src, level, n, len(members[0]))
    with open(os.path.join(d, "params"), "w") as f:
        f.write("%d %s %d\n" % (level, layout_name, chunk))
    print("%-16s %s, %d membros, sem metadados" % (name, src_img, n))


# ------------------------------------------------------------------ LVM

def lvm_crc(b):
    return zlib.crc32(b, 0xF597A6CF ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def uuid32(seed):
    a = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(a[(seed * 7 + i * 13) % len(a)] for i in range(32))


def dashed(u):
    p = [6, 4, 4, 4, 4, 4, 6]
    out, i = [], 0
    for k in p:
        out.append(u[i:i + k])
        i += k
    return "-".join(out)


def lvm_set():
    ext = 1 << 20  # extent de 1 MiB
    pe_start = 1 << 20
    mda = 4096
    mda_size = pe_start - mda
    npv = 3
    pe_count = 200
    pvsize = pe_start + pe_count * ext
    fat = open("out/fat32_delete.img", "rb").read()
    ext4 = open("out/ext4_delete.img", "rb").read()
    ntfs = open("out/ntfs_delete.img", "rb").read()
    pvs = [bytearray() for _ in range(npv)]
    regions = [[] for _ in range(npv)]  # (offset, bytes)

    def put(pv, pe, data):
        regions[pv].append((pe_start + pe * ext, data))

    # "dados": linear em dois segmentos (pv0 pe 10..41, pv1 pe 0..31).
    put(0, 10, fat[:32 * ext])
    put(1, 0, fat[32 * ext:])
    # "faixas": 2 faixas de 64 KiB, 32 extents em cada (pv0 pe 50, pv1 pe 50).
    st = 64 << 10
    a, b = bytearray(), bytearray()
    for i, c in enumerate(chunks_of(ext4, st)):
        (a if i % 2 == 0 else b).extend(c)
    put(0, 50, bytes(a))
    put(1, 50, bytes(b))
    # "r5": raid5_ls com 3 imagens de 33 extents (1 extent de espaço de reshape no
    # início, data_offset no superbloco do dm-raid) e 3 rmeta de 1 extent.
    imgs = stripe_members(ntfs, 5, "ls", 3, 64 << 10)
    for i in range(3):
        put(i, 100, bytes(ext) + imgs[i])
        sb = bytearray(4096)
        struct.pack_into("<IIII", sb, 0, 0x64526D44, 1, 3, i)
        struct.pack_into("<III", sb, 48, 5, 2, 128)
        struct.pack_into("<Q", sb, 84, ext // 512)
        put(i, 99, bytes(sb))
    pv_ids = [uuid32(i + 1) for i in range(npv)]
    lv_text = """
dados {
id = "%s"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = 2

segment1 {
start_extent = 0
extent_count = 32

type = "striped"
stripe_count = 1	# linear

stripes = [
"pv0", 10
]
}
segment2 {
start_extent = 32
extent_count = 32

type = "striped"
stripe_count = 1	# linear

stripes = [
"pv1", 0
]
}
}

faixas {
id = "%s"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = 1

segment1 {
start_extent = 0
extent_count = 64

type = "striped"
stripe_count = 2
stripe_size = 128

stripes = [
"pv0", 50,
"pv1", 50
]
}
}

r5 {
id = "%s"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
segment_count = 1

segment1 {
start_extent = 0
extent_count = 64

type = "raid5_ls"
device_count = 3
stripe_size = 128
region_size = 4096

raids = [
"r5_rmeta_0", "r5_rimage_0",
"r5_rmeta_1", "r5_rimage_1",
"r5_rmeta_2", "r5_rimage_2"
]
}
}
""" % (dashed(uuid32(50)), dashed(uuid32(51)), dashed(uuid32(52)))
    for i in range(3):
        lv_text += """
r5_rmeta_%d {
id = "%s"
status = ["READ", "WRITE"]
flags = []
segment_count = 1

segment1 {
start_extent = 0
extent_count = 1

type = "striped"
stripe_count = 1

stripes = [
"pv%d", 99
]
}
}

r5_rimage_%d {
id = "%s"
status = ["READ", "WRITE"]
flags = []
segment_count = 1

segment1 {
start_extent = 0
extent_count = 33

type = "striped"
stripe_count = 1

stripes = [
"pv%d", 100
]
}
}
""" % (i, dashed(uuid32(60 + i)), i, i, dashed(uuid32(70 + i)), i)
    pv_text = "".join("""
pv%d {
id = "%s"
device = "/dev/sd%s"

status = ["ALLOCATABLE"]
flags = []
dev_size = %d
pe_start = %d
pe_count = %d
}
""" % (i, dashed(pv_ids[i]), "bcd"[i], pvsize // 512, pe_start // 512, pe_count) for i in range(npv))
    text = ("""mrvg {
id = "%s"
seqno = 7
format = "lvm2"
status = ["RESIZEABLE", "READ", "WRITE"]
flags = []
extent_size = %d
max_lv = 0
max_pv = 0
metadata_copies = 0

physical_volumes {
%s
}

logical_volumes {
%s
}

}
# Generated by gen_raid.py

contents = "Text Format Volume Group"
version = 1

description = ""

creation_host = "testdata"
creation_time = 1700000000
""" % (dashed(uuid32(99)), ext // 512, pv_text, lv_text)).encode() + b"\0"
    tlen = len(text) - 1
    d = os.path.join(OUT, "lvm")
    os.makedirs(d, exist_ok=True)
    for i in range(npv):
        label = bytearray(512)
        label[0:8] = b"LABELONE"
        struct.pack_into("<Q", label, 8, 1)
        struct.pack_into("<I", label, 20, 32)
        label[24:32] = b"LVM2 001"
        ph = 32
        label[ph:ph + 32] = pv_ids[i].encode()
        struct.pack_into("<Q", label, ph + 32, pvsize)
        struct.pack_into("<QQQQ", label, ph + 40, pe_start, 0, 0, 0)
        struct.pack_into("<QQQQ", label, ph + 72, mda, mda_size, 0, 0)
        struct.pack_into("<I", label, 16, lvm_crc(bytes(label[20:512])))
        hdr = bytearray(512)
        hdr[4:20] = b" LVM2 x[5A%r0N*>"
        struct.pack_into("<IQQ", hdr, 20, 1, mda, mda_size)
        struct.pack_into("<QQII", hdr, 40, 512, tlen, lvm_crc(text[:tlen]), 0)
        struct.pack_into("<I", hdr, 0, lvm_crc(bytes(hdr[4:512])))
        parts = [(512, bytes(label)), (mda, bytes(hdr)), (mda + 512, text)] + regions[i]
        write_member(os.path.join(d, "pv%d.img" % i), pvsize, parts)
    print("lvm              3 PVs: dados (linear, 2 segmentos), faixas (2 x 64 KiB), r5 (raid5_ls)")


def main():
    os.makedirs(OUT, exist_ok=True)
    md_set("md_r5_ls", "out/ntfs_delete.img", 5, "ls", 3, 64 << 10)
    md_set("md_r5_degr", "out/ntfs_delete.img", 5, "la", 4, 128 << 10, omit=(2,))
    md_set("md_r5_stale", "out/fat32_delete.img", 5, "rs", 3, 32 << 10, stale=(0,))
    md_set("md_r0_v10", "out/ext4_delete.img", 0, "ls", 2, 32 << 10, version="1.0")
    md_set("md_r1_v090", "out/fat32_delete.img", 1, "ls", 2, 64 << 10, version="0.90")
    md_set("md_r6_la", "out/xfs_delete.img", 6, "la", 4, 128 << 10, omit=(1,))
    md_set("md_r6_ls", "out/ext4_delete.img", 6, "ls", 5, 64 << 10)
    md_set("md_r10", "out/ext4_delete.img", 10, "ls", 4, 64 << 10)
    md_set("md_r4", "out/fat32_delete.img", 4, "pn", 3, 16 << 10)
    md_set("md_linear", "out/ntfs_delete.img", -1, "ls", 2, 64 << 10)
    raw_set("raw_r5_la", "out/ntfs_delete.img", 5, "la", 4, 128 << 10)
    raw_set("raw_r5_rs", "out/ext4_delete.img", 5, "rs", 3, 64 << 10)
    raw_set("raw_r0_gpt", "out/disk_gpt.img", 0, "ls", 3, 16 << 10)
    raw_set("raw_r0_fat", "out/fat32_delete.img", 0, "ls", 2, 256 << 10)
    raw_set("raw_r6_ls", "out/ntfs_delete.img", 6, "ls", 5, 64 << 10)
    raw_set("raw_r10", "out/fat32_delete.img", 10, "ls", 4, 32 << 10)
    lvm_set()


if __name__ == "__main__":
    sys.exit(main())
