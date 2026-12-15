#!/usr/bin/env python3
"""Arquivos de teste montados à mão (não há gerador livre disponível):
RAR 5 (arquivo "armazenado"), DOC no formato OLE2 v3 e MIDI.
São estruturalmente válidos para os parsers de carving; não substituem amostras reais.
Uso: make_synthetic.py <pasta>"""
import struct, sys, zlib, os, random

out = sys.argv[1]
rnd = random.Random(99)

# ---------------------------------------------------------------- RAR 5
def vint(n):
    b = bytearray()
    while True:
        x = n & 0x7F; n >>= 7
        b.append(x | (0x80 if n else 0))
        if not n: return bytes(b)

def block(body, data=b""):
    hs = vint(len(body))
    return struct.pack("<I", zlib.crc32(hs + body)) + hs + body + data

payload = bytes(rnd.getrandbits(8) for _ in range(3000))
name = b"dados.bin"
main = block(vint(1) + vint(0) + vint(0))                       # tipo 1, flags 0, flags do arquivo 0
fbody = (vint(2) + vint(0x02) + vint(len(payload))               # tipo 2, tem dados, tamanho
         + vint(0) + vint(len(payload)) + vint(0o644)            # flags do arquivo, tamanho, atributos
         + vint(0) + vint(1) + vint(len(name)) + name)           # compressão "armazenado", SO unix, nome
end = block(vint(5) + vint(0) + vint(0))
open(os.path.join(out, "pacote.rar"), "wb").write(b"Rar!\x1a\x07\x01\x00" + main + block(fbody, payload) + end)

# ---------------------------------------------------------------- OLE2 (DOC)
SS = 512
FREE, END, FATSECT, NOSTREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
stream = bytes(rnd.getrandbits(8) for _ in range(6000))
nsec = (len(stream) + SS - 1) // SS
fat = [FATSECT, END] + [i + 1 for i in range(2, 2 + nsec - 1)] + [END]
fat += [FREE] * (SS // 4 - len(fat))
hdr = bytearray(512)
hdr[0:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
struct.pack_into("<HHHHH", hdr, 24, 0x3E, 3, 0xFFFE, 9, 6)
struct.pack_into("<IIIIIIIII", hdr, 40, 0, 1, 1, 0, 4096, END, 0, END, 0)
struct.pack_into("<I", hdr, 76, 0)
for i in range(1, 109): struct.pack_into("<I", hdr, 76 + 4 * i, FREE)
def dirent(name, typ, child, start, size):
    e = bytearray(128)
    u = (name + "\0").encode("utf-16-le")
    e[0:len(u)] = u
    struct.pack_into("<HBB", e, 64, len(u), typ, 1)
    struct.pack_into("<III", e, 68, NOSTREAM, NOSTREAM, child)
    struct.pack_into("<II", e, 116, start, size)
    return bytes(e)
d = dirent("Root Entry", 5, 1, END, 0) + dirent("WordDocument", 2, NOSTREAM, 2, len(stream))
d += b"\0" * (SS - len(d))
body = stream + b"\0" * (nsec * SS - len(stream))
open(os.path.join(out, "carta.doc"), "wb").write(bytes(hdr) + struct.pack("<128I", *fat) + d + body)

# ---------------------------------------------------------------- MIDI
events = b""
for note in (60, 62, 64, 65, 67):
    events += b"\x00\x90" + bytes([note, 100]) + b"\x60\x80" + bytes([note, 0])
events += b"\x00\xFF\x2F\x00"
open(os.path.join(out, "melodia.mid"), "wb").write(
    b"MThd" + struct.pack(">IHHH", 6, 0, 1, 96) + b"MTrk" + struct.pack(">I", len(events)) + events)
