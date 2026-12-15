#!/usr/bin/env python3
"""Gera um corpus determinístico de arquivos com conteúdo conhecido (ground truth).

Uso: make_corpus.py <pasta_saida>
Sem dependências externas. O mesmo comando sempre gera os mesmos bytes.
"""
import hashlib, os, random, struct, sys, zlib

def png(w, h, seed):
    r = random.Random(seed)
    raw = b"".join(b"\x00" + bytes(r.randrange(256) for _ in range(w * 3)) for _ in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def pdf(seed):
    """PDF mínimo válido (objetos, xref, trailer, startxref)."""
    text = "Relatorio %d " % seed + "x" * (800 + seed * 37)
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
    ]
    out = "%PDF-1.4\n"; offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out)); out += f"{i} 0 obj\n{o}\nendobj\n"
    x = len(out)
    out += f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n" + "".join(f"{o:010d} 00000 n \n" for o in offs)
    out += f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n"
    return out.encode()

def jpeg(w, h, seed):
    """JPEG real via Pillow (se disponível); senão None."""
    try:
        from PIL import Image
    except ImportError:
        return None
    import io
    r = random.Random(seed)
    img = Image.new("RGB", (w, h))
    img.putdata([(r.randrange(256), (x * 3) % 256, (x * 7) % 256) for x in range(w * h)])
    b = io.BytesIO(); img.save(b, "JPEG", quality=85); return b.getvalue()

def gif(seed):
    try:
        from PIL import Image
    except ImportError:
        return None
    import io
    r = random.Random(seed)
    img = Image.new("P", (80, 60)); img.putdata([r.randrange(16) for _ in range(80 * 60)])
    b = io.BytesIO(); img.save(b, "GIF"); return b.getvalue()

def bmp(w, h, seed):
    r = random.Random(seed)
    row = (w * 3 + 3) & ~3
    pix = b"".join(bytes(r.randrange(256) for _ in range(w * 3)) + b"\0" * (row - w * 3) for _ in range(h))
    hdr = struct.pack("<2sIHHI", b"BM", 54 + len(pix), 0, 0, 54)
    dib = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
    return hdr + dib + pix

def docx(seed):
    import io, zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document>" + "texto " * (200 + seed) + "</w:document>")
    return b.getvalue()

def wav(seed):
    import io, wave
    r = random.Random(seed); b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000)
        w.writeframes(bytes(r.randrange(256) for _ in range(16000)))
    return b.getvalue()

def sqlite_db(seed):
    import sqlite3, tempfile
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "x.db"); c = sqlite3.connect(p)
        c.execute("create table t(a, b)")
        c.executemany("insert into t values (?, ?)", [(i, "linha %d" % i * 3) for i in range(500 + seed)])
        c.commit(); c.close()
        return open(p, "rb").read()

def main():
    out = sys.argv[1]
    files = {
        "docs/leia-me.txt": ("Arquivo de teste do MasterRecover.\n" * 50).encode(),
        "docs/relatorio.pdf": pdf(1),
        "docs/antigo/contrato.pdf": pdf(2),
        "fotos/praia.png": png(64, 48, 1),
        "fotos/viagem/montanha.png": png(128, 96, 2),
        "fotos/viagem/rio.png": png(200, 150, 3),
        "dados/aleatorio.bin": random.Random(7).randbytes(300_000),
        "dados/pequeno.bin": b"\x01\x02\x03",   # residente no NTFS / inline em ext4
        "docs/planilha/notas.docx": docx(1),
        "docs/planilha/agenda.sqlite": sqlite_db(1),
        "midia/bip.wav": wav(1),
        "fotos/quadro.bmp": bmp(40, 30, 4),
    }
    for k, v in {"fotos/viagem/praia2.jpg": jpeg(160, 120, 5), "fotos/selfie.jpg": jpeg(320, 240, 6), "fotos/anim.gif": gif(7)}.items():
        if v is not None:
            files[k] = v
    lines = []
    for rel, data in sorted(files.items()):
        p = os.path.join(out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
    with open(os.path.join(out, "..", "corpus.sha256"), "w") as f:
        f.write("\n".join(lines) + "\n")

if __name__ == "__main__":
    main()
