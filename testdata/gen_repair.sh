#!/usr/bin/env bash
# Vídeos e documentos para o reparo (`rk repair`): cada caso tem o original (a resposta),
# a versão danificada e, nos vídeos, uma referência com outro conteúdo e o mesmo codec.
# Precisa de ffmpeg; LibreOffice e zip são usados nos documentos.
set -euo pipefail
cd "$(dirname "$0")"
D=out/repair; rm -rf "$D"; mkdir -p "$D"
ff() { ffmpeg -hide_banner -loglevel error -y "$@"; }
# nome, extensão, opções de codificação
video() {
  local n=$1 e=$2; shift 2
  ff -f lavfi -i "testsrc2=s=640x360:r=30:d=12" -f lavfi -i "aevalsrc='0.3*sin(2*PI*(300+200*t)*t)+0.1*random(0)|0.3*sin(2*PI*700*t)*sin(3*t)':s=48000:d=12" "$@" "$D/$n.good.$e"
  ff -f lavfi -i "mandelbrot=s=640x360:r=30" -f lavfi -i "sine=f=440:r=48000" -t 4 -ac 2 "$@" "$D/$n.ref.$e"
  # Sem índice: corta o `moov`, que o ffmpeg grava no fim, e zera o tamanho do `mdat`,
  # como fica quando a gravação é interrompida.
  python3 -I - "$D/$n.good.$e" "$D/$n.bad.$e" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
at = 0
while at + 8 <= len(d):
    size, kind = struct.unpack(">I4s", d[at:at + 8])
    if size == 1:
        size = struct.unpack(">Q", d[at + 8:at + 16])[0]
    if kind == b"mdat":
        d[at:at + 4] = b"\0\0\0\0"
    if kind == b"moov":
        break
    at += size
assert kind == b"moov"
open(sys.argv[2], "wb").write(d[:at])
PY
}
A=(-c:a aac -b:a 128k)
video h264_b mp4 -c:v libx264 -preset veryfast -bf 3 -g 48 -pix_fmt yuv420p "${A[@]}"
video h264_nob mp4 -c:v libx264 -preset veryfast -tune zerolatency -pix_fmt yuv420p -c:a aac -b:a 96k -ac 1
video h264_mov mov -c:v libx264 -preset veryfast -bf 2 -pix_fmt yuv420p -c:a pcm_s16le
video h264_field mp4 -c:v libx264 -preset veryfast -flags +ilme+ildct -x264-params "tff=1:bframes=2" -pix_fmt yuv420p "${A[@]}"
video hevc mp4 -c:v libx265 -preset ultrafast -x265-params "log-level=error:bframes=3:keyint=60" -tag:v hvc1 -pix_fmt yuv420p "${A[@]}"
video prores mov -c:v prores_ks -profile:v 0 -c:a pcm_s16le
video mjpeg mov -c:v mjpeg -q:v 5 -pix_fmt yuvj420p -c:a pcm_s16be
# Danos além do índice: 64 KiB trocados por lixo no meio, e os primeiros 100 KiB perdidos.
python3 -I - "$D" <<'PY'
import random, sys
d = sys.argv[1]
random.seed(7)
b = bytearray(open(f"{d}/h264_b.bad.mp4", "rb").read())
b[600_000:665_536] = random.randbytes(65_536)
open(f"{d}/hole.mp4", "wb").write(b)
b = open(f"{d}/h264_b.bad.mp4", "rb").read()
open(f"{d}/headless.mp4", "wb").write(b[100_000:])
PY

# Documentos: texto numerado, para contar quantas linhas voltam.
if command -v soffice >/dev/null; then
  python3 -I - "$D" <<'PY'
import random, sys, zlib
d = sys.argv[1]
random.seed(3)
w = [l.strip() for l in "recuperar disco arquivo setor cluster pasta imagem leitura dado volume tabela registro nome data".split()]
rows = [f"linha {i:04d} " + " ".join(random.choice(w) + str(random.randrange(10**6)) for _ in range(12)) for i in range(1500)]
open(f"{d}/doc.html", "w").write("<html><body>" + "".join(f"<p>{r}</p>" for r in rows) + "</body></html>")
open(f"{d}/plan.csv", "w").write("\n".join(r.replace(" ", ",") for r in rows))
PY
  for f in docx odt; do soffice --headless --convert-to $f --infilter="HTML (StarWriter)" --outdir "$D" "$D/doc.html" >/dev/null 2>&1; done
  soffice --headless --convert-to xlsx --outdir "$D" "$D/plan.csv" >/dev/null 2>&1
  soffice --headless --convert-to pdf --outdir "$D" "$D/doc.docx" >/dev/null 2>&1
  # A mesma coisa com objetos em fluxos comprimidos (PDF 1.5+).
  gs -q -dBATCH -dNOPAUSE -sDEVICE=pdfwrite -dCompatibilityLevel=1.7 -dWriteXRefStm=true -dWriteObjStms=true -sOutputFile="$D/objstm.pdf" "$D/doc.pdf" 2>/dev/null
  python3 -I - "$D" <<'PY'
import sys, zipfile
d = sys.argv[1]
def rd(n): return open(f"{d}/{n}", "rb").read()
def wr(n, b): open(f"{d}/{n}", "wb").write(b)
for e, main in (("docx", "word/document.xml"), ("odt", "content.xml"), ("xlsx", "xl/worksheets/sheet1.xml")):
    src = {"docx": "doc.docx", "odt": "doc.odt", "xlsx": "plan.xlsx"}[e]
    b = rd(src)
    z = zipfile.ZipFile(f"{d}/{src}")
    wr(f"nodir.{e}", b[:b.index(b"PK\x01\x02")])               # sem o índice do ZIP
    i = z.getinfo(main)
    cut = i.header_offset + 30 + len(i.filename) + i.compress_size * 6 // 10
    wr(f"cut.{e}", b[:cut])                                     # cortado a 60% do texto
    h = bytearray(b)
    h[cut:cut + 512] = bytes(512)
    wr(f"hole.{e}", h)                                          # 512 bytes zerados no texto
for n in ("doc", "objstm"):
    b = rd(f"{n}.pdf")
    wr(f"{n}_noxref.pdf", b[:b.rindex(b"endobj") + 6])          # sem a tabela
    wr(f"{n}_cut.pdf", b[:len(b) * 7 // 10])                     # 30% finais perdidos
    wr(f"{n}_nohead.pdf", b[200:])                              # começo perdido
PY
fi
ls "$D" | wc -l
