#!/usr/bin/env bash
# Corpus de carving da Fase 2: um arquivo de cada formato novo, gerado por
# ferramentas reais (ffmpeg, lame, ImageMagick, gzip/bzip2/xz/tar) sempre que possível.
# RAR, DOC (OLE2) e MIDI não têm gerador livre aqui: são montados à mão (sintéticos,
# estruturalmente válidos) — ver make_synthetic.py.
# Depois monta out/carve2.img (arquivos em offsets de 4 KiB, com lixo entre eles)
# e out/carve2.truth (sha256 de cada um).
set -euo pipefail
cd "$(dirname "$0")"
OUT=out; C="$OUT/corpus2"
rm -rf "$C"; mkdir -p "$C"
q() { "$@" >/dev/null 2>&1; }

# Áudio e vídeo (1–2 s, fontes sintéticas do ffmpeg; nada baixado).
q ffmpeg -y -f lavfi -i "sine=frequency=440:duration=2" -ac 1 -ar 44100 "$C/tom.wav"
q lame --preset standard "$C/tom.wav" "$C/musica.mp3"
q ffmpeg -y -i "$C/tom.wav" -c:a flac "$C/musica.flac"
q ffmpeg -y -i "$C/tom.wav" -c:a libvorbis "$C/musica.ogg"
q ffmpeg -y -i "$C/tom.wav" -c:a libopus "$C/voz.opus"
q ffmpeg -y -i "$C/tom.wav" -c:a wmav2 "$C/musica.wma"
q ffmpeg -y -f lavfi -i "testsrc=duration=1:size=160x120:rate=10" -c:v wmv2 "$C/video.wmv"
q ffmpeg -y -f lavfi -i "testsrc=duration=1:size=160x120:rate=10" -c:v flv "$C/video.flv"
rm -f "$C/tom.wav"

# Imagens.
q convert -size 200x150 plasma:fractal -seed 7 "$C/foto.tif"
q convert -size 120x90 gradient:blue-yellow "$C/arte.psd"

# Compactados (de dados determinísticos).
python3 -c "import random;r=random.Random(5);open('$C/texto.txt','w').write(' '.join(r.choice(['dados','disco','arquivo','setor','bloco']) for _ in range(20000)))"
gzip -9 -c "$C/texto.txt" > "$C/texto.txt.gz"
bzip2 -9 -c "$C/texto.txt" > "$C/texto.txt.bz2"
xz -6 -c "$C/texto.txt" > "$C/texto.txt.xz"
tar -C "$C" -cf "$C/pacote.tar" texto.txt
gzip -9 -c "$C/pacote.tar" > "$C/pacote.tar.gz"
rm -f "$C/texto.txt"

# Documento RTF (texto puro).
printf '{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\f0\\fs24 Relat\\'"'"'f3rio de teste do MasterRecover. Chaves escapadas: \\{ e \\}.\\par}' > "$C/carta.rtf"

python3 make_synthetic.py "$C"

python3 - "$OUT" <<'PY'
import os, random, sys, hashlib
out = sys.argv[1]; r = random.Random(4321)
files = sorted(os.listdir(os.path.join(out, "corpus2")))
img = bytearray(); truth = []
for name in files:
    data = open(os.path.join(out, "corpus2", name), "rb").read()
    img += bytes(r.getrandbits(8) for _ in range(4096 * r.randint(1, 3)))
    while len(img) % 4096: img += b"\0"
    truth.append((hashlib.sha256(data).hexdigest(), name))
    img += data
img += bytes(r.getrandbits(8) for _ in range(8192))
while len(img) % 4096: img += b"\0"
open(os.path.join(out, "carve2.img"), "wb").write(img)
with open(os.path.join(out, "carve2.truth"), "w") as f:
    for h, n in truth: f.write(f"{h}  {n}\n")
print(f"ok {out}/carve2.img ({len(files)} arquivos, {len(img)//1024} KiB)")
PY
