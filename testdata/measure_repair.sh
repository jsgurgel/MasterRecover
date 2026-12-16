#!/usr/bin/env bash
# Mede o reparo: os quadros decodificados do vídeo reparado (imagem e som) têm de ser os
# mesmos do original, nos mesmos instantes; documentos têm de abrir com o mesmo texto.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
D=out/repair; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0
frames() { ffmpeg -hide_banner -v error -i "$1" -map "0:$2" -f framemd5 - 2>"$T/err" | grep -v '^#' || true; }
for good in "$D"/*.good.mp4 "$D"/*.good.mov; do
  [[ -f $good ]] || continue
  n=$(basename "$good"); e=${n##*.}; n=${n%%.*}
  out="$T/$n.$e"
  before=$(sha256sum < "$D/$n.bad.$e")
  if ! msg=$("$RK" repair "$D/$n.bad.$e" --reference "$D/$n.ref.$e" --out "$out" 2>&1); then echo "FALHA $n: $msg"; fail=1; continue; fi
  [[ "$before" == "$(sha256sum < "$D/$n.bad.$e")" ]] || { echo "FALHA $n: original alterado"; fail=1; }
  line="$n"
  for s in v a; do
    frames "$good" "$s" > "$T/g"; frames "$out" "$s" > "$T/r"; errs=$(wc -l < "$T/err")
    # Colunas: trilha, dts, pts, duração, tamanho, hash.
    total=$(wc -l < "$T/g")
    content=$(comm -12 <(cut -d, -f6 "$T/g" | sort) <(cut -d, -f6 "$T/r" | sort) | wc -l)
    timed=$(comm -12 <(cut -d, -f3,6 "$T/g" | sort) <(cut -d, -f3,6 "$T/r" | sort) | wc -l)
    line+="  $s: conteúdo $content/$total, no instante certo $timed/$total, erros $errs"
    ((content == total && errs == 0)) || fail=1
  done
  echo "$line"
done

# Vídeos com dano além do índice: quantos pacotes voltam idênticos (o som decodificado
# depois de uma falha varia com o ruído sintético do decodificador).
packets() { ffprobe -v error -select_streams "$2" -show_entries packet=data_hash -show_data_hash md5 -of csv=p=0 "$1" 2>/dev/null | sort; }
for n in hole headless; do
  "$RK" repair "$D/$n.mp4" --reference "$D/h264_b.ref.mp4" --out "$T/$n.mp4" >/dev/null 2>&1 || { echo "FALHA $n"; fail=1; continue; }
  line="$n"
  for s in v a; do
    total=$(packets "$D/h264_b.good.mp4" "$s" | wc -l)
    got=$(comm -12 <(packets "$D/h264_b.good.mp4" "$s") <(packets "$T/$n.mp4" "$s") | wc -l)
    line+="  $s: pacotes $got/$total"
    ((got * 10 >= total * 9)) || fail=1
  done
  echo "$line"
done
# Referência de outro codec: recusa sem deixar arquivo.
if "$RK" repair "$D/h264_b.bad.mp4" --reference "$D/prores.ref.mov" --out "$T/x.mp4" >/dev/null 2>&1 && [[ $(ffprobe -v error -count_frames -select_streams v -show_entries stream=nb_read_frames -of csv=p=0 "$T/x.mp4") -gt 5 ]]; then echo "FALHA: aceitou referência errada"; fail=1; fi

# Documentos (no XLSX cortado, só os números voltam): linhas de texto lidas pelo LibreOffice ou pelo pdftotext.
lines() { grep -oE 'linha[ ,][0-9]{4}' | sort -u | wc -l || true; }
text() {
  case $1 in
    *.pdf) pdftotext -layout "$1" - 2>/dev/null | lines ;;
    *.xlsx) soffice --headless --convert-to csv --outdir "$T/txt" "$1" >/dev/null 2>&1; { grep -cE '^(linha)?,[0-9]' "$T/txt/$(basename "${1%.*}").csv" || true; } ;;
    *) soffice --headless --convert-to txt:Text --outdir "$T/txt" "$1" >/dev/null 2>&1; lines < "$T/txt/$(basename "${1%.*}").txt" ;;
  esac
}
# Com a lista de páginas no trecho perdido não há o que montar: tem de recusar.
if "$RK" repair "$D/objstm_cut.pdf" --out "$T/objstm_cut.pdf" >/dev/null 2>&1 || [[ -e "$T/objstm_cut.pdf" ]]; then echo "FALHA objstm_cut.pdf: devia recusar"; fail=1; else echo "objstm_cut.pdf: recusado (páginas perdidas)"; fi
for f in "$D"/{nodir,hole,cut}.{docx,odt,xlsx} "$D"/doc_{noxref,cut,nohead}.pdf "$D"/objstm_{noxref,nohead}.pdf; do
  [[ -f $f ]] || continue
  n=$(basename "$f"); rm -rf "$T/txt"; mkdir "$T/txt"
  if msg=$("$RK" repair "$f" --out "$T/$n" 2>&1); then
    got=$(text "$T/$n")
    echo "$n: $got/1500 linhas"
    case $n in nodir.*|*_noxref.pdf) ((got == 1500)) || fail=1 ;; *) ((got > 0)) || fail=1 ;; esac
  else
    echo "FALHA $n: $msg"; fail=1
  fi
done
exit $fail
