#!/usr/bin/env bash
# RAID e LVM virtuais (gen_raid.py): o volume montado tem de ser idêntico, byte a byte,
# à imagem de origem; membros intactos; LVs da imagem real do dfvfs (lvm.raw) iguais
# aos trechos do PV; excluídos recuperados de um RAID 5 degradado com hash idêntico.
set -euo pipefail
cd "$(dirname "$0")"
RK="${RK:-../target/debug/rk}"
fail=0
sha() { sha256sum "$1" | cut -d' ' -f1; }
check() { # nome, hash esperado, comando...
  local name=$1 want=$2; shift 2
  local got
  got=$("$@" 2>/dev/null | cut -d' ' -f1 || true)
  if [[ "$got" == "$want" ]]; then echo "ok    $name"; else echo "FALHA $name"; fail=1; fi
}
members() { local d=$1 first=1; for f in "$d"/d*.img; do if ((first)); then first=0; else printf -- '--member\n%s\n' "$f"; fi; done; }
before=$(cat out/raid/*/*.img | sha256sum | cut -d' ' -f1)

# md (superblocos dizem tudo) e RAID sem metadados (parâmetros deduzidos).
for d in out/raid/md_* out/raid/raw_*; do
  want=$(cat "$d/expected.sha256")
  mapfile -t extra < <(members "$d")
  check "$(basename "$d") (automático)" "$want" "$RK" hash "$d/d0.img" "${extra[@]}"
done
# Ordem embaralhada: md reordena pelos papéis; a dedução acha a ordem.
check "md_r5_ls (ordem trocada)" "$(cat out/raid/md_r5_ls/expected.sha256)" "$RK" hash out/raid/md_r5_ls/d2.img --member out/raid/md_r5_ls/d0.img --member out/raid/md_r5_ls/d1.img
check "raw_r5_la (ordem trocada)" "$(cat out/raid/raw_r5_la/expected.sha256)" "$RK" hash out/raid/raw_r5_la/d3.img --member out/raid/raw_r5_la/d1.img --member out/raid/raw_r5_la/d0.img --member out/raid/raw_r5_la/d2.img
# Parâmetros informados, com um membro ausente (reconstruído pela paridade).
check "raw_r5_rs (manual, sem o membro 2)" "$(cat out/raid/raw_r5_rs/expected.sha256)" "$RK" hash out/raid/raw_r5_rs/d0.img --member missing --member out/raid/raw_r5_rs/d2.img --raid 5,64K,rs
# RAID 6 sem dois membros, pelos superblocos: todos os pares do md_r6_ls e, no md_r6_la
# (que já foi gerado sem o membro 2), cada um dos outros.
without() { # conjunto, índices dos membros retirados...
  local d=out/raid/$1 name=$1 f k; shift
  local m=() out=" $* "
  for f in "$d"/d*.img; do k=$(basename "$f" .img); [[ $out == *" ${k#d} "* ]] || m+=("$f"); done
  local extra=(); for f in "${m[@]:1}"; do extra+=(--member "$f"); done
  check "$name (sem d${*// / d})" "$(cat "$d/expected.sha256")" "$RK" hash "${m[0]}" "${extra[@]}"
}
for i in 0 1 2 3 4; do for ((j = i + 1; j < 5; j++)); do without md_r6_ls $i $j; done; done
for i in 0 2 3; do without md_r6_la 1 $i; done
R6=out/raid/raw_r6_ls
check "raw_r6_ls (manual, sem os membros 2 e 4)" "$(cat $R6/expected.sha256)" "$RK" hash $R6/d0.img --member missing --member $R6/d2.img --member missing --member $R6/d4.img --raid 6,64K,ls
check "raw_r0_fat (manual)" "$(cat out/raid/raw_r0_fat/expected.sha256)" "$RK" hash out/raid/raw_r0_fat/d0.img --member out/raid/raw_r0_fat/d1.img --raid level=0,chunk=256K

# LVM sintético: 3 PVs, LV linear em 2 segmentos, em faixas e raid5_ls com rmeta.
L=out/raid/lvm
check "lvm mrvg/dados (linear, 2 segmentos)" "$(sha out/fat32_delete.img)" "$RK" hash $L/pv0.img --member $L/pv1.img --member $L/pv2.img --lv mrvg/dados
check "lvm mrvg/faixas (2 faixas)" "$(sha out/ext4_delete.img)" "$RK" hash $L/pv2.img --member $L/pv0.img --member $L/pv1.img --lv mrvg/faixas
check "lvm mrvg/r5 (raid5_ls)" "$(sha out/ntfs_delete.img)" "$RK" hash $L/pv0.img --member $L/pv1.img --member $L/pv2.img --lv mrvg/r5

# LVM real (lvm.raw do dfvfs, feito com o lvcreate): LV1 = extent 0, LV2 = extent 1.
R=out/dfvfs/lvm.raw
if [[ -f $R ]]; then
  check "dfvfs lvm.raw test_logical_volume1" "$(dd if=$R bs=1M skip=1 count=4 status=none | sha256sum | cut -d' ' -f1)" "$RK" hash $R --lv test_volume_group/test_logical_volume1
  check "dfvfs lvm.raw test_logical_volume2" "$(dd if=$R bs=1M skip=5 count=4 status=none | sha256sum | cut -d' ' -f1)" "$RK" hash $R --lv test_volume_group/test_logical_volume2
fi

# Recuperação de excluídos num RAID 5 degradado (NTFS, sem o membro 2).
dest=$(mktemp -d)
"$RK" recover out/raid/md_r5_degr/d0.img --member out/raid/md_r5_degr/d1.img --member out/raid/md_r5_degr/d3.img --out "$dest" --deleted >/dev/null 2>&1 || true
total=0; okc=0
while read -r rel; do
  total=$((total+1))
  want=$(grep "  $rel\$" out/corpus.sha256 | cut -d' ' -f1)
  got=$(find "$dest" -type f -name "$(basename "$rel")" -exec sha256sum {} + 2>/dev/null | cut -d' ' -f1 | sort -u)
  grep -qx "$want" <<<"$got" && okc=$((okc+1))
done < out/ntfs_delete.deleted
rm -rf "$dest"
echo "md_r5_degr: $okc/$total excluídos recuperados com hash idêntico"
((okc == total)) || fail=1

after=$(cat out/raid/*/*.img | sha256sum | cut -d' ' -f1)
[[ "$before" == "$after" ]] && echo "membros intactos" || { echo "FALHA: membro modificado"; fail=1; }
exit $fail
