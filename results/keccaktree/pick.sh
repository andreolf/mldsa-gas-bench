#!/bin/sh
# usage: pick.sh <dir with hashtree/ keccaktree/ layer.c> ; picks fastest kernel of each, then runs layer.c unmodified 3 times
cd "$1" || exit 1
CC=${CC:-clang}
make -C hashtree/src CC=$CC lib >/dev/null 2>&1 || make -C hashtree/src CC=$CC >/dev/null 2>&1
make -C keccaktree/src CC=$CC lib >/dev/null 2>&1
ls hashtree/build/lib/libhashtree.a keccaktree/build/lib/libkeccaktree.a || exit 1
case $(uname -m) in
 x86_64) SK="sse_x1 avx_x1 avx_x4 avx2_x8 avx512_x16 shani_x2"; KK="avx512_x8 avx512_x9 avx512vl_x4 avx512_x8d avx512_x9d avx512vl_x4d avx2_x4 avx2_x8 avx2_x9 avx2_x10 avx2_x5 avx2_x6 avx2_x2 avx2_hybrid x86_x1";;
 *) SK="neon_x1 neon_x4 sha_x1"; KK="neon_x2 sha3_x2 scalar_x1 sha3_x3 sha3_x3r neon_x3";;
esac
b() { $CC -O3 -o "$1" layer.c -Ihashtree/src -Ikeccaktree/src keccaktree/build/lib/libkeccaktree.a hashtree/build/lib/libhashtree.a -DS1=hashtree_sha256_$2 -DK1=keccaktree_keccak320_$3 -DSN=hashtree_sha256_$4 -DKN=keccaktree_keccak320_$5 2>/dev/null; }
: > scan.txt
s0=${SK%% *}; k0=x; for k in $KK; do k0=$k; done   # last keccak kernel = single-lane baseline
for s in $SK; do b l_s $s $k0 $s $k0 && o=$(./l_s 2>/dev/null | head -1) && [ -n "$o" ] && echo "S $s $o" >> scan.txt; done
sref=$(awk '$1=="S"{print $2; exit}' scan.txt)
for k in $KK; do b l_k $sref $k $sref $k && o=$(./l_k 2>/dev/null | head -1) && [ -n "$o" ] && echo "K $k $o" >> scan.txt; done
cat scan.txt
# fields: tag name ns per node, median: S1 a, K1 b, SN c, KN d
S1=$(awk '$1=="S"{v=$8+0; if(m==""||v<m){m=v;n=$2}}END{print n}' scan.txt)
SN=$(awk '$1=="S"{v=$12+0; if(m==""||v<m){m=v;n=$2}}END{print n}' scan.txt)
K1=$(awk '$1=="K"{v=$10+0; if(m==""||v<m){m=v;n=$2}}END{print n}' scan.txt)
KN=$(awk '$1=="K"{v=$14+0; if(m==""||v<m){m=v;n=$2}}END{print n}' scan.txt)
echo "PICK S1=$S1 K1=$K1 SN=$SN KN=$KN"
b layer $S1 $K1 $SN $KN || exit 1
for i in 1 2 3; do echo "RUN $i"; ./layer; done
