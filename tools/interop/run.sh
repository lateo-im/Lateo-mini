#!/bin/bash
# usage: run.sh BINARY kem(s|m) ITERATIONS
S=$1; K=$2; N=$3
if [ $K = s ]; then KG=sntrup1277-keypair; EN=sntrup1277-enc; DE=sntrup1277-dec
else KG=mceliece8192128f-keypair; EN=mceliece8192128-enc; DE=mceliece8192128-dec; fi
for t in "$S" $KG $EN $DE; do command -v "$t" >/dev/null || { echo "manca: $t"; exit 2; }; done
a=0; b=0; c=0
for i in $(seq $N); do
  d=$(mktemp -d)
  $S $K-keygen $d && $EN >$d/ct 7>$d/ss 4<$d/pk && $S $K-dec $d && cmp -s $d/ss $d/ss2 || a=$((a+1))
  rm -f $d/*
  $KG 5>$d/pk 9>$d/sk && $S $K-enc $d && $DE 7>$d/ss2 <$d/ct 8<$d/sk && cmp -s $d/ss $d/ss2 || b=$((b+1))
  rm -f $d/*
  $KG 5>$d/pk 9>$d/sk && $EN >$d/ct 7>$d/ss 4<$d/pk && $S $K-dec $d && cmp -s $d/ss $d/ss2 || c=$((c+1))
  rm -rf $d
done
echo "kem=$K N=$N  fallimenti: [chiave Rust->cifra C]=$a  [cifra Rust->decifra C]=$b  [solo C->decifra Rust]=$c"
[ $((a+b+c)) -eq 0 ]
