#!/bin/zsh
# Build deobfuscated outputs for all samples, then differential-test them.
O=${1:-samples_deob}
SRC=${2:-samples}
cd "$(dirname "$0")/.."
mkdir -p $O
names=(laserx scrollx magicx reefx soilx mobileappx newstatex)
for n in $names; do python3 -E -m promon_deob.cli $SRC/$n.framework/$n -o $O/$n.deob > $O/$n.log 2>&1 & done
wait
for n in $names; do echo "== $n"; grep -E '^\[\*\]|Error|Trace' $O/$n.log | grep -v wrote; done
for n in $names; do python3 -E tools/difftest.py $SRC/$n.framework/$n $O/$n.deob $O/$n.deob.deob.json --n 6 > $O/$n.difftest.txt 2>$O/$n.difftest.err & done
wait
for n in $names; do echo "DIFFTEST $n: $(head -1 $O/$n.difftest.txt)"; done
