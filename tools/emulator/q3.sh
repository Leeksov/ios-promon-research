#!/bin/sh
# q3.sh SAMPLE PLAN scen[@CFG] ... : sequential runs (runtime3). CFG = RT_CFG_SET value, e.g. xpc_jbdomain@56=1
S=$1; P=$2; shift 2; D=${PROMON_RESEARCH:-research}/runtime3
for spec in "$@"; do
  sc=${spec%%@*}; cfg=""; [ "$sc" != "$spec" ] && cfg=${spec#*@}
  out=$sc; [ -n "$cfg" ] && out="${sc}_cfg$(echo $cfg | tr '=,' '__')"
  RT_OUTNAME=$out RT_CFG_SET=$cfg RT_PLAN=$P RT_DETRET=${RT_DETRET:-jailbreak,injection,emulator,network,screen,developer,debugger} \
    /usr/bin/python3 $D/scripts/rt.py $S --scenario $sc > $D/logs/${S}_${out}.txt 2>&1
  echo "$(date +%H:%M:%S) $S $out done" >> $D/logs/queue.log
done
