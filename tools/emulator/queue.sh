#!/bin/sh
# queue.sh SAMPLE scen[:plan-suffix] ... : sequential scenario runs for one sample (runtime2)
# plan = BASE (+ ",<suffix>,idle" when a suffix step is given, e.g. capture / shot / vpn)
S=$1; shift; D=${PROMON_RESEARCH:-research}/runtime3
BASE=${RT_BASE:-load,init,idle,observer,idle,launch,idle,fg,active,idle}
for spec in "$@"; do
  sc=${spec%%:*}; step=""; [ "$sc" != "$spec" ] && step=${spec#*:}
  P=$BASE; [ -n "$step" ] && P="$BASE,$step,idle"
  sh $D/scripts/run2.sh $S $sc "$P"
  echo "$(date +%H:%M:%S) $S $sc done" >> $D/logs/queue.log
done
