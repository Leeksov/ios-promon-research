#!/bin/sh
# run_scenarios.sh SAMPLE [scenario ...] : one harness run per scenario (sequential), then the timeline summary
S=$1; shift
D=${PROMON_RESEARCH:-research}/runtime3
SC=${*:-"jb_path debugger ppid tty csr hook_image frida_file"}
for sc in $SC; do
  RT_PLAN=${RT_PLAN:-load,init,idle,observer,idle,launch,idle,fg,active,idle} /usr/bin/python3 $D/scripts/rt.py $S --scenario $sc > $D/logs/${S}_${sc}.txt 2>&1
  python3 -E $D/scripts/timeline.py $S $sc > $D/logs/${S}_${sc}.timeline.txt 2>&1
done
