#!/bin/sh
# run2.sh SAMPLE SCENARIO [PLAN] : one harness run (runtime2), detector returns logged, timeline summary
S=$1; SC=$2; D=${PROMON_RESEARCH:-research}/runtime3
PLAN=${3:-${RT_PLAN:-load,init,idle,observer,idle,launch,idle,fg,active,idle,unplug,idle,plug,idle,resign,bg,idle,fg,active,idle}}
WP=""; [ "$S" = laserx ] && WP="9afa40:18:2"
RT_PLAN=$PLAN RT_DETRET=${RT_DETRET:-jailbreak,injection,emulator,network,screen,developer} RT_WATCHPTR=${RT_WATCHPTR:-$WP} \
  /usr/bin/python3 $D/scripts/rt.py $S --scenario $SC > $D/logs/${S}_${SC}.txt 2>&1
python3 -E $D/scripts/timeline.py $S $SC > $D/logs/${S}_${SC}.timeline.txt 2>&1
