#!/bin/sh
# runtime3 batch 3 (after batch 2): trace of the 4th monitor object's constructor (laserx)
D=${PROMON_RESEARCH:-research}/runtime3; cd $D
until [ $(wc -l < logs/queue.log) -ge 38 ]; do sleep 20; done
RT_MON4=7eea8 RT_RET=9f48e0,9f7a60,186378,1868b0,1867e8,184c94,9f7810 RT_REC=186378:x1:0s,9f48e0:x1:0s \
 RT_TRACE=7e130-7eea4,9f48e0-9f8380 sh scripts/q3.sh laserx load,init,idle,observer,idle,launch,idle,fg,active,idle mon4_trace
