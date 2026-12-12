#!/bin/sh
# runtime3 batch 2: wait for batch 1 (26 lines), then newstatex clean re-run, monitor 4th object, code 1 scenarios
D=${PROMON_RESEARCH:-research}/runtime3; cd $D
until [ $(wc -l < logs/queue.log) -ge 25 ]; do sleep 20; done
sh scripts/q3.sh newstatex load clean
LONG=load,init,idle,observer,idle,launch,idle,fg,active,idle,resign,bg,idle,fg,active,idle
RT_MON4=7eea8 RT_RET=7eea8,9c9860 sh scripts/q3.sh laserx $LONG long_clean debugger ppid tty
RT_MON4=5fe624 RT_RET=5fe624,685b3c sh scripts/q3.sh mobileappx $LONG long_clean debugger ppid tty
RT_MON4=3ecb14 RT_RET=3ecb14 sh scripts/q3.sh newstatex $LONG long_clean debugger ppid tty
