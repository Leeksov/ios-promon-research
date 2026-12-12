#!/bin/sh
D=${PROMON_RESEARCH:-research}/runtime3; cd $D
while pgrep -f "rt.py laserx --scenario debugger" >/dev/null; do sleep 10; done
echo "$(date +%H:%M:%S) laserx debugger done" >> logs/queue.log
SHORT=load,init,idle
LONG=load,init,idle,observer,idle,launch,idle,fg,active,idle,resign,bg,idle,fg,active,idle
sh scripts/q3.sh laserx $SHORT ppid tty
RT_MON4=5fe624 RT_RET=5fe624,685b3c sh scripts/q3.sh mobileappx $LONG long_clean
sh scripts/q3.sh mobileappx $SHORT debugger ppid tty
RT_MON4=3ecb14 RT_RET=3ecb14 sh scripts/q3.sh newstatex $LONG long_clean
sh scripts/q3.sh newstatex $SHORT debugger ppid tty
