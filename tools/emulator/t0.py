import time,sys,logging
t=time.time()
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
import chomper.os.ios.ios as iosmod
emu=Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path="research/runtime3/rootfs")
print("init",time.time()-t, len(emu.modules))
