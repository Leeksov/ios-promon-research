"""rc of the real libxpc xpc_pipe_routine when launchd destroys the request (send-once notification on the reply port)."""
import sys, os, struct, logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
import chomper.os.ios.mach as machmod
ARM = []
ORIG = machmod.MachMsgHandler._handle_xpc_pipe_mach_msg
def fake(self, msg, msgh):
    if not ARM:
        return ORIG(self, msg, msgh)
    lport = msgh.msgh_local_port
    self.emu.write_bytes(msg, struct.pack('<IIIIII', 0x12, 32, 0, lport, 0, 71) + struct.pack('<II', 0, 1) + struct.pack('<II', 0, 8))
    return 0
machmod.MachMsgHandler._handle_xpc_pipe_mach_msg = fake
emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path='research/runtime3/rootfs', logger=logging.getLogger('x'))
def cs(s):
    b = emu.create_buffer(len(s) + 1); emu.write_bytes(b, s.encode() + b'\0'); return b
pipe = emu.call_symbol('_xpc_pipe_create_from_port', 4, 0)
ARM.append(1)
req = emu.call_symbol('_xpc_dictionary_create', 0, 0, 0)
emu.call_symbol('_xpc_dictionary_set_uint64', req, cs('jb-domain'), 1)
outp = emu.create_buffer(8)
rc = emu.call_symbol('_xpc_pipe_routine', pipe, req, outp)
print('DROP rc', rc, 'out', hex(emu.read_u64(outp)))
