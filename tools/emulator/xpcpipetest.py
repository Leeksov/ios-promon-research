"""Feed a modelled launchd reply through the real libxpc xpc_pipe_routine (chomper) and print what libxpc parsed."""
import sys, os, struct, logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xpcwire
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
import chomper.os.ios.mach as machmod
REPLIES = []
ORIG = machmod.MachMsgHandler._handle_xpc_pipe_mach_msg
def fake(self, msg, msgh):
    if not REPLIES:
        return ORIG(self, msg, msgh)
    root, mode = REPLIES[0]
    raw = bytes(self.emu.uc.mem_read(msg, msgh.msgh_size))
    v, req = xpcwire.decode(raw[24:])
    if mode == 'a' and 'probe' in req:
        print('REQ ', raw[24:].hex()); print('MINE', xpcwire.encode(req).hex(), xpcwire.show(req))
    emu = self.emu
    payload = xpcwire.encode(root)
    lport = msgh.msgh_local_port
    if mode == 'a':
        tr = struct.pack('<II', 0, 8)
    else:
        tr = (struct.pack('<IIIII', 0, 52, 0, 0, 0) + struct.pack('<8I', 0, 0, 0, 0, 0, 1, 0, 1))
    emu.write_bytes(msg, struct.pack('<IIIIII', 0x12, 24 + len(payload), 0, lport, 0, 0x20000000) + payload + tr)
    return 0
machmod.MachMsgHandler._handle_xpc_pipe_mach_msg = fake
emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path='research/runtime3/rootfs', logger=logging.getLogger('x'))
def cs(s):
    b = emu.create_buffer(len(s) + 1); emu.write_bytes(b, s.encode() + b'\0'); return b
pipe = emu.call_symbol('_xpc_pipe_create_from_port', 4, 0)
for root in [{'error': 0, 'bundle_identifier': 'com.apple.Preferences'},
             {'bundle_identifier': 'com.apple.Preferences', 'error': 0},
             {'error': 0, 'bundle_identifier': 'com.apple.mobile.storage_mounter'},
             {'error': 0, 'bundle_identifier': 'com.roothide.manager.xx'},
             {'error': 0, 'out': {'XPC_SERVICE_NAME': 'com.apple.Preferences'}}]:
    for mode in ('a', 'b'):
        REPLIES[:] = [(root, mode)]
        req = emu.call_symbol('_xpc_dictionary_create', 0, 0, 0)
        emu.call_symbol('_xpc_dictionary_set_uint64', req, cs('subsystem'), 3); emu.call_symbol('_xpc_dictionary_set_string', req, cs('probe'), cs('com.apple.Preferences')); emu.call_symbol('_xpc_dictionary_set_int64', req, cs('zz'), 5)
        outp = emu.create_buffer(8)
        rc = emu.call_symbol('_xpc_pipe_routine', pipe, req, outp)
        o = emu.read_u64(outp)
        gs = emu.call_symbol('_xpc_dictionary_get_string', o, cs('bundle_identifier'))
        gv = emu.call_symbol('_xpc_dictionary_get_value', o, cs('out'))
        gs2 = emu.call_symbol('_xpc_dictionary_get_string', gv, cs('XPC_SERVICE_NAME')) if gv else 0
        gi = emu.call_symbol('_xpc_dictionary_get_int64', o, cs('error'))
        cnt = emu.call_symbol('_xpc_dictionary_get_count', o)
        print(mode, root, 'rc', rc, 'count', cnt, 'err', gi, 'bundle', emu.read_string(gs) if gs else None, 'out.XSN', emu.read_string(gs2) if gs2 else None)
