"""Round-trip test of xpcwire against the iOS libxpc (chomper)."""
import sys, os, struct, logging
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xpcwire
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path='research/runtime3/rootfs', logger=logging.getLogger('x'))
def cs(s):
    b = emu.create_buffer(len(s) + 1); emu.write_bytes(b, s.encode() + b'\0'); return b
d = emu.call_symbol('_xpc_dictionary_create', 0, 0, 0)
emu.call_symbol('_xpc_dictionary_set_int64', d, cs('error'), 0)
emu.call_symbol('_xpc_dictionary_set_string', d, cs('bundle_identifier'), cs('com.apple.Preferences'))
lenp = emu.create_buffer(8)
p = emu.call_symbol('_xpc_make_serialization', d, lenp)
n = emu.read_u64(lenp)
print('native', n, bytes(emu.uc.mem_read(p, n)).hex())
mine = xpcwire.encode({'error': 0, 'bundle_identifier': 'com.apple.Preferences'})
print('mine  ', len(mine), mine.hex())
for blob in (bytes(emu.uc.mem_read(p, n)), mine):
    b = emu.create_buffer(len(blob)); emu.write_bytes(b, blob)
    o = emu.call_symbol('_xpc_create_from_serialization', b, len(blob))
    s = emu.call_symbol('_xpc_dictionary_get_string', o, cs('bundle_identifier')) if o else 0
    print('deser', hex(o), emu.read_string(s) if s else None)
print('--- magic-swapped mine')
for root in ({'error': 0, 'bundle_identifier': 'com.apple.Preferences'}, {'error': 0, 'bundle_identifier': 'com.roothide.manager'},
             {'error': 0, 'out': {'XPC_SERVICE_NAME': 'com.opa334.Dopamine.idownloadd'}}):
    blob = struct.pack('<I', 0x42133742) + xpcwire.encode(root)[4:]
    b = emu.create_buffer(len(blob)); emu.write_bytes(b, blob)
    o = emu.call_symbol('_xpc_create_from_serialization', b, len(blob))
    k = 'bundle_identifier' if 'bundle_identifier' in root else 'out'
    s = emu.call_symbol('_xpc_dictionary_get_string' if k != 'out' else '_xpc_dictionary_get_value', o, cs(k)) if o else 0
    print(root, hex(o), hex(s), emu.read_string(s) if s and k != 'out' else '')
