"""Disassemble an exported function of a system dylib (capstone): stubdis.py DYLIB SYMBOL [N]"""
import sys, lief, capstone
b = lief.parse(sys.argv[1]); sym = sys.argv[2]; n = int(sys.argv[3]) if len(sys.argv) > 3 else 200
if isinstance(b, lief.MachO.FatBinary): b = b.take(lief.MachO.CPU_TYPES.ARM64)
addr = None
for s in b.symbols:
    if s.name == sym and s.value: addr = s.value; break
if addr is None:
    for e in b.exported_functions:
        if e.name == sym: addr = e.address; break
code = bytes(b.get_content_from_virtual_address(addr, n * 4))
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
for i in md.disasm(code, addr):
    print('%x: %-8s %s' % (i.address, i.mnemonic, i.op_str))
    if i.mnemonic == 'ret' and n < 0: break
