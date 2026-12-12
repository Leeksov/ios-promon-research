"""odis.py SAMPLE start end : capstone disassembly of the ORIGINAL binary (VA)"""
import sys, lief, capstone
S=sys.argv[1]; a=int(sys.argv[2],16); b=int(sys.argv[3],16)
p=f'samples/{S}.framework/{S}'
m=lief.parse(p)
if isinstance(m, lief.MachO.FatBinary): m=m.at(0)
code=bytes(m.get_content_from_virtual_address(a,b-a))
md=capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
for i in md.disasm(code,a): print('%x: %-8s %s'%(i.address,i.mnemonic,i.op_str))
