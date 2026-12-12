"""immscan.py SAMPLE imm : find 'mov wN/xN, #imm' in __text of the ORIGINAL binary"""
import sys, lief, capstone
S=sys.argv[1]; imm=int(sys.argv[2],0)
m=lief.parse(f'samples/{S}.framework/{S}')
if isinstance(m, lief.MachO.FatBinary): m=m.at(0)
t=m.get_section('__text'); code=bytes(t.content); base=t.virtual_address
md=capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
import struct
for off in range(0,len(code),4):
    w=struct.unpack_from('<I',code,off)[0]
    # MOVZ (32/64): sf 10100101 hw imm16 Rd
    if (w & 0x7f800000)==0x52800000 and ((w>>5)&0xffff)==imm and ((w>>21)&3)==0:
        print(hex(base+off))
