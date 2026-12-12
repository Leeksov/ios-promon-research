"""decn.py DB.i64 outdir name|addr ... : decompile by name or address (as is)."""
import sys, os
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
idapro.open_database(sys.argv[1], True)
import ida_hexrays, ida_funcs, ida_name, idc
os.makedirs(sys.argv[2], exist_ok=True)
for s in sys.argv[3:]:
    a = ida_name.get_name_ea(idc.BADADDR, s)
    if a == idc.BADADDR: a = int(s, 16)
    try: txt = str(ida_hexrays.decompile(a))
    except Exception as ex: txt = 'fail %s' % ex
    open(os.path.join(sys.argv[2], s + '.c'), 'w').write('// %s %#x\n' % (s, a) + txt)
    print(s, hex(a), txt.count('\n'))
idapro.close_database(False)
