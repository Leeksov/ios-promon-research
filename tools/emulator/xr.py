"""xr.py DB.i64 name|addr ... : code/data xrefs to each target (with containing function)."""
import sys
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
idapro.open_database(sys.argv[1], True)
import idautils, ida_funcs, ida_name, idc
for s in sys.argv[2:]:
    a = ida_name.get_name_ea(idc.BADADDR, s)
    if a == idc.BADADDR: a = int(s, 16)
    print('==', s, hex(a), ida_name.get_name(a))
    for x in idautils.XrefsTo(a):
        f = ida_funcs.get_func(x.frm)
        print('  from %#x type %d func %s %s' % (x.frm, x.type, hex(f.start_ea) if f else None, ida_name.get_name(f.start_ea) if f else ''))
idapro.close_database(False)
