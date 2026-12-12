"""fof.py DB.i64 addr... : containing function of each address"""
import sys
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
idapro.open_database(sys.argv[1], True)
import ida_funcs, ida_name
for s in sys.argv[2:]:
    a = int(s, 16); f = ida_funcs.get_func(a)
    print(s, hex(f.start_ea) if f else None, hex(f.end_ea) if f else None, ida_name.get_name(f.start_ea) if f else '')
idapro.close_database(False)
