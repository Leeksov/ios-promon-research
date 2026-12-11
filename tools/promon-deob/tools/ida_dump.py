"""Dump Hex-Rays pseudocode for given addresses:  ida_dump.py DB.i64 ADDR [ADDR...]"""
import os, sys
sys.path.insert(0, os.environ.get("IDAPRO_PY", ""))
import idapro
idapro.open_database(sys.argv[1], False)
import ida_hexrays, ida_funcs, idc
ida_hexrays.init_hexrays_plugin()
for a in sys.argv[2:]:
    ea = int(a, 16) if not a.startswith("deobf_") else idc.get_name_ea_simple(a)
    f = ida_funcs.get_func(ea)
    print("=" * 20, hex(ea), "func", hex(f.start_ea) if f else None, hex(f.end_ea) if f else None)
    try:
        print(ida_hexrays.decompile(ea))
    except Exception as e:
        print("ERR", e)
idapro.close_database(False)
