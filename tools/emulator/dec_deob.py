"""decompile by deob address directly: dec_deob.py SAMPLE addr,..."""
import sys, os
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
S = sys.argv[1]; D = 'research/runtime3'
idapro.open_database(f'{D}/idb/{S}/{S}.deob.i64', True)
import ida_hexrays, ida_funcs
os.makedirs(f'{D}/pseudo/{S}', exist_ok=True)
for s in sys.argv[2].split(','):
    a = int(s, 16)
    if not ida_funcs.get_func(a): ida_funcs.add_func(a)
    try: txt = str(ida_hexrays.decompile(a))
    except Exception as e: txt = 'fail %s' % e
    open(f'{D}/pseudo/{S}/d_{a:x}.c', 'w').write(txt)
    print(hex(a), txt.count('\n'))
idapro.close_database(False)
