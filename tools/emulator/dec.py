"""python3 -E dec.py SAMPLE addr[,addr...] [outdir] -> Hex-Rays pseudocode (deob copy; deobf_<orig> preferred)."""
import sys, os, json
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
S = sys.argv[1]; R = 'research/runtime3'
outd = sys.argv[3] if len(sys.argv) > 3 else f'{R}/pseudo/{S}'
idapro.open_database(f'{R}/idb/{S}/{S}.deob.i64', True)
import ida_hexrays, ida_funcs, ida_name, idc, idautils
os.makedirs(outd, exist_ok=True)
for s in sys.argv[2].split(','):
    a = int(s, 16); t = a
    for pre in ('deobf_%X', 'deobf_%x'):
        e2 = ida_name.get_name_ea(idc.BADADDR, pre % a)
        if e2 != idc.BADADDR:
            t = e2; break
    f = ida_funcs.get_func(t)
    if not f:
        ida_funcs.add_func(t); f = ida_funcs.get_func(t)
    try:
        txt = str(ida_hexrays.decompile(t))
    except Exception as ex:
        txt = 'decompile failed: %s' % ex
    hdr = '// %s orig %#x deob %#x func %s\n' % (S, a, t, hex(f.start_ea) if f else None)
    open(os.path.join(outd, '%x.c' % a), 'w').write(hdr + txt)
    print('%x -> %x  %d lines' % (a, t, txt.count('\n')))
idapro.close_database(False)
