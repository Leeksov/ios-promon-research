"""Dump Hex-Rays pseudocode: python3 -E ida_decomp.py DB.i64 DEOB.json OUTDIR addr[,addr...]
Original addresses are mapped to their __DEOBF copies when deflattened."""
import sys, os, json
sys.path.insert(0, 'research/rasp-response/idalib')  # idapro wheel
import idapro
db, dj, outd, addrs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
J = json.load(open(dj))['functions']
idapro.open_database(db, True)
import ida_hexrays, ida_funcs, ida_name, idc
os.makedirs(outd, exist_ok=True)
for s in addrs.split(','):
    a = int(s, 16)
    e = J.get('%x' % a)
    t = int(e['new'], 16) if e and e.get('status') == 'deflattened' else a
    if t == a:
        for pre in ('deobf_%X', 'deobf_%x'):
            e2 = ida_name.get_name_ea(idc.BADADDR, pre % a)
            if e2 != idc.BADADDR:
                t = e2
                break
    f = ida_funcs.get_func(t)
    if not f:
        ida_funcs.add_func(t); f = ida_funcs.get_func(t)
    try:
        c = ida_hexrays.decompile(t)
        txt = str(c)
    except Exception as ex:
        txt = 'decompile failed: %s' % ex
    open(os.path.join(outd, '%x.c' % a), 'w').write('// orig %#x deob %#x\n' % (a, t) + txt)
    print('%x -> %x  %d lines' % (a, t, txt.count('\n')))
idapro.close_database(False)
