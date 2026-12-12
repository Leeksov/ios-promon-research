import sys, json
sys.path.insert(0, 'research/rasp-response/idalib')
import idapro
idapro.open_database(sys.argv[1], True)
import idautils, ida_funcs, idc
J = json.load(open(sys.argv[2]))['functions']
rev = {}
for k, e in J.items():
    if e.get('new'): rev[int(e['new'], 16)] = int(k, 16)
for s in sys.argv[3].split(','):
    a = int(s, 16)
    for x in idautils.XrefsTo(a):
        f = ida_funcs.get_func(x.frm)
        fs = f.start_ea if f else 0
        print(hex(a), 'from', hex(x.frm), 'func', hex(fs), 'orig', hex(rev.get(fs, fs)), idc.GetDisasm(x.frm))
idapro.close_database(False)
