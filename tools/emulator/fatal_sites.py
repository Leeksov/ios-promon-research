"""Static list of report_fatal(code, msg) call sites with the code operand, the enclosing function and the
message-getter used (PMF getter called right before). python3 -E fatal_sites.py SAMPLE"""
import sys, json, struct, bisect, capstone, lief
S = sys.argv[1]
R = 'research'
arch = json.load(open(f'{R}/rasp-response/architecture.json'))['nodes']
rf = int(arch['report_fatal']['addr'][S], 16)
koc = int(arch['kill_or_crash']['addr'][S], 16)
b = lief.parse(f'samples/{S}.framework/{S}')
text = b.get_section('__text')
data = bytes(text.content); base = text.virtual_address
cg = json.load(open(f'{R}/rasp-response/out/{S}.cg.json'))
funcs = sorted(f.address for f in b.functions)
pmf = {}
for c in cg['pmf_calls']:
    pmf[int(c['site'], 16)] = c.get('target')
names = {int(v['addr'][S], 16): k for k, v in arch.items() if v['addr'].get(S)}
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM); md.detail = False
out = []
for off in range(0, len(data) - 4, 4):
    w = struct.unpack_from('<I', data, off)[0]
    if (w & 0xFC000000) != 0x94000000: continue
    imm = w & 0x3FFFFFF
    if imm & 0x2000000: imm -= 0x4000000
    site = base + off; tgt = site + imm * 4
    if tgt not in (rf, koc): continue
    code = None; getter = None
    for k in range(1, 40):
        a = site - 4 * k
        i = next(md.disasm(data[a - base:a - base + 4], a), None)
        if not i: continue
        if code is None and i.mnemonic in ('mov', 'movz', 'orr') and i.op_str.startswith('w0,'):
            try: code = int(i.op_str.split('#')[-1], 16 if '0x' in i.op_str else 10)
            except ValueError: code = i.op_str
        if getter is None and a in pmf: getter = pmf[a]
        if i.mnemonic in ('ret', 'b') and k > 1: break
    j = bisect.bisect_right(funcs, site) - 1
    fn = funcs[j] if j >= 0 else None
    out.append({'site': hex(site), 'callee': 'report_fatal' if tgt == rf else 'kill_or_crash', 'code': code,
                'function': hex(fn) if fn is not None else None, 'function_name': names.get(fn), 'msg_getter_near': getter})
json.dump(out, open(f'{R}/runtime/analysis/fatal_sites_{S}.json', 'w'), indent=1)
for o in out: print(o)
