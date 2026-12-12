"""Summarise a harness run: timeline.py SAMPLE SCENARIO -> out/<s>/<scenario>/timeline.json + timeline.txt

Maps every protector-side event (private import call, raw syscall, config getter) to the function that issued it
and, where known, to a node (architecture.json) or detector (rasp-detectors/detectors.json) name, then collapses
consecutive events of the same function per thread into "spans".
"""
import sys, os, json, bisect, re
import lief

S, SC = sys.argv[1], sys.argv[2]
R = 'research'
D = f'{R}/runtime3/out/{S}/{SC}'
arch = json.load(open(f'{R}/rasp-response/architecture.json'))['nodes']
names = {}
for k, v in arch.items():
    a = v['addr'].get(S)
    if a:
        names[int(a, 16)] = k
det = json.load(open(f'{R}/rasp-detectors/detectors.json'))['detectors']
for d in det:
    for e in d.get('per_sample', {}).get(S, []) or []:
        try:
            names.setdefault(int(e['orig'], 16), d['id'])
        except Exception:
            pass
getters = json.load(open(f'{R}/runtime3/analysis/getters_{S}.json')) if os.path.exists(f'{R}/runtime3/analysis/getters_{S}.json') else {}
b = lief.parse(f'samples/{S}.framework/{S}')
_cg = json.load(open(f'{R}/rasp-response/out/{S}.cg.json'))
_cgf = set(int(e[0], 16) for e in _cg['edges']) | set(int(e[1], 16) for e in _cg['edges'] if int(e[1], 16) < 0x8d0000)
starts = sorted(set([f.address for f in b.functions] + list(names)) | _cgf)


def fn_of(sym):
    if not sym or not sym.startswith(f'{S}!0x'):
        return None
    off = int(re.match(rf'{S}!(0x[0-9a-f]+)', sym).group(1), 16)
    i = bisect.bisect_right(starts, off) - 1
    return starts[i] if i >= 0 else None


def label(f):
    if f is None:
        return '?'
    return f'{names[f]}@{f:#x}' if f in names else f'{f:#x}'


ev = [json.loads(l) for l in open(f'{D}/events.jsonl')]
spans = {}
out = {'sample': S, 'scenario': SC, 'phases': [], 'threads': [], 'kills': [], 'fatal': [], 'detstate': [], 'config_reads': [],
       'net': [], 'files': {}, 'signals': [], 'dispatch': [], 'spans': {}}
cur_phase = None
for r in ev:
    k = r['k']
    th = r['th']
    if k in ('phase', 'phase_end', 'phase_error'):
        out['phases'].append({'i': r['i'], 'k': k, 'name': r.get('name'), 'killed': r.get('killed'), 'err': r.get('err')})
        cur_phase = r.get('name')
        continue
    if k == 'thread_create':
        out['threads'].append({'tid': r['tid'], 'start': r['start'], 'creator': th, 'i': r['i'], 'chain': r['chain'][:3]})
    if k in ('KILL',):
        out['kills'].append({'i': r['i'], 'th': th, 'how': r['how'], 'chain': r['chain'][:6], 'phase': cur_phase})
    if k == 'node' and r.get('name') == 'report_fatal':
        out['fatal'].append({'i': r['i'], 'th': th, 'code': int(r['x0'], 16), 'from': r['lr'], 'from_fn': label(fn_of(r['lr'])), 'phase': cur_phase})
    if k == 'node' and r.get('name') == 'detstate_set':
        out['detstate'].append({'i': r['i'], 'th': th, 'id': r['id'], 'set': r['set'], 'clear': r['clear'], 'from': r['lr'],
                                'from_fn': label(fn_of(r['lr'])), 'phase': cur_phase})
    if k == 'cfg':
        g = getters.get(r['getter'])
        out['config_reads'].append({'i': r['i'], 'th': th, 'getter': r['getter'], 'field': g[1] if g else None, 'id': g[0] if g else None,
                                    'ret': r['ret'], 'str': r.get('str'), 'caller': r['caller'], 'caller_fn': label(fn_of(r['caller'])), 'phase': cur_phase})
    if k == 'net':
        out['net'].append(r)
    if k == 'sys' and r.get('path'):
        out['files'].setdefault(r['path'], set()).add(r['name'])
    if k in ('sigaction', 'signal_install'):
        out['signals'].append(r)
    if k in ('dispatch_after',):
        out['dispatch'].append(r)
    src = r.get('lr') if k in ('imp', 'cfg') else r.get('caller') if k == 'sys' else None
    if k == 'cfg':
        src = r['caller']
    if src:
        f = fn_of(src)
        lst = spans.setdefault(th, [])
        what = r.get('name') if k in ('imp', 'sys') else f"cfg:{(getters.get(r['getter']) or [None, r['getter']])[1]}"
        if k == 'sys' and r.get('path'):
            what = f"{r['name']}({r['path']})"
        if lst and lst[-1]['fn'] == label(f):
            lst[-1]['n'] += 1
            lst[-1]['last'] = r['i']
            if len(lst[-1]['what']) < 12 and what not in lst[-1]['what']:
                lst[-1]['what'].append(what)
        else:
            lst.append({'fn': label(f), 'first': r['i'], 'last': r['i'], 'n': 1, 'what': [what], 'phase': cur_phase})
    if k == 'node' and r.get('name') not in ('config_get', 'monitor_singleton'):
        lst = spans.setdefault(th, [])
        lst.append({'fn': f"NODE {r['name']}", 'first': r['i'], 'last': r['i'], 'n': 1, 'what': [], 'phase': cur_phase})
# coarse view: only named nodes/detectors; unnamed helpers fold into the preceding named span
coarse = {}
for th, lst in spans.items():
    c = []
    for sp in lst:
        named = sp['fn'].startswith('NODE ') or '@' in sp['fn']
        if named:
            nm = sp['fn'].replace('NODE ', '').split('@')[0]
            if c and c[-1]['fn'] == nm:
                c[-1]['last'] = sp['last']; c[-1]['n'] += sp['n']
                for w in sp['what']:
                    if w not in c[-1]['what'] and len(c[-1]['what']) < 15: c[-1]['what'].append(w)
            else:
                c.append({'fn': nm, 'first': sp['first'], 'last': sp['last'], 'n': sp['n'], 'what': list(sp['what']), 'phase': sp['phase']})
        elif c:
            c[-1]['last'] = sp['last']; c[-1]['n'] += sp['n']
            for w in sp['what']:
                if w not in c[-1]['what'] and len(c[-1]['what']) < 15: c[-1]['what'].append(w)
    coarse[th] = c
out['coarse'] = coarse
with open(f'{D}/timeline_coarse.txt', 'w') as fo:
    for th, lst in coarse.items():
        fo.write(f'===== thread {th}\n')
        for sp in lst:
            fo.write(f"{sp['first']:>7}-{sp['last']:<7} [{(sp['phase'] or '')[:28]:<28}] {sp['fn']:<28} x{sp['n']:<5} {', '.join(map(str, sp['what']))[:150]}\n")
out['files'] = {p: sorted(v) for p, v in out['files'].items()}
out['spans'] = spans
json.dump(out, open(f'{D}/timeline.json', 'w'), indent=1, default=str)
with open(f'{D}/timeline.txt', 'w') as fo:
    for th, lst in spans.items():
        fo.write(f'===== thread {th}\n')
        for s in lst:
            fo.write(f"{s['first']:>7}-{s['last']:<7} [{s['phase']}] {s['fn']:<40} x{s['n']:<5} {', '.join(map(str, s['what']))[:180]}\n")
print('fatal', out['fatal'])
print('kills', [(k['th'], k['how']) for k in out['kills']])
print('threads', [(t['tid'], t['start'], t['creator']) for t in out['threads']])
print('detstate', [(d['id'], d['set'], d['clear'], d['from_fn']) for d in out['detstate']])
