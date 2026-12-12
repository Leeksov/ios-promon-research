"""Aggregate report_fatal observations of all runs into events_dynamic.json.

python3 -E build_events.py  (reads out/<sample>/<scenario>/timeline.json)
For every (sample, code, emitting site) it records the scenario(s) in which it fired, the thread, the enclosing
function, the config getters read by the emitting function just before report_fatal (gate + message field),
the detection-state writes that preceded it, and what the response layer did afterwards.
"""
import json, os, glob, collections

R = 'research/runtime3'
getters = {}
for s in ('laserx', 'newstatex', 'mobileappx'):
    p = f'{R}/analysis/getters_{s}.json'
    if os.path.exists(p):
        getters[s] = json.load(open(p))
out = collections.OrderedDict()
for tl in sorted(glob.glob(f'{R}/out/*/*/timeline.json')):
    t = json.load(open(tl))
    s, sc = t['sample'], t['scenario']
    if sc.startswith('run'):
        continue
    ev_path = os.path.join(os.path.dirname(tl), 'events.jsonl')
    ev = [json.loads(l) for l in open(ev_path)]
    byi = {r['i']: k for k, r in enumerate(ev)}
    for f in t['fatal']:
        k = byi[f['i']]
        th = f['th']
        prev = [r for r in ev[max(0, k - 60):k] if r['th'] == th]
        cfg = [r for r in prev if r['k'] == 'cfg']
        cfg_named = []
        for r in cfg[-4:]:
            g = getters.get(s, {}).get(r['getter'])
            cfg_named.append({'getter': r['getter'], 'field_id': g[0] if g else None, 'field': g[1] if g else None, 'ret': r['ret']})
        dets = [{'id': r['id'], 'set': r['set'], 'clear': r['clear']} for r in prev if r['k'] == 'node' and r.get('name') == 'detstate_set']
        after = [r for r in ev[k:k + 40] if r['th'] == th and r['k'] in ('node', 'KILL', 'dispatch_after', 'dispatch_async')]
        resp = []
        for r in after:
            if r['k'] == 'node' and r['name'] in ('kill_or_crash', 'crash_encoded_regs', 'kill_exit', 'exit_message_builder', 'ui_takeover_thread', 'notify_eventmgr', 'notify_callbackmgr'):
                resp.append(r['name'])
            elif r['k'] == 'KILL':
                resp.append('TERMINATION:' + r['how'])
                break
            elif r['k'].startswith('dispatch'):
                resp.append(r['k'] + ':' + r.get('block', ''))
        key = f"{s}:{f['code']}:{f['from']}"
        e = out.setdefault(key, {'sample': s, 'code': f['code'], 'site': f['from'], 'function': f['from_fn'], 'thread_roles': set(),
                                 'scenarios': set(), 'phases': set(), 'config_before': cfg_named, 'detstate_before': dets,
                                 'response': resp, 'msg': None})
        e['scenarios'].add(sc)
        e['phases'].add(f['phase'] or '')
        e['thread_roles'].add(th)
res = {'generated_by': 'scripts/build_events.py', 'entries': []}
for k, e in out.items():
    for kk in ('thread_roles', 'scenarios', 'phases'):
        e[kk] = sorted(e[kk])
    res['entries'].append(e)
json.dump(res, open(f'{R}/analysis/fatal_observations.json', 'w'), indent=1)
print(len(res['entries']), 'entries')
for e in res['entries']:
    print(e['sample'], e['code'], e['site'], e['function'], e['scenarios'], [c['field'] for c in e['config_before']], e['response'][:4])
