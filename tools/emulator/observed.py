"""Summarise runtime2 harness runs into the observed-event table.

usage: python3 -E observed.py [SAMPLE/SCENARIO ...]   (default: every out/<sample>/<scenario>/events.jsonl)
writes ../events_observed.json and prints one line per (run, report).

For each report_fatal: code, thread, return site in the protector, the config fields read just before it (gate and
message getters, from the 'cfg' records of that thread), and what followed it: the termination routine reached
(KILL record: kill_or_crash -> crash_encoded_regs / exit(1)), a blocked UI-takeover wait, or an observer callback.
"""
import sys, os, json, glob, collections

RT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def summarise(path):
    ev = [json.loads(l) for l in open(path) if l.strip()]
    run = {'run': os.path.relpath(os.path.dirname(path), os.path.join(RT, 'out')), 'events': len(ev), 'reports': [],
           'kills': [], 'observer_callbacks': [], 'detstate': [], 'sandbox': [], 'blocked_waits': [], 'nw': [],
           'models': [], 'net': [], 'jb_reason': [], 'phases': [], 'final_state': None, 'errors': []}
    last_cfg = collections.defaultdict(list)
    open_reports = {}
    phase = None
    for r in ev:
        k = r['k']
        th = r.get('th')
        if k == 'phase':
            phase = r['name']
            run['phases'].append(r['name'])
        elif k == 'cfg':
            last_cfg[th].append((r.get('fid'), r.get('fname'), r.get('caller'), r.get('ret')))
            last_cfg[th] = last_cfg[th][-4:]
        elif k == 'node' and r.get('name') == 'report_fatal':
            rep = {'i': r['i'], 'code': int(r['x0'], 16), 'thread': th, 'site': r['lr'], 'phase': phase,
                   'cfg_before': [list(x) for x in last_cfg[th]], 'outcome': None}
            run['reports'].append(rep)
            open_reports[th] = rep
        elif k == 'node' and r.get('name') == 'detstate_set':
            run['detstate'].append({'i': r['i'], 'thread': th, 'id': r['id'], 'set': r['set'], 'clear': r['clear'],
                                    'site': r['lr'], 'phase': phase})
        elif k == 'KILL':
            kk = {'i': r['i'], 'thread': th, 'how': r['how'], 'chain': r.get('chain', [])[:4], 'phase': phase}
            run['kills'].append(kk)
            if th in open_reports and open_reports[th]['outcome'] is None:
                open_reports[th]['outcome'] = r['how']
        elif k == 'blocked_wait':
            run['blocked_waits'].append({'i': r['i'], 'thread': th, 'caller': r['caller'], 'phase': phase})
            if th in open_reports and open_reports[th]['outcome'] is None:
                open_reports[th]['outcome'] = 'UI takeover: waits for +[UIApplication sharedApplication] (polls every 100 ms)'
        elif k == 'observer_callback':
            run['observer_callbacks'].append({'i': r['i'], 'thread': th, 'sel': r['sel'], 'arg': r.get('arg'), 'phase': phase})
        elif k == 'sandbox':
            run['sandbox'].append({'i': r['i'], 'path': r.get('path'), 'op': r.get('name') or r.get('fn'), 'caller': r.get('caller')})
        elif k == 'nw':
            run['nw'].append({x: r[x] for x in r if x not in ('t',)})
        elif k == 'model':
            run['models'].append({'i': r['i'], 'what': r['what'], 'caller': r.get('caller')})
        elif k in ('net', 'net_tx'):
            run['net'].append({x: r[x] for x in r if x not in ('t', 'hex')})
        elif k == 'memw' and r.get('addr') in ('0x9a79a8',):
            run['jb_reason'].append({'i': r['i'], 'reason': int(r['value'], 16)})
        elif k == 'state_tree' and r.get('tag') == 'final':
            run['final_state'] = {kk: v['raw'] for kk, v in (r.get('entries') or {}).items()}
        elif k in ('error', 'phase_error'):
            run['errors'].append({'i': r['i'], 'err': r.get('err'), 'phase': phase})
    return run


def main():
    if len(sys.argv) > 1:
        paths = [os.path.join(RT, 'out', a, 'events.jsonl') for a in sys.argv[1:]]
    else:
        paths = sorted(glob.glob(os.path.join(RT, 'out', '*', '*', 'events.jsonl')))
    runs = []
    for p in paths:
        if not os.path.exists(p) or os.path.getsize(p) == 0:
            continue
        r = summarise(p)
        runs.append(r)
        for rep in r['reports']:
            print(f"{r['run']:32s} code {rep['code']:2d} {rep['thread']:5s} {rep['site']:22s} {str(rep['phase'])[:40]:40s} -> {rep['outcome']}")
    out = os.path.join(RT, 'analysis', 'runs_summary.json')
    json.dump(runs, open(out, 'w'), indent=1)
    print('wrote', out)


if __name__ == '__main__':
    main()
