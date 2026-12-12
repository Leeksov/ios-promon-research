"""code1.py SAMPLE RUN... : debugger-related syscalls, reports and kills per run (code 1 re-run)."""
import json, sys, collections
R = 'research/runtime3/out'
def one(s, run):
    c = collections.Counter(); rep = []; kills = []
    for l in open(f'{R}/{s}/{run}/events.jsonl'):
        try: e = json.loads(l)
        except Exception: continue
        if e['k'] == 'sys' and e['name'] in ('sysctl', 'getppid', 'ioctl', 'ptrace'):
            r = e.get('ret') or e.get('err')
            if e['name'] == 'sysctl' and e.get('mib', [0])[:3] != [1, 14, 1]:
                continue
            c[(e['th'], e['name'], e.get('caller'), str(r))] += 1
        if e['k'] == 'node' and e['name'] in ('report_fatal', 'kill_exit'):
            rep.append((e['th'], e['name'], int(e['x0'], 16), e['lr'], e.get('msg')))
        if e['k'] == 'cfg' and e.get('fid') in ('11', '7'):
            c[(e['th'], 'cfg#' + e['fid'], e.get('caller'), e.get('ret'))] += 1
        if e['k'] == 'KILL':
            kills.append((e['th'], e.get('how')))
    return {'sample': s, 'run': run, 'probes': [list(k) + [v] for k, v in c.items()], 'reports': rep, 'kills': kills}
if __name__ == '__main__':
    out = [one(sys.argv[1], r) for r in sys.argv[2:]]
    for o in out:
        print('=====', o['sample'], o['run'])
        for p in sorted(o['probes'], key=str): print('  ', p)
        for r in o['reports']: print('  REPORT', r)
        for k in o['kills']: print('  KILL', k)
