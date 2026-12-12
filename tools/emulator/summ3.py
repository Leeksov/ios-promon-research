"""summ3.py SAMPLE RUN [RUN...] -> compact summary of a runtime3 run (xpc probes, exception ports, detector returns,
reports, response). Use --json to emit a machine-readable dict."""
import json, sys, collections, os

R = 'research/runtime3/out'


def summarize(s, run):
    p = f'{R}/{s}/{run}/events.jsonl'
    out = {'sample': s, 'run': run, 'xpc': [], 'exc': [], 'exc_view': [], 'det': [], 'reports': [], 'kill': None,
           'mon4': [], 'cfg_forced': [], 'notifications': [], 'errors': [], 'sys_dbg': []}
    groups = collections.OrderedDict()
    for l in open(p):
        try:
            e = json.loads(l)
        except Exception:
            continue
        k = e['k']
        if k == 'xpc_req':
            rq = e['req']
            key = json.dumps({a: b for a, b in rq.items() if a not in ('pid', 'name', 'cid')}, sort_keys=True)
            g = groups.setdefault((key, e.get('caller')), {'req_shape': json.loads(key), 'caller': e.get('caller'), 'n': 0,
                                                            'varying': collections.OrderedDict(), 'replies': collections.Counter(),
                                                            'rc': collections.Counter(), 'th': e['th']})
            g['n'] += 1
            for a in ('pid', 'name', 'cid'):
                if a in rq:
                    g['varying'].setdefault(a, []).append(rq[a])
            g['replies'][json.dumps(e.get('reply'))] += 1
            g['rc'][str(e.get('rc'))] += 1
        elif k == 'mig' and e.get('id') == 3414:
            out['exc'].append({x: e.get(x) for x in ('mask', 'count', 'msgh_size', 'entries', 'caller')} | {'th': e['th']})
        elif k == 'exc_fixed_view':
            out['exc_view'].append({x: e.get(x) for x in ('mask0', 'behavior0', 'flavor0')})
        elif k == 'ret' and e.get('det'):
            out['det'].append((e['th'], e['det'], e['fn'], e['ret']))
        elif k == 'node' and e['name'] == 'report_fatal':
            out['reports'].append({'code': int(e['x0'], 16), 'msg': e.get('msg'), 'site': e['lr'], 'th': e['th']})
        elif k == 'KILL':
            out['kill'] = out['kill'] or {'how': e.get('how'), 'chain': e.get('chain', [])[:6], 'th': e['th']}
        elif k == 'mon4':
            out['mon4'].append(e)
        elif k == 'cfg' and e.get('forced'):
            out['cfg_forced'].append(e)
        elif k in ('observer', 'notify', 'observe') or (k == 'imp' and False):
            out['notifications'].append(e)
        elif k == 'error':
            out['errors'].append(e.get('err'))
        elif k == 'sys' and e.get('name') in ('ptrace', 'getppid', 'ioctl', 'sysctl') :
            out['sys_dbg'].append((e['th'], e['name'], e.get('caller'), e.get('ret') or e.get('err'), e.get('mib')))
    for g in groups.values():
        for a, v in g['varying'].items():
            g['varying'][a] = {'count': len(v), 'first': v[:3], 'last': v[-2:]}
        g['replies'] = dict(g['replies'])
        g['rc'] = dict(g['rc'])
    out['xpc'] = list(groups.values())
    # collapse detector returns: count per (det, fn, ret)
    c = collections.Counter((d[1], d[2], d[3]) for d in out['det'])
    out['det'] = [{'det': a, 'fn': b, 'ret': r, 'n': n} for (a, b, r), n in c.items()]
    return out


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    s = args[0]
    res = [summarize(s, r) for r in args[1:]]
    if '--json' in sys.argv:
        print(json.dumps(res, indent=1, default=str))
    else:
        for o in res:
            print('=====', o['sample'], o['run'])
            for g in o['xpc']:
                print('  XPC x%d %s caller=%s varying=%s replies=%s rc=%s' % (g['n'], g['req_shape'], g['caller'],
                      json.dumps(g['varying'])[:160], json.dumps(g['replies'])[:200], g['rc']))
            for x in o['exc']:
                print('  EXC', x)
            for x in o['exc_view']:
                print('  EXCVIEW', x)
            for d in o['det']:
                if d['ret'] != '0x0' or d['det'] in ('jb_aggregator', 'dbg_exception_ports', 'jb_launchd_jbdomain',
                                                     'jb_launchd_services'):
                    print('  DET', d)
            for r in o['reports']:
                print('  REPORT', r)
            print('  KILL', o['kill'])
            for m in o['mon4']:
                print('  MON4', json.dumps(m)[:600])
            for e in o['errors']:
                print('  ERROR', e[:200])
