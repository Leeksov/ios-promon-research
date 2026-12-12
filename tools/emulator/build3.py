"""build3.py -> events_runtime3.json (every runtime3 run, summarised) from out/<sample>/<run>/events.jsonl."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from summ3 import summarize

R = 'research/runtime3'
runs = []
for s in sorted(os.listdir(f'{R}/out')):
    for r in sorted(os.listdir(f'{R}/out/{s}')):
        if not os.path.exists(f'{R}/out/{s}/{r}/events.jsonl'):
            continue
        o = summarize(s, r)
        # keep only detector rows that matter here (drop string-decoder noise mis-tagged in detectors2)
        o['det'] = [d for d in o['det'] if not (d['fn'].endswith('0x36e9d0') or d['det'] in ('region_filename',))]
        o.pop('notifications', None)
        o['mon4'] = [{k: m.get(k) for k in ('th', 'obj', 'ready', 'loaded', 'n', 'recs', 'err')} for m in o['mon4']][:4]
        o['sys_dbg'] = sorted(set(tuple(x) if not isinstance(x[-1], list) else tuple(x[:-1]) + (str(x[-1]),)
                                  for x in o['sys_dbg']))[:40]
        runs.append(o)
json.dump({'meta': {'source': 'research/runtime3 harness runs (original dylibs, chomper + iOS rootfs, platform 2)',
                    'fields': 'xpc = launchd requests grouped by shape (varying pid/name/cid summarised) with the modelled '
                              'reply and libxpc rc; exc = task_get_exception_ports replies (XNU-exact) and exc_view = what '
                              'the protector reads at its fixed offsets; det = detector return values; reports = '
                              'report_fatal(code, message); kill = response observed'},
           'runs': runs}, open(f'{R}/events_runtime3.json', 'w'), indent=1, default=str)
print(len(runs), 'runs')
