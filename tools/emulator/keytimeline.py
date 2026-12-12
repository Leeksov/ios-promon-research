"""Key-event timeline of one run: phases, threads, detection-state writes, reports, terminations, blocked waits,
observer callbacks, monitor waits (with requested timeout), config gates read right before reports.

usage: python3 -E keytimeline.py SAMPLE SCENARIO  -> analysis/timelines/<sample>_<scenario>_key.txt
"""
import sys, os, json

RT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S, SC = sys.argv[1], sys.argv[2]
src = os.path.join(RT, 'out', S, SC, 'events.jsonl')
os.makedirs(os.path.join(RT, 'analysis', 'timelines'), exist_ok=True)
dst = os.path.join(RT, 'analysis', 'timelines', f'{S}_{SC}_key.txt')
lines = []
for l in open(src):
    r = json.loads(l)
    k = r['k']
    i, th = r['i'], r.get('th')
    s = None
    if k == 'phase':
        s = f'== {r["name"]}'
    elif k == 'thread_create':
        s = f'thread_create {r["tid"]} start={r["start"]} from={r["chain"][:3]}'
    elif k == 'thread_end':
        s = f'thread_end {r["tid"]} ({r.get("how")})'
    elif k in ('thread_bounded', 'nested_spin', 'nested_run', 'blocked_wait'):
        s = f'{k} ' + json.dumps({x: r[x] for x in r if x not in ('i', 't', 'th', 'k')})[:160]
    elif k == 'node' and r.get('name') == 'report_fatal':
        s = f'REPORT_FATAL code={int(r["x0"], 16)} from={r["lr"]}'
    elif k == 'node' and r.get('name') == 'detstate_set':
        s = f'detstate id={r["id"]} set={r["set"]} clear={r["clear"]} from={r["lr"]}'
    elif k == 'node' and r.get('name') in ('orchestrator', 'monitor_thread', 'watchdog_thread', 'boot_thread', 'early_boot_detector',
                                           'boot_main', 'boot_wait', 'integrity_gate', 'pipe_writer', 'jb_check_appmonitor',
                                           'lc_launched', 'lc_foreground', 'lc_active', 'lc_preBackground', 'lc_postBackground'):
        s = f'node {r["name"]}'
    elif k == 'KILL':
        s = f'KILL {r["how"]} chain={r["chain"][:3]}'
    elif k == 'observe_resume':
        s = f'(observation mode: resumed at {r["at"]})'
    elif k == 'observer_callback':
        s = f'observer {r["sel"]} {r["arg"]}'
    elif k == 'cond_timedwait' and 'delta_ms' in r:
        s = f'cond_timedwait {r["delta_ms"]} ms caller={r["caller"]}'
    elif k == 'cfg' and r.get('fid') in ('56', '26', '65', '21', '59', '3', '5', '18', '30', '50', '28', '75', '73', '42', '70', 'm66'):
        s = f'cfg #{r["fid"]} {r.get("fname")} = {r["ret"]} at {r["caller"]}'
    elif k == 'ret' and r.get('det') in ('jb_aggregator', 'frida_uart_corellium', 'developer_mode', 'sip_csrctl', 'vpn'):
        s = f'detector {r["det"]} -> {r["ret"]}'
    elif k in ('sandbox', 'nw', 'model', 'net_model'):
        s = f'{k} ' + json.dumps({x: r[x] for x in r if x not in ('i', 't', 'th', 'k')})[:180]
    if s:
        lines.append(f'{i:7d} {th:5s} {s}')
open(dst, 'w').write('\n'.join(lines) + '\n')
print(dst, len(lines))
