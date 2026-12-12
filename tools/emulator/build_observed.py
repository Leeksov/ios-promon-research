"""events_observed.json: per event code, the runs in which it fired (from analysis/runs_summary.json, written by
observed.py over every out/<sample>/<scenario>/events.jsonl) plus the static description of the check.

usage: python3 -E observed.py && python3 -E build_observed.py
"""
import os, json, collections

RT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
runs = json.load(open(os.path.join(RT, 'analysis', 'runs_summary.json')))

STATIC = {
    0: {'check': 'jailbreak aggregator (path list, sandbox opendir/write, RWX mapping, uname, mounts, Dopamine dyld, '
             'launchd XPC probes, exception ports, SSH banner) -> detection-state id 1',
        'gate': '#56 jailbreak_check_enable_56 (default 1; laserx sets 0) and is_device_os() (dyld platform in {2,3,4,11})',
        'message': '#8 exit_message_8 (newstatex: URL); unset in laserx/mobileappx -> no UI'},
    1: {'check': 'debugger: sysctl P_TRACED, getppid()!=1, ioctl(2,FIODTYPE)==D_TTY', 'gate': 'always', 'message': '#11'},
    2: {'check': 'code-integrity gate (on-disk main executable vs ii.txt) -> state id 2', 'gate': 'always', 'message': 'none (empty)'},
    3: {'check': 'UIApplicationUserDidTakeScreenshotNotification handler (laserx 0x818cb4)',
        'gate': '#30 screenshot_check_enable (default 0)', 'message': '#48'},
    4: {'check': 'injected / hook-framework images + per-image signature/team-id pass -> state id 4',
        'gate': '#3 detector_enable_3', 'message': '#77'},
    5: {'check': 'monitor check list (injected threads, symbol origin, ObjC-method origin), ObjC-call guard, '
             'thread-start verifier', 'gate': '#59 hooking_check_enable', 'message': '#69'},
    6: {'check': 'screen capture: UIScreen.captured at UIScreenCapturedDidChangeNotification and the orchestrator probe '
             '(laserx 0x3fb5b4)', 'gate': '#18 screen_recording_check_enable (laserx 0, mobileappx 1)', 'message': '#13'},
    7: {'check': 'iOS app hosted on macOS: main-exe platform == 2 and dyld platform == 1 (laserx 0x8702d4)',
        'gate': '#75 early_boot_flag_75 == 0 (default 0)', 'message': '#64'},
    8: {'check': 'Corellium / frida-uart device files (6 paths, laserx 0x845010) and the loopback WebSocket probe '
             '(laserx 0x845694 -> 127.0.0.1:32)', 'gate': 'is_device_os(); #28 for the early-boot block (newstatex sets 0)',
        'message': '#63'},
    9: {'check': 'developer mode (sysctl security.mac.amfi.developer_mode_status == 1, laserx 0x3d3c44)',
        'gate': '#50 detector_enable_50 (default 0)', 'message': 'orchestrator message getter (static)'},
    11: {'check': 'VPN: nw_path_monitor update handler, nw_path_uses_interface_type(path, other) (mobileappx 0xc8c08 -> 0xc82d0)',
         'gate': 'mobileappx-only field m66 (default 0)', 'message': 'm74 exit_message_vpn'},
    16: {'check': 'SIP disabled on a Mac host: platform == macOS and csrctl active config != 0',
         'gate': '#73 then #42 (default 0)', 'message': 'static'},
}


def main():
    out = {'_legend': {'observed': 'report_fatal(code) executed in an emulation run of the original dylib',
                       'observed (override)': 'fired only in a config-override experiment (RT_CFG_SET): the getter '
                                              'answered as if the signed config enabled the gate; protector code unchanged',
                       'gated-off (observed)': 'the check ran and detected, the gate read returned 0, only the observer '
                                               'notification followed',
                       'static': 'not executed; from pseudocode'},
           'codes': {}}
    by = collections.defaultdict(list)
    notif = collections.defaultdict(list)
    for r in runs:
        ovr = '/cfg' in r['run'] or r['run'].split('/')[-1].startswith(('cfg', 'mac_csr'))
        for rep in r['reports']:
            by[rep['code']].append({'run': r['run'], 'override': ovr, 'event': rep['i'], 'thread': rep['thread'],
                                    'site': rep['site'], 'phase': rep['phase'], 'outcome': rep['outcome'],
                                    'config_reads_before': rep['cfg_before']})
        for cb in r['observer_callbacks']:
            notif[(cb['sel'], cb['arg'])].append(r['run'])
    for code in sorted(set(STATIC) | set(by)):
        ev = by.get(code, [])
        plain = [e for e in ev if not e['override']]
        status = 'observed' if plain else ('observed (override)' if ev else 'static')
        out['codes'][str(code)] = dict(STATIC.get(code, {}), status=status,
                                       samples=sorted({e['run'].split('/')[0] for e in ev}),
                                       evidence=ev[:12], n_reports=len(ev))
    out['observer_notifications'] = {f'{k[0]} {k[1]}': sorted(set(v)) for k, v in notif.items()}
    json.dump(out, open(os.path.join(RT, 'events_observed.json'), 'w'), indent=1)
    for c, v in out['codes'].items():
        print(c, v['status'], v['samples'], v['n_reports'])


if __name__ == '__main__':
    main()
