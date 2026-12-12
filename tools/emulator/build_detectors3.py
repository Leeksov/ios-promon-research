"""build_detectors3.py -> detectors_runtime3.json: detector-catalogue fragment (runtime3 additions/corrections).
Tags: V-emu (harness run of the original dylib), V-pc (Hex-Rays), V-static (bytes / system library disassembly), I."""
import json, os

R = 'research/runtime3'
EXTRA = os.path.join(R, 'detectors_runtime3_extra.json')   # item 3/4 parts, written after the long runs

PORT = {
    'mechanism': 'Each launchd probe first calls the protector\'s own MIG client for mach_ports_lookup (msgh_id 3404, '
                 'request = bare 24-byte header to mach_task_self, sent through the protector\'s mach_msg wrapper). The reply '
                 'must carry one OOL-ports descriptor whose count equals init_port_setCnt; port[0] (the port launchd registered '
                 'for the task) is turned into a pipe with xpc_pipe_create_from_port(port0, 0). If the lookup fails the probe is '
                 'skipped and counts as clean.',
    'functions': {'laserx': '0x651b88', 'newstatex': '0x74c168', 'mobileappx': '0x607c84'},
    'mach_msg_wrapper': {'laserx': '0x762ad0 (0x762b18)', 'newstatex': '0x20c99c', 'mobileappx': '0x30fe1c'},
    'verified': 'V-pc (laserx 0x651b88 reply parse) + V-emu (3 samples: 2 lookups per aggregator pass; mpl_fail scenario: '
                'lookup KERN_FAILURE -> no XPC request sent, aggregator 0)',
    'port_identity': 'port[0] = bootstrap/launchd port [I]; the harness answers [bootstrap, NULL, NULL] (TASK_PORT_REGISTER_MAX = 3)',
}

LAUNCHD = [
    {
        'id': 'jb_launchd_jbdomain', 'switch': '0xE014674770AB3E8B (default ON in all samples, config-readers)',
        'functions': {'laserx': '0x4ca440', 'newstatex': '0x3da0d8', 'mobileappx': '0x7772a8'},
        'request': {'jb-domain': 'uint64 1', 'action': 'uint64 1'},
        'request_note': 'no subsystem/routine keys; this is the message format of a jailbreak server living inside launchd '
                        '(Dopamine-style jbserver: "jb-domain" + "action")',
        'reply_inspected': 'none -- only the xpc_pipe_routine return code',
        'detected_if': 'xpc_pipe_routine(pipe, msg, &reply) == 0 (launchd answered at all)',
        'stock': 'launchd does not route a request without subsystem/routine; the reply right dies and libxpc returns '
                 'non-zero (5 observed with iOS 14.2.1 libxpc under the harness, send-once notification modelled) -> clean [V-emu, '
                 'stock launchd behaviour I]',
        'observed': 'clean: rc 5 -> 0 (all 3). xpc_jbdomain (any dictionary reply, rc 0) -> probe 1 -> aggregator 1 '
                    '(laserx, newstatex, mobileappx) [V-emu]',
    },
    {
        'id': 'jb_launchd_joblabel', 'switch': '0x7E798B2031A73B70 (default ON)',
        'functions': {'laserx': '0x4d5094 (query helper, loop inline in 0x4cb198)',
                      'newstatex': '0x3e58ac (query helper)', 'mobileappx': '0x77f978 (query helper, loop inline in 0x7781d0)'},
        'request': {'subsystem': 'uint64 2', 'routine': 'uint64 708', 'type': 'uint64 1', 'handle': 'uint64 0',
                    'name': 'string <label>'},
        'labels': ['com.opa334.Dopamine.startup', 'com.opa334.Dopamine.idownloadd', 'UIKitApplication:com.opa334.TrollStore',
                   'UIKitApplication:com.opa334.Dopamine', 'UIKitApplication:com.opa334.Dopamine.roothide',
                   'UIKitApplication:com.opa334.Dopamine-roothide', 'UIKitApplication:com.roothide.manager',
                   'UIKitApplication:com.roothide.Bootstrap'],
        'reply_inspected': 'int64 "error"',
        'detected_if': 'routine rc == 0 and error != 113 (launchd\'s "no such service" code). With error == 113 and the '
                       'label\'s per-entry flag set, the label is retried as "%s[%04x][rb-legacy]" (roothide legacy job names, '
                       'up to 0x10000 suffixes) with the same rule [V-pc mobileappx 0x7781d0; the retry loop was not entered in '
                       'any run]. First hit ends the loop.',
        'stock': 'error 113 for every label (no such job) -> clean. A transport failure (rc != 0) also counts as clean. Note: any '
                 'other error value (e.g. EPERM) would count as a hit [V-pc]',
        'observed': 'clean: 8 queries, error 113 -> 0. xpc_joblabel (error 0 for com.opa334.Dopamine.startup) -> first query hits, '
                    'loop stops, aggregator 1 (all 3) [V-emu]',
        'subsystem_meaning': 'subsystem 2 / routine 708 = launchd service lookup by name in the domain given by type/handle '
                             '(type 1 = system domain) [I]',
    },
    {
        'id': 'jb_launchd_procinfo_prefix', 'switch': '0x01824F87D77986D5 (default ON)',
        'functions': {'laserx': 'inline in 0x4cb198 (request site 0x4cd330)', 'newstatex': '0x3e49d4',
                      'mobileappx': 'inline in 0x7781d0 (request site 0x779394)'},
        'request': {'subsystem': 'uint64 6', 'routine': 'uint64 301', 'type': 'uint64 1', 'handle': 'uint64 0',
                    'outgsk': 'uint64 11', 'pid': 'int64 P'},
        'iteration': 'P = getpid(), getpid()-1, ... 3000 values (low 31 bits, so it wraps past 0) [V-emu: first pid == getpid()]',
        'reply_inspected': 'int64 "error"; if 0: value "out" (must be an XPC dictionary) -> string "XPC_SERVICE_NAME"',
        'detected_if': 'error == 0 and XPC_SERVICE_NAME contains "com.opa334." or "com.roothide." (strstr, 0x5782b8 in mobileappx). '
                       'First hit ends the walk.',
        'stock': 'non-zero error for every pid -> clean (modelled as 113; any non-zero value is equivalent) [V-pc + V-emu]',
        'observed': 'clean: 3000 queries -> 0. xpc_prefix (pid #5 reports XPC_SERVICE_NAME com.opa334.Dopamine.idownloadd, '
                    'others com.apple.*) -> hit at the 5th pid, aggregator 1 (all 3); com.apple.* names do not match [V-emu]',
        'subsystem_meaning': 'subsystem 6 / routine 301 = per-process launchd information for a pid (the job\'s environment '
                             'dictionary under "out") [I]',
    },
    {
        'id': 'jb_launchd_services', 'switch': '0x11A5BD8723619659 (default ON)',
        'functions': {'laserx': '0x4d3984', 'newstatex': '0x3dedd4', 'mobileappx': '0x77ee2c'},
        'request': {'subsystem': 'uint64 3', 'routine': 'uint64 829', 'cid': 'uint64 0..1999'},
        'reply_inspected': 'int64 "error"; if 0: string "bundle_identifier" (top level)',
        'detected_if': 'error == 0 and bundle_identifier contains "com.opa334." or "com.roothide."',
        'stock': 'non-zero error -> clean; error 0 with an Apple bundle id -> clean [V-emu]',
        'observed': 'clean: 2000 queries -> 0. xpc_services (cid 7 = com.roothide.manager, cids 0-6 = com.apple.Preferences) '
                    '-> probe 1 at cid 7, aggregator 1 (all 3) [V-emu]',
        'subsystem_meaning': 'subsystem 3 / routine 829 = enumerate launchd entries by index "cid" [I]',
        'correction': 'detectors3 lists newstatex 0x3dedd4 as jb_launchd_services; confirmed by the request site 0x3df48c. '
                      'The magicx/soilx entry pointing at the aggregator itself is not a separate function.',
    },
]

EXC = {
    'id': 'dbg_exception_ports',
    'functions': {'laserx': 'check 0x4ca60c, MIG client 0x763508', 'newstatex': 'check 0x3da2ac (deob rasp_dbg_exception_ports), '
                  'MIG client 0xb34c8', 'mobileappx': 'check 0x777594, MIG client 0x596a18'},
    'called_from': 'jailbreak aggregator only (a hit becomes event 0 with #55/#56/#8, not event 1)',
    'request': 'task_get_exception_ports(mach_task_self, exception_mask = 0x1BFE) as a hand-built MIG message (msgh_id 3414, '
               'size 36, NDR + mask), sent through the protector\'s mach_msg wrapper with options 0x200000003; the 0x330-byte '
               'buffer is zeroed first. 0x1BFE = BAD_ACCESS..SYSCALL, MACH_SYSCALL, RPC_ALERT, RESOURCE, GUARD; EXC_CRASH '
               '(bit 10) is not requested.',
    'reply_read': {
        'checks': 'no msgh_id / msgh_size / RetCode check; masksCnt (buffer +0x1a4) must be <= 32; each of the first '
                  'masksCnt port descriptors must have type byte 0; count = min(masksCnt, caller capacity 2)',
        'handlers': 'descriptor names copied out but not used by the check',
        'masks': 'copied from FIXED offset +0x1a8',
        'behaviors': 'copied from FIXED offset +0x228 (= masks + 32*4)',
        'flavors': 'copied from FIXED offset +0x2a8 (= masks + 64*4)',
        'note': 'XNU\'s MIG reply packs the three variable arrays back to back (masks[cnt], behaviors[cnt], flavors[cnt]; '
                'msgh_size = 0x1a8 + 12*cnt). Apple\'s own libsystem_kernel stub reads them packed (iOS 17.2.1 '
                '_task_get_exception_ports: behaviors at buf+0x1a8+4*cnt, flavors at +8*cnt; msgh_size validated). The '
                'protector\'s client reads them at the unpacked struct offsets, which the kernel never writes for '
                'cnt < 11, so behaviors[0]/flavors[0] are always 0 from the zeroed buffer.',
        'verified': 'V-pc (all 3 MIG clients: identical layout) + V-static (iOS 17.2.1 libsystem_kernel stub) + V-emu (exc_fixed_view '
                    'log: protector-visible behavior0/flavor0 = 0 in every scenario)',
    },
    'detected_if': 'kr == 0 && (count != 1 || behaviors[0] != 0 || flavors[0] != 0 || masks[0] != 0x1BFE); with the '
                   'fixed-offset read this reduces to count != 1 || masks[0] != 0x1BFE',
    'stock': 'no task-level handlers: XNU coalesces all requested types into one entry {mask 0x1BFE, NULL, 0, 0} -> count 1 -> clean',
    'observed_V-emu': {
        'clean (all 3)': 'count 1, mask0 0x1BFE -> 0',
        'exc_bkpt: handler for EXC_MASK_BREAKPOINT (laserx, newstatex, mobileappx)': 'entries [{0x1BBE, NULL}, {0x40, port}] count 2 -> 1 -> aggregator 1',
        'exc_lldb: handler for BAD_ACCESS|BAD_INSTRUCTION|ARITHMETIC|SOFTWARE|BREAKPOINT (mobileappx)': 'count 2, mask0 0x5E -> 1',
        'exc_full: one handler covering exactly 0x1BFE (mobileappx, newstatex)': 'count 1, mask0 0x1BFE, behavior/flavor read 0 -> 0 (not detected)',
        'exc_crash: handler for EXC_MASK_CRASH only (mobileappx)': 'not requested -> count 1 -> 0',
    },
    'response': 'mobileappx: event 0 at 0x54fcb0, empty #8 -> exit(1). newstatex: event 0 at 0x67e8c0 -> #8 message -> UI takeover wait. '
                'laserx: aggregator 1 but #56 = 0 -> no report; with #56 forced 1 -> event 0 (see events_runtime3.json)',
    'correction': 'laserx 0x36e9d0 (listed by rasp-detectors/detectors3 as a second dbg_exception_ports site) is a character-producing '
                  'helper (returns ASCII codes ~2000 times per run) that only contains the constant; it is not an exception-port check [V-emu]',
}

frag = {'meta': {'source': 'research/runtime3', 'tags': 'V-emu, V-pc, V-static, I'},
        'launchd_port_acquisition': PORT, 'launchd_probes': LAUNCHD, 'dbg_exception_ports': EXC,
        'aggregator_notes': {
            'laserx_gate': 'early boot reads #55 (run, =1) before calling the aggregator and #56 (report) only after a hit; '
                           'laserx #56 = 0 -> hits are not reported (observed: aggregator 1, #56 read 0, no event 0). '
                           'Correction to detectors3 section 5 (it treated #56 as the run gate) [V-emu]',
            'order': 'all probes run in one pass; a hit in one probe does not stop the others (observed in mobileappx/newstatex/laserx)',
        }}
if os.path.exists(EXTRA):
    frag.update(json.load(open(EXTRA)))
json.dump(frag, open(os.path.join(R, 'detectors_runtime3.json'), 'w'), indent=1)
print('ok')
