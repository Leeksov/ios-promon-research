# 01 · Architecture

## Entry points

**No exports and no C API.**
- The protector has no exported symbols, so the host app can reach it only through ObjC.
- Execution begins when dyld runs `+[PRMShieldEventManager load]`, the only class in `__objc_nlclslist`. This happens before the image's 60–69 `__init_offsets` constructors. [V]

**ObjC classes**

| Class | Role |
|---|---|
| `PRMShieldEventManager` | `+load` (the boot trigger); `addObserver:` → `performSecurityChecks` → starts the orchestrator |
| `ShieldCallbackManager` | legacy observer API with the same trigger (`setObserver:`) |
| `PRMShieldConfig` / `ShieldConfig` | `getActiveConfigTimestamp`, `requestUpdate`, `setUpdateCustomId:`, `setUpdateCallbacks:` |
| `PRMViewProtection*`, `PRMLayerCleanupHelper` / `PRMLayerProt` | screenshot and recording masking |
| `AppAttestation` | `+check:`: an attestation token built from the state map and a pipe secret |
| `NSData (SAROM)` | `+dataFromSecureAppROMItem:` (config field #51) |

**Classes created at runtime**
- `AppMonitor`: lifecycle observer. `I` is appended to the name until it is unique.
- `PRMWKNavDelegate`: the WKWebView probe.
- `PromonApplication` / `PromonApplicationDelegate`: take over the UI on a fatal report.

## Boot chain

```mermaid
sequenceDiagram
  autonumber
  participant D as dyld
  participant L as +load body
  participant E as promon_entry
  participant T1 as boot_thread (T1)
  participant M as boot_main
  participant W as watchdog
  participant O as orchestrator
  D->>L: +[PRMShieldEventManager load]
  L->>E: promon_entry()
  E->>E: syscall_install (slot ← &svc 0x80, ret)
  E->>E: setup_IAT (decrypt 270–273 private imports)
  E->>E: syscall_validate (shared-cache region check)
  E->>E: context_ctor (ShieldContext + state map)
  E-->>T1: [computed] boot_thread_spawn
  T1->>T1: integrity gate (ii.txt images, code signature) → state id 2
  E->>E: handler_table_init (+48 integrity · +56 JB · +64 cache · +72 dev-mode)
  E->>M: [computed] boot_main
  M->>M: load config-encrypt.txt → ShieldConfig
  M->>M: ptrace(PT_DENY_ATTACH) · interpose UIApplicationMain / objc_retain / swift_release
  M->>M: self-pipe ← field #60 secret ⊕ pid
  M-->>W: pthread: watchdog (5 s heartbeat, P_TRACED, getppid, tty)
  M->>M: [computed] early_boot_detector
  M->>M: [computed] boot_wait (status ≠ OK → report_fatal(2))
  L->>L: signal_install (crash handlers if #47 ≥ 1)
  L->>L: [computed] inject_scan (other Promon instances via __ostekake)
  L->>L: [computed] jb_check_appmonitor → AppMonitor class + ObjC guards
  Note over O: started later by the host app
  D-->>O: -[PRMShieldEventManager addObserver:] → performSecurityChecks → orchestrator
```

"[computed]" marks calls that go through an encrypted pointer (`target = slot − key`, see [02](02-obfuscation.md)).

### Early-boot detector

The early-boot detector (laserx `0x127dbc`) runs a fixed sequence of checks. A continue-flag starts at 1. Each block after the first runs only while the flag is still set:

1. **iOS-on-macOS check.** Runs only if config #75 = 0. On macOS it sends event 7 and clears the flag.
2. **Hook-framework image scan.** Event 4.
3. **Device-only block.** Runs only if `is_device_os()`, where the platform comes from dyld's own `LC_BUILD_VERSION` (2/3/4/11):
   - jailbreak aggregator (runs if #55, reports if #56);
   - csrctl;
   - Corellium / Frida files (#28 / #23).
4. **Debugger probes.** `sysctl` P_TRACED, `getppid`, and `ioctl(2, FIODTYPE)`.
5. **XXH64 self-check** of `__text`.
6. **Spin-thread PC probe.** The function suspends its own thread and expects the PC inside its own spin loop.

## Threads

```mermaid
flowchart LR
  subgraph boot
    T1["boot_thread<br/>integrity gate"]
    WD["watchdog<br/>sleep 5 s · heartbeat to main queue<br/>P_TRACED · getppid · tty → kill_exit"]
  end
  subgraph steady["steady state"]
    OR["orchestrator<br/>one pass per trigger"]
    MON["monitor<br/>check objects, timed wait"]
    HLP["lifecycle helpers<br/>(one-shot)"]
    FR["frida WS probe thread<br/>127.0.0.1:32"]
    EMU["emulator thread"]
  end
  APP["host app<br/>addObserver: / setObserver:"] --> OR
  LC["UIKit notifications<br/>launched · foreground · active<br/>resign · background · battery"] --> HLP & MON
  OR --> MON
  MON --> FR
  OR --> EMU
```

- **Orchestrator.** It is not a loop: it makes one pass per trigger, then the thread exits. A pass runs these checks in order:
  1. ObjC-guard self-tests
  2. spin-parent anti-debug
  3. image-name scan and hook-symbol probes
  4. per-image signature check → state 4 → event 4
  5. monitor hook flag → event 5
  6. screen-capture probe
  7. csrctl → state 1
  8. integrity gate → state 2 → event 2
  9. debugger block → event 1
  10. observer notifications

  Triggers: observer registration, `setObserver:`, `launched:`, `active:`. [E]
- **Monitor.** It holds a list of C++ check objects with vtables: `+0x10` check, `+0x18` reset, `+0x20` record. On each pass it calls each object's check until one returns 1, then records that hit. Its wait is `pthread_cond_timedwait`:
  - **#65 ms** while charging or when the battery state is unknown (default 600);
  - **#21 ms** on battery (default 3000);
  - **untimed** while the app is inactive.

  `DidBecomeActive` resets all objects and wakes the monitor. If #26 = 1 (newstatex), it makes one pass and exits. [V/E]

  | Check object (laserx `+0x10`) | Detector |
  |---|---|
  | `0x150384` | injected threads |
  | `0x1e5b8c` | `symbol_origin` (dlsym-in-cache, first word vs disk, bound slots) |
  | `0x2041fc` | ObjC method origin + WKWebView probe (switch `0xB4DABF81F11B71D6`) |
  | `0x7eea8` | 4th object [I] |
  | mobileappx `0x685b3c` | `mincore` page-residency probe (switch `0x9F49434943A20F57`) |

- **Lifecycle (`AppMonitor`).**
  - `launched:` starts the clipboard (#10), screenshot (#36) and mirroring (#41) monitors, plus config update (#46).
  - `foreground:` acts on the text-hash flag latched at launch ([07](07-integrity.md)) and verifies the syscall gadget.
  - `batteryStatusChanged:` switches the monitor period.
  - Background events show the privacy overlay (#62/#16).

## Detection-state map

`ShieldContext` (laserx global `0x9b0040`) contains a `std::map<u64,u8>` at +8, guarded by a mutex at +32. [V/E]

| Flag | Meaning |
|---|---|
| 2 | running |
| 4 | done |
| 8 | OK |

So **12 = passed** and **4 = done, not OK**. A failure is sticky: the setter `detstate_set` ignores writes once `(old & 0xC) == 4`.

| Id | Check |
|---|---|
| 1 | jailbreak / SIP (csrctl writes it inline) |
| 2 | integrity gate |
| 4 | injected images + per-image signature |
| 8 | monitor / hooking |

Clean laserx final state: `{1:14, 2:6, 4:6, 8:6}`. In the dumped IPAs id 2 ends as "done, not OK".

`+[AppAttestation check:]` serialises the whole map together with the challenge, time, random bytes, pid and the self-pipe secret into the attestation token. A 32-byte challenge produced 80 bytes. [E]

## Rendezvous between Promon instances

`inject_scan` walks the loaded Mach-O images looking for another `__DATA,__ostekake` with its marker byte set. When it finds one, it installs its own callbacks there (`report_fatal` at slot +128) and drains that instance's event queue. The 7 "relay" `report_fatal` sites re-raise those events with their original codes. No app here loads two instances. [V/E]

## Per-build addresses

Generated from `data/catalog/architecture.json` (rasp-response, corrected by detectors2/3 and config-readers2).

| Node | Role | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|
| `load_stub` | +[PRMShieldEventManager load] IMP (only nonlazy ObjC class) = single `b load_body` | `0x5f0ea0` | `0x8c350` | `0x3441ec` | `0x151e34` | `0x41a00c` | `0xc7178` |
| `load_body` | +load body: promon_entry(); signal_install(); computed inject_scan(); computed jb_check_appmonitor() | `0x5f696c` | `0x8ff7b8` | `0x5737d4` | `0x145118` | `0x37757c` | `0x41e91c` |
| `promon_entry` | boot root: syscall_install, setup_IAT, syscall_validate, context_ctor, computed boot_thread_spawn, handler_… | `0x131704` | `0x8bd564` | `0x14dfdc` | `0x402cb8` | `0x683180` | `0x554b40` |
| `syscall_install` | writes &svc_gadget into the syscall slot (adrp slot; adrp/adr gadget; str; ret) | `0x3443f0` | `0x8e6c8` | `0x85070c` | `0x337aac` | `0x46a488` | `0x5a5460` |
| `setup_IAT` | decodes the private import table (internal/GOT-alias/by-name via dyld shared cache); uses svc 74 (mprotect)… | `0x2def6c` | `0x8c567c` | `0x7b2bbc` | `0x4330a4` | `0x69edb4` | `0x5d9260` |
| `syscall_validate` | reads the syscall slot through a computed data pointer and validates libsystem_kernel/shared cache (svc 294) | `0x344454` | `0x8e6dc` | `0x850720` | `0x337ac0` | `0x46a4f0` | `0x5a5474` |
| `boot_thread_spawn` | pthread_create(boot_thread, &boot_status); on failure computed kill_exit | `0x13167c` | `0x8bd370` | `0x14df54` | `0x402c30` | `0x6830f8` | `0x554a08` |
| `boot_thread` | boot integrity thread: lock; wait byte_9B0150 (set in boot_main); r = integrity_gate(1); *status = r ? 2 : 1 | `0x138314` | `0x8c1f94` | `0x157a74` | `0x409994` | `0x688e0c` | `0x559114` |
| `boot_wait` | poll boot_status every 10 ms; if != 1 -> report_fatal(2, NULL) | `0x12ef6c` | `0x8bb108` | `0x14bb1c` | `0x4003e4` | `0x6812f8` | `0x553344` |
| `boot_main` | apply/boot pass: reads /config-encrypt.txt, ptrace(PT_DENY_ATTACH) x2, interposes UIApplicationMain, spawns… | `0x12f27c` | `0x8bb2f4` | `0x14bd78` | `0x400710` | `0x68164c` | `0x5535a8` |
| `early_boot_detector` | boot-time detector pass (PTY, devmode, XPC-JB, emulator, injection, memory regions) -> report_fatal(code,msg) | `0x127dbc` | `0x8b487c` | `0x145318` | `0x3f7f74` | `0x67b930` | `0x54e290` |
| `watchdog_thread` | noreturn watchdog: sleep loop, getppid, sysctl(KERN_PROC_PID) P_TRACED, ioctl(2,FIODTYPE) stderr-tty, alive… | `0x135c1c` | `0x8c04c8` | `0x15511c` | `0x40723c` | `0x687270` | `0x558188` |
| `pipe_writer` | pipe() + fcntl(FD_CLOEXEC) + write of a message to an internal pipe (self-pipe to watchdog) | `0x672d5c` | `0x1e121c` | `0x67e334` | `0x5a955c` | `0x527294` | `0x1652c4` |
| `random_kill` | time-randomised kill: t%5 selects exit(1) / kill(0,9)+exit / killpg(0,9)+exit / (mobileappx: no-op case) | `0x124b44` | `0x8b2030` | `0x142288` | `0x3f5924` | `0x679db0` | `0x54c990` |
| `kill_exit` | central kill helper: raw svc exit(1) via syscall slot, then sys_exit wrapper(1) (both through the trampoline) | `0x77e008` | `0x94f820` | `0x1f7bb0` | `0xb9a8c` | `0x1f1374` | `0x15a3cc` |
| `signal_install` | if config int(+0x68) >= 1: sigaction(SIGSEGV,SIGBUS,SIGILL,SIGTRAP -> signal_handler) | `0x340e5c` | `0x6b44c0` | `0x3b1a94` | `0xb9074` | `0x1b0cec` | `0x72d27c` |
| `signal_handler` | crash handler: counts re-entries; after 2 resets the 4 handlers to default, logs/records and re-raises (sig… | `0x340fd8` | `0x6b463c` | `0x3b1c10` | `0xb91f0` | `0x1b0e68` | `0x72d410` |
| `handler_table_once` | std::call_once(handler_table_init) | `0x379318` | `0x8457bc` | `0x84f774` | `0xfb2b8` | `0x4bcc78` | `0xa1600` |
| `handler_table_init` | builds handler/vtable object at qword_9AD850 (+48 integrity_gate thunk, +56 xpc_jb, +64 jb_result, +72 debu… | `0x379a88` | `0x845f2c` | `0x84fee4` | `0xfba28` | `0x4bd3e8` | `0xa1fcc` |
| `handler_dispatch` | dispatcher over qword_9AD850 table (called via 4 computed accessors) | `0x3793d8` | `0x84587c` | `0x84f834` | `0xfb378` | `0x4bcd38` | `0xa16c0` |
| `inject_scan` | dyld image / injected library scan -> notify libraryInjectionPrevented/hookingFrameworks/emulator; may spaw… | `0x5f49c8` | `0x8fcf3c` | `0x571248` | `0x142870` | `0x3753ac` | `0x41d864` |
| `jb_check_appmonitor` | jailbreak indicator check + AppMonitor setup; on positive -> computed multi_exit | `0x5f5bc4` | `0x8fe4d8` | `0x572b58` | `0x143ec4` | `0x3765e0` | `0x41ddf0` |
| `appmonitor_setup` | installs ObjC-call guards (off_9B0098/off_9B00A0), creates runtime class 'AppMonitor' (NSObject) with lifec… | `0x3832bc` | `0x55ad08` | `0x371c88` | `0x64a8e0` | `0x41a520` | `0xf5eec` |
| `multi_exit` | t%5: pthread_create(nuke_main_thread) / raw exit(1) / sys_exit(1) | `0x5f3e80` | `0x8fc950` | `0x570d04` | `0x141edc` | `0x374b34` | `0x41d238` |
| `nuke_main_thread` | task_threads -> suspend thread[0] -> thread_set_state(ARM_THREAD_STATE64 = zeros) -> resume (main thread ju… | `0x5f6aa8` | `0x8ff8f0` | `0x573b64` | `0x1451c0` | `0x377a10` | `0x41e9d4` |
| `start_orchestrator` | -[PRMShieldEventManager performSecurityChecks] / -[ShieldCallbackManager performSecurityChecks] -> computed… | `0x395708` | `0x56bdc0` | `0x382f20` | `0x65c8c4` | `0x43129c` | `0x109e68` |
| `spawn_orchestrator` | once: atexit(unlock); spawn orchestrator via pthread wrapper; on failure computed kill_exit | `0x3953f4` | `0x56bb3c` | `0x382c88` | `0x65c648` | `0x4310b0` | `0x109cb8` |
| `orchestrator` | steady-state detector loop thread (flattened, 6-10k insns): config-gated detectors, notifications, report_f… | `0x38d464` | `0x563bb8` | `0x379b30` | `0x653310` | `0x4238d4` | `0xfc9a4` |
| `lc_launched` | AppMonitor -launched: (UIApplicationDidFinishLaunching) | `0x38374c` | `0x55b244` | `0x3720a8` | `0x64ad04` | `0x41af8c` | `0xf62b0` |
| `lc_foreground` | AppMonitor -foreground: | `0x385dfc` | `0x55c4f0` | `0x373698` | `0x64c248` | `0x41c994` | `0xf7558` |
| `lc_active` | AppMonitor -active: | `0x386ae0` | `0x55d0c4` | `0x3742d0` | `0x64d8a4` | `0x41d528` | `0xf7b9c` |
| `lc_preBackground` | AppMonitor -preBackground: | `0x38abd0` | `0x56013c` | `0x377c2c` | `0x650ff8` | `0x420ec8` | `0xfa7a8` |
| `lc_postBackground` | AppMonitor -postBackground: | `0x38b34c` | `0x560ca0` | `0x3781f0` | `0x651798` | `0x42168c` | `0xfab38` |
| `lc_applyScreenProtection` | AppMonitor -applyScreenProtection: | `0x38bad0` | `0x8eb12c` | `0x483f44` | `0x10aa54` | `0x4f3510` | `0xfacdc` |
| `lc_batteryStatusChanged` | AppMonitor -batteryStatusChanged: | `0x38bb44` | `0x561520` | `0x378670` | `0x651e30` | `0x421fb0` | `0xfb180` |
| `report_fatal` | report_fatal(code,msg): no msg -> kill_or_crash(code); else build message, take over UI (PromonApplication/… | `0x605824` | `0x6e63a0` | `0x3f0460` | `0xbd5fc` | `0x6913ec` | `0x11d278` |
| `kill_or_crash` | if config byte(+0x2a2) -> kill_exit else crash_encoded_regs(code) | `0x605690` | `0x6e620c` | `0x3f02cc` | `0xbd468` | `0x691258` | `0x11d0e4` |
| `crash_encoded_regs` | wipe 8 KB of stack, load x0..x27 with values derived from (code,time,hash), sp=x30=junk, br x30 -> crash wi… | `0x3334d0` | `0x742b64` | `0x2ca914` | `0xb2bc4` | `0x4f9084` | `0x36092c` |
| `exit_message_builder` | expands %REASON% %MANUFACTURER% %MODEL% %VERSION% %OSVER% %IOS% %MACOS% in the config exit message | `0x6049d8` | `0x6e5554` | `0x3ef614` | `0xbc794` | `0x6905a0` | `0x11c440` |
| `ui_takeover_thread` | thread that runs the UIApplicationMain(PromonApplication) block | `0x607f24` | `0x6e8b24` | `0x3f2b1c` | `0xc02b0` | `0x693aa4` | `0x120448` |
| `notify_callbackmgr` | dispatch_async(main) -> [[ShieldCallbackManager sharedManager] observers] <eventName> | `0x3d6c80` | `0x8b11ec` | `0x294500` | `0xfa454` | `0x6405e8` | `0x4bcfe8` |
| `notify_eventmgr` | dispatch_async(main) -> PRMShieldEventManager observers <selector>:(BOOL) | `0x3d677c` | `0x8b0cb4` | `0x293fc8` | `0xf9f1c` | `0x6400e4` | `0x4bcad8` |
| `config_get` | returns copy of global shared_ptr<ShieldConfig> (laserx xmmword_9ADC00) | `0x402d7c` | `0x5221f0` | `0x2cda0c` | `0x6d3050` | `0x790e50` | `0x44cb24` |
| `context_ctor` | make_shared<ShieldContext> -> global shared_ptr (laserx qword_9B0040/48) | `0x138c74` | `0x8c2f68` | `0x2742a8` | `0x42a108` | `0x39a134` | `0x4ea63c` |
| `detstate_set` | ctx->state[id] = flags (map<int,uint8> at ctx+8 under mutex ctx+32) | `0x4d362c` | `0x1d9ff4` | `0x23bd60` | `0x32f490` | `0x3e1fc8` | `0x3890b4` |
| `integrity_gate` | integrity check (id 2): mark running, checksum region, on mismatch spawn nuke_all_threads, record state 12/4 | `0x8a51ec` | `0x3f918c` | `0x853388` | `0x6eb3a8` | `0x644258` | `0x6029c4` |
| `nuke_all_threads` | task_threads -> suspend thread[0] -> zero ARM_THREAD_STATE64 -> resume | `0x8aa6a8` | `0x3fe774` | `None` | `None` | `None` | `0x606078` |
| `monitor_singleton` | monitor object (192 B: ctx shared_ptr, 2x1000 ms intervals, flags, mutex, cond) at qword_9AFA40 | `0x77ee90` | `0x8d8d5c` | `0x561300` | `0x87de80` | `0x695d50` | `0x4be050` |
| `monitor_thread` | monitor loop thread (config-gated periodic checks while flag +26 set) | `0x77f264` | `0x8d9130` | `0x5616d4` | `0x87e254` | `0x696124` | `0x4be43c` |
| `pthread_wrapper` | thread launcher (mutex+cond handshake, 136-byte ctx) used for watchdog/orchestrator | `0x3a7778` | `0x901444` | `0x3b2af8` | `0x53aabc` | `0xb4a6c` | `0x8e9130` |
| `uiappmain_resolve` | interposes host imports UIApplicationMain / Swift UIApplicationMain / objc_retain / swift_release (original… | `0x124cc4` | `0x8b2614` | `0x1428a4` | `0x3f5cf4` | `0x67a0d8` | `0x54cafc` |
| `stderr_tty_ptrace` | laserx init_offsets[0] target: ptrace(PT_DENY_ATTACH) raw + obfuscated self-check | `0x131a54` | `None` | `None` | `None` | `None` | `None` |
| `init_offsets0` | laserx __init_offsets[0] | `0x131f30` | `None` | `None` | `None` | `None` | `None` |
| `xpc_jb` | jailbreak aggregator (handler-table slot +56) | `0x4cb198` | `0x1d1afc` | `0x231b20` | `0x329040` | `0x3dad7c` | `0x7781d0` |
| `pty_check` | csrctl / SIP check (detection id 1) — the old name "pty_check" is wrong | `0x8bc974` | `0x848838` | `0x5591c8` | `0x45ec4c` | `0x8fb818` | `0x88aca4` |
| `integrity_gate_thunk` | handler_table slot +48 entry (mov w0,#0; b gate) or wrapper | `0x8a51e4` | `0x3f9184` | `0x853310` | `0x6eb330` | `0x6441dc` | `0x6029a4` |

soilx = magicx.
