# 08 · Events & response

## Event codes

| Code | Event | Message field | Run / report gate | Evidence |
|---|---|---|---|---|
| 0 | jailbreak | #8 | #55 / #56 | E (newstatex, mobileappx; laserx with #56 forced) |
| 1 | debugger (P_TRACED, getppid, tty; also the AppMonitor jailbreak check) | #11 | – | E |
| 2 | integrity / tamper (`boot_wait`, orchestrator integrity gate) | – | – | E (every run on the dumped IPAs) |
| 3 | screenshot | #48 | #36 / #30 | E with #30 forced; absent in mobileappx |
| 4 | hook-framework image or symbol, per-image signature, team id | #77 | #5 / #3 | E |
| 5 | ObjC method / hook tamper; monitor check objects (incl. WKWebView probe, mincore) | #69 | #44 / #59 | V; E only on non-device platforms (code-5 emulation artefact explained) |
| 6 | screen recording (`UIScreen.captured`) | #13 | #70 / #18 | E with #18 forced; absent in mobileappx |
| 7 | iOS app running on macOS | #64 | #75 = 0 | E (`mac` scenario) |
| 8 | emulator / Corellium / Frida | #63 | #28 / #23 | E |
| 9 | developer mode | #76 | #27 / #50 | E with #50 forced |
| 11 | VPN (mobileappx) | m74 | m45 / m66 | E with m66 forced |
| 16 | SIP configuration (csrctl) | #57 | #73 / #42 | E with #42 forced |

**Coverage.** Every `report_fatal` call site in every build was block-emulated. 25–31 sites per build carry a constant code; 1–2 per build are relays from another Promon instance ([01](01-architecture.md)). Site list: `data/catalog/report_sites.json`.

**Report gate off.** When the report gate is off, a hit only produces an observer notification. The ObjC selectors are:
- `jailbreakStatus:`
- `debuggerStatus:`
- `screenshotDetected`
- `screenRecordingStatus:`
- `developerModeStatus:`
- `VPNDetectionStatus:`
- `systemIntegrityProtectionStatus:`
- `hookingFrameworksDetected`
- `libraryInjectionDetected`
- `repackagingStatus:`
- `emulatorDetected`

## Response path

```mermaid
flowchart TB
  H["detector hit"] --> RG{"report gate set?"}
  RG -- no --> N["observer notification only"]
  RG -- yes --> RF["report_fatal(code, message)"]
  RF --> UP["config-update manager<br/>(no-op: #37 empty)"]
  UP --> M{"message empty?"}
  M -- yes --> K["kill_or_crash(code)"]
  M -- no --> UI["PromonApplication UI takeover<br/>text from #61 template<br/>(%REASON% %MODEL% %IOS% %VERSION% …)"]
  UI -->|"0.5 s"| K
  K --> F7{"config #7"}
  F7 -- 1 --> EX["exit(1) via raw svc + sys_exit"]
  F7 -- "0 (laserx…)" --> CR["crash_encoded_regs(code)<br/>deliberate crash, reason in registers"]
```

The UI takeover waits on `+[UIApplication sharedApplication]`, polling every 100 ms.

**Runtime-confirmed responses** (emulation on the original dylibs, platform 2; `data/catalog/events_runtime3.json`):

| Code | laserx | newstatex | mobileappx |
|---|---|---|---|
| 0 (jailbreak, incl. launchd XPC + exception ports) | aggregator returns 1 but #56 = 0 → nothing reported, code 2 follows; with #56 forced → `report_fatal(0)` `0x12ddf8` → `crash_encoded_regs(0)` | `report_fatal(0)` `0x67e8c0` → #8 message → UI-takeover wait | `report_fatal(0)` `0x54fcb0`, #8 empty → `exit(1)` |
| 1 (debugger) | `report_fatal(1)` `0x12bd8c`; #11 empty, #7 = 0 → `crash_encoded_regs(1)`; watchdog path → `exit(1)` | `report_fatal(1)` `0x67fef8` (also `0x377018`, AppMonitor getppid); #11 message → UI-takeover wait | `report_fatal(1)` `0x54e9c8`; #11 empty, #7 = 1 → `exit(1)` |

In laserx early boot #55 (=1) is the jailbreak **run** gate and #56 is read only after a hit, as the **report** gate. A hit in one launchd probe does not stop the others, and a failed `mach_ports_lookup` makes the whole launchd aggregator return 0 (fail-open).

**Kill paths that do not go through `report_fatal`** [V/E]:
- **Watchdog.** `sleep(5)`, then P_TRACED, getppid and tty checks, then `kill_exit`. No event code is raised.
- **`foreground:` handler** (text-hash flag or syscall-gadget failure). Depending on the build ([07](07-integrity.md)):
  - exit;
  - `kill(0, SIGKILL)` or `killpg(0, SIGKILL)`;
  - a main-thread stack-zeroing thread;
  - a suspend-all-threads thread.
- **`random_kill`.** Picks exit, `kill(0,9)` or `killpg(0,9)` by `time % 5`.
- **Thread nukes.** `thread_set_state` with a zeroed state; terminate-all-threads.
- **Thread-start verifier.** If a child does not signal within 3 s, `kill_exit`.
- **Signal handlers.** Installed when #47 ≥ 1. A local crash recorder, then re-raise.

Kill-path sites per build: `data/catalog/architecture.json`.

## Network

No Promon socket, `connect` or `getaddrinfo` call was observed in any emulated run. Statically, only three paths can produce traffic:

| Path | Status |
|---|---|
| config update over HTTPS (internal "Shield/" client, LibreSSL, cache in `Documents/shield/cfgup`) | off: #37 empty |
| Frida probe | loopback only (127.0.0.1:32) |
| `openURL:` of an exit message | the message is a URL in newstatex (`13.113.125.63/x2/xls.cgi?…`) and myRaiffeisen (`raiffeisen.hu`) |
