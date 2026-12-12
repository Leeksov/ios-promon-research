# 06 · Detectors

The full catalogue (45 entries) lives in `data/catalog/detectors.json`. It includes mechanisms, checked strings and syscalls, result encoding, callers, static paths from `+load`, verification level and byte signatures per build.

```mermaid
flowchart TB
  EB["early-boot detector"] --> JB["jailbreak aggregator<br/>(handler slot +56)"]
  EB --> HK["hook-image scan"]
  EB --> DBG["debugger probes<br/>P_TRACED · getppid · tty"]
  EB --> FU["Corellium / frida-uart files"]
  EB --> SIP["csrctl / SIP"]
  OR["orchestrator pass"] --> HK & SIG["per-image code signature"] & SIP & DBG & INTG["integrity gate"]
  MON["monitor check objects"] --> THR["injected threads"] & SO["symbol origin"] & OBJC["ObjC method origin<br/>+ WKWebView TLS probe"] & MC["mincore probe (mobileappx)"]
  MON --> FWS["frida WebSocket probe<br/>127.0.0.1:32"]
  LC["AppMonitor lifecycle"] --> SS["screenshot"] & REC["screen recording / capture"] & MIR["mirroring"] & CLIP["clipboard"]
  NW["nw_path monitor (mobileappx)"] --> VPN["VPN"]
  JB --> P["140 paths via raw access()"] & XPC["launchd XPC probes"] & DY["dyld getAMFI patch / DOPAMINE UUID"] & UN["uname markers"] & SSH["SSH banner :2222"] & SB["sandbox / mount / RWX"]
```

## Key facts

- **What gates the device-only checks.** Jailbreak, Corellium/Frida and developer-mode checks run only when `is_device_os()` is true. That function reads the platform from **dyld's own Mach-O**: 2 iOS, 3 tvOS, 4 watchOS, 11 visionOS. On top of that, config #55/#56 (jailbreak) and #28/#23 (Frida/emulator) gate them. [V/E]
- **Frida.**
  - Six device paths (Corellium plus `/dev/{tty,cu,uart}.frida-uart`) are checked with raw `access`.
  - A thread connects to **127.0.0.1:32**, not the usual 27042, sends a WebSocket upgrade and a masked frame `{"type":"frida"}`, and flags the reply `Missing operation in frida message request`. [V/E]
- **Debugger.**
  - `PT_DENY_ATTACH`, both inline and through libc.
  - `sysctl` P_TRACED.
  - `getppid() != 1`.
  - `ioctl(2, FIODTYPE)`: is stderr a tty.
  - Exception ports (mask 0x1BFE): the count, masks, behaviors and flavors are compared.
  - A timer/SIGILL probe.
  - A spin-thread PC self-check.
- **Hooks and injection.**
  - 14 hook-framework image fragments: MobileSubstrate, CydiaSubstrate, SubstrateLoader, SubstrateBootstrap, libsubstitute, TweakInject, xCon, Liberty.dylib, FridaAgent, SSLKillSwitch, libellekit, systemhook, libroothide, roothideinit.
  - 12 symbols checked with `dlsym(RTLD_DEFAULT)`: MS*/Sub* plus three `replaced_*` C++ symbols.
  - Threads whose start address lies in no loaded image.
  - Late images, seen through a dyld add-image callback.
  - `symbol_origin`, three lists:
    1. the `dlsym` address must lie in the shared cache (some builds also accept a signed image);
    2. the function's first instruction word must equal the same word read with `pread` from the file on disk, unless the image is FairPlay-encrypted;
    3. the protector's own bound slots must point into its own image or the cache.
  - ObjC method origin: the method implementation must be in a trusted image. mobileappx whitelists five UIKit selectors for signed AccessibilityBundles.
- **Not checked anywhere.**
  - `DYLD_INSERT_LIBRARIES` is never checked by name; injection is detected by image enumeration.
  - The "emulator CPU names" and `/Developer/` strings are unreferenced dead data.
  - "Device fingerprint" (`hw.model` / `hw.machine`) only fills `%MODEL%` in the exit text.

## Runtime behaviour (launchd XPC, exception ports, system-image hashes)

Emulated on the original dylibs for laserx, newstatex and mobileappx (platform 2). Data: `data/catalog/detectors_runtime3.json`, `detectors_runtime3_extra.json`, `events_runtime3.json`.

### Getting the launchd port [V]

All launchd probes first reimplement `mach_ports_lookup` (MIG msgh_id 3404, a bare 24-byte request to `mach_task_self`) through the protector's own `mach_msg` wrapper, take `port[0]` from the out-of-line port array, and open an XPC pipe with `xpc_pipe_create_from_port(port0, 0)`. The lookup runs twice per aggregator pass. **If the lookup fails, no XPC request is sent and the aggregator returns 0 — the probes fail open.** [V]

| | MIG client | `mach_msg` wrapper |
|---|---|---|
| laserx | `0x651b88` | `0x762ad0` |
| newstatex | `0x74c168` | `0x20c99c` |
| mobileappx | `0x607c84` | `0x30fe1c` |

### The four launchd XPC probes [V]

| Probe | laserx / newstatex / mobileappx | Request | Reply read | Flagged when |
|---|---|---|---|---|
| jb-domain | `0x4ca440` / `0x3da0d8` / `0x7772a8` | `{jb-domain:1, action:1}`, no subsystem/routine (how a Dopamine-style jailbreak server inside launchd is addressed) | — | `xpc_pipe_routine` returns 0 (launchd answered at all) |
| job label | `0x4d5094` / `0x3e58ac` / inline `0x77f978` | `{subsystem 2, routine 708, type 1, handle 0, name <label>}` for 8 labels | int64 `error` | rc 0 **and** `error != 113`; first hit ends the loop |
| process service name | inline `0x4cd330` / `0x3e49d4` / inline `0x779394` | `{subsystem 6, routine 301, type 1, handle 0, outgsk 11, pid P}`, P walking down 3000 values from `getpid()` | `error`; if 0: `out` → str `XPC_SERVICE_NAME` | `error==0` and the name contains `com.opa334.` / `com.roothide.` |
| services | `0x4d3984` / `0x3dedd4` / `0x77ee2c` | `{subsystem 3, routine 829, cid 0…1999}` | `error`; if 0: str `bundle_identifier` | `error==0` and the id contains `com.opa334.` / `com.roothide.` |

**The 8 job labels:** `com.opa334.Dopamine.startup`, `com.opa334.Dopamine.idownloadd`, `UIKitApplication:com.opa334.TrollStore`, `UIKitApplication:com.opa334.Dopamine`, `UIKitApplication:com.opa334.Dopamine.roothide`, `UIKitApplication:com.opa334.Dopamine-roothide`, `UIKitApplication:com.roothide.manager`, `UIKitApplication:com.roothide.Bootstrap`. On `error==113` with a per-entry flag set, the label is retried with the suffix `"%s[%04x][rb-legacy]"` up to 0x10000 times. A stock launchd drops a request without subsystem/routine (libxpc returns non-zero) and answers any routine with `error==113`; the `!= 113` rule matches that model. The meaning of routines 708/301/829 and the stock-vs-device replies are [I] — none were captured from a real device.

### Exception-port check (code 0) [V]

| | Check | MIG client |
|---|---|---|
| laserx | `0x4ca60c` | `0x763508` |
| newstatex | `0x3da2ac` | `0xb34c8` |
| mobileappx | `0x777594` | `0x596a18` |

`task_get_exception_ports(mach_task_self, 0x1BFE)` (msgh_id 3414), into a 0x330-byte zeroed buffer. The protector reads masksCnt at +0x1a4 (keeps min(count, 2)), masks at +0x1a8, **behaviors at the fixed offset +0x228, flavors at the fixed offset +0x2a8**. But XNU packs the three variable arrays back to back (`msgh_size = 0x1a8 + 12·count`), so for count < 11 the kernel never writes those fixed slots and they read 0. The rule `count != 1 || behavior[0] || flavor[0] || mask[0] != 0x1BFE` therefore reduces in practice to **`count != 1 || mask[0] != 0x1BFE`** — a debugger that installs any extra exception handler flags, but a non-zero behavior/flavor alone never does. (laserx `0x36e9d0`, previously listed as a second site, is only a character-code helper — not a detector.)

### 4th monitor check object — system-image page hashes [V structure / I targets]

| | Check | Constructor | Record |
|---|---|---|---|
| laserx | `0x7eea8` | `0x7e12c` (last in the list builder `0x77f6ec`) | `0x7f07c` |
| newstatex | `0x3ecb14` | `0x3ebdc4` | `0x3ecd14` |
| mobileappx | `0x5fe624` | `0x5fd9e0` | `0x5fe864` |

The constructor decrypts three system-image names, finds each in the shared-cache model, opens the cache's backing file, parses the image's Mach-O header/segments with `pread`, and emits one 40-byte record `{data ptr, expected-digest ptr, length, digest length, hash type}` per code page. At check time each page is hashed (type 1 = SHA-1/20 B, type 2 = SHA-256/32 B) and compared against the CodeDirectory-style page hash; a mismatch, a failed hash or an unready object → event 5 if config #59 is set. This is **in-memory integrity of system-dylib code pages against the shared cache's page hashes**. In emulation the object was always ready but the record list empty (no on-disk cache file in the harness), so the comparison was never exercised and the three target image names are not established [I].

## Catalogue

### jailbreak

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Jailbreak aggregator** (`jb_aggregator`) | Calls the JB sub-checks in sequence: path blocklist, uname marker, dyld patch, launchd XPC probes, SSH banner, RWX mapping, kill(pid,0) probes, and the hook-… | pseudocode-verified | `0x4cb198` | `0x1d1afc` | `0x231b20` | `0x329040` | `0x3dad7c` | `0x7781d0` |
| **Filesystem path blocklist (access)** (`jb_fs_paths`) | Builds a std::vector<std::string> of 140 decrypted paths, one tiny wrapper per string. Calls the raw-syscall wrapper access() (pstub_sys_access -> SYS_access… | pseudocode+emulated | `0x4c6c50` | `0x1cd6e0` | `0x22e268` | `0x3251c4` | `0x3d6ca0` | `0x7750b8` |
| **launchd service enumeration over XPC** (`jb_launchd_services`) | Opens an xpc_pipe to launchd from the bootstrap port with xpc_pipe_create_from_port. It sends routine dictionaries (xpc_dictionary_set_uint64 / set_int64, th… | pseudocode-verified | `0x4d3984` | `0x1d4a64` | `0x231b20` | `0x330198` | `0x3dedd4` | `0x77ee2c` |
| **launchd "jb-domain" XPC routine probe (Dopamine/roothide launchd hook)** (`jb_launchd_jbdomain`) | Gets the bootstrap port through an internal task_get_special_port reimplementation. It sends a two-key uint64 XPC dictionary that carries a decrypted "jb-dom… | pseudocode-verified | `0x4ca440` | `0x1d0cf4` | `0x230d98` | `0x3281f8` | `0x3da0d8` | `0x7772a8` |
| **dyld patched by Dopamine** (`jb_dyld_dopamine`) | Locates the dyld image with two helpers (laserx 0x763a6c and, as fallback, 0x763c5c, which uses shared_region_check_np). If the first helper succeeds and the… | pseudocode-verified | `0x4c9a44` | `0x1d03b0` | `0x23043c` | `0x327980` | `0x3d93bc` | `0x7767d0` |
| **uname() kernel marker** (`jb_uname`) | Calls uname(&utsname) and then strstr (Promon internal implementation) on the version field against 2 decrypted markers. | pseudocode-verified | `0x4c91a8` | `0x1cfadc` | `0x22fb14` | `0x326f70` | `0x3d877c` | `0x7760ac` |
| **Local SSH server banner probe** (`jb_ssh_banner`) | getaddrinfo(NULL, port) with AI_PASSIVE / SOCK_STREAM / IPPROTO_TCP, then socket and connect. It calls recvfrom(256) and does strnstr(banner, needle). The po… | pseudocode-verified | `0x4ca9d8` | `0x1d13b8` | `0x23146c` | `0x32883c` | `0x3da6bc` | `0x7779e8` |
| **Executable anonymous mapping probe** (`jb_rwx_mapping`) | mmap()s a page through an internal wrapper, queries it with vm_region_64(flavor 9 = VM_REGION_BASIC_INFO_64) and tests protection & VM_PROT_EXECUTE (4), then… | pseudocode-verified | `0x4c8924` | `0x1cf4ec` | `0x22f3b4` | `0x326798` | `0x3d80a8` | `0x775d1c` |
| **Sandbox write test (mkstemp in /tmp)** (`jb_sandbox_write`) | mkstemp on the decrypted template "/tmp/XXXXXXXXXXXXXXXX", then fcntl, close and unlink. Inside the app sandbox, creating a file in /tmp fails. Success means… | pseudocode-verified | `0x4c96a4` | `0x1d007c` | `0x2300e8` | `0x32751c` | `0x3d8e48` | `0x7766c4` |
| **opendir on a sandbox-denied directory** (`jb_sandbox_opendir`) | opendir("/var/mobile") followed by closedir. Success means the sandbox does not apply. | pseudocode-verified | `0x4c87c4` | `0x1cf364` | `0x22f110` | `0x32652c` | `0x3d7fb0` | `0x775cbc` |
| **launchd service lookup by name (XPC)** (`jb_launchd_pid_query`) | Sends an XPC routine to launchd with xpc_dictionary_set_string(name) and reads back an int64 (pid) with xpc_dictionary_get_int64. Combined with kill(pid,0) i… | pseudocode-verified | `0x4d5094` | – | `0x23c980` | – | – | `0x77f978` |
| **kill(pid, 0) process existence probe** (`jb_kill_pid_probe`) | Raw SYS_kill(pid, 0) on pids obtained from launchd. The return value shows whether the process exists. The aggregator also calls kill(2,0). | pseudocode-verified | `0x4d1d98` | `0x1d7d08` | `0x23a0fc` | – | – | – |
| **Mount table / binpack** (`jb_mounts`) | Calls the getfsstat64 raw-syscall wrapper (347) and walks the statfs records (mount-on names / flags). A separate consumer checks the decrypted "/binpack" (p… | pseudocode-verified | `0x5fec48` | `0xc00a0` | `0x7e8344` | `0x6ea4f0` | `0x7b7bd0` | `0x4e261c` |
| **SIP / CSR configuration (csrctl)** (`sip_csrctl`) | Calls csrctl(CSR_SYSCALL_GET_ACTIVE_CONFIG=1, &cfg, 4) through the csrctl thin wrapper (SYS 483). laserx 0x7d878c passes w0=1, x2=4 and then branches to wrap… | pseudocode-verified | `0x8bc974` | `0x848838` | `0x5591c8` | `0x45ec4c` | `0x8fb818` | `0x88aca4` |

### hooking

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Loaded-image name scan** (`image_name_scan`) | Iterates _dyld_image_count / _dyld_get_image_name (by-name private imports) and matches each image path against the hook_image_names list. It runs a pthread … | pseudocode-verified | `0x872b68` | `0x91c5e0` | `0x7f4790` | `0x4d08f4` | `0x478d54` | `0x3853bc` |
| **frida-server WebSocket probe (reported as emulatorDetected)** (`frida_ws_probe`) | A detached thread is started through the internal thread spawner (laserx 0x8455f0 -> 0x3a7778(thunk_845694)). It opens socket(AF_INET, SOCK_STREAM), sets the… | pseudocode+emulated | `0x847490` | `0x73e7b8` | `0x169694` | `0x886c30` | `0x239810` | `0x8f70b0` |
| **Hook-framework image/symbol name lists** (`hook_image_names`) | A one-time static initialiser (atomic once-flag + __cxa_atexit) builds two global std::vector<std::string> lists, 26 names in total, identical in all samples… | pseudocode-verified | `0x8745b8` | `0x91e0ac` | `0x7f6268` | `0x4d211c` | `0x479ff4` | `0x387ad0` |
| **Sensitive-symbol origin check** (`symbol_origin`) | For about 30 libc/mach/Security symbols, records the address returned by dlsym(RTLD_DEFAULT=-2, name) together with the address resolved directly from the dy… | pseudocode-verified | `0x1e2b94` | `0x4f7078` | `0x7dd8dc` | `0x1a4de4` | `0xd3bd4` | `0x299c94` |
| **Threads with a start routine outside any image (Frida gum / injected code)** (`injected_threads`) | Enumerates threads with task_threads (internal MIG implementation). For each thread: pthread_from_mach_thread_np, then the start routine read at an offset le… | pseudocode-verified | `0x150384` | `0x4070a8` | `0x79ec7c` | `0xb5ce0` | `0xc9eb8` | `0x15b8f0` |

### developer

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Developer Mode status (sysctlbyname)** (`developer_mode`) | Handler-table slot +72. Calls sysctlbyname("security.mac.amfi.developer_mode_status") through the SYS_sysctlbyname thin wrapper (274). The string was decrypt… | pseudocode-verified | `0x3d3c44` | `0x456c30` | `0xa65d8` | `0x3cbd48` | `0x5265d8` | `0x45e874` |
| **"/Developer/" path** (`developer_path`) | Dead string residue: the "/Developer/" wrapper has no reference of any kind in all 7 samples (scripts/encref.py). | not-a-detector | `0x1fe8b4` | `0x362ac4` | `0x859038` | `0x17b008` | `0x898784` | `0x123ae4` |

### debugger

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Task exception ports** (`dbg_exception_ports`) | Calls Promon's internal MIG reimplementation of task_get_exception_ports(mach_task_self, EXC_MASK 0x1BFE (7166), ...). A debugger (lldb/debugserver/Frida exc… | pseudocode-verified | `0x36e9d0` | `0x1d0ebc` | `0x230f64` | `0x32842c` | `0x3da2ac` | `0x777594` |
| **ptrace(PT_DENY_ATTACH) via inline svc** (`dbg_ptrace_deny_attach`) | Sets up an inline raw syscall: X16=26 (computed by obfuscated arithmetic), x0=31 (PT_DENY_ATTACH), x1..x3=0, then calls the svc trampoline. It is sprinkled t… | pseudocode-verified | `0x12f27c` | `0x803a4` | `0x14bd78` | `0xf84b0` | `0x124194` | `0xfb180` |
| **ptrace(PT_DENY_ATTACH) via dlsym-resolved libc ptrace** (`dbg_ptrace_libc`) | Calls the private-import stub ptrace (class C import resolved by name) as ptrace(31,0,0,0) at function entry in many monitor/ObjC setup functions. | pseudocode-verified | `0x12f27c` | `0x7f570` | `0x14bd78` | `0xdd3cc` | `0x1a960c` | `0xf62b0` |
| **sysctl KERN_PROC P_TRACED** (`dbg_sysctl_ptraced`) | mib {CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1, getpid()}, kinfo_proc buffer 0x288 (648) bytes. The check is (kp_proc.p_flag & P_TRACED 0x800). It runs both … | pseudocode-verified | `0x127dbc` | `0x55c4f0` | `0x145318` | `0x3f7f74` | `0x41af8c` | `0xfc9a4` |
| **getppid() != 1** (`dbg_getppid`) | Raw getppid (39), inline or through a thin wrapper. A parent pid other than launchd (1) means the app was spawned by a debugger or tool. | pseudocode-verified | `0x127dbc` | `0x55b244` | `0x145318` | `0x3f75b4` | `0x3765e0` | `0xf7558` |
| **stderr is a tty (ioctl FIODTYPE)** (`dbg_tty_fiodtype`) | ioctl(2, FIODTYPE 0x4004667A, &type) through the raw syscall (54) and checks type == D_TTY (3). This catches an Xcode/lldb-attached console. | pseudocode-verified | `0x1254dc` | `0x17ff34` | `0x145318` | `0xd8774` | `0x3a3b84` | `0xf62b0` |
| **Generic-timer / SIGILL probe** (`dbg_timing_cntpct`) | Installs a SIGILL handler (sigaction + sigsetjmp) and reads CNTPCT_EL0 / CNTVCT_EL0 with MRS, recording whether each read traps. A second function reads the … | pseudocode-verified | `0x133468` | `0x3f6064` | `0x152b30` | `0x17703c` | `0x6851c0` | `0x32d778` |

### emulator

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Corellium / frida-uart device files** (`frida_uart_corellium`) | access() on 6 decrypted paths. Runs from the early-boot and monitor giants. | pseudocode-verified | `0x845010` | `0x73cd64` | `0x167828` | `0x885818` | `0x2361bc` | `0x8f68d8` |
| **CPU type/subtype naming table (simulator / x86)** (`emulator_cpu_names`) | Dead string residue. The wrappers for "Generic x86", "Generic x86-64", "x86-64 haswell", "Generic ARM64", "ARM64v8(+lib64/ptrauth-abi)", "ARM64e(+lib64/ptrau… | not-a-detector | `0x828f50` | `0xa6c08` | `0x19cdb8` | `0x7646f0` | `0x1b2a0c` | `0x6fbbfc` |

### injection

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **_dyld_register_func_for_add_image callback** (`dyld_add_image_monitor`) | Registers a dyld add-image callback so every image loaded after start (dlopen injection, late tweaks) is checked by the image scanners. | pseudocode-verified | `0x1650bc` | `0x44979c` | `0x77bbf0` | `0x12ad98` | `0x781ee8` | `0x8f44d8` |
| **Per-image __objc_nlclslist / __objc_nlcatlist scan ("libraryInjectionPrevented")** (`image_sections_nlclslist`) | Walks the Mach-O sections of loaded images. Images that carry non-lazy classes/categories (+load code that runs on injection) and are not in the expected set… | pseudocode-verified | `0x15cc18` | `0x443240` | `0x774fe8` | `0x122d70` | `0x7788e0` | `0x8edf58` |
| **proc_regionfilename(getpid(), addr)** (`region_filename`) | Maps a code address to its backing file path. Used by the image/hook scanners to attribute memory regions. | pseudocode-verified | `0x764bdc` | `0x4eb4f0` | `0x199ea8` | `0x8506c0` | `0x37d3b8` | `0x26c334` |
| **dyld environment / load-path model** (`dyld_env_paths`) | Re-implements dyld path resolution: DYLD_FRAMEWORK_PATH, DYLD_LIBRARY_PATH, DYLD_FALLBACK_*, DYLD_IMAGE_SUFFIX, /System/iOSSupport, /System/Cryptexes/OS, @rp… | pseudocode-verified | `0x32c970` | `0x7b4db8` | `0x250d18` | `0x4b8d68` | `0x11ca58` | `0x741c4c` |

### reporting

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **hw.* sysctl fingerprint** (`device_fingerprint`) | Device-model getter used for the %MODEL% placeholder of the exit/report message template (exit_message_builder, laserx 0x6049d8: %REASON% %MANUFACTURER% %MOD… | pseudocode-verified | `0x606714` | `0xa7e50` | `0x19df4c` | `0xbe6e0` | `0x1b3ba0` | `0x11e2dc` |
| **Status / event reporting** (`event_reporting`) | PRMShieldEventManager / ShieldCallbackManager. The monitor giant builds selectors such as jailbreakStatus:, debuggerStatus:, emulatorDetected, repackagingSta… | structural | `0x38d464` | `0xa8288` | `0x167db4` | `0x1421d8` | `0x236acc` | `0xfc9a4` |

### screen

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Screen recording (isCaptured / sceneCaptureState)** (`screen_capture`) | Polls UIScreen.screens[*].isCaptured and, on iOS 17+, UIApplication.connectedScenes -> UIWindowScene.windows -> screen.traitCollection.sceneCaptureState. Reg… | pseudocode-verified | `0x3fbdf8` | `0x1b9c04` | `0x631cd8` | `0x105af4` | `0x4647f4` | `0x6936b0` |
| **Screenshot observer** (`screenshot`) | Creates the runtime class ScreenshotMonitor (objc_allocateClassPair + class_addMethod screenshotTaken) and registers it with NSNotificationCenter for UIAppli… | pseudocode-verified | `0x8184a4` | `0x70fcc4` | `0x42be74` | `0xdd3cc` | `0x1a960c` | `0x437bb0` |
| **External screen / mirroring (ScreenMonitor)** (`screen_mirror`) | Runtime class ScreenMonitor observing screen connect/disconnect. Checks UIScreen.screens count and mainScreen, and installs a black overlay window (setScreen… | pseudocode-verified | `0x215978` | `0x7f9a4` | `0x4a0570` | `0x6b30dc` | `0x210fc8` | `0x43ea58` |
| **Clipboard monitor** (`clipboard`) | Runtime class ClipboardMonitor. An NSTimer onTick polls UIPasteboard.generalPasteboard.changeCount and checks hasStrings/hasURLs/hasImages/hasColors. onClipb… | pseudocode-verified | `0x76f1e8` | `0x952e34` | `0x285688` | `0x171ac4` | `0x123228` | `0xf62b0` |
| **Phone-call monitor (PRMCallMonitor, CXCallObserver)** (`call_monitor`) | Runtime class PRMCallMonitor (setDelegate:queue:). The delegate inspects calls / hasConnected / hasEnded. Only in the banking app. | pseudocode-verified | – | – | – | – | – | `0x6d1dd8` |

### network

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **System HTTP proxy** (`proxy`) | CFNetworkCopySystemProxySettings / CFNetworkCopyProxiesForURL (resolved through dlsym) for a URL. Reads kCFProxyTypeKey, kCFProxyHostNameKey and kCFProxyPort… | pseudocode-verified | `0x3ffbe4` | `0x908188` | `0x4281f8` | `0x42638c` | `0x28972c` | `0xba018` |
| **VPN status reporting** (`vpn`) | Network.framework path monitor (mobileappx only), resolved lazily by dlsym from protected names: 0xc8a44 creates nw_path_monitor_create (0x72156c) + nw_path_… | pseudocode-verified | – | – | – | – | – | `0xc82d0` |

### integrity

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Code-signature certificate policy (whitelist/blacklist)** (`repackaging_cert_policy`) | Parses the app signature PKCS#7 and applies the policy: whitelist (Apple iPhone CA + App Store OID 1.2.840.113635.100.6.1.3), whitelist-anyroot, or blacklist… | pseudocode-verified | `0x5e71bc` | `0x4570c0` | `0xa8bcc` | `0x3c5d00` | `0x1f17cc` | `0x251eb0` |

### protection

| Detector | Mechanism | Verified | laserx | scrollx | magicx | reefx | newstatex | mobileappx |
|---|---|---|---|---|---|---|---|---|
| **Promon's own WKWebView method swizzle (support code of the switch-gated WebView probe inside the monitor's ObjC-method-origin check; not a detector by itself)** (`method_swizzle_self`) | One-time init (std::call_once from the singleton getter) resolves WKWebView, saves the methods loadRequest:, loadHTMLString:baseURL:, goToBackForwardListItem… | pseudocode-verified; invocation V-pc/V-static all samples, V-emu laserx (partial, see invocation) | `0x202e60` | `0x3f4d04` | `0x229ca8` | `0x175cdc` | `0x718df0` | `0x70e5a0` |

soilx = magicx. Addresses are entry points in the original binary; the deobfuscated copy is `deobf_<ADDR>` in `__DEOBF`.