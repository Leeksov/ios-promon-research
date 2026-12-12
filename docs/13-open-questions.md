# 13 · Open questions

## Needs a real device or original App Store binaries

| Question | Why it is still open |
|---|---|
| Codes 3, 6, 9, 11 and 16 | Their report gates are off in every shipped config. They were seen only with the gate forced on. |
| UI takeover and the 0.5 s kill after a message | `sharedApplication` is nil in emulation, so this path never ran. |
| The passing integrity case | The samples are decrypted dumps, so integrity always fails on them. |
| What a real frida-server replies to the port-32 probe | The reply used in emulation was modelled, not captured. |
| Event 5 on an iOS app running on Apple-silicon macOS | Not observed. |
| Jigsaw on a real kernel | Timing of the thread-PC check, and the behaviour when Promon is absent. |
| Whether the secure channel, device token and config update are dormant | The conclusion that they never run is static only. |

## Cannot be determined from these binaries

| Item | Detail |
|---|---|
| mobileappx whitebox table 3, RSA key 2 and hex id | No consumer code exists in the binary. |
| UUID `B44D0EEB…` in myRaiffeisen's `bi.txt` | A protector build that is not in the IPA. |
| Certificate pin `f9012ba0…` (macOS route) | Matches none of 647 Apple and system certificates. |
| Certificate pin `12d60831…` (unused) | Matches none of 647 Apple and system certificates. |
| Apple OIDs 6.1.5, 6.1.6, 6.1.8, 6.1.13, 6.1.14, 6.1.25.2 | Meanings not confirmed by any real certificate. |
| Speck master key of the jigsaw region decryptor | Only pre-expanded round keys appear, and no region tables are shipped. |
| Who creates the fragment area | Post-link patcher or linker plugin; leaning post-link [I]. |
| Provider of the mobileappx token secret | Vtable slot not resolved; the subsystem is dormant. |

## Resolved by the runtime3 pass

These were closed by emulating the original dylibs at platform 2 ([06](06-detectors.md), [08](08-events-response.md); `data/catalog/*runtime3*.json`):

- **launchd / XPC jailbreak probes** — the `mach_ports_lookup` port acquisition, the four probes (jb-domain, job label, process service name, services), the 8 Dopamine/roothide labels and the fail-open behaviour.
- **Exception-port reply fields** — behavior/flavor are read at fixed offsets the kernel never fills for count < 11, so the check reduces to count + mask 0x1BFE. This explains why a non-zero behavior/flavor never flags.
- **The fourth monitor check object** — in-memory page-hash integrity of three (unnamed) system dylibs against the shared cache.
- **Code 1 (debugger) at platform 2** — report and kill sites mapped per build.

## Analysis still in progress

- The rebuilt deobfuscator output (`promon-deob` with the syscall-liveness fix and the static string decryptor).

## Still open after runtime3

| Item | Detail |
|---|---|
| launchd replies are modelled | Stock (drop / error 113) and jailbroken answers were modelled, not captured from a device; routines 708/301/829 meaning [I]. |
| 4th object target images | The three system-image names and their page hashes are unknown — no shared-cache file in the harness, so the comparison never ran. |
