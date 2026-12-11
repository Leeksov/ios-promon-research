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

## Analysis still in progress

- launchd / XPC jailbreak probes (needs a `mach_ports_lookup` model).
- Exception-port reply fields (behavior and flavor).
- The fourth monitor check object.
- Re-running code 1 on the platform-2 environment.
- The rebuilt deobfuscator output (`promon-deob` with the syscall-liveness fix and the static string decryptor).
