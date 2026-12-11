# 11 · Locating things in new builds

Addresses, state constants, tag values and keys are randomised in every build. The structure is not. These are the anchors that held in all 7 samples.

## Finding the protector

- Look in `Frameworks/` for a framework named `<last bundle-id component>x`.
- It is an arm64 dylib with no exports, a `__DATA,__ostekake` section, and `PRMShieldEventManager` in `__objc_nlclslist`.
- The bundle ships `config-encrypt.txt`, `bi.txt` and `ii.txt` next to the main executable.

## Byte and constant anchors

| Target | Anchor |
|---|---|
| SHIELD version | `__ostekake[0..4]` |
| `+load` → boot | `__objc_nlclslist` → `PRMShieldEventManager` metaclass → `load` IMP (`b load_body`) |
| syscall gadget | `D4001001 D65F03C0` inside `__TEXT,__const`; a 5-instruction setter stores its address in a `__DATA` slot |
| thin syscall wrappers | `mov x16,#nr; adrp/add x17,slot; ldr x17,[x17]; blr x17; b.cc` |
| private import table | three 200 × u64 arrays after four seed qwords; strides `0xab676042843bc1b0` / `0x15fcde38aa00e4b2`; name blob `c = p + 0xA6 + 0x53·n` |
| `setup_IAT` | call after the trampoline-pointer setter; chained read-back of slots |
| string producers | root = function whose children are 0x54-byte helpers calling `mov w0,#k; ret` generators and one of 5 mixers |
| encrypted pointers | `adrp/ldr slot; bl key_wrapper; sub` — key = 8-byte protected binary item |
| XXH64 | MOVZ/MOVK-built primes P5/P4; check site `ldp x2,x8,[xD]; ldr x9,[xD,#0x30]; madd/msub; blr x9; cmp` |
| Salsa20 (bi/ii) | `lsr x8,x3,#6; lsr x9,x3,#38; stp w8,w9,[x0,#0x20]` (xor_at), rotations 7/9/13/18 |
| whitebox | 16 752-byte table generator (huge constant-only function); block dispatch with w0 = 0 |
| config tag table | sorted 16-byte tags in `__const`; 79 entries (76 in 1.9) |
| MIG wrappers | `msgh_id` immediates: 3404, 3412, 3414, 3603, 3605, 3606, 4802 (`0x12C2`), 4806 (`0x12C6`) |
| Dopamine check | `0xD65F03C0D2801BE0`, `"DOPAMINEDOPAMINE"`, the getAMFI mangled name |
| code-signature verifier | `0xFADE0CC0`, `0xFADE0C02`, `0xFADE0B01` compares; CD offset +92 read when version ≥ 0x20500 |
| certificate policy | strings `whitelist`, `whitelist-anyroot`, `blacklist`, `allow`; Apple CA CNs and OIDs |
| frida probe | WebSocket upgrade strings, `{"type":"frida"}`, `Missing operation in frida message request` |
| jailbreak paths | consumer of the `"/bin/bash"` path list; its largest caller is the aggregator (handler slot +56) |
| monitor | thread whose loop calls `vtable+0x10` on a vector of objects and waits with `pthread_cond_timedwait` |
| `report_fatal` | callers pass `w0 = constant code` and a config-string getter result in `x1` |

## Procedure for a new build

1. `python3 -m promon_crypto <module> --bundle <app> -o out`. This recovers:
   - strings and binary secrets;
   - the private-import map;
   - the whitebox keys;
   - decrypted configs and bi/ii/jigsaw files;
   - IDA rename scripts.
2. `python3 -m promon_deob.cli <module> -o <module>.deob`, then `tools/promon-deob/tools/difftest.py` to confirm the deobfuscated functions behave like the originals.
3. Load `<module>.deob` in IDA and run the generated scripts.
4. Find the anchors above. The tag positions give the config field ids ([05](05-config.md)), and `report_fatal` constants give the event codes ([08](08-events-response.md)).
