# 02 · Obfuscation

Promon stacks five layers of obfuscation on top of ordinary compiled C/C++/ObjC:

```mermaid
flowchart LR
  A["Control-flow flattening<br/>~500–900 functions / build"] --> B["Encrypted strings<br/>~1220 roots / build"]
  B --> C["Encrypted pointers & call descriptors<br/>computed calls, PMFs"]
  C --> D["Private import table<br/>270–273 encrypted stubs"]
  D --> E["Raw syscalls<br/>svc gadget in __TEXT,__const"]
```

## 1. Control-flow flattening

**Shape [V].**
- **State variable:** a W register holding random 32-bit state ids (built with MOVZ/MOVK). The same ids are often preloaded into callee-saved registers.
- **Dispatcher:** a binary-search tree of `cmp w,w; b.le/b.gt/b.eq` (linear chains in small functions).
- **Transitions:** handlers end with `mov wS,#id; b dispatcher`, or with `csel wS, wA, wB, cc` for conditional transitions.
- **Nested machines:** small sub-machines appear inside the large functions. Some open a 2-state stack-switch dispatcher around raw syscalls.
- **Dead variants:** some code paths are flattening variants that no execution reaches (e.g. scrollx `0x56a998`, [06](06-detectors.md)).

**Removal.** `tools/promon-deob` removes the flattening statically. Each function is re-executed abstractly from its entry, every dispatcher branch whose state is proved is decided, and the result is emitted into a new `__DEOBF` segment. Every rewritten function is checked by differential emulation against the original. See [12](12-tooling.md).

## 2. Protected strings

**Producer tree [V].** Every protected string is built by a tree of tiny functions:

```mermaid
flowchart TB
  R["root producer<br/>(x0 = out buffer, x1 = &pos)"] --> H1["per-byte helper (0x54 B)"]
  R --> H2["per-byte helper"]
  R --> Hn["…"]
  H1 --> G["generator<br/>mov w0,#k ; ret"]
  H1 --> X["mixer #1..#5<br/>(CFF + MBA)"]
  H1 --> S["strb w0,[x8,x9] ; pos++"]
```

**Decoding.**
- Output byte n = `MIX_j(k_n, n) & 0xff`.
- Each build has **5 mixers**. z3 lifts each one into a closed form of 2–4 cases (`data/samples/*/strings.json`).
- 1209–1229 roots per build: about 1070 text strings plus about 140 binary items.

**Binary items are real secrets:**
- the Salsa20 keys and nonces for `bi.txt` / `ii.txt`;
- the 8-byte keys of the encrypted pointers (§3);
- RSA public keys split into 16-byte chunks;
- the masked Salsa constant;
- the per-app identifiers.

The static decoder matches emulation of every root 100% in all 7 builds.

## 3. Encrypted pointers and call descriptors

Indirect control flow goes through `__DATA` slots that hold an encrypted value [V]:

```
adrp/ldr P = slot                 ; chained-fixup rebase, low 36 bits
bl  key_wrapper                   ; protected 8-byte item K
target = P − K                    ; → __TEXT: direct call / PMF getter
                                  ; → __DATA: 7-qword call descriptor q0..q6
```

**Call descriptors** (used for the XXH64 self-checks):

```
base   = D + q6*q0 − q1
target = base + q5 − q4*q6        ; XXH64 entry
x0     = base + q2 − q6*q1        ; __text start
x1     = q3 − q2*q6               ; __text size
x2     = q0                       ; seed
expect = q4 − q3*q6
```

**Counts per build:**
- 57–68 computed-call sites;
- 41–48 direct encrypted calls and 17–22 descriptors;
- 2–3 encrypted flag pointers;
- 2–3 pointers to the syscall-gadget storage.

All were resolved statically and cross-checked by emulation (see `data/catalog/integrity*.json` and `detectors.json → computed_call_corrections`).

Config getters are also reached as encrypted **member-function pointers**: `getter = rebase(slot) − key`, adj = 0.

## 4. Private import table

About 270 `__stubs` per build jump through slots in `__DATA,__data`. Their indirect-symbol index is a placeholder (419), so the slots hold encrypted values that dyld never binds. The slots are three arrays of 200 u64 each, following four seed qwords. The constants are **identical in all 7 builds** [V]:

| Class | Count | Encoding | Resolved to |
|---|---|---|---|
| A · internal | 69–71 | `enc = target + (i+1)·0xab676042843bc1b0` | Promon's own syscall wrappers (`sys_<name>`) and re-implemented libc / mach (MIG) functions |
| B · import alias | 170–172 | `enc = &GOT[x] + (j+1)·0x15fcde38aa00e4b2` | `*GOT` — the normal dyld-bound pointer |
| C · by name | 29–32 | names stored as `c[n] = p[n] + 0xA6 + 0x53·n` | dyld shared-cache export trie, located via syscall 294 (`shared_region_check_np`) |

**Class C imports:** `dladdr`, `xpc_*`, `_dyld_*`, `ptrace`, `sysctl`, `vm_region_recurse_64`, …

**Stub naming.**
- `__stubs` are sorted alphabetically by symbol name, with 0 inversions in every build.
- Internal stubs are named from the gap between their named neighbours, with order inside the gap.
- MIG message ids confirm 13–14 of these names per build, e.g. 3404 `mach_ports_lookup`, 3412 `thread_create_running`, 3603 `thread_get_state`, 3605/3606 suspend/resume, 4802 `vm_protect`, 4806 `vm_write`.

**Resolver.** `setup_IAT` decodes the table at boot.
- Each written slot is read back and used to compute the next one.
- magicx / soilx have no unwind entry for it. It is the call right after the trampoline-pointer setter (`0x7b2bbc`).

| Build | setup_IAT | by-name resolver | first slot | names blob |
|---|---|---|---|---|
| laserx | `0x2def6c` | `0x1c6ca4` | `0x998608` | `0x9998cd` |
| scrollx | `0x8c567c` | `0x1bdd98` | `0xa40100` | `0xa413c5` |
| magicx / soilx | `0x7b2bbc` | `0x286758` | `0x984ee0` | `0x9861a5` |
| reefx | `0x4330a4` | `0xa6414` | `0x954940` | `0x955c05` |
| mobileappx | `0x5d9260` | `0x5c73b8` | `0x9d22b8` | `0x9d357d` |
| newstatex | `0x69edb4` | `0x8876d8` | `0x9c9140` | `0x9ca405` |

Decoded tables: `data/samples/*/imports.json`.

## 5. Raw syscalls

**The trampoline.**
- Every sensitive syscall goes through one gadget, `svc #0x80; ret`, hidden in `__TEXT,__const`.
- A single `__DATA` slot points at the gadget. A 5-instruction installer writes it, and the pointer is stored in clear.
- At run time Promon also searches libsystem_kernel `__text` for its own `svc #0x80; ret` (`0xD4001001`, `0xD65F03C0`), verifies it, and stores it through an encrypted slot ([07](07-integrity.md)).

| Build | gadget (`__TEXT,__const`) | slot |
|---|---|---|
| laserx | `0x8e4410` | `0x9b0108` |
| scrollx | `0x9b30c4` | `0xa44080` |
| magicx / soilx | `0x91be08` | `0x9a1fa8` |
| reefx | `0x8df594` | `0x96c110` |
| mobileappx | `0x93e330` | `0x9df6c8` |
| newstatex | `0x95ba28` | `0x9dfff0` |

**Thin wrappers.** There are 48 per build (49 in mobileappx), one per syscall: `mov x16,#nr; adrp/add x17,slot; ldr x17,[x17]; blr x17; b.cc cerror`.

**Inline sites.** Many syscalls are issued inline inside the large detectors. There x16 is computed from state constants (`x16 = w ^ A ^ K`) and is preserved across the `blr x17`; the kernel changes only x0, x1 and the flags.
- All 523 syscall sites are resolved: 492 statically.
- The last 31 were resolved by emulation and state decoding: 22 reachable, 9 dead variants.
- `ptrace` (26) never has a wrapper; it is always inline.

Notable numbers:

| Nr | Syscall | Nr | Syscall |
|---|---|---|---|
| 1 | exit | 202 | sysctl |
| 20 | getpid | 274 | sysctlbyname |
| 26 | ptrace | 294 | shared_region_check_np |
| 33 | access | 338 | stat64 |
| 37 | kill | 345 | statfs64 |
| 39 | getppid | 347 | getfsstat64 |
| 54 | ioctl | 472 | unlinkat |
| | | 483 | csrctl |

Mach traps are used as well.
