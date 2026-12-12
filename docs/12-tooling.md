# 12 · Tooling

The tools need Python 3.9+, `capstone`, `lief` and `z3-solver`. `unicorn` is only used by the tests and by the difftest.

```mermaid
flowchart LR
  BIN["protector module"] --> PC["promon-crypto<br/>(static)"]
  APP[".app bundle files"] --> PC
  PC --> OUT1["strings · imports · keys<br/>decrypted configs / bi / ii / jigsaw<br/>IDA scripts"]
  BIN --> PD["promon-deob"]
  PD --> DEOB["&lt;module&gt;.deob<br/>(__DEOBF segment)"]
  DEOB --> DT["difftest.py<br/>differential emulation"]
  DEOB --> IDA["IDA / Hex-Rays"]
  OUT1 --> IDA
  IDAS["tools/ida/*.py<br/>detectors · integrity · architecture · jigsaw"] --> IDA
```

## `tools/promon-crypto`: static decryptor

```
cd tools/promon-crypto
python3 -m promon_crypto <module-binary> [--bundle <app dir>] -o <outdir>
```

| Output | Content |
|---|---|
| `strings.json`, `ida_strings.py` | every protected string root (text + binary items), with call sites |
| `imports.json`, `ida_imports.py` | private import table, with the class, slot and target or name of each entry |
| `primitives.json` | crypto primitive locations |
| `configs/summary.json` | bi/ii keys, whitebox generators, AES keys, signature and MAC status |
| `configs/config-encrypt.json`, `config-named.json` | decrypted records; the named version adds schema field names and types |
| `configs/bi.txt.dec`, `ii.txt.dec`, `jigsaw.json` | decrypted files |
| `configs/aes_keys.json`, `whitebox_table.bin`, `whitebox_block.py` | whitebox AES keys from the DFA, the generated table, and the lifted block function |

**How it works**
- **No emulation at run time.** Mixers and the whitebox block are lifted to Python with z3, and whitebox tables are produced by evaluating their generators statically.
- **Lifter coverage.** The lifter handles all 244 instruction classes that occur in the 7 builds, including LSE atomics, AdvSIMD, SHA-256 instructions and FP. Only traps and timer reads are out of scope.
- **Verification.** `tests/` compares the static results against Unicorn runs of the original code: strings, imports, whitebox, AES keys, the device-token crypto, the schema generator and lifter properties. They agree in all 7 builds.

## `tools/promon-deob`: control-flow deflattener

```
python3 -m promon_deob.cli <module-binary> -o <module>.deob
python3 tools/difftest.py <module-binary> <module>.deob <module>.deob.deob.json
```

**What it produces**
- A new Mach-O. Each deflattened function is written into the `__DEOBF` segment as `_deobf_<orig>`, and every call site and original entry is redirected to that copy.
- Strings, private-import stubs and the syscall slot are named.
- An IDA script and a new→original address map.

**How the deflattening works**
1. Each function is explored path-sensitively from its entry. Only proved register, stack and flag values are tracked.
2. Every dispatcher branch whose outcome is proved is decided.
3. A `csel` that chooses between two states on a real condition becomes a real branch.
4. Dead state bookkeeping is removed with strong liveness. Inline raw-syscall sites keep x16 and x17, and only x0, x1 and the flags are treated as clobbered.

**Correctness check (`difftest`)**
- Every rewritten function is run against the original on random inputs.
- These must match: the call sequence and arguments (x0–x7 and x16), the return value, and memory writes.

## `tools/ida`: naming scripts

| Script | Applies |
|---|---|
| `ida_names_<module>.py` | architecture nodes, threads, kill paths, globals |
| `name_detectors2_<module>.py` | detectors, orchestration nodes, Frida helpers, comments at every syscall site, user xrefs at every resolved computed call |
| `name_integrity.py` | integrity checks, bi/ii loaders, verifiers, policies |
| `ida_jigsaw_laser.py`, `ida_jigsaw_cr.py` | jigsaw runtime in the **game executables**: names, pads, and an xref from every hidden call site to its real target |

For soilx use the magicx scripts (identical build). All scripts work on both the original and the deobfuscated binaries. Every address is an original VA, so the `deobf_<ADDR>` copy is found from the same number.

## Emulation (`tools/emulator`)

The runtime observations come from a local harness built on chomper/Unicorn (`tools/emulator`, the runtime3 superset). Its setup:
- an iOS rootfs with a real iOS 17.2.1 dyld mapped;
- private-import slots filled from `imports.json`;
- a cooperative thread scheduler (`gthreads.py`);
- an app-sandbox model;
- driven lifecycle notifications;
- XNU-exact MIG replies and a launchd XPC pipe model (`xpcwire.py`) for the runtime3 probes ([06](06-detectors.md)).

| File | Role |
|---|---|
| `rt.py` | the harness: Mach-O loader, syscall/MIG models, scheduler, sandbox, detector plans, scenarios |
| `gthreads.py` | cooperative thread scheduler |
| `xpcwire.py` | libxpc-exact XPC serialization for the launchd probes |
| `mkbundle.sh` | builds a sample's app bundle inside the overlay rootfs |
| `run_scenarios.sh`, `queue.sh`, `batch*.sh` | run queues |
| `build_events.py`, `build_observed.py`, `observed.py`, `summ3.py`, `code1.py`, `build_detectors3.py`, `timeline.py`, `keytimeline.py`, `fatal_sites.py` | turn run logs into the catalogue/event JSON under `data/` |
| `dec*.py`, `odis.py`, `immscan.py`, `stubdis.py`, `xr.py`, `fof.py`, `ida_*.py` | decompile/disassembly/xref helpers |

**What it needs** (not shipped — see [00](00-samples.md)): the extracted-IPA workspace (`$PROMON_RESEARCH`), the sample frameworks (`$PROMON_SAMPLES`) and an iOS 17.2.1 rootfs (`$PROMON_ROOTFS`). `chomper` and `unicorn` under `/usr/bin/python3`. The AppAttestation emulator in `tools/attestation` imports this harness ([14](14-appattestation.md)).

Every claim it supports is marked **E** in the documents.
