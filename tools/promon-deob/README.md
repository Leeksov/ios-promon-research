# promon-deob

Static deobfuscator for **Promon SHIELD** protected ARM64 Mach-O modules
(`laserx`, `scrollx`, `magicx`, `reefx`, `soilx`, `newstatex`, `mobileappx`, …).
It produces a new Mach-O that loads in IDA / Ghidra / Binary Ninja like the
original, with control-flow flattening removed and protected strings decrypted.

```
python3 -m promon_deob.cli INPUT -o OUTPUT [--funcs ida_funcs.json] [-v]
```

Outputs:

| file | content |
|---|---|
| `OUTPUT` | patched Mach-O: deflattened functions in a new `__DEOBF` segment, every call site and the original entry redirected there, local symbols `_deobf_<orig>`, `_str_<text>_<addr>` / `_strbin<len>_..` (string roots) and `_pstub_<name>` (Promon private import stubs) |
| `OUTPUT.deob.json` | per-function report (nodes, decided/kept branches, CSEL splits, opaque predicates, widening, fallbacks), decrypted strings (`strings`: text + binary items with call sites), private imports (`imports`: kind, slot, target/GOT/name), raw-syscall slot |
| `OUTPUT.deob_ida.py` | optional IDA script: creates/names rewritten functions and thunks, names private stubs/slots/internal targets, comments decrypted strings at every call (original and rewritten code) |
| `OUTPUT.srcmap.json` | new address → original address of every emitted instruction |

Requires Python 3.9+, `capstone`, `lief`, `z3-solver` (pure pip). `unicorn` is only
needed by `tools/difftest.py`.

## How it works

1. **Function discovery** without IDA: `__unwind_info`, BL targets, ADR/ADRP+ADD
   code references, chained-fixup data pointers, prologues after returns.
2. **State-constant collection**: 32-bit MOVZ/MOVK constants of each function
   are the flattening states (Promon uses random 32-bit state ids).
3. **Path-sensitive exploration** (`explore.py`, `absint.py`): the function is
   executed abstractly from its entry. Registers, stack slots and flags carry
   *proved* values only; every dispatcher compare whose operands are known is
   decided, so dispatcher loops disappear. A `CSEL` that chooses between two
   state constants on a real condition is split into a real branch.
   Exploration nodes are keyed by (address, live state values). Dead registers
   and dead frame slots (liveness on the original CFG) are dropped from the
   key; stack-pointer facts that differ only because of per-handler `alloca`s
   are joined instead of duplicating code; nodes are split at every block
   leader so join points are shared; addresses that still collect too many
   variants are widened with a proper join (only facts all variants agree on
   survive). All of this only ever *forgets* facts, so it cannot make the
   result wrong, and it guarantees termination.  The key liveness uses the
   callee's real argument registers (linear scan of its entry) instead of
   "x0-x8 at every call", and x16/x17 only at raw syscalls.
   **Frame model**: pointers into the frame are tracked exactly, also when
   stored in stack slots; the frame becomes *escaped* only when such a pointer
   reaches a call argument, a non-frame store, unknown arithmetic or a join
   that would forget it.  Until then calls and stores through unknown pointers
   keep stack facts (states kept in stack slots survive `memset(&local,...)`).
   Paths with different dynamic allocas join `sp` (and pointer slots) into an
   unknown-offset stack pointer with an upper bound, so stores into the alloca
   area only drop the slots below that bound.
   **Raw syscalls** (`syscalls.py`): Promon's inline `blr x17` through the
   `svc #0x80; ret` trampoline slot is modelled exactly (uses x0-x8,x16,x17;
   defines x0,x1,x30,NZCV) in the explorer, the liveness and the cleanup.
   **Opaque predicates** (`opaque.py`): an undecided branch/CSEL in a node that
   contains mul/div (or whose unique-predecessor chain does) is re-evaluated
   symbolically with z3; every unproved value is a free variable, so a
   decision is made only when the condition is constant for all inputs
   (e.g. `x*(x-1) % 2 == 0 || y < 10`, split over two blocks via a stack slot).
   **Budgets**: a function that exhausts the node/rejoin budget, or whose
   rewritten code exceeds `--max-growth` (3x) the original, is re-explored with
   a hard per-address variant cap (32, then 12) -- more widening, still sound.
4. **Constant folding**: pure instructions whose result is known on that path
   are replaced by `mov reg, #imm` / `mov reg, reg` (image addresses are never
   folded — the code stays position independent).
5. **Dead state removal** (`cleanup.py`): strong (faint-variable) liveness over
   the rewritten CFG removes the leftover dispatcher arithmetic (and dead
   sp-relative loads, which cannot fault); empty jump chains are threaded.
6. **Relocating emitter** (`emit.py`): original instructions are copied
   verbatim, PC-relative ones (ADR/ADRP/LDR literal/BL/B.cond/CBZ/TBZ) are
   re-encoded; the result goes into a new `__DEOBF` segment (`patcher.py`).
7. **String / import decryption** (`strings.py` + vendored `pcrypto/` from the
   crypto toolkit, pure static): Promon's producer trees are parsed from the
   instruction words, the ~5 mixers per binary are lifted with z3 to closed
   forms and every byte is computed (1235-1240 roots per sample, ~1060-1080
   text + ~140-175 binary secrets, no false positives).  The three encrypted
   private-import slot arrays are decoded from data (270-273 stubs per sample).

Semantics are preserved by construction: only branches proved constant on a
path are changed, instructions are never invented, and anything the analysis
cannot handle (unresolved `BR`, budget overflow) is left untouched.

## Verification tools (`tools/`)

* `difftest.py ORIG DEOB DEOB.deob.json` — differential emulation of every
  rewritten function vs the original on random inputs (call sequence + x0-x7
  and x16 at every call, return value, memory writes must match).  The
  syscall trampoline slot is pre-filled and every raw syscall is recorded as a
  call (x16 = number); calls through pointers read from random memory are
  recorded as external calls instead of ending the run.  A run that exhausts
  the instruction budget is "limit" (inconclusive), not compared.
* `ida_prep.py`, `validate_driver.py`, `ida_validate.py`, `compare.py` —
  headless Hex-Rays (idalib) before/after metrics: decompilation success,
  pseudocode size, remaining state literals, call targets.
* `ida_dump.py DB.i64 ADDR|deobf_XXXX` — print pseudocode.

## Known limits

* Functions whose exploration exceeds the node budget, or that are not
  flattened, are left as they were (listed in the JSON report).
* C++ landing pads reachable only through the unwinder are not copied into the
  rewritten function (no effect on normal control flow).
* The output is meant for static analysis: it is unsigned and the new segment
  has no unwind info, so it is not intended to be loaded on a device.
* About 40 internal private stubs per sample only get name bounds, not exact
  names (`internal_<target>`).
* Constants that are left in argument registers before calls are kept even
  when the callee does not read them (difftest compares x0-x7 at every call),
  so Hex-Rays still shows some state-looking literals as call arguments.
* Functions with several independent state variables (e.g. mobileappx
  `0x117d24`) still grow 3-4x: the path product is real, widening only kicks
  in past the variant limit.
