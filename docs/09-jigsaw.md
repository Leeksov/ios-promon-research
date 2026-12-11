# 09 · Jigsaw — call-target hiding in the game executables

Jigsaw is present in **Brawl Stars** (`laser`) and **Clash Royale** (`Clash_Royale`). It protects
the host **executable**, not the protector.

## Mechanism [V/E]

A post-link step rewrote about 60 % of the `bl` instructions in 147 (laser) / 164 (CR) game functions into
`bl jw_trampoline`. The real targets of **1201 / 1420 calls** exist only in the encrypted `jigsaw.txt`.

```mermaid
sequenceDiagram
  participant S as call site (bl jw_trampoline)
  participant T as jw_trampoline
  participant R as jw_resolve
  participant J as __J_W tables
  participant P as Promon callback
  participant Pad as landing pad
  S->>T: LR = site+4
  T->>R: key = &trampoline − LR
  R->>J: b1 = FNV1a64(key) % n, s = FNV1a64(key, disp[b1]) % n
  alt val[s] not fetched (bit63 = 0)
    R->>P: jw_fetch_by_id(id[s/k] ^ getpid(), &val[group], 8k)
    P->>P: thread-PC check (helper suspends requester, PC must be in spin loop)
    P-->>R: decrypt entry (whitebox table 1) → k pad offsets
  end
  R-->>T: dest = &trampoline + val[s]
  T->>Pad: br dest
  Pad->>Pad: ldp x29,x30,[sp],0x50, b TARGET
```

### Registration

- `bi.txt` type 4 holds `{exe UUID, vmaddr}`. laserx `0x1C13B4` uses it to call `jw_register_callback(decrypt_cb, promon_header)`.
- Registration addresses: laser `0x100004B00`, CR `0x100005078`.
- The callback is laserx `0x1C14EC` / scrollx `0x8A883C`. It is identical in both builds, instruction for instruction.

### Fetch and decryption

- Requests are keyed by `id ^ getpid()`. The protector's store saved the pid, so the XOR cancels out on its side.
- Before decrypting, a thread-PC check runs:
  - A helper thread is created with Promon's own `thread_create_running` (MIG 3412).
  - It suspends the requester and reads `ARM_THREAD_STATE64`.
  - The requester's PC must sit on the `ldar`/`cmp`/`b.eq` of its spin loop. If it does not, the result is empty.

### Data structures

| | laser | Clash Royale |
|---|---|---|
| `__J_W` segment | `0x1012B0000` | `0x10184C000` |
| slots n | 1204 = 86 × 14 | 1422 = 79 × 18 |
| values per id k | 14 | 18 |
| trampoline / resolver | `0x1000052F0` / `0x100005340` | `0x100005A08` / `0x100005A58` |
| pads | 170 | 222 |
| sites (game fn / import stub / hidden jump) | 1201 (760 / 438 / 3) | 1420 (884 / 533 / 3) |
| filler values | 3 | 2 |

Each pad is 8 bytes. Because LR still holds `site+4`, `bl jw_trampoline` behaves exactly like `bl TARGET`.

### What the hidden calls go to

- Mostly the **Supercell ID SDK** (login, billing, reCAPTCHA, `SCIDBillingManager`).
- **HTTP request signing** (`RFPv1 Timestamp=`, `,SignedHeaders=`, `,Signature=`).
- Supercell `String` helpers and libc / libc++ imports.

### Without Promon

- `pull.decrypt_cb` keeps a garbage file value, so the first call into each group faults. [E]
- A failed PC check leaves a placeholder in the slot, which also faults. [E]

### Static reconstruction

All sites resolve, with 0 hash collisions. The unused slots are exactly the filler values. Pure-Unicorn runs reproduce 1201 of 1201 and 1420 of 1420 targets. A run of the real laserx code reproduces 8 of 8 sampled sites.

## Fragment area and region decryptor

**Fragment area.**
- Every Supercell game reserves a page-aligned placeholder at the start of `__text`. In the games without jigsaw it is all zero.
- In the jigsaw games the post-link step:
  - moves basic blocks there, including 3 function prologues reached by hidden jumps;
  - leaves `b fragment` plus filler words in their original place (some of those words decode only as SME/SVE);
  - emits the runtime and the pads;
  - fills the rest with random data.

**Region decryptor** (laser `0x10000A390`, CR `0x1000089E0`). Present but disabled.
- Its region count is the extra jigsaw id, which decrypts to 0, and `__spd` is only 16 bytes.
- If enabled, it would `mprotect` each region and decrypt it in place with **Speck64/128** (27 rounds, pre-expanded keys), using one of two modes:
  - CBC;
  - 7-bit text-preserving CTR.
- The decryption is gated by an 8-byte check value.
- A Python reimplementation matches emulation in 60/60 random cases per app.

Tools and data: `data/samples/{laserx,scrollx}/jigsaw.json`, `tools/ida/ida_jigsaw_*.py`, which add a cross-reference from every hidden call site to its real target in IDA.
