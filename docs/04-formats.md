# 04 · Data formats

## config-encrypt.txt

```mermaid
flowchart LR
  F["file"] --> IV["IV (16)"] & CT["ciphertext<br/>whitebox AES-128-CBC"] & SG["RSA-2048 signature (256)<br/>PKCS#1 v1.5 / SHA-512 over IV‖CT"]
  CT --> P["plaintext"]
  P --> M["'AQaq'"] & L["u32 length<br/>(0xFFFFFFFF = stored, else raw deflate)"] & R["records…"]
  R --> T["tag (16)"] & N["len"] & RIV["IV (16)"] & RC["CBC( salt(4) ‖ value ‖ pad )"] & MAC["MAC32 = AES-ECB(SHA-256(IV‖CBC))"]
```

**Tags [V].**
- Each 16-byte tag is matched against a sorted table of 79 plain tags in `__const` (76 in mobileappx).
- The tag values differ in every build, but a tag's **position** in the table is stable across builds, so the position is used as the field id ([05](05-config.md)).

**Values.**
- 9 bool, 3 int32, 1 int64 and 23 strings are decrypted when the config loads.
- 33 values stay encrypted in memory. Their getters decrypt them on every call and fall back to built-in defaults.
- Nested values reuse the same record format: the field-4 switch lists and the field-60 pair.
- Base64 values encrypted with **table 2** (fields #6 and #51) use the same `IV | CBC | MAC32` layout.

Loader chain (newstatex): loader `0x7c4bf4` → decrypt wrapper `0x119948` → CBC `0x1fb564` → whitebox block `0xe0920` → record parser `0x799704` → tag lookup `0x79757c`.

## bi.txt (BI1)

The file is encrypted with Salsa20 ([03](03-crypto.md)). Decrypted, it is a container keyed by Mach-O LC_UUID. It describes **app binding**, not a list of hashes [V].

```
0x00  "BI1\n"  u32 nA  u32 nB
0x0c  nA × {u32 type, u32 off, u32 size}           ; global records
      nB × {uuid[16], u32 off, u32 size}           ; per-image blocks
image block: u32 n; n × {u32 type, u32 off, u32 size}
each record is decrypted at its own file offset (xor_at)
```

| Type | Payload | Consumer (laserx) | Meaning |
|---|---|---|---|
| 2 | `u32 n; {u64 slot; u16 ordinal; u32 len; u8 flags; name; 0}` | `exe_bind_from_type2` `0x3017A4` | Import binds for the game executable. All 947–1811 GOT slots are **zero with no fixup** in the shipped executable; the app cannot run without the protector. |
| 3 | `u32 n; u8 8; {u64 vmaddr; u64 value}` | `0x3B058C` → `0x3A0714` | 8-byte patch list written with hand-built `vm_protect` / `vm_write` MIG messages (ids 4802 / 4806). In myRaiffeisen it restores 108 zeroed `__mod_init_func` pointers. |
| 4 | `u32 n; u8 8; {uuid[16], u64 vmaddr}` | `0x3b0a70` / `0x1c0f34` | Registers the jigsaw hand-off: the executable's UUID plus the address of `jw_register_callback` (laserx: `0x100004B00`). Only present in laserx and scrollx. |
| 5 | `{u64 lazy_bind_off; u32 str_off}` → `{u16 ordinal, u16 kind, u64 la_off, u16 len, name}` | `ExeLazyBinder` `0x305C94` | Lazy binds for myRaiffeisen. Its whole lazy-bind stream (282 744 B) is zeroed; 4304 of 4311 stub-helper offsets are record keys. |
| 6 | `u32 n; {u64 got_slot; u16 len; name; 0}` | `0x4A0B74` | Expected import for every GOT slot of the protector itself (356–364 entries, 100 % match). Used by the import-origin check. |

**Other details:**
- **Write primitive** (`0x3A0714`): `vm_region_recurse_64` → `mach_vm_protect` RW → `mach_vm_write` → restore. All of these are Promon's own MIG messages, sent through its own `mach_msg` (`0x762B18`).
- **Extra UUID in myRaiffeisen:** `bi.txt` also describes UUID `B44D0EEB…`. It is another build of the protector, with addresses shifted by about +0x444000, and is not present in the IPA.

Decoded records: `data/samples/*/bi.json`.

## ii.txt

The file is encrypted with Salsa20 and decrypts to a list of the images whose code signatures are verified at boot [V]:

| Type | Entry |
|---|---|
| 0 | main executable (required) |
| 1 | the protector itself (required) |
| 2 | embedded frameworks (verified when present) |
| 3 | `path;hash` records (none in these builds) |

It is loaded by `0x3AFF50` (`"ii"`) and parsed by `0x8A73DC`. Decoded files: `data/samples/*/ii.txt`.

## jigsaw.txt (laserx, scrollx)

A protobuf list of `{id, payload}`. Each payload is a whitebox-table-1 `IV | CBC | MAC32` record.
- laserx: 87 entries, 14 values each.
- scrollx: 80 entries, 18 values each.
- Each entry decrypts to an array of non-positive int64 **landing-pad offsets**. One special id decrypts to `[0]`, which is the region count.

See [09](09-jigsaw.md). Decoded data: `data/samples/{laserx,scrollx}/jigsaw.json`.

## `__DATA,__ostekake` (16 bytes)

| Offset | Content |
|---|---|
| +0 | SHIELD version, 4 bytes, e.g. `01 08 01 04` = 1.8.1.4 |
| +4 | `03 00 00 01` (constant in all builds) |
| +8 | rendezvous slot for other Promon instances; `handler_table_init` and `inject_scan` write 8 bytes here |
