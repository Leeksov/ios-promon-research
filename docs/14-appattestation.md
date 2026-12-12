# 14 · AppAttestation token

`+[AppAttestation check:]` is a challenge/response attestation: the app hands the protector a
32-byte challenge, the protector returns an 80-byte token that a server verifies. It is present in
the Supercell protector builds only — **laserx, scrollx, magicx, soilx (= magicx), reefx** — and
**absent in newstatex and mobileappx** (no `AppAttestation` class, no string). [V]

Addresses and layout: `tools/attestation/attestation.json`; the MAC key is in each build's
`data/samples/<build>/keys.json` under `app_attestation`; reproducers in `tools/attestation/`.

## Token layout (80 bytes) [V]

| off | size | field | construction |
|---|---|---|---|
| 0 | 8 | `nonce` | 8 bytes from `arc4random_buf()`, echoed in plaintext |
| 8 | 8 | `w0` | LE u64 `= (1027·nonce + q8) mod 2⁶⁴`; keystream seed |
| 16 | 32 | `enc` | 4 LE u64 words, `enc[i] = challenge_word[i] + w[i+1] mod 2⁶⁴`, `w[i+1] = 1027·w[i] mod 2⁶⁴` |
| 48 | 32 | `mac` | bespoke secret-keyed authenticator over the prefix (+ detection state); key = `rec2` |

The first 48 bytes (`nonce|w0|enc`) are a **public, invertible** encoding — no secret. The last 32
bytes are the only secret-dependent part.

```mermaid
flowchart TB
  A["app calls +[AppAttestation check:]<br/>32-byte challenge"] --> W["worker (per build)"]
  N["arc4random_buf → nonce (8)"] --> W
  Q["q8 = in-process handle<br/>(sub_8D1ECC)"] --> W
  W --> K["keystream LCG ×1027<br/>w0 = 1027·nonce + q8<br/>w[i+1] = 1027·w[i]"]
  K --> ENC["enc[i] = challenge[i] + w[i+1]<br/>(32)"]
  SP["self-pipe: rec2[i] XOR ((pid+95·i)&amp;0xff)"] --> UX["read back, un-XOR pid → rec2"]
  CFG["config #60 record 2 = rec2"] --> SP
  UX --> MAC["MAC = keyed hash(rec2, prefix48, state)<br/>(32, algorithm not extracted)"]
  ST["detection-state map<br/>12 = pass / 4 = detected"] --> MAC
  N --> TOK
  K --> TOK
  ENC --> TOK
  MAC --> TOK["80-byte token:<br/>nonce | w0 | enc | mac"]
  TOK --> SRV["server recomputes MAC with its rec2"]
```

## Inputs [V]

| input | source | effect on token |
|---|---|---|
| challenge | 32-byte NSData arg (length must be 32, else it throws) | `enc`, `mac` |
| nonce | 8 bytes `arc4random_buf` → `token[0:8]` | all (seeds `w0`) |
| q8 | `sub_8D1ECC()` in-process handle (ASLR-ish on device); recoverable as `w0 − 1027·nonce` | all |
| rec2 | config field #60 record 2 | `mac` only |
| pid | — | **none** — pid only scrambles the pipe transport and is un-XORed |
| detection state | ShieldContext `map<id, flag>` (12 = pass, 4 = detected) | folded into the MAC [I] |

## Secret transport (self-pipe) [V]

At boot the protector writes 64 bytes to a self-pipe as `rec2[i] ^ ((pid + 95·i) & 0xff)`. The
worker reads them back, re-writes them (self-refill) and un-XORs the pid pattern to recover `rec2`.
Because the pid cancels out, the token does not depend on pid (verified: pid 1000 / 1685 / 2000 give
identical tokens). `rec2` is the same 64 bytes in every Supercell build.

## Verification model [V]

Symmetric shared-secret, not public-key. The 48-byte prefix is public and invertible, so a server
recovers nonce, q8 and the challenge from it; all strength is in the MAC keyed by `rec2`, which the
server recomputes with its own copy. **The client holds the verification key** — `rec2` lives in the
client config (field #60, record 2) and is decryptable with the crypto toolkit. (The dormant
mobileappx PBKDF2/AES device-token subsystem in [03](03-crypto.md) is unrelated; those builds have no
AppAttestation.)

## Reproduction

- `tools/attestation/attest_gen.py` + `test_gen.py`: the 48-byte prefix is reproduced **byte-for-byte
  in pure Python, 15/15 vectors**, and any token is dissected back to nonce / q8 / challenge.
- `tools/attestation/attest_emu.py`: runs the real method on the original dylib for the full 80-byte
  token (the MAC oracle); `demo_full.py` shows generator-prefix + emulator-MAC equal the emulated
  token byte-for-byte.

Example (laserx, challenge `00…1f`, pid 1685): token
`985a4dbfa34faa04 01796edee87d3db7 037031583822b622 116254c8fd359322 2b405574de564966
6912a04b000cbfd9 aebb58af0c705e84 6f779ad6afc85112 736c9922f6ca21f1 11f2fa4bf7de194a` →
nonce `985a4dbfa34faa04`, w0 `0xb73d7de8de6e7901`, q8 `0x6b1c0939`, recovered challenge `00…1f`
(exact), mac `aebb58af…194a`.

## Open gap

The 32-byte MAC algorithm is not extracted. It is a bespoke keyed hash inlined in the ~100 KB
table-flattened transform `sub_673BA8` (laserx), which the deflattener does not reduce; it depends on
`(rec2, prefix, state)`, avalanches, and is not a standard SHA/HMAC of any tried input. See
[13](13-open-questions.md).
