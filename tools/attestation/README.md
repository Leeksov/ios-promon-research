# AppAttestation token tools

Tools for `+[AppAttestation check:]` — the challenge/response attestation token in the Supercell
protector builds (laserx, scrollx, magicx, soilx = magicx, reefx). See [docs/14](../../docs/14-appattestation.md).

Token (80 bytes): `nonce(8) | w0(8) | enc(32) | mac(32)`.

| File | What it does | Deps |
|---|---|---|
| `attest_gen.py` | Pure-Python generator/dissector. Builds and verifies the 48-byte prefix byte-for-byte, recovers the challenge and `q8` from any token. The 32-byte MAC is left to an oracle. | stdlib only |
| `test_gen.py` | Runs the stored vectors in `data/dataset.json`: prefix 15/15 byte-exact, `effective_secret == rec2`. | stdlib only |
| `attest_emu.py` | Runs the real method on the original dylib and returns the full 80-byte token (and serves as the MAC oracle). | the runtime2 chomper harness (`rt`), iOS rootfs, built bundle — **not shipped in this repo**, same as the emulator harness in [docs/12](../../docs/12-tooling.md) |
| `demo_full.py` | generator(prefix) + emulator(MAC) == emulated token, byte-for-byte (laserx). | as `attest_emu.py` |
| `attestation.json` | Per-sample addresses, token layout, algorithm, inputs, secret transport, verification scheme. | — |

```
python3 attest_gen.py              # self-test + dissect the example token
python3 test_gen.py                # 15/15 prefix vectors
```

The MAC key (`rec2` = config field #60 record 2) is in each build's `data/samples/<build>/keys.json`
under `app_attestation`. The MAC algorithm itself is the one open gap (inlined in a table-flattened
~100 KB function). No bypass material.
