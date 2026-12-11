# 00 · Samples

## Where they come from

All seven samples come from **decrypted IPA dumps labelled `AppAssassin`**: third-party
FairPlay-decrypted builds of App Store apps, received via Telegram. They are not original
App Store downloads, which matters in two ways:

- Each main executable's code pages differ from its embedded CodeDirectory. Promon's integrity
  gate therefore reports tampering (event 2) on every emulated run of these dumps
  ([08](08-events-response.md)). The case where integrity passes could not be reproduced.
- AppAssassin appears to strip extra slices: myRaiffeisen's `bi.txt` describes a second build of
  the protector (UUID `B44D0EEB…`) that is not in the IPA.

| IPA | SHA-256 |
|---|---|
| `_Brawl Stars_v70.888-AppAssassin.ipa` | `0acf143e05d1aa24093644a3ad6e2635e4c4dffa7a2b602de5f088a2dc3cc090` |
| `_Clash Roy…_v17.456.261206-AppAssassin.ipa` | `78832461fb47a97d769ba9aaec3f211c07ab64c6b8e27255c5e7dfa88e6ff6c5` |
| `_Boom Beach_v64.109-AppAssassin.ipa` | `4ab174bce9b7ed07dd96ad145a82d0fa51497711f4031f8684b8de3a91a2868c` |
| `_Clash of Clans_v19.32.18-AppAssassin.ipa` | `3c3e35691481146d6be1f55d6b6b766865a29734025a95dcc02c77584d4a0cab` |
| `_ Hay Day_v1.74.99-AppAssassin.ipa` | `a5dabd0df1aa10afc698aa7fe5956bb1b6b3c609fe8f145085a6947c25f66a62` |
| `_NEW STATE_v0.9.99-AppAssassin.ipa` | `ff967af662f296ef81c75cfc0d673dd25ac210186174c9c210283333dd787335` |
| `my Raiffeisen_v26.27.0-AppAssassin.ipa` | `92f06b8a0d7e85b6bc94899ee561014b9c86ec80d1229c37227d1abb5e240865` |

## Protector modules

Each module was extracted from `Payload/<App>.app/Frameworks/<name>.framework/<name>`.

| Module | Main executable | Size | SHA-256 | LC_UUID | `__text` |
|---|---|---|---|---|---|
| `laserx` | `laser` | 10 523 984 | `d95c40cb07252bc8b4676ed7ee74f8b3edd450bbf5565cd9edcbdc852316f7f5` | `E3027A77-7839-3465-BB83-8328DA7031A3` | 0x6340 + 0x8cabf0 |
| `scrollx` | `Clash_Royale` | 11 162 416 | `4c818b60e9a1b6ac002738ca6d6a1709e60d7d38cbeb1252a2ced89b1e80d955` | `7CB8408E-3F59-3176-95FF-EE48002ACB27` | 0x7c80 + 0x9611e4 |
| `reefx` | `Boom Beach` | 10 238 640 | `4cbb929d9d19a772ce2a2bff3313d393da9c9f974406e024ce055d8e9ea111c5` | `63FC991E-C897-37DF-9932-89DBBF92BDD0` | 0x4080 + 0x88813c |
| `magicx` | `Clash of Clans` | 10 372 560 | `98cf8375b778915cc336f488bf5a0393bd8d9e8ddda8e21473bf3aaecabb06e6` | `D64CF537-41BD-3D05-A3EF-35C9A7A8E6FF` | 0x4680 + 0x8a7da4 |
| `soilx` | `Hay Day` | 10 372 560 | `677e960ba594b82b044873d1374bc9a65c06a51dc64ed2cf396c59a8f9d6a2ed` | `D64CF537-41BD-3D05-A3EF-35C9A7A8E6FF` | 0x4680 + 0x8a7da4 |
| `newstatex` | `ExtremeGame` | 10 725 040 | `885030fd47eb66b8ff3430d408d885c418234e280bbdf85b8e20c643632aa7cc` | `46CDFE2E-EFEB-3F64-9D89-12454703D415` | 0x6a80 + 0x8f9ab0 |
| `mobileappx` | `Newton` | 10 710 080 | `be977e1760143d6be74274afb06e998a00a25caec13da24b8dc71a39e10169b3` | `6C0D057C-9A43-37EB-8B6C-0150B9FE926D` | 0x6ee0 + 0x8fad9c |

`magicx` and `soilx` have byte-identical code and data and the same UUID. Only LC_ID_DYLIB, the
symbol table and the signature differ, so every `magicx` address also applies to `soilx`.

## Common layout (all samples)

- arm64 (not arm64e), MH_DYLIB, chained fixups, no exports. 5 ObjC classes; the only non-lazy one
  is `PRMShieldEventManager`.
- Imports: `libSystem`, `Foundation`, `libobjc`, `libz`, `CoreFoundation`, about 725 symbols.
  Most sensitive APIs are not imported at all; they go through the private import table
  ([02](02-obfuscation.md)).
- Statically linked: LibreSSL, zlib 1.2.12, xxHash, asio.
- `__DATA,__ostekake`: a 16-byte marker. The first four bytes are the SHIELD version, and offset
  +8 is a rendezvous slot for other Promon instances in the process ([01](01-architecture.md)).
- Bundle files written next to the main executable: `config-encrypt.txt`, `bi.txt`, `ii.txt`, and
  `jigsaw.txt` in the two apps that use jigsaw. No `app-binding` file is present in any of these
  IPAs.

## Naming rule

`<module>` is the last component of the app's bundle id plus `x`, and the module's own bundle id
is the app's bundle id plus `x` (e.g. `com.supercell.laserx`). For the games this component is
also the internal codename (laser, scroll, magic, reef, soil). myRaiffeisen's main executable is
`Newton`, but its module is `mobileappx`, from `…retail.mobileapp`.

All framework Info.plists say version 1.0.0 (1.0.0). Use the `__ostekake` marker for the real
SHIELD version.
