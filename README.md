# Promon SHIELD — iOS research

Reverse-engineering of **Promon SHIELD** (RASP / app shielding) as shipped in seven iOS apps.
The research documents *how the protection works*: its architecture, obfuscation, cryptography,
data formats, detectors, integrity checks and reactions — with per-build addresses, recovered
keys and secrets, decoded configurations, and tooling that reproduces every result statically.

> Scope: analysis and documentation only. This repository contains **no bypass material**
> (no patch points, no instructions for defeating checks).

## Samples

| Protector module | App | Bundle id | App version | SHIELD version¹ |
|---|---|---|---|---|
| `laserx` | Brawl Stars | `com.supercell.laser` | 70.888 | 1.8.1.1 |
| `scrollx` | Clash Royale | `com.supercell.scroll` | 17.456.261206 | 1.8.1.2 |
| `reefx` | Boom Beach | `com.supercell.reef` | 64.109 | 1.8.1.3 |
| `magicx` | Clash of Clans | `com.supercell.magic` | 19.32.18 | 1.8.1.4 |
| `soilx` | Hay Day | `com.supercell.soil` | 1.74.99 | 1.8.1.4 (code identical to `magicx`) |
| `newstatex` | PUBG: New State | `com.pubg.newstate` | 0.9.99 (808) | 1.8.1.4 |
| `mobileappx` | myRaiffeisen (HU) | `com.rbinternational.retail.mobileapp` | 26.27.0 (4) | 1.9.0.2 |

¹ From the 4-byte marker at the start of the protector's `__DATA,__ostekake` section
(`01 08 01 01` → 1.8.1.1). No other version string exists in the binaries; `%VERSION%` /
`%PKGVERSION%` in strings are app-version placeholders of the exit-screen template.

The protector is always an extra framework named after the **last component of the app's bundle
id + `x`** (`com.supercell.laser` → `laserx.framework`). Where the samples come from, hashes and
extraction: **[docs/00-samples.md](docs/00-samples.md)**.

## Architecture at a glance

```mermaid
flowchart TB
  subgraph Bundle["App bundle"]
    EXE["Main executable<br/>(GOT / lazy binds / ctors zeroed)"]
    FW["&lt;codename&gt;x.framework<br/>Promon SHIELD"]
    CFG["config-encrypt.txt<br/>bi.txt · ii.txt · jigsaw.txt"]
  end
  subgraph Shield["Inside the protector"]
    OBF["Obfuscation layer<br/>CFF · encrypted strings · encrypted pointers<br/>private import table · raw syscalls"]
    BOOT["Boot chain<br/>+load → promon_entry → boot_main"]
    CRY["Crypto<br/>whitebox AES · Salsa20 · RSA · XXH64"]
    DET["Detectors<br/>jailbreak · debugger · hooks · injection<br/>emulator/Frida · screen · VPN"]
    INT["Integrity<br/>__text XXH64 · code signature · import origin"]
    ST["Detection-state map"]
    RSP["Response<br/>report_fatal → exit / encoded crash / UI"]
  end
  EXE -- "binds restored from bi.txt" --> FW
  CFG --> CRY --> BOOT
  FW --> OBF --> BOOT
  BOOT --> DET & INT
  DET --> ST
  INT --> ST
  ST --> RSP
  RSP -- "observer notifications" --> EXE
```

## Documentation

| # | Document | Contents |
|---|---|---|
| 00 | [Samples](docs/00-samples.md) | sources, hashes, extraction, versions, layout |
| 01 | [Architecture](docs/01-architecture.md) | entry points, boot chain, threads, orchestrator, monitor, state map |
| 02 | [Obfuscation](docs/02-obfuscation.md) | control-flow flattening, encrypted strings, encrypted pointers & call descriptors, private imports, syscall trampoline |
| 03 | [Cryptography & keys](docs/03-crypto.md) | whitebox AES (keys recovered), Salsa20, RSA, MACs, XXH64, KDFs — all keys per build |
| 04 | [Data formats](docs/04-formats.md) | `config-encrypt.txt`, `bi.txt` (BI1), `ii.txt`, `jigsaw.txt`, `__ostekake` |
| 05 | [Configuration](docs/05-config.md) | 79-field schema, decoded configs per app, gates, switch ids |
| 06 | [Detectors](docs/06-detectors.md) | the full detector catalogue |
| 07 | [Integrity](docs/07-integrity.md) | self-hash, code-signature verifier, certificate policies, import origin, app binding |
| 08 | [Events & response](docs/08-events-response.md) | event codes, report path, kill paths |
| 09 | [Jigsaw](docs/09-jigsaw.md) | call-target hiding in the game executables |
| 10 | [myRaiffeisen specifics](docs/10-myraiffeisen.md) | secure channel, device token crypto, extra probes, unused key material |
| 11 | [Locating things in new builds](docs/11-signatures.md) | cross-version signatures and procedures |
| 12 | [Tooling](docs/12-tooling.md) | static decryptor, deobfuscator, IDA scripts, emulation harness |
| 13 | [Open questions](docs/13-open-questions.md) | what is not (or cannot be) established |
| 14 | [AppAttestation](docs/14-appattestation.md) | the 80-byte challenge/response token (Supercell builds); layout, keystream, MAC key |

## Data

```
data/
  samples/<module>/          (soilx is the same build as magicx — use magicx files)
    keys.json      whitebox AES keys, bi/ii Salsa20 keys, config RSA key, import-table constants
    config.json    decrypted + named config-encrypt.txt (signature & MAC status)
    strings.json   every protected string (text + binary secrets) with call sites
    imports.json   private import table → symbol names
    bi.json        decrypted bi.txt (BI1 records)
    ii.txt         decrypted ii.txt
    jigsaw.json    decrypted jigsaw.txt (laserx, scrollx)
  catalog/         detectors, events, gates, config schema & readers, report sites,
                   state map, architecture, integrity tables
```

JSON files are stored minified; the tables in `docs/` are the readable view.
All addresses are unslid VAs of the protector module (image base 0) unless stated otherwise.

## Evidence

Every claim in the docs carries a tag:

| Tag | Meaning |
|---|---|
| **V** | verified — Hex-Rays read of the code, recomputation from bytes, or emulation of the original binary |
| **E** | observed in emulation of the original dylib (Unicorn / chomper harness) |
| **I** | inferred |
