# 07 · Integrity

```mermaid
flowchart TB
  subgraph Self["protector self-protection"]
    X["__text XXH64<br/>11–12 seeds, inline checks"]
    G["syscall gadget locate + verify<br/>libsystem_kernel svc 0x80; ret"]
    IO["import origin<br/>(symbol_origin lists A/B/C)"]
  end
  subgraph Sign["code-signature verifier (LibreSSL)"]
    CD["LC_CODE_SIGNATURE → CodeDirectory"]
    PH["page hashes<br/>(pre-encrypt table for FairPlay window)"]
    CMS["CMS / PKCS#7 over CodeDirectory"]
    POL["certificate policy<br/>(config #40, routes #67/#68/#71, Mac route)"]
  end
  subgraph Bind["app binding (bi.txt)"]
    B2["type 2/5: executable imports rebound"]
    B3["type 3: vm_write patch list"]
    B6["type 6: expected own GOT"]
  end
  II["ii.txt image list"] --> CD
  CD --> PH --> CMS --> POL
  B6 --> IO
```

## 1. `__text` self-hash (XXH64) [V]

- **What is hashed.** Standard XXH64 over the protector's whole on-disk `__text`, with 11–12 distinct (seed, expected) pairs per build. All 83 values were recomputed from the files and match, so `__text` is **not encrypted on disk**.
- **How a check is called.** Each check is inline: an encrypted call descriptor ([02](02-obfuscation.md)), then `blr`, then `cmp`, then a state-machine branch. There is no central verifier.
- **Signature.** The hash entry has MOVZ/MOVK-built xxh64 primes P5/P4. A check site has the shape `ldp x2,x8,[xD]; ldr x9,[xD,#0x30]; madd/msub; blr x9; cmp xN,x0`.
- **Latched launch check.** The lifecycle registrar runs one check at launch and stores `flag = (XXH64 != expected)`. The `foreground:` handler acts on it:

| Build | flag | reaction when set | syscall gadget check fails |
|---|---|---|---|
| laserx | `0x99B5A0` | thread `0x395E0C`: zero 128 B of main-thread stack | same thread |
| scrollx | `0xA3C8C0` | `killpg(0, SIGKILL)` + exit(1) | exit(1) |
| magicx/soilx | `0x974D90` | exit(1) | `kill(0, SIGKILL)` + exit(1) |
| reefx | `0x958058` | thread `0x65D204`: suspend all other threads | `kill(0, SIGKILL)` + exit(1) |
| mobileappx | `0x9C5948` | `kill(0, SIGKILL)` + exit(1) | thread `0x10A474`: suspend all |
| newstatex | `0x9C8038` | thread `0x4317F8`: zero stack | thread `0x431CF0`: suspend all |

In every case, a failure to start the thread leads to exit(1). [E, emulation of the original handler]

| Build | XXH64 entry | check sites / distinct |
|---|---|---|
| laserx | `0x1c0660` | 16 / 12 |
| scrollx | `0x1234d8` | 15 / 12 |
| magicx/soilx | `0x64779c` | 16 / 12 |
| reefx | `0x44f374` | 18 / 12 |
| mobileappx | `0x723b90` | 12 / 11 |
| newstatex | `0x1a902c` | 15 / 12 |

## 2. Code-signature verifier (all builds) [V]

**Full verifier** (laserx `0x5E7A48`). The steps, in order:
1. find `LC_CODE_SIGNATURE`;
2. take CodeDirectory slot 0 and check its magic;
3. require **CS_ADHOC clear**;
4. if configured, check the team id against #72;
5. check the page hashes;
6. take the CMS slot (0x10000) and verify its BlobWrapper;
7. run PKCS#7 verify over the CodeDirectory.

**Ad-hoc verifier** (laserx `0x5E8AA4`). Same pipeline, except:
- CS_ADHOC must be set;
- there is no team check and no PKCS#7 verification.

Fat binaries go through `0x5E977C` and `0x5E9C4C`, which pick the slice for the device CPU first.

**Page hashes.**
- SHA-256 or SHA-1, chosen by hashType.
- For CD ≥ 0x20400, only pages in [execSegBase, execSegLimit) are hashed. Older CDs hash only non-writable segments.
- **FairPlay window:**
  - Pages inside the `LC_ENCRYPTION_INFO_64` range (with cryptid ≠ 0) are checked against the **pre-encrypt table** at `CD + preEncryptOffset` (CD ≥ 0x20500).
  - If that table is absent, those pages are skipped.
  - All 14 binaries (7 executables and 7 protectors) have CD 0x20500. 100 % of plaintext window pages match the pre-encrypt table, and 0 % match the standard one.

**Which files are verified:**
- the `ii.txt` list (type 0 = executable, type 1 = protector, type 2 = frameworks);
- every loaded image outside the shared cache;
- images seen by the dyld4 hook paths.

| Build | full | ad-hoc | policy setup | App Store policy |
|---|---|---|---|---|
| laserx | `0x5E7A48` | `0x5E8AA4` | `0x5E71BC` | `0x3540BC` |
| scrollx | `0x45794C` | `0x4589A8` | `0x4570C0` | `0x4077B8` |
| magicx/soilx | `0xA9514` | `0xAA570` | `0xA8BCC` | `0x7EA284` |
| reefx | `0x3C658C` | `0x3C75E8` | `0x3C5D00` | `0x6A4344` |
| newstatex | `0x1F2058` | `0x1F30B4` | `0x1F17CC` | `0x1EFC6C` |
| mobileappx | `0x4DFDB8` | `0x4E0DB8` | `0x4DF4E4` | `0x251EB0` |

## 3. Certificate policy [V]

**How the PKCS#7 store is set up.**
- `X509_STORE` with **no trust anchors**.
- `verify` = the policy function, `verify_cb` = `0x354FB0`.
- Flag `0x400000` = `X509_V_FLAG_LEGACY_VERIFY`. It is the only path that calls a custom `verify`. mobileappx uses `0x600000`, which adds `NO_CHECK_TIME`.
- As a result, the policy function alone decides. Chain signatures are not checked by LibreSSL here; only the CMS signer signature is.

```mermaid
flowchart LR
  R1["route 1 (if #67 = 0)<br/>policy #40"] -->|accept| OK
  R2["route 2 (if #68 = 0)<br/>pinned root + TestFlight leaf key"] -->|accept| OK
  R3["route 3<br/>leaf key ∈ #71 certificates"] -->|accept| OK
  R4["route 4 (dyld platform = macOS)<br/>pinned root + intermediate f9012ba0"] -->|accept| OK
  R1 -.reject.-> R2 -.reject.-> R3 -.reject.-> R4 -.reject.-> NO["reject"]
```

| Mode (#40) | Logic | Report |
|---|---|---|
| absent / other (**all 7 apps**) | root key ∈ {Apple Root CA, G2, G3} **and** intermediate key = Apple iPhone Certification Authority | none |
| `whitelist` | fast path, else root pinned + CN "Apple iPhone Certification Authority" + CN "Apple iPhone OS Application Signing" + OID …6.1.3 or …6.1.6 | 100 |
| `whitelist-anyroot` | fast path, else leaf OID …6.1.3 or …6.1.6 | 101 |
| `blacklist` | root pinned; intermediate without …6.2.1 / …6.2.6; leaf without development / distribution / Developer ID / TestFlight OIDs | 102 |
| `allow` | accept | 103 |

**Pins.** Each pin is SHA-256 over the subject public-key bit string.

| Pin | Certificate |
|---|---|
| `79be6a19…` | Apple Root CA |
| `81f6d481…` | Apple Root CA – G2 |
| `b43358dd…` | Apple Root CA – G3 |
| `f44149b1…` | Apple iPhone Certification Authority |
| `e838df72…` / `6bed5d96…` / `968d7f8b…` | TestFlight Beta Distribution leaves (route 2) |
| `c0d962d9…` | Apple Code Signing CA (mobileappx route 4) |
| `2a1a7226…` | WWDR G5 (unused) |
| `f9012ba0…` | unidentified (route 4) |
| `12d60831…` | unidentified (unused) |

**Shipped apps.** The CMS of all 7 IPAs carries Application Signing → iPhone CA → Apple Root CA, and its keys match the pins exactly. Team ids: Supercell `6WX5RKLG95`, myRaiffeisen `UJKEA26Q9W`, New State `ETLKTHSMRZ`.

## 4. Import origin (`symbol_origin`) [V/E]

A monitor check object. Its three lists:

| List | Contents | Flagged when |
|---|---|---|
| A | about 38 symbol names: libSystem, Security, boringssl, network — dladdr, `_dyld_*`, ptrace, sysctl, stat/open/fopen, task_threads, dlopen/dlsym, SSL/SecTrust… | the `dlsym` address is outside the dyld shared cache (four builds also accept a signed image) |
| B | resolved functions | the first instruction word in memory differs from the same word read with `pread` from the cache file on disk (skipped for FairPlay-encrypted images) |
| C | the protector's own GOT slots (bi.txt type 6) | the slot points outside the protector's own segments and the cache |

mobileappx (SHIELD 1.9) generalises this into a trust classifier `0x424074(addr, mask)`:

| Mask bit | Trusted when |
|---|---|
| 0x1 | address is in the shared cache |
| 0x2 | address is in the protector's own image |
| 0x4 | address is under the app bundle |
| 0x8 | image passes the full signature check |
| 0x10 | image passes the ad-hoc signature check |
| 0x80000000 | additionally, the first instruction word must match the file |

## 5. Other checks [V]

- **Syscall gadget.**
  - Locate (laserx `0x344458`): search libsystem_kernel `__text` for `0xD4001001` followed by `0xD65F03C0`, and store the match through an encrypted slot.
  - Verify (`0x345548`): re-check the same two words.
- **Dopamine** (laserx `0x4C9A48`): dyld's LC_UUID equal to `"DOPAMINEDOPAMINE"`, or dyld's `getAMFI` starting with `0xD65F03C0D2801BE0` (`mov x0,#0xDF; ret`). Present in all builds.
- **Executable-region scanner** (`0x3342E8`): reports a hidden Mach-O mapping: an executable region with a 64-bit Mach-O header that is not dyld, unknown to `dladdr`, and not `libobjc-trampolines`.
- **ObjC method origin:**
  - general check: laserx `0x2018E4`;
  - mobileappx: `0x4246C4` plus a scanner `0x70DEB8` over every class in the main executable, bundle images, Security and CFNetwork.
- **mobileappx `F_ADDSIGS` probe:** it builds a minimal ad-hoc signature (`0x88F664`…) and submits it with `fcntl(59)` to a temporary file [purpose I].

Per-site tables: `data/catalog/integrity.json`, `integrity_addendum.json`, `integrity3.json`.
