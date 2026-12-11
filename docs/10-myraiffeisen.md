# 10 · myRaiffeisen (`mobileappx`, SHIELD 1.9.0.2)

The banking build runs a newer SDK than the games. Everything below refers to the original
`mobileappx` binary.

## What is different

**SDK structure**
- 76 config positions instead of 79. One field is unique to this build: `exit_message_vpn` (event 11).
- Import-origin and ObjC checks go through one trust classifier, `0x424074(addr, mask)` ([07](07-integrity.md)).
- The certificate store additionally sets `X509_V_FLAG_NO_CHECK_TIME`.

**Detectors and monitors only in this build**
- VPN monitor ([06](06-detectors.md)).
- Call monitor.
- A fifth monitor check object, the `mincore` probe (switch `0x9F49…`).
- A `kill(pid, 0)` probe on pids 2–5 (switch `0xF1C9…`).

**Differences in events**
- No event-3 (screenshot) or event-6 (screen recording) report sites. Both are only sent as notifications.

**Binding and binary layout**
- Lazy-bind restoration via bi.txt type 5, plus 108 restored static constructors via type 3.
- `bi.txt` also describes a second protector build, UUID `B44D0EEB…`. It is not present in the IPA.

## VPN monitor [V/E]

1. `0xc8a44` builds an `nw_path_monitor`. Its functions are protected strings resolved with dlsym: create `0x72156c`, set_queue `0x7218d8`, set_update_handler `0x721670`, start `0x7217b4`.
2. The handler `0xc8c08` stores `nw_path_uses_interface_type(path, other)`. This interface type covers utun/ipsec.
3. On change, `0xc82d0` sends `VPNDetectionStatus:`.
4. With report gate m66 (off in the shipped config), it would also report event 11.

## Secure channel and attestation client (dormant)

The client exists in the binary but no setting enables it. [V static, I conclusion]

**What is there**
- An error map at `0x41c4b0` with codes 100–405. Examples: "Server URL invalid", "Could not calculate device bound key", "Server key not cached", "Server certificate validation failed".
- A server-table builder `0x4e9840`. It requires #9 URLs and #17 CAs to have the same count, decodes #0, and switches to the shared CA list #31 when a #17 entry is `"none"` (protected string at `0x566320`).
- Pinning modes from list #52: `pinServerCertificate` and `verifyUsingRootCACertificate`.
- The SLS store `/534c53` with entries `devices[{device_security_token_sha256, encrypted_token}]`.
- PAI identity in the keychain: `pai-key/…`, `pai-serv/…`, derived from `identifierForVendor`.

**Why it is dormant**
- The config sets only #4, #6, #38, #39, #53, #66, #69, #71 and #77. None of the secure-channel fields is set.
- `Newton` imports nothing from the protector.

## Device-token crypto [V, Python reimplementation equals Unicorn]

| Address | Function |
|---|---|
| `0x72b770` | LibreSSL `PKCS5_PBKDF2_HMAC` |
| **`0x4d8c68`** | device-bound key = **PBKDF2-HMAC-SHA256(secret, salt, 4096, 32)**. The old notes called this "SP800-108"; that is wrong. |
| `0x6f8718` / `0x6f88a0` | token encrypt / decrypt: **AES-256-CBC**, PKCS#7, random IV prepended |
| `0x6f8068` | record `{"salt": hex(32 random bytes), "encrypted_token": hex(IV‖CBC)}` |
| `0x6f7248` | read / verify. The secret comes from a provider object; this provider is unresolved. |

Reimplementation: `tools/promon-crypto/promon_crypto/devtoken.py`.

## Unused key material [V]

These items are generated per app but have no accessor or consumer. An exhaustive search found no reference: branches, ADR/ADRP, data pointers under all known keys, relative offsets, descriptors, MOVZ/MOVK constants, and the call graphs all came back empty.

| Item | Value |
|---|---|
| whitebox table 3 | generator `0x823350`, AES-128 key `5f0d94354a9d1b80dc86b71727f26421` |
| RSA-2048 key 2 | SHA-256(DER) `6b570918…`; verifies no file in the IPA (`data/samples/mobileappx/rsa/unused_key2.pem`) |
| hex id | `418527486ce659b39dc2ee4c8b223834` |
| also unused | customer code `rbhu`, UUID `55527652-f3e9-4ffe-9c34-c5a503216652`, 16 bytes `d43f218c…3a85` |

What they are for cannot be determined from this binary. The likely reading is a second whitebox + RSA slot, e.g. for key rotation [I].

## Live crypto in this build

- Config decryption and signature, including updates: table 1 + key 1.
- The #6 / #51 secret records: table 2.
- `bi.txt` / `ii.txt`: Salsa20.

The config-update fetch is a GET to the #52 servers with `X-update-custom-id`, needs HTTP 200, and runs at most once per 240 s. It is off because #37 is empty.
