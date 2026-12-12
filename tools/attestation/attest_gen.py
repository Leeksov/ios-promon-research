#!/usr/bin/env python3
"""
Standalone pure-Python generator / dissector for the Promon SHIELD
+[AppAttestation check:] token.  NO emulation.

Reverse-engineered from laserx (Brawl Stars) and verified byte-for-byte against
the emulated real method on laserx / magicx / scrollx / reefx (soilx == magicx).

------------------------------------------------------------------------------
TOKEN LAYOUT  (80 bytes, returned as an NSData by +[AppAttestation check:])
------------------------------------------------------------------------------
  off  size  field
  0    8     nonce        - 8 random bytes from arc4random_buf()         [plaintext]
  8    8     w0           - LE u64 = (1027*nonce + q8) mod 2^64          [keystream seed]
  16   32    enc          - LE u64 words: enc[i] = challenge_word[i] + w[i+1] mod 2^64
                            with w[i+1] = 1027 * w[i] mod 2^64  (i = 0..3)
  48   32    mac          - bespoke secret-keyed authenticator over the prefix
                            (key = field #60 record 2 = rec2; NOT reproduced here)

  nonce is read back by the server as token[0:8]; q8 is recovered as
  (w0 - 1027*nonce) mod 2^64, so the whole 48-byte prefix is a public, invertible
  encoding.  Only the 32-byte MAC is keyed by the shared secret rec2.

INPUTS to a token:
  * challenge  : the 32-byte NSData argument to +check: (MUST be exactly 32 bytes)
  * nonce      : 8 random bytes (arc4random_buf) - embedded at token[0:8]
  * q8         : a per-run 64-bit value (return of sub_8D1ECC, an in-process
                 handle/heap pointer on device) - recoverable from the token
  * secret     : rec2, the 64-byte 2nd record of config field #60 (MAC key only)
  * pid        : affects ONLY the pipe transport of the secret, NOT the token
                 (the worker un-XORs the pid pattern, so the token is pid-independent)
  * detection-state map : read by the worker; believed folded into the MAC [inferred]

VERIFIED [V] : the 48-byte prefix (nonce|w0|enc) is reproduced byte-for-byte.
OPEN     [I] : the 32-byte MAC algorithm was not extracted (bespoke, inlined,
               obfuscated); its KEY is rec2 and it covers the prefix (+state).
"""
import struct

MASK64 = (1 << 64) - 1
MULT = 1027  # 0x403 - the recurrence multiplier used throughout the attestation

# field #60 record 2 (the shared boot secret) - identical across the Supercell apps.
# This is the MAC key the server also holds.  (decrypted by research/crypto3 toolkit)
REC2_SUPERCELL = bytes.fromhex(
    "da1b2fe173857e25db0f15de69d0a50f4e5fe33d745f0da1b3346feef54f72e5"
    "78c61b0546f57e0bb781f296e9bd25306c37c411630ec3aa603e6b35cf003784"
)


# ---------------------------------------------------------------------------
# challenge preprocessing  (laserx sub_57A184 -> sub_7D2F2C), VERIFIED exact
# ---------------------------------------------------------------------------
def challenge_transform(challenge32):
    """The 32-byte challenge, as 4 LE u64 words w0..w3, becomes:
        w0' = w0
        wi' = wi - 1027*w(i-1)   (i = 1,2,3)   mod 2^64
    This is what the worker stores internally (q25).  Invertible.
    NOTE: the on-the-wire ciphertext uses the RAW challenge words, not q25;
    q25 is used elsewhere (believed: MAC input).  Provided for completeness."""
    assert len(challenge32) == 32, "challenge must be exactly 32 bytes"
    w = list(struct.unpack("<4Q", challenge32))
    o = [w[0],
         (w[1] - MULT * w[0]) & MASK64,
         (w[2] - MULT * w[1]) & MASK64,
         (w[3] - MULT * w[2]) & MASK64]
    return struct.pack("<4Q", *o)


def challenge_untransform(q25_32):
    w = list(struct.unpack("<4Q", q25_32))
    o = [w[0]]
    for i in range(1, 4):
        o.append((w[i] + MULT * o[i - 1]) & MASK64)
    return struct.pack("<4Q", *o)


# ---------------------------------------------------------------------------
# keystream  (the LCG), VERIFIED exact across all samples
# ---------------------------------------------------------------------------
def keystream_words(nonce8, q8):
    """Return [w0, w1, w2, w3, w4].
       w0 = (1027*nonce + q8) mod 2^64 ; w[i+1] = 1027*w[i] mod 2^64."""
    n = struct.unpack("<Q", nonce8)[0]
    w = [(MULT * n + (q8 & MASK64)) & MASK64]
    for _ in range(4):
        w.append((MULT * w[-1]) & MASK64)
    return w


def build_prefix48(challenge32, nonce8, q8):
    """Reproduce token[0:48] = nonce | w0 | enc.  VERIFIED byte-for-byte."""
    assert len(challenge32) == 32 and len(nonce8) == 8
    w = keystream_words(nonce8, q8)
    cw = struct.unpack("<4Q", challenge32)
    enc = struct.pack("<4Q", *[(cw[i] + w[i + 1]) & MASK64 for i in range(4)])
    return nonce8 + struct.pack("<Q", w[0]) + enc


# ---------------------------------------------------------------------------
# secret transport  (pipe XOR), VERIFIED exact
# ---------------------------------------------------------------------------
def pipe_encode(rec2, pid):
    """boot_main writes rec2[i] ^ ((pid + 95*i) & 0xff) to the self-pipe."""
    return bytes(rec2[i] ^ ((pid + 95 * i) & 0xff) for i in range(len(rec2)))


def effective_secret(pipebuf, pid):
    """+check: reads the pipe and un-XORs the pid pattern -> rec2 (pid-independent)."""
    return bytes(pipebuf[i] ^ ((pid + 95 * i) & 0xff) for i in range(len(pipebuf)))


# ---------------------------------------------------------------------------
# MAC  (bespoke, secret-keyed) - NOT reproduced (open)
# ---------------------------------------------------------------------------
def mac32(prefix48, secret_rec2, state=None):
    """The 32-byte authenticator token[48:80].

    Determined to be a function of (secret_rec2, prefix48[, detection state]):
      - it avalanches on any input bit,
      - it is keyed by rec2 (changing rec2 changes only these 32 bytes),
      - it is NOT a standard SHA-256/512/SHA-1/MD5/HMAC/keyed-IV-SHA256 of any
        tried concatenation (tested exhaustively against the emulator).
    The algorithm is inlined inside the 102 KB, table-flattened transform
    sub_673BA8 and was not extracted in this pass.  Use the emulator oracle
    (attest_emu.py) to obtain it, or supply a reimplementation here."""
    raise NotImplementedError(
        "MAC algorithm (token[48:80]) not reversed; keyed by field#60 rec2. "
        "Use attest_emu.py as the oracle for the full 80-byte token.")


def generate(challenge32, nonce8, q8, secret_rec2=REC2_SUPERCELL, state=None,
             mac_oracle=None):
    """Full token.  Prefix is exact; MAC requires mac_oracle (e.g. the emulator)
    or a reimplementation of mac32()."""
    prefix = build_prefix48(challenge32, nonce8, q8)
    if mac_oracle is not None:
        mac = mac_oracle(prefix, secret_rec2, state)
    else:
        mac = mac32(prefix, secret_rec2, state)
    assert len(mac) == 32
    return prefix + mac


# ---------------------------------------------------------------------------
# dissector / verifier
# ---------------------------------------------------------------------------
def dissect(token80, challenge32=None):
    """Parse a token and recover its logical inputs.  If the 32-byte challenge
    is supplied, verify the 48-byte prefix encodes it (returns 'prefix_ok')."""
    assert len(token80) == 80
    nonce8 = token80[0:8]
    w0 = struct.unpack("<Q", token80[8:16])[0]
    n = struct.unpack("<Q", nonce8)[0]
    q8 = (w0 - MULT * n) & MASK64
    w = [w0]
    for _ in range(4):
        w.append((MULT * w[-1]) & MASK64)
    enc = struct.unpack("<4Q", token80[16:48])
    rec_challenge = struct.pack("<4Q", *[(enc[i] - w[i + 1]) & MASK64 for i in range(4)])
    out = {
        "nonce": nonce8.hex(),
        "w0": hex(w0),
        "q8_recovered": hex(q8),
        "recovered_challenge": rec_challenge.hex(),
        "mac": token80[48:80].hex(),
    }
    if challenge32 is not None:
        out["prefix_ok"] = (build_prefix48(challenge32, nonce8, q8) == token80[0:48])
        out["challenge_ok"] = (rec_challenge == challenge32)
    return out


if __name__ == "__main__":
    import sys, json
    if len(sys.argv) >= 2:
        tok = bytes.fromhex(sys.argv[1])
        ch = bytes.fromhex(sys.argv[2]) if len(sys.argv) > 2 else None
        print(json.dumps(dissect(tok, ch), indent=2))
    else:
        # self-demo against a captured laserx token (challenge = 0..31)
        tok = bytes.fromhex(
            "985a4dbfa34faa0401796edee87d3db7037031583822b622116254c8fd359322"
            "2b405574de5649666912a04b000cbfd9aebb58af0c705e846f779ad6afc85112"
            "736c9922f6ca21f111f2fa4bf7de194a")
        print(json.dumps(dissect(tok, bytes(range(32))), indent=2))
