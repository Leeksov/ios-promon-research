#!/usr/bin/env python3
"""Validate attest_gen against captured/emulated tokens, byte-for-byte on the
48-byte prefix (nonce|w0|enc) and on the recovered challenge."""
import json, os, sys, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attest_gen as G

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def load(name):
    return json.load(open(os.path.join(DATA, name)))


def bb_q8(bb_hex):
    return struct.unpack("<Q", bytes.fromhex(bb_hex)[0x40:0x48])[0]


total = 0
ok = 0
fails = []

# 1) dataset.json: controlled nonce + fixed q8 (q8 read from bb_in[0x40])
ds = load("dataset.json")
for name, c in ds.items():
    ch = bytes.fromhex(c["ch"])
    if len(ch) != 32:
        continue
    tok = bytes.fromhex(c["token"])
    nonce = tok[0:8]
    q8 = bb_q8(c["bb_in"])
    pref = G.build_prefix48(ch, nonce, q8)
    total += 1
    good = (pref == tok[0:48])
    ok += good
    if not good:
        fails.append(("dataset:" + name, pref.hex(), tok[:48].hex()))
    # also verify secret recovery == rec2
    eff = G.effective_secret(bytes.fromhex(c["pipebuf"]["0"]), c["pid"])
    if name == "base":
        assert eff == G.REC2_SUPERCELL, "effective secret != rec2"

# 2) clean-run full tokens from several samples (real arc4random + real q8;
#    q8 recovered from the token itself).  challenge = bytes(range(32)).
CLEAN = {
    "laserx": "985a4dbfa34faa0401796edee87d3db7037031583822b622116254c8fd3593222b405574de5649666912a04b000cbfd9aebb58af0c705e846f779ad6afc85112736c9922f6ca21f111f2fa4bf7de194a",
    "magicx": "77010ec5a293dcc5116f4cf2fc45e4c33392a30bc4cacae3a18833ab6e5e73b8dbf38c99bc938ba879ed159a2f3b79a9de8c2672d4ba49dcffaa485612c83ec72347725a1c53e6c32142f056491088d4",
    "scrollx": "f2ad9096ab5cf3a0996086715dc44cb0cb861771e2c7fd4a69c661ab5fcf00ba33cd0e5390aaf7e281d900ce90ce1809f67097b9c7f9757947b72bf00952bf4ffb8b4cb46acf8f5fa97092cd9bbe754d",
    "reefx": "10db1535c65cb6a60a60ca61272f96cd1e49e151013085c86259c8743f8337501e6a8e4955456b80425cf3afb9b2deaf39fd7929ca495885106804cad04ba6fc56c299a426d82b02ba7f53d390c86ca5",
}
ch = bytes(range(32))
for s, h in CLEAN.items():
    tok = bytes.fromhex(h)
    d = G.dissect(tok, ch)
    total += 1
    good = d["prefix_ok"] and d["challenge_ok"]
    ok += good
    if not good:
        fails.append(("clean:" + s, repr(d)))

print("prefix byte-for-byte matches: %d / %d" % (ok, total))
if fails:
    print("FAILURES:")
    for f in fails:
        print("  ", f)
    sys.exit(1)
print("ALL PREFIX RECONSTRUCTIONS MATCH (nonce|w0|enc + recovered challenge).")
print("MAC (token[48:80]) is the documented open gap; obtain via attest_emu.py.")
