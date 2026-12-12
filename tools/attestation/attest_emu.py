#!/usr/bin/env python3
"""
Emulator harness for Promon SHIELD +[AppAttestation check:].

Runs the REAL ObjC method on the ORIGINAL dylib inside chomper (the
harness), driving the full +load init chain (so the self-pipe secret is primed),
then invoking +[AppAttestation check:] with a caller-supplied 32-byte challenge.

It captures the 80-byte token and every input, and can act as the MAC oracle for
attest_gen.generate() to produce a full byte-for-byte token in pure Python
(prefix) + emulator (MAC).

Determinism controls:
  * random.seed(seed)          -> getentropy / internal RNG deterministic
  * ios_os._pid = pid          -> fixed pid (token is pid-independent anyway)
  * intercept arc4random_buf   -> fixed 8-byte nonce (token[0:8])
  * (optional) fix q8 at the transform entry so repeated runs are identical

Usage:
  /usr/bin/python3 attest_emu.py SAMPLE [challenge_hex] [--nonce HEX] [--pid N]
Requires: /usr/bin/python3 with chomper, the iOS rootfs, and the sample's bundle
built (tools/emulator/mkbundle.sh SAMPLE; needs the extracted IPA workspace + iOS rootfs via PROMON_ROOTFS).
"""
import os, sys, json, random as _r, struct, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "emulator"))   # chomper harness in tools/emulator
sys.path.insert(0, HERE)
os.environ.setdefault("RT_PLAN", "load,attest")

import rt                                   # chomper harness (tools/emulator)
from unicorn.arm64_const import *
import attest_gen as G

# laserx transform entry (sub_673BA8) - used only to optionally pin q8 so runs
# are bit-identical.  Other samples: omit (q8 is still recovered from the token).
TRANSFORM = {"laserx": 0x673ba8}


def run_attest(sample, challenge, nonce8=None, pid=1685, seed=12345, fix_q8=None):
    _r.seed(seed)
    h = rt.Harness(sample, "clean")
    h.boot()
    h.emu.ios_os._pid = pid
    base = h.base

    def rd(p, n):
        try:
            return bytes(h.emu.uc.mem_read(p, n))
        except Exception:
            return b""

    cap = {"rng": []}
    if nonce8 is not None:
        def arc4(uc, a, s, ud):
            buf = h.emu.get_arg(0); n = h.emu.get_arg(1)
            data = (nonce8 * ((n // len(nonce8)) + 1))[:n]
            h.emu.write_bytes(buf, data); cap["rng"].append((n, data.hex()))
            return None
        h.emu.add_interceptor("_arc4random_buf", arc4)

    if fix_q8 is not None and sample in TRANSFORM:
        def ent(uc, a, s, ud):
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            h.emu.write_u64(x0 + 0x40, fix_q8)
        h.emu.add_hook(base + TRANSFORM[sample], ent)

    if not h.run_load():
        raise RuntimeError("load failed")

    cap["pid"] = pid
    cap["pipebuf"] = {str(k): bytes(v).hex() for k, v in getattr(h, "pipebuf", {}).items()}
    emu = h.emu
    chb = emu.create_buffer(len(challenge)); emu.write_bytes(chb, challenge)
    d = h.msg(h.cls("NSData"), "dataWithBytes:length:", chb, len(challenge))
    r = h.msg(h.cls("AppAttestation"), "check:", d)
    n = h.msg(r, "length") if r else 0
    p = h.msg(r, "bytes") if r else 0
    tok = rd(p, n) if n else b""
    cap["challenge"] = challenge.hex()
    cap["token"] = tok.hex()
    cap["token_len"] = n
    if n == 80:
        cap["dissect"] = G.dissect(tok, challenge if len(challenge) == 32 else None)
        if cap["pipebuf"]:
            cap["effective_secret"] = G.effective_secret(
                bytes.fromhex(next(iter(cap["pipebuf"].values()))), pid).hex()
    return cap


def make_mac_oracle(sample, challenge, nonce8, pid=1685, seed=12345, fix_q8=None):
    """Return a mac_oracle(prefix,secret,state)->32B by emulating once and
    verifying the prefix matches the pure-Python generator."""
    cap = run_attest(sample, challenge, nonce8, pid, seed, fix_q8)
    tok = bytes.fromhex(cap["token"])
    pref = tok[0:48]
    q8 = int(cap["dissect"]["q8_recovered"], 16)
    gen_pref = G.build_prefix48(challenge, nonce8, q8)
    assert gen_pref == pref, "generator/emulator prefix mismatch!"
    mac = tok[48:80]
    def oracle(p, secret, state):
        assert p == pref, "oracle only valid for the emulated (challenge,nonce,q8)"
        return mac
    return oracle, cap


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("challenge", nargs="?", default=bytes(range(32)).hex())
    ap.add_argument("--nonce", default=None)
    ap.add_argument("--pid", type=int, default=1685)
    ap.add_argument("--seed", type=int, default=12345)
    ap.add_argument("--fixq8", default=None)
    a = ap.parse_args()
    ch = bytes.fromhex(a.challenge)
    nonce = bytes.fromhex(a.nonce) if a.nonce else None
    fixq8 = int(a.fixq8, 0) if a.fixq8 else None
    cap = run_attest(a.sample, ch, nonce, a.pid, a.seed, fixq8)
    print(json.dumps(cap, indent=2))


if __name__ == "__main__":
    main()
