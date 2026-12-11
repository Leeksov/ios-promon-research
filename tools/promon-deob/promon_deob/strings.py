"""Static Promon string + private-import decryption (no emulation).

Thin adapter over the vendored `pcrypto` package (from the crypto toolkit):

* strings: Promon builds every protected string with the same producer tree of
  tiny functions (root -> NODE -> byte leaf: GEN `mov w0,#k; ret` + MIX(k,pos)).
  The tree is parsed from the instruction words, each of the ~5 obfuscated
  mixers is lifted once with z3 to a closed form, and every byte is computed as
  MIX(k_n, n) & 0xff.  Only real roots are reported (no inner nodes, no
  emulation by-products).  Non-printable roots are real binary secrets (keys,
  nonces, RSA key chunks) and are reported separately as kind "binary".
* private imports: the three encrypted slot arrays behind Promon's private
  `__stubs` (internal / import alias / by-name) are decoded from the data alone.
"""
from __future__ import annotations
import re
import collections


def _callers(ex, targets):
    t0 = ex.t0
    out = collections.defaultdict(list)
    tg = set(targets)
    for k, u in enumerate(ex.ws):
        if (u & 0xFC000000) == 0x94000000:
            t = t0 + 4 * k + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)
            if t in tg:
                out[t].append(t0 + 4 * k)
    return out


def _core(text):
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")[:40] or "empty"


def find_strings(path, log=lambda *a: None):
    """-> (list of entries, info).  entry = {root, node, kind, text|hex, length,
    nul_terminated, callsites, symbol}."""
    from .pcrypto import macho as pm, strings as ps
    im = pm.Image(path)
    ex = ps.Extractor(im, log=log)
    res, bad = ex.extract()
    calls = _callers(ex, res.keys())
    out = []
    for root, r in sorted(res.items()):
        b = r["bytes"]
        t = ps.text_of(b)
        e = {"root": root, "node": r["node"], "length": r["len"],
             "nul_terminated": len(t) < len(b), "callsites": calls.get(root, [])}
        if all(32 <= c < 127 or c in (9, 10, 13) for c in t):
            e["kind"] = "text"
            e["text"] = t.decode("latin-1")
            e["symbol"] = "_str_%s_%x" % (_core(e["text"]), root)
        else:
            e["kind"] = "binary"
            e["hex"] = b.hex()
            e["symbol"] = "_strbin%d_%s_%x" % (len(b), b[:6].hex(), root)
        out.append(e)
    info = {"roots": len(res), "unparsed_roots": ["%x" % x for x in bad],
            "mixers": sorted("%x" % m for m in ex.mixer_src)}
    return out, info


def find_imports(path, log=lambda *a: None):
    """-> {stub_addr: {kind, name, slot, ...}} for Promon's private stubs."""
    from .pcrypto import macho as pm, iat, exports
    im = pm.Image(path)
    exi = exports.load()
    r = iat.recover(im, exi)
    iat.annotate_alpha(im, r, exi)
    out = {}
    for st, v in r["stubs"].items():
        v = dict(v)
        if v["kind"] == "internal":
            v["name"] = v.get("name") or "internal_" + v["target"][2:]
        else:
            v["name"] = iat.stub_name(v)
        out[int(st, 16)] = v
    return out, {"counts": r["counts"], "groups": r["groups"], "name_blob": r.get("name_blob")}


def stub_symbol(v):
    base = re.sub(r"[^A-Za-z0-9_$.]+", "_", v["name"].lstrip("_")) or "unk"
    return "_pstub_" + base


def symbol_name(s, addr):
    return "_str_%s_%x" % (_core(s), addr)
