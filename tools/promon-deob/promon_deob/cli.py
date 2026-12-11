"""promon-deob: static control-flow deflattener for Promon SHIELD ARM64 Mach-O.

usage: python3 -m promon_deob.cli INPUT -o OUTPUT [--funcs ida_funcs.json] [--only 0xADDR ...]
"""
from __future__ import annotations
import argparse
import collections
import json
import struct
import sys
import time
from . import macho, arm64, explore, emit, patcher, cleanup, strings, syscalls


def discover_functions(img, extra=None):
    starts = set(img.functions)
    t = img.sec("__text")
    data = img.read(t.addr, t.size)
    n = len(data) // 4
    lo, hi = t.addr, t.addr + t.size
    ws = struct.unpack("<%dI" % n, data)
    for k, u in enumerate(ws):
        pc = t.addr + 4 * k
        if arm64.is_bl(u):
            tg = arm64.b_target(u, pc)
            if lo <= tg < hi:
                starts.add(tg)
        elif arm64.is_adr(u):
            tg = arm64.adr_target(u, pc)
            if lo <= tg < hi and tg % 4 == 0:
                starts.add(tg)
        elif arm64.is_adrp(u) and k + 1 < n:
            nx = ws[k + 1]
            # adrp xN, page ; add xN, xN, #lo12  -> code address taken
            if (nx & 0xFFC00000) == 0x91000000 and (nx & 31) == (u & 31) and ((nx >> 5) & 31) == (u & 31):
                tg = arm64.adr_target(u, pc) + ((nx >> 10) & 0xFFF)
                if lo <= tg < hi and tg % 4 == 0:
                    starts.add(tg)
    starts |= img.data_code_ptrs
    # unreferenced functions (dead code / computed pointers): a frame-building
    # prologue right after a return or an unconditional jump
    local_targets = set()
    for k, u in enumerate(ws):
        pc = t.addr + 4 * k
        if arm64.is_b(u):
            local_targets.add(arm64.b_target(u, pc))
        elif arm64.is_bcond(u) or arm64.is_cbz(u):
            local_targets.add(arm64.bcond_target(u, pc))
        elif arm64.is_tbz(u):
            local_targets.add(arm64.tbz_target(u, pc))
    for k in range(1, n):
        p, u = ws[k - 1], ws[k]
        pc = t.addr + 4 * k
        if arm64.is_ret(p) and pc not in local_targets and u not in (0, arm64.NOP, 0xD4200020):
            starts.add(pc)
            continue
        if (arm64.is_ret(p) or arm64.is_b(p) or arm64.is_br(p) or arm64.is_bl(p)) and (
                (u & 0xFFC003E0) == 0xA98003E0 or (u & 0xFF8003FF) == 0xD10003FF
                or u == 0xD503237F):
            starts.add(t.addr + 4 * k)
    if extra:
        starts |= set(extra)
    return starts


def _explore_capped(ex, f):
    """Explore; when the node/rejoin budget is exhausted, retry with a hard
    per-address variant cap (more widening = fewer facts, still sound)."""
    try:
        return ex.explore(f)
    except explore.Bail as e:
        if "budget" not in str(e):
            raise
        last = e
    for cap in (32, 12):
        ex.var_cap = cap
        try:
            r = ex.explore(f)
            r.capped = cap
            return r
        except explore.Bail as e:
            last = e
            if "budget" not in str(e):
                raise
        finally:
            ex.var_cap = None
    raise last


def _size(r):
    reach = getattr(r, "reachable", None)
    return sum(len(n.body) for n in r.nodes if reach is None or n.nid in reach)


def is_flattened(r, min_decided):
    # a flattened function resolves most of its dispatcher statically;
    # ordinary code that merely contains a few constant compares does not
    return r.state_decided >= min_decided and r.state_decided * 10 >= r.kept_cond


def run(args):
    t0 = time.time()
    img = macho.load(args.input)
    dec = arm64.Decoder(img)
    extra = None
    if args.funcs:
        extra = [f for f, _ in json.load(open(args.funcs))]
    starts = discover_functions(img, extra)
    noret = {a for a, n in img.stubs.items() if n in explore.NORETURN_NAMES}
    tramps, slots = syscalls.find(img)
    sys_slots = {s: min(tramps) for s in slots} if len(tramps) == 1 else {}
    if len(tramps) > 1:
        print("[!] %d syscall trampolines; raw-syscall modelling disabled" % len(tramps))
    ex = explore.Explorer(img, dec, starts, noret, max_nodes=args.max_nodes,
                          max_variants=args.max_variants, sys_slots=sys_slots)
    targets = sorted(int(x, 16) for x in args.only) if args.only else sorted(starts)
    cl = cleanup.Cleaner(dec, sys_slots)
    log = {"input": args.input, "functions": {},
           "syscall_slots": {"%x" % s: "%x" % t for s, t in sys_slots.items()}}
    picked = []
    bails = 0
    for k, f in enumerate(targets):
        try:
            r = _explore_capped(ex, f)
        except explore.Bail as e:
            if args.only:
                print("  %x: skipped (%s)" % (f, e))
            if "no state constants" not in str(e):
                bails += 1
                log["functions"]["%x" % f] = {"status": "bail", "reason": str(e)}
            continue
        except RecursionError:
            continue
        if not is_flattened(r, args.min_decided):
            continue
        if not args.no_cleanup:
            cl.run(r)
            cl.run(r)
            # code-growth guard: path products of several state variables can
            # blow a function up; retry with a hard per-address variant cap
            # (widening = forgetting facts, always sound) and keep the smallest
            sz = _size(r)
            if sz > args.max_growth * r.orig_insns and sz > 4000:
                for cap in (32, 12):
                    ex.var_cap = cap
                    try:
                        r2 = ex.explore(f)
                    except explore.Bail:
                        continue
                    finally:
                        ex.var_cap = None
                    if not is_flattened(r2, args.min_decided):
                        continue
                    cl.run(r2)
                    cl.run(r2)
                    s2 = _size(r2)
                    if s2 < sz:
                        r2.capped = cap
                        r, sz = r2, s2
                    if sz <= args.max_growth * r.orig_insns:
                        break
        picked.append(r)
        if args.verbose or args.only:
            print("  %x: nodes=%d orig=%d decided=%d kept=%d splits=%d widened=%d" % (
                f, len(r.nodes), r.orig_insns, r.decided, r.kept_cond, r.splits, r.widened))
    print("[*] explored %d functions in %.1fs: %d flattened, %d bailed" % (
        len(targets), time.time() - t0, len(picked), bails))

    removed = sum(getattr(r, "removed_total", 0) for r in picked)
    if not args.no_cleanup:
        print("[*] cleanup removed %d dead state instructions" % removed)
    seg_base = patcher.next_seg_base(img)
    layouts = []
    cur = seg_base
    for r in picked:
        try:
            L = emit.layout(dec, r, cur)
        except emit.EmitError as e:
            log["functions"]["%x" % r.entry] = {"status": "emit-fail", "reason": str(e)}
            continue
        layouts.append(L)
        cur = (cur + L.size + 15) & ~15
    fmap = {L.res.entry: L.base for L in layouts}
    code = bytearray(cur - seg_base)
    for L in layouts:
        words = emit.encode(dec, L, fmap, None)
        off = L.base - seg_base
        code[off:off + 4 * len(words)] = struct.pack("<%dI" % len(words), *words)
        r = L.res
        log["functions"]["%x" % r.entry] = {
            "status": "deflattened", "new": "%x" % L.base, "size": L.size,
            "orig_insns": r.orig_insns, "nodes": len(r.nodes), "decided": r.decided,
            "state_decided": r.state_decided, "kept_cond": r.kept_cond, "splits": r.splits, "widened": r.widened,
            "resolved_calls": r.resolved_calls, "resolved_jumps": r.resolved_jumps, "opaque": r.opaque,
            "variant_cap": getattr(r, "capped", None)}
    srcmap = {}
    for L in layouts:
        for na, oa in L.srcmap:
            srcmap[na] = oa
    json.dump({"%x" % k: "%x" % v for k, v in srcmap.items()}, open(args.output + ".srcmap.json", "w"))
    # ---- static string / private-import decryption ------------------------
    strs, imps = [], {}
    if not args.no_strings and not args.only:
        t1 = time.time()
        vlog = print if args.verbose else (lambda *a: None)
        try:
            strs, sinfo = strings.find_strings(args.input, log=vlog)
        except Exception as e:  # never let annotation break the rewrite
            print("[!] string decryption failed: %s" % e)
            sinfo = {"error": str(e)}
        try:
            imps, iinfo = strings.find_imports(args.input, log=vlog)
        except Exception as e:
            print("[!] private import decoding failed: %s" % e)
            iinfo = {"error": str(e)}
        sinfo["text"] = sum(e["kind"] == "text" for e in strs)
        sinfo["binary"] = sum(e["kind"] == "binary" for e in strs)
        log["strings_info"] = sinfo
        log["strings"] = {"%x" % e["root"]: {
            "kind": e["kind"], "text" if e["kind"] == "text" else "hex": e.get("text", e.get("hex")),
            "length": e["length"], "symbol": e["symbol"],
            "callsites": ["%x" % c for c in e["callsites"]]} for e in strs}
        log["imports_info"] = iinfo
        log["imports"] = {"%x" % a: v for a, v in sorted(imps.items())}
        print("[*] decrypted %d protected strings (%d text, %d binary), %d private imports in %.1fs" % (
            len(strs), sinfo["text"], sinfo["binary"], len(imps), time.time() - t1))
    symbols = {}
    for old, new in fmap.items():
        symbols[new] = "_deobf_%x" % old
    for e in strs:
        symbols[e["root"]] = e["symbol"]
    seen = collections.Counter()
    for a, v in sorted(imps.items()):
        nm = strings.stub_symbol(v)
        seen[nm] += 1
        symbols[a] = nm if seen[nm] == 1 else "%s_%x" % (nm, a)
    patched = patcher.build(img, bytes(code), seg_base, fmap, args.output, symbols)
    log["segment"] = {"name": patcher.SEG_NAME, "base": "%x" % seg_base, "size": len(code)}
    log["callsites_patched"] = patched
    json.dump(log, open(args.output + ".deob.json", "w"), indent=1)
    write_ida_script(args.output + ".deob_ida.py", fmap, strs, imps, symbols)
    print("[*] %d functions rewritten into %s @ %#x (%d KB), %d call sites redirected" % (
        len(layouts), patcher.SEG_NAME, seg_base, len(code) // 1024, patched))
    print("[*] wrote %s (+ .deob.json, .deob_ida.py) in %.1fs" % (args.output, time.time() - t0))


def write_ida_script(path, fmap, strs=None, imps=None, symbols=None):
    symbols = symbols or {}
    srows = []
    for e in strs or []:
        val = e["text"] if e["kind"] == "text" else "bin:" + e["hex"]
        srows.append((e["root"], e["symbol"].lstrip("_"), val, list(e["callsites"])))
    irows = []
    for a, v in sorted((imps or {}).items()):
        cm = "promon private import (%s) slot %s" % (v["kind"], v.get("slot"))
        if v["kind"] == "internal":
            cm += " -> %s" % v["target"]
            if v.get("syscalls"):
                cm += " syscalls=%s" % ",".join(v["syscalls"])
            if v.get("name_candidates"):
                cm += " candidates=%s" % ",".join(v["name_candidates"])
        elif v["kind"] == "import":
            cm += " alias of GOT %s" % v["got"]
        else:
            cm += " resolved by name" + (" (%s)" % v["library"] if v.get("library") else "")
        tgt = int(v["target"], 16) if v["kind"] == "internal" else None
        irows.append((a, int(v["slot"], 16), tgt, symbols.get(a, strings.stub_symbol(v)).lstrip("_"), cm))
    with open(path, "w") as f:
        f.write("# Run in IDA (File > Script file) on the deobfuscated binary:\n")
        f.write("# creates/names rewritten functions, names Promon private import stubs\n")
        f.write("# and annotates decrypted strings at every call site.\n")
        f.write("import ida_funcs, ida_name, ida_auto, ida_bytes, idc\nM = {\n")
        for old, new in sorted(fmap.items()):
            f.write("  0x%x: 0x%x,\n" % (old, new))
        f.write("}\nS = [\n")
        for r in srows:
            f.write("  %r,\n" % (r,))
        f.write("]\nI = [\n")
        for r in irows:
            f.write("  %r,\n" % (r,))
        f.write("]\n")
        f.write('''F = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
BACK = {v: k for k, v in M.items()}
for old, new in M.items():
    ida_funcs.add_func(new)
    ida_name.set_name(new, "deobf_%X" % old, F)
    ida_name.set_name(old, "thunk_%X" % old, F)
ida_auto.auto_wait()
for stub, slot, tgt, name, cm in I:
    ida_funcs.add_func(stub)
    ida_name.set_name(stub, name, F)
    ida_name.set_name(slot, "pslot_" + name[len("pstub_"):], F)
    idc.set_cmt(stub, cm, 1)
    if tgt is not None and not ida_name.get_name(tgt).startswith(("sys_", "pimpl_", "deobf_")):
        ida_funcs.add_func(tgt)
        ida_name.set_name(tgt, "pimpl_" + name[len("pstub_"):], F)
for root, sym, text, calls in S:
    ida_funcs.add_func(root)
    ida_name.set_name(root, sym, F)
    idc.set_func_cmt(root, "promon string: %r" % text, 1)
    for c in calls:
        idc.set_cmt(c, "str: %r" % text, 0)
# call sites inside rewritten functions: comment BLs to string roots there too
import idautils
for root, sym, text, calls in S:
    for x in idautils.CodeRefsTo(root, 0):
        if x not in calls:
            idc.set_cmt(x, "str: %r" % text, 0)
print("functions", len(M), "strings", len(S), "private imports", len(I))
''')


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--funcs", help="IDA function list JSON [[start, chunks], ...]")
    ap.add_argument("--only", nargs="*", help="process only these function addresses")
    ap.add_argument("--min-decided", type=int, default=3)
    ap.add_argument("--max-nodes", type=int, default=60000)
    ap.add_argument("--max-variants", type=int, default=48)
    ap.add_argument("--max-growth", type=float, default=3.0,
                    help="retry with a variant cap when rewritten code exceeds this x original")
    ap.add_argument("--no-cleanup", action="store_true", help="keep dead dispatcher residue")
    ap.add_argument("--no-strings", action="store_true", help="skip string decryption")
    ap.add_argument("-v", "--verbose", action="store_true")
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
