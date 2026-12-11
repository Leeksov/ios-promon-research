"""Headless Hex-Rays validation (run with idalib).

  python3 tools/ida_validate.py DB_OR_BINARY deob.json OUT.json [--deob]

For every function listed in deob.json decompiles either the original entry
(default) or the rewritten copy (--deob) and records: success, pseudocode line
count, loop markers, visible flattening-state literals, and resolved call
targets (deobfuscated targets mapped back to their original entries).
"""
import json
import os
import re
import sys
import time

IDADIR = os.environ.get("IDADIR", "/Applications/IDA Professional 9.5.app/Contents/MacOS")
sys.path.insert(0, os.environ.get("IDAPRO_PY", ""))
import idapro  # noqa: E402

db, deob_json, out_path = sys.argv[1:4]
use_deob = "--deob" in sys.argv
start = int(os.environ.get("VAL_START", "0"))
fresh = not db.endswith(".i64")
idapro.open_database(db, fresh)
import ida_auto, ida_funcs, ida_hexrays, ida_name, idautils  # noqa: E402

ida_auto.auto_wait()
d = json.load(open(deob_json))
fn = {int(k, 16): v for k, v in d["functions"].items() if v["status"] == "deflattened"}
back = {int(v["new"], 16): k for k, v in fn.items()}
if use_deob:
    for old, v in fn.items():
        new = int(v["new"], 16)
        ida_funcs.add_func(new)
        ida_name.set_name(new, "deobf_%X" % old, ida_name.SN_NOWARN | ida_name.SN_FORCE)
    ida_auto.auto_wait()
ida_hexrays.init_hexrays_plugin()

STATE_RE = re.compile(r"\b(?:0x[0-9A-Fa-f]{6,8}|[1-9]\d{6,9})\b")


class CallV(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        super().__init__(ida_hexrays.CV_FAST)
        self.calls = []

    def visit_expr(self, e):
        if e.op == ida_hexrays.cot_call:
            x = e.x
            while x.op == ida_hexrays.cot_cast:
                x = x.x
            if x.op == ida_hexrays.cot_obj:
                t = x.obj_ea
                t = back.get(t, t)
                self.calls.append(t)
            else:
                self.calls.append(-1)
        return 0


res = {}
t0 = time.time()
outf = open(out_path + ".jsonl", "a")
for k, (old, v) in enumerate(sorted(fn.items())):
    if k < start:
        continue
    print("@%d %x" % (k, old), file=open(out_path + ".cur", "w"), flush=True)
    ea = int(v["new"], 16) if use_deob else old
    r = {"ok": False}
    t = time.time()
    try:
        cf = ida_hexrays.decompile(ea)
        if cf:
            txt = str(cf)
            cv = CallV()
            cv.apply_to(cf.body, None)
            lines = txt.count("\n")
            r = {"ok": True, "lines": lines,
                 "while1": txt.count("while ( 1 )"),
                 "loops": txt.count("while (") + txt.count("for (") + txt.count("do\n"),
                 "gotos": txt.count("goto "),
                 "state_lits": len(STATE_RE.findall(txt)),
                 "calls": sorted(c for c in cv.calls),
                 "sec": round(time.time() - t, 2)}
            if "--dump" in sys.argv:
                r["text"] = txt
    except Exception as e:  # noqa: BLE001
        r = {"ok": False, "err": str(e)[:200]}
    res["%x" % old] = r
    outf.write(json.dumps({"k": k, "f": "%x" % old, "r": r}) + "\n")
    outf.flush()
    if k % 50 == 0:
        print("%d/%d %.0fs" % (k, len(fn), time.time() - t0), flush=True)
json.dump(res, open(out_path, "w"))
print("done", len(res), "%.0fs" % (time.time() - t0))
idapro.close_database(False)
