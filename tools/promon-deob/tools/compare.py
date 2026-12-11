"""Compare ida_validate.py outputs for original vs deobfuscated functions.

  python3 tools/compare.py val_orig.json val_deob.json [deob.json]
"""
import json
import sys
from collections import Counter

o = json.load(open(sys.argv[1]))
d = json.load(open(sys.argv[2]))
meta = json.load(open(sys.argv[3]))["functions"] if len(sys.argv) > 3 else {}

st = Counter()
lost_calls, gained_calls = [], []
rows = []
for k in o:
    a, b = o[k], d.get(k, {"ok": False})
    if not a.get("ok"):
        st["orig decompile failed"] += 1
        if b.get("ok"):
            st["  ...but deob decompiles"] += 1
        continue
    if not b.get("ok"):
        st["DEOB DECOMPILE FAILED"] += 1
        rows.append((k, "fail", a["lines"], 0, b.get("err", "")))
        continue
    st["both ok"] += 1
    ca, cb = Counter(a["calls"]), Counter(b["calls"])
    # direct call targets present originally must still be present
    miss = set(x for x in ca if x != -1) - set(x for x in cb if x != -1)
    extra = set(x for x in cb if x != -1) - set(x for x in ca if x != -1)
    if miss:
        lost_calls.append((k, sorted(hex(x) for x in miss)))
    if extra:
        gained_calls.append((k, sorted(hex(x) for x in extra)))
    if b["state_lits"] == 0:
        st["no state literals left"] += 1
    if b["while1"] < a["while1"]:
        st["fewer while(1)"] += 1
    rows.append((k, "ok", a["lines"], b["lines"], "%d->%d lits, %d->%d while1" % (
        a["state_lits"], b["state_lits"], a["while1"], b["while1"])))

tot_a = sum(o[k]["lines"] for k in o if o[k].get("ok") and d.get(k, {}).get("ok"))
tot_b = sum(d[k]["lines"] for k in o if o[k].get("ok") and d.get(k, {}).get("ok"))
lits_a = sum(o[k]["state_lits"] for k in o if o[k].get("ok") and d.get(k, {}).get("ok"))
lits_b = sum(d[k]["state_lits"] for k in o if o[k].get("ok") and d.get(k, {}).get("ok"))
print("functions:", len(o))
for k, v in st.most_common():
    print("  %-28s %d" % (k, v))
print("pseudocode lines  %d -> %d (%.0f%%)" % (tot_a, tot_b, 100.0 * tot_b / max(1, tot_a)))
print("state literals    %d -> %d" % (lits_a, lits_b))
print("functions that LOST a direct call target:", len(lost_calls))
for k, m in lost_calls[:15]:
    print("   ", k, m[:6])
print("functions with NEW direct call targets (resolved indirect calls):", len(gained_calls))
for k, m in gained_calls[:5]:
    print("   ", k, m[:6])
fails = [r for r in rows if r[1] == "fail"]
for r in fails[:10]:
    print("  FAIL", r)
