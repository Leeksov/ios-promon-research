"""Run ida_validate.py with a per-function watchdog (Hex-Rays can hang on giants).

  python3 tools/validate_driver.py DB deob.json OUT.json [--deob] [--timeout 120]
"""
import json, os, subprocess, sys, time

args = [a for a in sys.argv[1:] if not a.startswith("--timeout")]
tmo = 120
if "--timeout" in sys.argv:
    tmo = int(sys.argv[sys.argv.index("--timeout") + 1])
    args.remove(str(tmo))
db, deob_json, out = args[:3]
here = os.path.dirname(os.path.abspath(__file__))
for f in (out + ".jsonl", out + ".cur"):
    if os.path.exists(f):
        os.unlink(f)
start = 0
total = sum(1 for v in json.load(open(deob_json))["functions"].values() if v["status"] == "deflattened")
skipped = []
while start < total:
    env = dict(os.environ, VAL_START=str(start))
    p = subprocess.Popen([sys.executable, os.path.join(here, "ida_validate.py")] + args[:3] + args[3:],
                         env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    last, last_t = None, time.time()
    while p.poll() is None:
        time.sleep(2)
        cur = open(out + ".cur").read().strip() if os.path.exists(out + ".cur") else None
        if cur != last:
            last, last_t = cur, time.time()
        elif cur and time.time() - last_t > tmo:
            p.kill()
            p.wait()
            k = int(cur.split()[0][1:])
            skipped.append(cur)
            with open(out + ".jsonl", "a") as f:
                f.write(json.dumps({"k": k, "f": cur.split()[1], "r": {"ok": False, "err": "timeout"}}) + "\n")
            start = k + 1
            break
    else:
        break
res = {}
for line in open(out + ".jsonl"):
    d = json.loads(line)
    res[d["f"]] = d["r"]
json.dump(res, open(out, "w"))
print("validated", len(res), "timeouts", len(skipped), skipped[:10])
