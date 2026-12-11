"""Collect research outputs into data/ (run from the repo root)."""
import json, os, shutil, sys
R = os.environ.get("RESEARCH_DIR", "../research")  # local research workspace
OUT = sys.argv[1] if len(sys.argv) > 1 else "data"
SAMPLES = {
 "laserx":     ("Brawl Stars", "com.supercell.laser", "70.888", "laser"),
 "scrollx":    ("Clash Royale", "com.supercell.scroll", "17.456.261206", "Clash_Royale"),
 "magicx":     ("Clash of Clans", "com.supercell.magic", "19.32.18", "Clash of Clans"),
 "reefx":      ("Boom Beach", "com.supercell.reef", "64.109", "Boom Beach"),
 "soilx":      ("Hay Day", "com.supercell.soil", "1.74.99", "Hay Day"),
 "mobileappx": ("myRaiffeisen", "com.rbinternational.retail.mobileapp", "26.27.0", "Newton"),
 "newstatex":  ("PUBG: New State", "com.pubg.newstate", "0.9.99", "ExtremeGame"),
}
def J(p):
    with open(p) as f: return json.load(f)
def W(p, o):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f: json.dump(o, f, indent=1, ensure_ascii=False)

for s, (app, bid, ver, exe) in SAMPLES.items():
    d = os.path.join(OUT, "samples", s)
    cfgdir = f"{R}/crypto3/out/{s}/configs"
    summ = J(f"{cfgdir}/summary.json")
    aes = J(f"{cfgdir}/aes_keys.json")
    keys = {
      "whitebox_aes": [{"generator": g, "key": v["key"], "variant": v["aes"],
                        "role": ("config / jigsaw / MAC" if i == 0 else "secret records #6/#51" if i == 1 else "unused (no consumer)")}
                       for i, (g, v) in enumerate(aes.items())],
      "bi.txt": {k: summ["bi.txt"][k] for k in ("cipher", "key", "nonce")},
      "ii.txt": {k: summ["ii.txt"][k] for k in ("cipher", "key", "nonce")},
      "config_signature": {k: v for k, v in summ["config-encrypt.txt"]["signature"].items() if k != "keys_tried"} |
                          {"public_keys": summ["config-encrypt.txt"]["signature"].get("keys_tried")},
      "private_import_table": {"internal_stride": "0xab676042843bc1b0", "import_alias_stride": "0x15fcde38aa00e4b2",
                               "name_cipher": "c[n] = p[n] + 0xA6 + 0x53*n"},
    }
    W(f"{d}/keys.json", keys)
    W(f"{d}/config.json", J(f"{R}/config-semantics/named_configs/{s}.json"))
    st = J(f"{R}/crypto3/out/{s}/strings.json")
    W(f"{d}/strings.json", {"summary": {k: st["summary"][k] for k in ("roots", "text", "binary")},
        "strings": [{"root": x["root"], "callsites": x["callsites"], "kind": x["kind"],
                     **({"text": x["text"]} if x["kind"] == "text" else {"hex": x["hex"]})} for x in st["strings"]]})
    W(f"{d}/imports.json", J(f"{R}/crypto/imports_{s}.json"))
    if os.path.exists(f"{cfgdir}/jigsaw.json"):
        shutil.copy(f"{cfgdir}/jigsaw.json", f"{d}/jigsaw.json")
    bi = f"{R}/rasp-integrity/work/bi_{s}.json"
    if os.path.exists(bi): shutil.copy(bi, f"{d}/bi.json")
    shutil.copy(f"{cfgdir}/ii.txt.dec", f"{d}/ii.txt")

cat = os.path.join(OUT, "catalog")
for src, dst in [("detectors3/detectors3.json", "detectors.json"),
                 ("config-readers/events.json", "events_static.json"),
                 ("runtime2/events_observed.json", "events_observed.json"),
                 ("config-readers/gates.json", "gates.json"),
                 ("config-readers2/gates_update.json", "gates_update.json"),
                 ("config-readers/fields_readers.json", "config_field_readers.json"),
                 ("config-readers2/events_blocks.json", "report_sites.json"),
                 ("crypto3/toolkit/promon_crypto/config_schema.json", "config_schema.json"),
                 ("runtime/state_tree.json", "state_tree.json"),
                 ("rasp-response/architecture.json", "architecture.json"),
                 ("rasp-integrity/integrity.json", "integrity.json"),
                 ("integrity2/integrity_addendum.json", "integrity_addendum.json"),
                 ("integrity3/integrity3.json", "integrity3.json")]:
    p = f"{R}/{src}"
    if os.path.exists(p):
        os.makedirs(cat, exist_ok=True); shutil.copy(p, f"{cat}/{dst}")
print("ok")
