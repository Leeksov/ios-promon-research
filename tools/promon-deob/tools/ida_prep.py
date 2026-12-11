"""Analyse a (deobfuscated) binary headlessly with idalib and save the .i64.

  python3 tools/ida_prep.py BINARY [deob.json]
"""
import json, os, sys
sys.path.insert(0, os.environ.get("IDAPRO_PY", ""))
import idapro
path = sys.argv[1]
idapro.open_database(path, True)
import ida_auto, ida_funcs, ida_name
ida_auto.auto_wait()
if len(sys.argv) > 2:
    d = json.load(open(sys.argv[2]))
    for k, v in d["functions"].items():
        if v["status"] == "deflattened":
            new = int(v["new"], 16)
            ida_funcs.add_func(new)
            ida_name.set_name(new, "deobf_%s" % k.upper(), ida_name.SN_NOWARN | ida_name.SN_FORCE)
    ida_auto.auto_wait()
print("functions:", ida_funcs.get_func_qty())
idapro.close_database(True)
