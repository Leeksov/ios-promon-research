"""Tests for the config-semantics extension (static toolkit vs. ground truth).

  python3 -E tests/test_config_semantics.py [outdir]     (outdir defaults to ../out/toolkit)

Ground truth (tests/data/groundtruth.json), produced outside the toolkit:
  * tag -> table position: Unicorn emulation of each build's ORIGINAL lookup function on every table entry
    (scripts/pos_map.py)
  * mobileappx RSA key check: independent assembly of the key from string items + signature check
Checks:
  1. config RSA signature valid for all 7 samples
  2. every record MAC valid; every jigsaw MAC valid
  3. static tag-table positions == emulated positions; field ids known for all records
  4. field types consistent with values (bool/int parse)
  5. whitebox-2 values (field 6) MAC-valid in all samples
  6. internal stubs: no internal_* left; MIG/dlsym verified count >= 13
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', '..', 'out', 'toolkit')
GT = json.load(open(os.path.join(HERE, 'data', 'groundtruth.json')))
SAMPLES = ['laserx', 'scrollx', 'magicx', 'reefx', 'soilx', 'mobileappx', 'newstatex']
fails = []
res = {}


def check(c, msg):
    if not c:
        fails.append(msg)
    return c


for s in SAMPLES:
    cdir = os.path.join(OUT, s, 'configs')
    sm = json.load(open(os.path.join(cdir, 'summary.json')))
    ce = json.load(open(os.path.join(cdir, 'config-encrypt.json')))
    ci = sm['config-encrypt.txt']
    r = {}
    r['signature'] = check(ci['signature']['valid'], '%s: signature' % s)
    n, d = map(int, ci['record_macs'].split('/'))
    r['record_macs'] = check(n == d == len(ce['records']), '%s: record MACs %s' % (s, ci['record_macs']))
    if 'jigsaw.txt' in sm:
        a, b = map(int, sm['jigsaw.txt']['mac_ok'].split('/'))
        r['jigsaw_macs'] = check(a == b == sm['jigsaw.txt']['entries'], '%s: jigsaw MACs' % s)
    gt = GT['positions'][s]
    pos_ok = all(rec['field']['position'] == gt[rec['tag']] for rec in ce['records'])
    r['positions'] = check(pos_ok, '%s: tag positions' % s)
    r['all_named'] = check(all(rec['field']['field_id'] is not None for rec in ce['records']), '%s: unnamed field' % s)
    typed = True
    for rec in ce['records']:
        t = rec['field']['type']
        if t == 'bool':
            typed &= rec.get('value') in ('0', '1')
        elif t in ('int32', 'int64'):
            typed &= rec.get('value', '').lstrip('-').isdigit()
    r['types'] = check(typed, '%s: type/value mismatch' % s)
    wb2 = [rec for rec in ce['records'] if rec['field']['name'] == 'wb2_bundle_secret']
    r['wb2'] = check(bool(wb2) and all(x.get('wb2', {}).get('mac_ok') for x in wb2), '%s: whitebox-2 value' % s)
    imp = json.load(open(os.path.join(OUT, s, 'imports.json')))
    left = [v['name'] for v in imp['stubs'].values() if v['kind'] == 'internal' and v['name'].startswith('internal_')]
    r['internal_unnamed'] = len(left)
    r['internal_verified'] = imp['internal_names']['verified']
    check(not left, '%s: unnamed internal stubs %s' % (s, left))
    check(imp['internal_names']['verified'] >= 13, '%s: few verified internal names' % s)
    res[s] = r

json.dump({'results': res, 'failures': fails}, open(os.path.join(HERE, 'results_config_semantics.json'), 'w'), indent=1)
for s, r in res.items():
    print('%-10s %s' % (s, r))
print('FAILURES:', fails or 'none')
sys.exit(1 if fails else 0)
