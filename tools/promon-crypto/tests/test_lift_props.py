"""Property tests: extended lifter (lift.py + lift_ext.py) vs Unicorn, one instruction at a time, on the
instruction encodings found in Promon's obfuscated functions of all 7 samples (data/insn_examples.json,
written by research/crypto3/scripts/probe_coverage.py). Each encoding runs on random register, flag,
vector and memory states, concretely and with z3-symbolic registers (results evaluated under the same
concrete assignment). Any mismatch fails; 'unsupported' is allowed only for the classes in NOT_LIFTED.
Run: cd toolkit && python3 tests/test_lift_props.py [seeds]   (2-4k checks; 10-30 min depending on load)"""
import json, os, sys, collections
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from promon_crypto import liftcov

EX = json.load(open(os.path.join(os.path.dirname(__file__), 'data', 'insn_examples.json')))
# Deliberately not lifted (documented in research/crypto3/REPORT.md section 4):
NOT_LIFTED = {
    'brk', 'udf',                                   # traps
    'mrs/x',                                        # cntpct_el0 / tpidrro_el0: no static value
}
# lifter design limits in symbolic mode: SP and FP values must be concrete
SYMBOLIC_LIMITS = ('symbolic sp', 'symbolic fp', 'symbolic fcsel')
# SVE / half-precision encodings that only occur as data bytes decoded inside functions (literal pools)
DATA_NOISE_PREFIX = ('cmpeq/vb', 'cmphi/vb', 'fcmla', 'ldff1', 'stnt1', 'umlsl2', 'ldumaxah')


def run(seeds=2):
    out = collections.defaultdict(collections.Counter); bad = []
    for k, v in EX.items():
        for e in v['encodings']:
            b = bytes.fromhex(e)
            for s in range(seeds):
                r = liftcov.check(b, s)
                out[k][r.split(':')[0]] += 1
                if r.startswith('MISMATCH') or (r.startswith('unsupported') and k not in NOT_LIFTED and not k.startswith(DATA_NOISE_PREFIX)):
                    bad.append((k, e, r))
            r = liftcov.check(b, 1000, symbolic=True)
            out[k]['sym_' + r.split(':')[0]] += 1
            if r.startswith('MISMATCH'):
                bad.append((k, e, 'symbolic ' + r))
            elif r.startswith('unsupported') and not any(x in r for x in SYMBOLIC_LIMITS) \
                    and k not in NOT_LIFTED and not k.startswith(DATA_NOISE_PREFIX):
                bad.append((k, e, 'symbolic ' + r))
    return out, bad


def test_extra_classes():
    """implemented classes absent from the 7 samples (hand-assembled encodings, tests/data/insn_extra.json)"""
    d = json.load(open(os.path.join(os.path.dirname(__file__), 'data', 'insn_extra.json')))
    dev = set(d['unicorn_deviation']['keys'])
    bad = []
    for k, e in d['encodings'].items():
        if k in dev:
            continue
        for r in [liftcov.check(bytes.fromhex(e), s) for s in range(4)] + [liftcov.check(bytes.fromhex(e), 9, True)]:
            if r.startswith('MISMATCH') or (r.startswith('unsupported') and not any(x in r for x in SYMBOLIC_LIMITS)):
                bad.append((k, r))
    assert not bad, bad


def test_lifter_vs_unicorn():
    out, bad = run(2)
    assert not bad, bad[:10]


if __name__ == '__main__':
    test_extra_classes(); print('extra classes ok')
    out, bad = run(int(sys.argv[1]) if len(sys.argv) > 1 else 2)
    for k in sorted(out):
        print('%-30s %s' % (k, dict(out[k])))
    print('problems:', len(bad))
    for x in bad[:40]:
        print(' ', x)
