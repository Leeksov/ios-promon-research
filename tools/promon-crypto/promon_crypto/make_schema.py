"""Rebuild config_schema.json from per-build field tables and data-driven rules (no manual edits).

  python3 -m promon_crypto.make_schema [--src DIR] [-o OUT]   (default: schema_src/ -> config_schema.json)

Inputs (schema_src/):
  <sample>.fields.json  per-build tag-table positions: handler case, storage kind, object offset, getters
  schema_names.json     canonical id -> name / meaning / confidence
  schema_rules.json     reference builds + alignment rules (anchors, build-only 'extra' fields) for builds
                        whose tag table has another size (mobileappx: 76)
"""
import argparse, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
STORAGE = {'raw': 'encrypted-at-rest, decrypted by getter', 'str': 'decrypted at load', 'bool': 'decrypted+parsed at load',
           'i32': 'decrypted+parsed at load', 'i64': 'decrypted+parsed at load', 'vec_raw': 'list, entries decrypted by getter',
           'vec_str': 'list, decrypted at load', 'parsed': 'decrypted+parsed at load'}
DESCRIPTION = ("Promon SHIELD config-encrypt.txt field schema. Field id = index of the record tag in the binary's sorted "
               "16-byte tag table (the lookup function compares the record tag with every table entry). The id->type mapping "
               "is identical in laserx/scrollx/magicx(soilx)/reefx/newstatex (79 entries); mobileappx (76 entries, newer build) "
               "is mapped by alignment.")


def _lazy_default(f):
    d = [g.get('default') for g in f['getters'] if g['acc'] == 'lazy']
    return d[0] if d else None


def canon_type(t):
    if t.startswith('parsed'):
        return 'parsed'
    if t == 'str' or t == 'blob' or t.startswith('deobf'):
        return 'string'
    if t == 'i32':
        return 'int32'
    return t


def token(f):
    t = f['type']
    if t.startswith('parsed'):
        t = 'parsed'
    if t in ('blob', 'str', 'string'):
        t = 'string'
    return (t, _lazy_default(f), f['kind'])


def _score(a, b):
    if a == b:
        return 3
    if a[0] == b[0] and a[2] == b[2]:
        return 1 if (a[1] is None or b[1] is None) else -1
    if a[0] == b[0]:
        return 0
    return -3


def align(ref, other, gap=-2, anchors=None, extra=()):
    """Global alignment of type tokens (Needleman-Wunsch, ties broken as in config-semantics/align_mobile.py).
    anchors {other_pos: ref_pos} must match each other; positions in extra are never matched.
    Returns {other_pos: ref_pos or None}."""
    anchors = {int(k): int(v) for k, v in (anchors or {}).items()}
    aref = {v: k for k, v in anchors.items()}
    extra = {int(x) for x in extra}
    TA = [token(f) for f in ref]; TB = [token(f) for f in other]
    NEG = -10 ** 6

    def sc(i, j):
        if j in extra:
            return NEG
        if j in anchors and anchors[j] != i:
            return NEG
        if i in aref and aref[i] != j:
            return NEG
        return _score(TA[i], TB[j])
    n, m = len(TA), len(TB)
    D = [[0] * (m + 1) for _ in range(n + 1)]; P = [[None] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        D[i][0] = i * gap; P[i][0] = 'u'
    for j in range(1, m + 1):
        D[0][j] = j * gap; P[0][j] = 'l'
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            gu = gap if (i - 1) not in aref else NEG        # anchored ref position may not be skipped
            gl = gap if (j - 1) not in anchors else NEG
            D[i][j], P[i][j] = max([(D[i - 1][j - 1] + sc(i - 1, j - 1), 'd'), (D[i - 1][j] + gu, 'u'), (D[i][j - 1] + gl, 'l')])
    i, j = n, m; amap = {}
    while i > 0 or j > 0:
        p = P[i][j]
        if p == 'd':
            amap[j - 1] = i - 1; i -= 1; j -= 1
        elif p == 'u':
            i -= 1
        else:
            amap[j - 1] = None; j -= 1
    for b, a in anchors.items():
        assert amap.get(b) == a, (b, a, amap.get(b))
    return dict(sorted(amap.items()))


def build(src=os.path.join(HERE, 'schema_src')):
    rules = json.load(open(os.path.join(src, 'schema_rules.json')))
    names = json.load(open(os.path.join(src, 'schema_names.json')))
    S = rules['reference_samples']
    F = {s: json.load(open(os.path.join(src, '%s.fields.json' % s)))['fields'] for s in S}
    ref = F[rules['reference']]
    fields = []
    for i in range(rules['canonical_size']):
        f = ref[i]
        types = set('helper' if F[s][i]['type'].startswith('deobf') else F[s][i]['type'].split(':')[0] for s in S)
        nm = names[str(i)]
        fields.append({'id': i, 'name': nm['name'], 'type': canon_type(f['type']), 'storage': STORAGE[f['kind']],
                       'default': _lazy_default(f), 'meaning': nm['meaning'], 'confidence': nm['confidence'],
                       'type_consistent_in': len(S) if len(types) == 1 else sorted(types),
                       'laserx': {'handler_case': f['case'], 'offset': hex(f['off']), 'getters': [g['ea'] for g in f['getters']]},
                       'newstatex': {'handler_case': F['newstatex'][i]['case'], 'offset': hex(F['newstatex'][i]['off']),
                                     'getters': [g['ea'] for g in F['newstatex'][i]['getters']]}})
    schema = {'version': 1, 'description': DESCRIPTION, 'fields': fields, 'alignments': {}, 'extra': {}}
    for size, r in rules['alignments'].items():
        other = json.load(open(os.path.join(src, '%s.fields.json' % r['sample'])))['fields']
        assert len(other) == int(size)
        am = align(ref, other, r.get('gap_penalty', -2), r.get('anchors'), r.get('extra', {}))
        schema['alignments'][size] = {str(k): v for k, v in am.items() if str(k) not in r.get('extra', {})}
        if r.get('extra'):
            schema['extra'][size] = r['extra']
    return schema


def main(argv=None):
    ap = argparse.ArgumentParser(prog='promon_crypto.make_schema')
    ap.add_argument('--src', default=os.path.join(HERE, 'schema_src'))
    ap.add_argument('-o', '--out', default=os.path.join(HERE, 'config_schema.json'))
    a = ap.parse_args(argv)
    json.dump(build(a.src), open(a.out, 'w'), indent=1)


if __name__ == '__main__':
    main()
