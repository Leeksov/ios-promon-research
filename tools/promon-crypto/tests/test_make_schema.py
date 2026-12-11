"""make_schema.py reproduces config_schema.json byte for byte from schema_src/ (no manual edits).
Run: cd toolkit && python3 -m pytest -q tests/test_make_schema.py   (or python3 tests/test_make_schema.py)"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from promon_crypto import make_schema

PC = os.path.join(os.path.dirname(__file__), '..', 'promon_crypto')


def test_byte_identical():
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, 's.json')
        make_schema.main(['-o', out])
        assert open(out, 'rb').read() == open(os.path.join(PC, 'config_schema.json'), 'rb').read()


def test_rules_are_needed_and_minimal():
    src = os.path.join(PC, 'schema_src')
    ref = json.load(open(os.path.join(src, 'laserx.fields.json')))['fields']
    mob = json.load(open(os.path.join(src, 'mobileappx.fields.json')))['fields']
    rules = json.load(open(os.path.join(src, 'schema_rules.json')))['alignments']['76']
    plain = make_schema.align(ref, mob, rules['gap_penalty'])
    ruled = make_schema.align(ref, mob, rules['gap_penalty'], rules['anchors'], rules['extra'])
    diff = {k for k in plain if plain[k] != ruled[k]}
    assert diff == {74, 75}                      # the rules change only the tail
    for b, a in rules['anchors'].items():
        assert ruled[int(b)] == a
    assert ruled[74] is None


if __name__ == '__main__':
    test_byte_identical(); test_rules_are_needed_and_minimal(); print('ok')
