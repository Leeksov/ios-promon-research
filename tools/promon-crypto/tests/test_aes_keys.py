"""Whitebox AES key extraction (wbkey.py) + plain AES (aes.py).
  * aes.py == pycryptodome (if installed) for 128/192/256;
  * every whitebox table (research/config-semantics/out/wb/<sample>/table_*.bin, built by the toolkit's static
    generator evaluation) -> extract_key == expected key, and lifted block == AES-128 decrypt on random blocks;
  * toolkit outputs (../out/<sample>/configs/aes_keys.json, if present): config/records/jigsaw/field-6 checks pass.
Run: cd toolkit && python3 tests/test_aes_keys.py   (about 1 min)"""
import glob, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from promon_crypto import aes, wbkey

HERE = os.path.dirname(__file__)
WB = os.path.join(HERE, '..', '..', '..', 'config-semantics', 'out', 'wb')
EXP = json.load(open(os.path.join(HERE, 'data', 'expected_aes_keys.json')))


def test_aes_vs_pycryptodome():
    try:
        from Crypto.Cipher import AES
    except ImportError:
        return
    for kl in (16, 24, 32):
        k = os.urandom(kl); iv = os.urandom(16); ct = os.urandom(64)
        assert aes.cbc_decrypt(k, iv, ct) == AES.new(k, AES.MODE_CBC, iv).decrypt(ct)
        assert aes.ecb_encrypt(k, ct) == AES.new(k, AES.MODE_ECB).encrypt(ct)


def test_extract_all_tables():
    n = 0
    for s in sorted(os.listdir(WB)):
        blk = glob.glob(os.path.join(WB, s, 'block_*.py'))[0]
        src = open(blk).read(); ns = {}
        exec(compile(src, blk, 'exec'), ns)
        for tf in sorted(glob.glob(os.path.join(WB, s, 'table_*.bin'))):
            r = wbkey.extract_key(ns['block'], src, open(tf, 'rb').read())
            assert r['key'] == EXP['%s/%s' % (s, os.path.basename(tf))]['key'], (s, tf, r)
            assert r['random_block_mismatches'] == '0/64' and r['aes'] == 'AES-128'
            n += 1
    assert n >= 13


def test_toolkit_outputs():
    for p in glob.glob(os.path.join(HERE, '..', '..', 'out', '*', 'configs', 'aes_keys.json')):
        s = p.split(os.sep)[-3]
        for g, v in json.load(open(p)).items():
            assert v['key'] == EXP['%s/table_%s.bin' % (s, g[2:])]['key']
            c = v.get('check_config')
            if c:
                assert c['cbc_identical_to_whitebox']
                a, b = c['values_identical'].split('/'); assert a == b
                a, b = c['macs_aes'].split('/'); assert a == b
            for cv in v.get('check_values', []):
                assert cv['plaintext_identical'] and cv['mac_aes']
            j = v.get('check_jigsaw')
            if j:
                for x in j.values():
                    a, b = x.split('/'); assert a == b


if __name__ == '__main__':
    test_aes_vs_pycryptodome(); test_extract_all_tables(); test_toolkit_outputs(); print('ok')
