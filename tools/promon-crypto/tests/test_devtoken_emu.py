"""devtoken.py (Python) vs the original mobileappx functions run in Unicorn (emu_mini.py).
Run: cd toolkit && python3 tests/test_devtoken_emu.py   (about 30 s)"""
import os, sys, struct, hashlib
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from emu_mini import Emu
from promon_crypto import devtoken

SAMPLE = os.path.join(os.environ.get('PROMON_SAMPLES', 'samples'), 'mobileappx.framework/mobileappx')
OK = 0x941800                      # status object 'success' (unk_941800)
IV = bytes((0x11 * (i + 1)) & 0xff for i in range(16))   # emu_mini's arc4random_buf


def _emu():
    E = Emu(SAMPLE)

    def vec(b):
        p = E.put(b) if b else 0
        o = E.malloc(24); E.uc.mem_write(o, struct.pack('<QQQ', p, len(b), len(b))); return o

    def rvec(o):
        p, c, n = struct.unpack('<QQQ', E.rd(o, 24)); return E.rd(p, n) if p and n else b''

    def res():
        r = E.malloc(48); E.uc.mem_write(r, bytes(48)); return r
    return E, vec, rvec, res


def test_pbkdf2_core():
    E, vec, rvec, res = _emu()
    for pw, salt, it, kl in [(b'pw', b'salt', 1, 32), (b'secret', b'\0salt\xff', 4096, 32), (os.urandom(70), os.urandom(9), 5, 80)]:
        p, s, o = E.put(pw), E.put(salt), E.malloc(kl)
        assert E.call(0x72b770, [p, len(pw), s, len(salt), it, 0x9a3058, kl, o]) == 1
        assert E.rd(o, kl) == hashlib.pbkdf2_hmac('sha256', pw, salt, it, kl)


def test_wrapper_and_token():
    E, vec, rvec, res = _emu()
    for sec, salt in [(b'device-secret', b'salt-1'), (b'', os.urandom(32)), (os.urandom(40), b'')]:
        r = res(); E.call(0x4d8c68, [vec(sec), vec(salt)], x8=r)
        assert E.q(r) == OK and rvec(r + 8) == devtoken.derive_key(sec, salt)
        for pt in (b'x', b'0123456789abcdef', os.urandom(45)):
            r = res(); E.call(0x6f8718, [vec(pt), vec(sec), vec(salt)], x8=r)
            blob = rvec(r + 8)
            assert E.q(r) == OK and blob == devtoken.encrypt_token(pt, sec, salt, IV)
            assert devtoken.decrypt_token(blob, sec, salt) == pt
            mine = devtoken.encrypt_token(pt, sec, salt)
            r = res(); E.call(0x6f88a0, [vec(mine), vec(sec), vec(salt)], x8=r)
            assert E.q(r) == OK and rvec(r + 8) == pt


def test_marker_17_and_hex():
    E, vec, rvec, res = _emu()
    r = res(); E.call(0x566320, [], x8=r)
    assert rvec(r) == devtoken.MARKER_17.encode()
    r = res(); E.call(0x6d1478, [vec(b'\x01\xab\xff')], x8=r)
    assert rvec(r) == b'01abff'


if __name__ == '__main__':
    test_pbkdf2_core(); test_wrapper_and_token(); test_marker_17_and_hex(); print('ok')
