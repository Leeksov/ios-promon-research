"""Small pure-Python AES (FIPS-197), used to check keys recovered from the whitebox tables.
Only what the toolkit needs: key expansion (128/192/256), ECB block encrypt/decrypt, CBC decrypt."""

def _build():
    S = [0] * 256
    p = q = 1
    S[0] = 0x63
    while True:
        p = p ^ ((p << 1) & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff
        if q & 0x80:
            q ^= 0x09
        r = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xff
        S[p] = q ^ r(q, 1) ^ r(q, 2) ^ r(q, 3) ^ r(q, 4) ^ 0x63
        if p == 1:
            break
    IS = [0] * 256
    for i, v in enumerate(S):
        IS[v] = i
    return S, IS


SBOX, INV_SBOX = _build()


def xt(a):
    return ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = xt(a); b >>= 1
    return r


def expand_key(key):
    nk = len(key) // 4
    assert nk in (4, 6, 8)
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rc = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rc; rc = xt(rc)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def _mix(s, m):
    o = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            o[4 * c + r] = gmul(m[0], col[r]) ^ gmul(m[1], col[(r + 1) % 4]) ^ gmul(m[2], col[(r + 2) % 4]) ^ gmul(m[3], col[(r + 3) % 4])
    return o


def _shift(s, inv=False):
    o = [0] * 16
    for c in range(4):
        for r in range(4):
            src = (c - r) % 4 if inv else (c + r) % 4
            o[4 * c + r] = s[4 * src + r]
    return o


def encrypt_block(rk, b):
    s = [x ^ k for x, k in zip(b, rk[0])]
    nr = len(rk) - 1
    for r in range(1, nr + 1):
        s = _shift([SBOX[x] for x in s])
        if r != nr:
            s = _mix(s, (2, 3, 1, 1))
        s = [x ^ k for x, k in zip(s, rk[r])]
    return bytes(s)


def decrypt_block(rk, b):
    nr = len(rk) - 1
    s = [x ^ k for x, k in zip(b, rk[nr])]
    for r in range(nr - 1, -1, -1):
        s = [INV_SBOX[x] for x in _shift(s, inv=True)]
        s = [x ^ k for x, k in zip(s, rk[r])]
        if r:
            s = _mix(s, (0x0e, 0x0b, 0x0d, 0x09))
    return bytes(s)


def cbc_decrypt(key, iv, ct):
    rk = expand_key(key)
    out = bytearray(); prev = iv
    for i in range(0, len(ct) - len(ct) % 16, 16):
        blk = ct[i:i + 16]
        out += bytes(a ^ b for a, b in zip(decrypt_block(rk, blk), prev)); prev = blk
    return bytes(out)


def ecb_encrypt(key, data):
    rk = expand_key(key)
    return b''.join(encrypt_block(rk, data[i:i + 16]) for i in range(0, len(data), 16))
