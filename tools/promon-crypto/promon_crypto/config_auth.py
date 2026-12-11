"""Authenticity of config-encrypt.txt (static, no emulation).

File signature
  config-encrypt.txt = IV16 || WB-AES-CBC(payload) || SIG256
  SIG = RSASSA-PKCS1-v1_5 / SHA-512 over IV16 || ciphertext (everything but the last 256 bytes).
  The RSA-2048 public key is a base64 PKCS#1 RSAPublicKey built at run time from several
  64-character chunks, each written by a constant-only "filler" function (no data in __const).
  Key builder location (laserx 0x7d00c8, called right after the whitebox-table thunk in the
  config-decryptor constructor 0x4111b8): bl <thunk of table generator> ; bl <key builder>.
  Each chunk helper is `alloc(64) ; bl filler` (laserx 0x2c7d8c -> 0x22d368 ...).

Per-record MAC (records of the decrypted payload, jigsaw blobs and whitebox-2 values)
  value = IV16 || WB-AES-CBC(salt4 || data || PKCS7) || MAC32
  MAC32 = WB-encrypt(SHA-256(IV16 || CBC)) in two 16-byte blocks, i.e.
          WB-decrypt-block(MAC[0:16]) || WB-decrypt-block(MAC[16:32]) == SHA-256(IV || CBC)
  (laserx record decrypt 0x57a6f4: sha256 0x3a37ec, block 0x20dfc0, CBC 0x3a3410).
"""
import base64, hashlib, struct
from . import lift

SHA512_DI = bytes.fromhex('3051300d060960864801650304020305000440')


def _bt(u, pc):
    return pc + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)


def _words(im):
    t0, ts = im.sec('__text')
    return t0, struct.unpack('<%dI' % (ts // 4), im.read(t0, ts))


def _func_bls(im, f, maxn=4000):
    """bl targets of a function body in order (function bounds from LC_FUNCTION_STARTS)."""
    out = []
    try:
        end = im.func_end(f)
    except Exception:
        end = None
    for i in range(maxn):
        a = f + 4 * i
        if end and a >= end:
            break
        u = im.u32(a)
        if (u & 0xFC000000) == 0x94000000:
            out.append(_bt(u, a))
    return out


def _filler_of(im, h):
    """chunk helper: `mov x1,#N ; bl resize ; bl data ; bl filler` -> (filler, N)."""
    size = None; bls = []
    for i in range(64):
        a = h + 4 * i; u = im.u32(a)
        if size is None and (u & 0xFFE0001F) == 0xD2800001:      # movz x1,#imm
            size = (u >> 5) & 0xFFFF
        elif size is not None and (u & 0xFC000000) == 0x94000000:
            bls.append(_bt(u, a))
            if len(bls) == 3:
                return bls[2], size
        if u == 0xD65F03C0:
            break
    return None


def find_key_builders(im, generator):
    """Return candidate key builders [{'builder', 'site', 'fillers': [...]}] for a whitebox table generator."""
    t0, ws = _words(im)
    thunks = [t0 + 4 * k for k, u in enumerate(ws) if (u & 0xFC000000) == 0x14000000 and _bt(u, t0 + 4 * k) == generator]
    res = []
    for k, u in enumerate(ws):
        if (u & 0xFC000000) != 0x94000000 or _bt(u, t0 + 4 * k) not in thunks:
            continue
        site = t0 + 4 * k
        for j in range(1, 4):
            v = ws[k + j]
            if (v & 0xFC000000) == 0x94000000:
                K = _bt(v, site + 4 * j)
                fl = []
                for h in _func_bls(im, K):
                    r = _filler_of(im, h)
                    if r and 8 <= r[1] <= 256:
                        fl.append(r)
                if len(fl) >= 2:
                    res.append({'builder': K, 'site': site, 'fillers': fl})
                break
    return res


def run_filler(im, fn, n=64):
    L = lift.Lifter(im, max_steps=5000000)
    BUF = 0x6300000000
    r = L.run(fn, [BUF])
    st = r[0][2]
    out = []
    for i in range(n):
        v = st.mem.get(BUF + i, 0)
        if not lift.is_c(v):
            raise lift.LiftError('symbolic key byte')
        out.append(v & 0xff)
    return bytes(out)


def der_rsa_pub(k):
    def ln(p):
        l = k[p]; p += 1
        if l < 0x80:
            return l, p
        n = l & 0x7f
        return int.from_bytes(k[p:p + n], 'big'), p + n
    p = 0
    if k[0] != 0x30:
        raise ValueError('not DER')
    _, p = ln(1)
    if k[p] == 0x30:                       # SubjectPublicKeyInfo: skip AlgorithmIdentifier + BIT STRING hdr
        l, q = ln(p + 1); p = q + l
        _, p = ln(p + 1); p += 1
        _, p = ln(p + 1)
    assert k[p] == 2
    l, p = ln(p + 1); n = int.from_bytes(k[p:p + l], 'big'); p += l
    assert k[p] == 2
    l, p = ln(p + 1); e = int.from_bytes(k[p:p + l], 'big')
    return n, e


def recover_config_key(im, generator, log=None):
    for kb in find_key_builders(im, generator):
        try:
            txt = b''.join(run_filler(im, f, n) for f, n in kb['fillers'])
        except Exception as ex:
            if log:
                log('key filler failed: %s' % ex)
            continue
        txt = txt.split(b'\0')[0]
        try:
            der = base64.b64decode(txt + b'=' * (-len(txt) % 4))
            n, e = der_rsa_pub(der)
        except Exception:
            continue
        return {'builder': hex(kb['builder']), 'fillers': [[hex(f), n] for f, n in kb['fillers']],
                'base64': txt.decode(), 'n': n, 'e': e, 'bits': n.bit_length(),
                'sha256_der': hashlib.sha256(der).hexdigest()}
    return None


def verify_signature(data, n, e):
    """RSASSA-PKCS1-v1_5 SHA-512 over data[:-256]."""
    k = (n.bit_length() + 7) // 8
    sig = int.from_bytes(data[-k:], 'big')
    em = pow(sig, e, n).to_bytes(k, 'big')
    h = hashlib.sha512(data[:-k]).digest()
    expect = b'\x00\x01' + b'\xff' * (k - 3 - len(SHA512_DI) - 64) + b'\x00' + SHA512_DI + h
    return {'scheme': 'RSASSA-PKCS1-v1_5/SHA-512', 'signed_bytes': len(data) - k,
            'valid': em == expect, 'sha512': h.hex()}


def record_mac_ok(wb, v):
    """MAC32 = WB-encrypt(SHA-256(IV||CBC)) as two ECB blocks."""
    if len(v) < 64:
        return None
    mac = v[-32:]
    return wb.dec_block(mac[:16]) + wb.dec_block(mac[16:]) == hashlib.sha256(v[:-32]).digest()


def wb_record_decrypt(wb, v, unpad):
    """Decrypt one IV|CBC|MAC32 value; returns (salt, data, pad_ok, mac_ok)."""
    p, ok = unpad(wb.cbc_decrypt(v[:16], v[16:-32]))
    return p[:4], p[4:], ok, record_mac_ok(wb, v)


def keys_from_string_items(strs):
    """Newer builds (mobileappx) keep RSAPublicKey DER split over protected binary string items; join them in
    call-site order starting at an item that begins with 30 82 01 0a."""
    items = []
    for s in strs:
        if s.get('callsites'):
            items.append((min(int(c, 16) for c in s['callsites']), bytes.fromhex(s['hex'])))
    items.sort()
    out = []
    for i, (cs, b) in enumerate(items):
        if b[:4] != b'\x30\x82\x01\x0a':
            continue
        need = 4 + int.from_bytes(b[2:4], 'big')
        der = b; j = i + 1
        while len(der) < need and j < len(items):
            der += items[j][1]; j += 1
        der = der[:need]
        try:
            n, e = der_rsa_pub(der)
        except Exception:
            continue
        out.append({'source': 'string items from callsite %#x' % cs, 'n': n, 'e': e, 'bits': n.bit_length(),
                    'sha256_der': hashlib.sha256(der).hexdigest()})
    return out
