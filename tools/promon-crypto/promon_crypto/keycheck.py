"""Check recovered whitebox AES keys with a plain AES implementation only (no whitebox code).

For table 1 (config key):
  * config-encrypt.txt: AES-128-CBC(key1, IV) of the body == whitebox CBC output, byte for byte;
  * every record re-parsed from that plaintext: AES-CBC value == whitebox value, and
    MAC32 == AES-ECB-encrypt(key1, SHA-256(IV||CBC)) (checks the encrypt direction too);
  * nested field-4 records and both halves of field 60 the same way;
  * jigsaw.txt blobs (laserx, scrollx): AES-CBC == whitebox int64 arrays, MAC32 with key1.
For the other tables: every base64 value whose whitebox-2 decrypt was found (field 6) is decrypted with
plain AES-CBC and its MAC checked with the table's key.
"""
import base64, hashlib, struct, zlib
from . import aes


def _unpad(b):
    if b and 1 <= b[-1] <= 16 and b.endswith(bytes([b[-1]]) * b[-1]):
        return b[:-b[-1]], True
    return b, False


def _rec(key, v):
    """IV|CBC|MAC32 -> (salt, value, pad_ok, mac_ok) with plain AES."""
    p, ok = _unpad(aes.cbc_decrypt(key, v[:16], v[16:-32]))
    mac = aes.ecb_encrypt(key, hashlib.sha256(v[:-32]).digest()) == v[-32:]
    return p[:4], p[4:], ok, mac


def _tlv(b):
    out = []; o = 0
    while o + 20 <= len(b):
        l = struct.unpack_from('<I', b, o + 16)[0]
        if o + 20 + l > len(b):
            return None
        out.append((b[o:o + 16], b[o + 20:o + 20 + l])); o += 20 + l
    return out if o == len(b) and out else None


def check_config(key, data, wb, res):
    iv, ct = data[:16], data[16:-256]
    pa = aes.cbc_decrypt(key, iv, ct)
    out = {'cbc_identical_to_whitebox': pa == wb.cbc_decrypt(iv, ct)}
    pt, _ = _unpad(pa)
    if pt[:4] != b'AQaq':
        out['magic'] = False
        return out
    raw = struct.unpack_from('<I', pt, 4)[0]
    body = pt[8:] if raw == 0xffffffff else zlib.decompress(pt[8:], -15)
    recs = _tlv(body) or []
    wbrec = res['records']
    n_val = n_mac = n_tot = n_nested = n_nested_ok = 0
    for (tag, v), r in zip(recs, wbrec):
        if tag.hex() != r['tag'] or len(v) < 64:
            continue
        n_tot += 1
        salt, val, padok, mac = _rec(key, v)
        if 'pair' in r:                         # field 60: two concatenated records
            h = len(v) // 2
            a, b = _rec(key, v[:h]), _rec(key, v[h:])
            same = (a[1] + b[1]).hex() == r['value_hex']
            mac = a[3] and b[3]
        else:
            same = val.hex() == r.get('value_hex') and salt.hex() == r.get('salt')
        n_val += bool(same); n_mac += bool(mac)
        sub = _tlv(val) if 'nested' in r else None
        for (t2, v2), e in zip(sub or [], r.get('nested', [])):
            s2, d2, ok2, m2 = _rec(key, v2)
            n_nested += 1; n_nested_ok += (d2.decode('latin-1') == e['value'] and m2)
    out.update(records=len(recs), values_identical='%d/%d' % (n_val, n_tot), macs_aes='%d/%d' % (n_mac, n_tot),
               nested_identical_and_mac='%d/%d' % (n_nested_ok, n_nested))
    return out


def check_other_tables(keys_by_gen, res):
    """keys_by_gen: {generator_hex: key}. Field values that the whitebox matched to another table."""
    out = []
    for r in res['records']:
        w = r.get('wb2')
        if not w:
            continue
        b = base64.b64decode(r['value'])
        key = keys_by_gen.get(w['table_generator'])
        if key is None:
            continue
        salt, val, padok, mac = _rec(key, b)
        p, _ = _unpad(aes.cbc_decrypt(key, b[:16], b[16:-32]))
        out.append({'field': (r.get('field') or {}).get('name'), 'table_generator': w['table_generator'],
                    'plaintext_identical': p.hex() == w['plaintext_hex'], 'mac_aes': mac, 'plaintext_len': len(p)})
    return out


def check_jigsaw(key, d, jres):
    from .configs import _varint
    p = 0; i = 0; same = mac = tot = 0
    ents = jres['entries']
    while p < len(d):
        k, p = _varint(d, p); l, p = _varint(d, p); e = d[p:p + l]; p += l
        q = 0; rec = {}
        while q < len(e):
            kk, q = _varint(e, q)
            if kk & 7 == 0:
                v, q = _varint(e, q); rec[kk >> 3] = v
            else:
                ll, q = _varint(e, q); rec[kk >> 3] = e[q:q + ll]; q += ll
        inner = rec.get(2, b'')
        if inner and i < len(ents) and 'int64' in ents[i]:
            q = 0; kk, q = _varint(inner, q); ll, q = _varint(inner, q); blob = inner[q:q + ll]
            pt, _ = _unpad(aes.cbc_decrypt(key, blob[:16], blob[16:-32]))
            vals = list(struct.unpack('<%dq' % (len(pt) // 8), pt[:len(pt) // 8 * 8]))
            tot += 1; same += vals == ents[i]['int64']
            mac += aes.ecb_encrypt(key, hashlib.sha256(blob[:-32]).digest()) == blob[-32:]
        i += 1
    return {'entries_identical': '%d/%d' % (same, tot), 'macs_aes': '%d/%d' % (mac, tot)}
