"""Field names, authenticity and second-whitebox values for config-encrypt.txt (static).

annotate() adds to every record:
  field      : canonical id/name/type/meaning from config_schema.json (tag-table position)
  typed      : bool / int view of the value where the schema type says so
  mac_ok     : MAC32 == WB-encrypt(SHA-256(IV||CBC))
  nested     : nested TLV records (field 4 'switch_overrides'), each decrypted + MAC-checked
  wb2        : base64 values that are IV|CBC|MAC records of another whitebox table (fields 6 / 51)
and returns {'signature': ..., 'record_macs': 'n/n'}.
"""
import base64, struct
from . import config_auth, config_schema


def _tlv(b):
    out = []; o = 0
    while o + 20 <= len(b):
        l = struct.unpack_from('<I', b, o + 16)[0]
        if o + 20 + l > len(b):
            return None
        out.append((b[o:o + 16], b[o + 20:o + 20 + l])); o += 20 + l
    return out if o == len(b) and out else None


def _unpad(b):
    if b and 1 <= b[-1] <= 16 and b.endswith(bytes([b[-1]]) * b[-1]):
        return b[:-b[-1]], True
    return b, False


def annotate(im, data, res, wb1, others, strs, generator, log=print):
    # ---- signature -------------------------------------------------------------------------------
    sig = {'scheme': 'RSASSA-PKCS1-v1_5/SHA-512 over IV||ciphertext', 'valid': False}
    cands = []
    try:
        k = config_auth.recover_config_key(im, generator, log)
        if k:
            k['source'] = 'filler functions %s (builder %s)' % (','.join(f for f, n in k['fillers']), k['builder'])
            cands.append(k)
    except Exception as e:
        log('rsa key builder: %s' % e)
    if strs:
        cands += config_auth.keys_from_string_items(strs)
    for k in cands:
        v = config_auth.verify_signature(data, k['n'], k['e'])
        entry = {'source': k['source'], 'bits': k['bits'], 'e': k['e'], 'sha256_der': k['sha256_der'], 'valid': v['valid']}
        sig.setdefault('keys_tried', []).append(entry)
        if v['valid'] and not sig['valid']:
            sig.update(valid=True, key=entry, modulus=hex(k['n']), sha512=v['sha512'])
    # ---- names -----------------------------------------------------------------------------------
    recs = res['records']
    tags = [bytes.fromhex(r['tag']) for r in recs]
    fmap, info = config_schema.field_map(im, tags)
    res['schema'] = info
    nmac = 0
    for r in recs:
        raw = r.pop('_raw', None)
        f = (fmap or {}).get(bytes.fromhex(r['tag']))
        if f:
            r['field'] = f
        val = bytes.fromhex(r.get('value_hex', ''))
        tv = config_schema.decode_value(f, val) if f else None
        if tv is not None:
            r['typed'] = tv
        if raw is not None and len(raw) >= 64:
            r['mac_ok'] = config_auth.record_mac_ok(wb1, raw)
            if not r['mac_ok'] and len(raw) % 2 == 0 and len(raw) >= 128:
                # two concatenated records (field 60: helper splits the stored value in halves)
                h = len(raw) // 2
                parts = [config_auth.wb_record_decrypt(wb1, x, _unpad) for x in (raw[:h], raw[h:])]
                if all(pp[3] for pp in parts):
                    r['mac_ok'] = True
                    r['pair'] = [{'salt': pp[0].hex(), 'value_hex': pp[1].hex(), 'pad_ok': pp[2], 'mac_ok': pp[3]} for pp in parts]
                    for e, pp in zip(r['pair'], parts):
                        if all(32 <= c < 127 for c in pp[1]):
                            e['value'] = pp[1].decode()
                    r.pop('value', None); r['value_hex'] = parts[0][1].hex() + parts[1][1].hex()
            nmac += bool(r['mac_ok'])
        # nested TLV (switch_overrides)
        sub = _tlv(val) if len(val) >= 84 else None
        if sub:
            r['nested'] = []
            for t2, v2 in sub:
                salt, d2, padok, macok = config_auth.wb_record_decrypt(wb1, v2, _unpad)
                e = {'tag': t2.hex(), 'pad_ok': padok, 'mac_ok': macok, 'value': d2.decode('latin-1')}
                try:
                    e['int64'] = int(d2.decode()); e['uint64_hex'] = hex(e['int64'] & 0xFFFFFFFFFFFFFFFF)
                except ValueError:
                    pass
                r['nested'].append(e)
        # second / third whitebox values
        s = r.get('value')
        if s and not s.startswith('MII') and others:
            try:
                b = base64.b64decode(s, validate=True)
            except Exception:
                b = b''
            if len(b) >= 64 and len(b) % 16 == 0:
                for gen2, wb2 in others:
                    if config_auth.record_mac_ok(wb2, b):
                        p, padok = _unpad(wb2.cbc_decrypt(b[:16], b[16:-32]))
                        r['wb2'] = {'table_generator': hex(gen2), 'mac_ok': True, 'pad_ok': padok,
                                    'plaintext_hex': p.hex(), 'plaintext': p.decode('latin-1')}
                        break
    nraw = sum(1 for r in recs if 'mac_ok' in r)
    return {'signature': sig, 'record_macs': '%d/%d' % (nmac, nraw)}


def named_view(res):
    """Records grouped by field, in field-id order."""
    by = {}
    for r in res['records']:
        f = r.get('field') or {'field_id': None, 'name': 'tag_' + r['tag'], 'type': None, 'meaning': None, 'confidence': 'U'}
        k = (f['field_id'] if f['field_id'] is not None else 999, f['name'])
        e = by.setdefault(k, {'field_id': f['field_id'], 'name': f['name'], 'type': f.get('type'),
                              'default': f.get('default'), 'confidence': f.get('confidence'),
                              'meaning': f.get('meaning'), 'tag': r['tag'], 'values': [], 'mac_ok': []})
        v = r.get('typed', r.get('value', r.get('value_hex')))
        if 'nested' in r:
            v = {'nested': r['nested']}
        if 'pair' in r:
            v = {'pair': [e.get('value', e['value_hex']) for e in r['pair']]}
        if 'wb2' in r:
            v = {'base64': r.get('value'), 'whitebox2_plaintext': r['wb2']['plaintext'], 'whitebox2_mac_ok': r['wb2']['mac_ok']}
        e['values'].append(v)
        e['mac_ok'].append(r.get('mac_ok'))
    out = []
    for k in sorted(by):
        e = by[k]
        e['mac_ok'] = all(x is True for x in e['mac_ok'])
        if len(e['values']) == 1 and not str(e.get('type')).startswith('list'):
            e['value'] = e.pop('values')[0]
        out.append(e)
    return {'schema': res.get('schema'), 'signature': res.get('signature_check'), 'record_macs': res.get('record_macs'), 'fields': out}


def jigsaw_macs(d, wb):
    """Count jigsaw blobs whose MAC32 verifies (same scheme as config records)."""
    from .configs import _varint
    ok = tot = 0
    p = 0
    while p < len(d):
        k, p = _varint(d, p); l, p = _varint(d, p); e = d[p:p + l]; p += l
        q = 0
        while q < len(e):
            kk, q = _varint(e, q)
            if kk & 7 == 0:
                _, q = _varint(e, q)
            else:
                ll, q = _varint(e, q)
                if kk >> 3 == 2:
                    inner = e[q:q + ll]
                    q2 = 0; _, q2 = _varint(inner, q2); l2, q2 = _varint(inner, q2)
                    blob = inner[q2:q2 + l2]
                    if len(blob) >= 64:
                        tot += 1; ok += bool(config_auth.record_mac_ok(wb, blob))
                q += ll
    return '%d/%d' % (ok, tot)
