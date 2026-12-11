"""Name config-encrypt.txt records (static).

The record parser hands each record tag to a lookup function that compares it (memcmp-like, 16 bytes)
with every entry of a sorted table of 16-byte tags in __const and returns a handler case index.
The case numbers and the object layout are randomised per build, but the *position* of a tag in the
table is stable: the type of the field at each position is identical in all five 79-entry builds
(laserx, scrollx, magicx/soilx, reefx, newstatex).  The position is therefore used as the canonical
field id (config_schema.json).  A 76-entry table (mobileappx, newer SDK) is mapped by an alignment
stored in the schema.

Static recovery: find the function that references the record tags through ADRP+ADD, take every
ADRP+ADD target of that function that lies in the same section, sort -> table.
"""
import json, os, struct

_SCHEMA = None


def schema():
    global _SCHEMA
    if _SCHEMA is None:
        _SCHEMA = json.load(open(os.path.join(os.path.dirname(__file__), 'config_schema.json')))
    return _SCHEMA


def _adrp_add_targets(im):
    """{target_va: [pc,...]} for `adrp xN ; ... add xM, xN, #imm` (within 8 instructions)."""
    t0, ts = im.sec('__text')
    ws = struct.unpack('<%dI' % (ts // 4), im.read(t0, ts))
    out = {}
    pend = {}
    for k, u in enumerate(ws):
        pc = t0 + 4 * k
        if (u & 0x9F000000) == 0x90000000:                     # adrp
            imm = ((u >> 29) & 3) | (((u >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            pend[u & 31] = ((pc & ~0xFFF) + (imm << 12), k)
        elif (u & 0xFFC00000) == 0x91000000:                   # add xd, xn, #imm12 (no shift)
            rn = (u >> 5) & 31
            if rn in pend and k - pend[rn][1] <= 8:
                tgt = pend[rn][0] + ((u >> 10) & 0xFFF)
                out.setdefault(tgt, []).append(pc)
    return out


def _find_bytes(im, needle):
    for sec in ('__const', '__cstring', '__data'):
        try:
            a, n = im.sec(sec)
        except Exception:
            continue
        d = im.read(a, n)
        i = d.find(needle)
        if i >= 0:
            return a + i, (a, a + n)
    return None, None


def find_tag_table(im, tags):
    """tags: iterable of 16-byte tags seen in the config. Returns dict or None."""
    refs = _adrp_add_targets(im)
    tagva = {}
    rng = None
    for t in tags:
        va, r = _find_bytes(im, t)
        if va is not None:
            tagva[t] = va; rng = r
    if not tagva:
        return None
    funcs = {}
    for t, va in tagva.items():
        for pc in refs.get(va, []):
            f = im.func_of(pc)
            funcs[f] = funcs.get(f, 0) + 1
    if not funcs:
        return None
    f = max(funcs, key=funcs.get)
    end = im.func_end(f)
    table = sorted(set(tg for tg, pcs in refs.items() if rng[0] <= tg < rng[1] and any(f <= p < end for p in pcs)))
    return {'lookup': f, 'table': table, 'size': len(table), 'tag_va': tagva}


def field_map(im, tags):
    """tag bytes -> canonical field dict (or a positional placeholder)."""
    tt = find_tag_table(im, tags)
    if not tt:
        return None, None
    sch = schema()
    fields = {f['id']: f for f in sch['fields']}
    align = sch['alignments'].get(str(tt['size']))
    res = {}
    pos_of = {va: i for i, va in enumerate(tt['table'])}
    for t, va in tt['tag_va'].items():
        p = pos_of.get(va)
        if p is None:
            continue
        if tt['size'] == len(fields):
            cid = p
        elif align is not None:
            cid = align.get(str(p))
        else:
            cid = None
        f = fields.get(cid) if cid is not None else None
        if f is None:
            f = sch.get('extra', {}).get(str(tt['size']), {}).get(str(p))
        res[t] = {'position': p, 'field_id': cid,
                  'name': f['name'] if f else 'unmapped_pos%d' % p,
                  'type': f['type'] if f else None,
                  'default': f['default'] if f else None,
                  'confidence': f['confidence'] if f else 'U',
                  'meaning': f['meaning'] if f else 'field not present in the 79-entry schema'}
    info = {'lookup_function': hex(tt['lookup']), 'tag_table': hex(tt['table'][0]), 'table_entries': tt['size'],
            'schema': '79' if tt['size'] == len(fields) else ('aligned-%d' % tt['size'] if align else 'unknown')}
    return res, info


def decode_value(f, raw):
    """Typed view of a decrypted value according to the schema type."""
    if f is None or f.get('type') is None:
        return None
    t = f['type']
    try:
        s = raw.decode()
    except UnicodeDecodeError:
        return None
    if t == 'bool':
        return s.strip() not in ('0', '', 'false')
    if t in ('int32', 'int64'):
        return int(s)
    return None
