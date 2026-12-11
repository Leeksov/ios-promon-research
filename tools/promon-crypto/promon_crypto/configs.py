"""Static decryption of Promon bundle configs (no emulation).

  bi.txt / ii.txt : Salsa20/20, 32-byte key + 8-byte nonce = protected binary strings
                    (found by known-plaintext test over all decrypted 32/8-byte constants).
  config-encrypt.txt: [IV 16][AES-like whitebox CBC ciphertext][RSA-2048 signature 256]
                    plaintext: 'AQaq' + u32 rawlen (0xffffffff = stored, else raw-deflate size) + payload
                    payload: records [tag 16][u32 len][IV 16 | CBC(4-byte salt + value + PKCS7) | MAC 32]
                    whitebox: 16752-byte table blob built by a generator function (constant evaluation
                    with lift.py) and the table-driven block function lifted to Python.
"""
import json, os, struct, zlib, hashlib, re
from . import salsa, lift, macho, iat, semantics, wbkey, keycheck

DISPATCH = [0xaa0103e8, 0xaa0003e1, 0x39404049, 'cbz_or_tbz_w9', 0xf9400443, 0x52800000, 0xaa0803e2, None,
            0xf9400043, 0x52800000, 0xaa0803e2, None]


def _words(im):
    t0, ts = im.sec('__text')
    return t0, struct.unpack('<%dI' % (ts // 4), im.read(t0, ts))


def _b_target(u, pc):
    return pc + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)


def find_block_functions(im):
    t0, ws = _words(im)
    out = []
    for k in range(len(ws) - 12):
        if all(p is None or (ws[k + i] & 0xFF00001F) in (0x34000009, 0x36000009) if p == 'cbz_or_tbz_w9' else (p is None or ws[k + i] == p) for i, p in enumerate(DISPATCH)):
            a = t0 + 4 * k
            out.append({'dispatch': a - 4, 'small': _b_target(ws[k + 11], a + 44), 'big': _b_target(ws[k + 7], a + 28)})
    return out


def find_table_generators(im):
    t0, ws = _words(im)
    ctor = []
    for k in range(len(ws) - 2):
        if ws[k] == 0x52882E08 and ws[k + 1] == 0xEB08005F:      # mov w8,#0x4170 ; cmp x2,x8
            f = t0 + 4 * k
            while im.u32(f) != 0xA9BD57F6 and f > t0 + 4 * k - 0x40:
                f -= 4
            ctor.append(f)
    calls = {}
    for k, u in enumerate(ws):
        if (u & 0x7C000000) == 0x14000000:
            calls.setdefault(_b_target(u, t0 + 4 * k), []).append((t0 + 4 * k, u >> 31))
    gens = []
    for f in ctor:
        thunks = [pc for pc, l in calls.get(f, []) if not l]
        callers = [pc for pc, l in calls.get(f, []) if l] + [pc for th in thunks for pc, l in calls.get(th, []) if l]
        for c in callers:
            gens.append({'ctor': f, 'thunks': thunks, 'caller': c, 'generator': im.func_of(c)})
    return gens


def build_table(im, gen, iatres, log=None):
    cap = {}

    def m_tbl(Lf, st):
        x1, x2, x3 = st.r.get(1, 0), st.r.get(2, 0), st.r.get(3, 0)
        cap['data'] = bytes(Lf.load(st, x1 + i, 1) for i in range(x2))
        cap['mask'] = bytes(Lf.load(st, x3 + i, 1) for i in range(16)) if x3 else None
        return st.r.get(0, 0)

    def m_memcpy(Lf, st):
        d, s_, k = st.r.get(0), st.r.get(1), st.r.get(2)
        for i in range(k):
            st.mem[d + i] = Lf.load(st, s_ + i, 1)
        return d

    def m_ret0(Lf, st):
        return 0
    L = lift.Lifter(im, max_steps=20000000)
    L.call_models = {gen['ctor']: m_tbl}
    for th in gen['thunks']:
        L.call_models[th] = m_tbl
    stubs = {int(k, 16): v for k, v in iatres['stubs'].items()}
    L.redirect = {sa: int(r['target'], 16) for sa, r in stubs.items() if r['kind'] == 'internal'}
    for sa in im.stubs:
        if sa in L.redirect:
            continue
        nm = (stubs.get(sa) or {}).get('symbol') or im.stub_name.get(sa, '')
        L.call_models[sa] = m_memcpy if nm in ('_memcpy', '_memmove') else m_ret0
    L.run(gen['generator'], [0] * 8)
    data = bytearray(cap['data'])
    if cap.get('mask'):
        for i in range(4):
            w = struct.unpack_from('<I', data, 4 * i)[0] ^ struct.unpack_from('<I', cap['mask'], 4 * i)[0]
            struct.pack_into('<I', data, 4 * i, w)
    return bytes(data)


def lift_block(im, fn):
    """Lift the table-driven block function (x0=0 mode, x1=in, x2=out, x3=tables) to Python."""
    import z3
    TB, IN, OUT = 0x6000000000, 0x6100000000, 0x6200000000
    L = lift.Lifter(im, max_steps=200000)
    L.sym_region(TB, 0x4170, 'T')
    bs = [z3.BitVec('b%d' % i, 8) for i in range(16)]
    st = lift.State()
    st.r = {0: 0, 1: IN, 2: OUT, 3: TB, 30: lift.RET_MAGIC}
    st.sp = lift.SP0; st.mem = {IN + i: bs[i] for i in range(16)}; st.f = None
    st.pc = fn; st.cond = []; st.depth = 0; st.steps = 0; st.lr_stack = []
    work = [st]; res = []
    while work:
        s = work.pop(); r = L._run_path(s, work)
        if r:
            res.append(r)
    if len(res) != 1:
        raise lift.LiftError('block function has %d paths' % len(res))
    outb = [res[0][2].mem.get(OUT + i) for i in range(16)]
    big = z3.Concat(*[lift.bv(o, 8) for o in reversed(outb)])
    names = {'b%d' % i: 'b[%d]' % i for i in range(16)}; names['T'] = 'T'
    ls, r = lift.to_python(big, names)
    src = lift._HELPERS + '\ndef block(b, T):\n' + '\n'.join(ls) + '\n    return %s\n' % r
    ns = {}
    exec(compile(src, '<wb-block>', 'exec'), ns)
    return ns['block'], src


class Whitebox:
    def __init__(self, block, table):
        self.block = block
        self.table = table
        self._T = lambda off, _t=table: struct.unpack_from('<I', _t, off)[0]

    def dec_block(self, b16):
        return self.block(list(b16), self._T).to_bytes(16, 'little')

    def cbc_decrypt(self, iv, ct):
        out = bytearray(); prev = iv
        for i in range(0, len(ct) - len(ct) % 16, 16):
            blk = ct[i:i + 16]
            p = self.dec_block(blk)
            out += bytes(a ^ b for a, b in zip(p, prev)); prev = blk
        return bytes(out)


def unpad(b):
    if b and 1 <= b[-1] <= 16 and b.endswith(bytes([b[-1]]) * b[-1]):
        return b[:-b[-1]], True
    return b, False


def decrypt_config_encrypt(wb, data):
    iv, ct, sig = data[:16], data[16:-256], data[-256:]
    pt, ok = unpad(wb.cbc_decrypt(iv, ct))
    if pt[:4] != b'AQaq':
        return None
    raw = struct.unpack_from('<I', pt, 4)[0]
    body = pt[8:]
    if raw != 0xffffffff:
        body = zlib.decompress(body, -15)
    recs = []
    o = 0
    while o + 20 <= len(body):
        tag = body[o:o + 16]; l = struct.unpack_from('<I', body, o + 16)[0]
        v = body[o + 20:o + 20 + l]
        o += 20 + l
        rec = {'tag': tag.hex(), 'len': l, '_raw': v}
        if l >= 16 + 16 + 32:
            p, padok = unpad(wb.cbc_decrypt(v[:16], v[16:l - 32]))
            rec['salt'] = p[:4].hex(); val = p[4:]
            rec['pad_ok'] = padok; rec['mac'] = v[l - 32:].hex()
            rec['value_hex'] = val.hex()
            if val and all(32 <= c < 127 or c in (9, 10, 13) for c in val):
                rec['value'] = val.decode()
        recs.append(rec)
    return {'signature': sig.hex(), 'deflated': raw != 0xffffffff, 'payload_len': len(body),
            'records': recs, 'trailing': len(body) - o}


def salsa_candidates(strs):
    keys = [bytes.fromhex(s['hex']) for s in strs if len(s['hex']) == 64]
    nonces = [bytes.fromhex(s['hex']) for s in strs if len(s['hex']) == 16]
    return keys, nonces


def find_salsa_key(strs, data, test):
    keys, nonces = salsa_candidates(strs)
    for k in keys:
        for n in nonces:
            if test(salsa.salsa20_xor(k, n, data[:64])):
                return k, n
    return None


def parse_bi(p):
    """BI1 container: header + descriptors; returns a structural summary (see REPORT.md)."""
    r = {'magic': p[:4].decode('latin-1'), 'flags': struct.unpack_from('<I', p, 4)[0], 'count': struct.unpack_from('<I', p, 8)[0]}
    syms = re.findall(rb'([\x00-\xff]{8})([\x00-\xff]{2})(_[A-Za-z0-9_$.]+)\x00', p)
    r['symbol_like_entries'] = len(syms)
    return r


def run(im, bundle, outdir, log, strs=None):
    if strs is None:
        from .cli import do_strings
        strs = do_strings(im, outdir, log)
    cdir = os.path.join(outdir, 'configs'); os.makedirs(cdir, exist_ok=True)
    app = _find_app(bundle)
    summary = {'app': app}
    f = lambda n: os.path.join(app, n) if app else None
    # bi / ii -----------------------------------------------------------
    for name, test in (('bi.txt', lambda pt: pt.startswith(b'BI1\n')),
                       ('ii.txt', lambda pt: pt[:2] == b'0;' and all(32 <= c < 127 or c == 10 for c in pt))):
        p = f(name)
        if not p or not os.path.exists(p):
            continue
        d = open(p, 'rb').read()
        kn = find_salsa_key(strs, d, test)
        if not kn:
            summary[name] = 'key not found'; log(name, 'key not found'); continue
        pt = salsa.salsa20_xor(kn[0], kn[1], d)
        open(os.path.join(cdir, name + '.dec'), 'wb').write(pt)
        summary[name] = {'cipher': 'salsa20/20', 'key': kn[0].hex(), 'nonce': kn[1].hex(), 'size': len(pt)}
        if name == 'bi.txt':
            summary[name]['parsed'] = parse_bi(pt)
        log(name, 'decrypted', len(pt))
    # config-encrypt -----------------------------------------------------
    p = f('config-encrypt.txt')
    if p and os.path.exists(p):
        d = open(p, 'rb').read()
        ia = iat.recover(im)
        blocks = find_block_functions(im)
        gens = find_table_generators(im)
        summary['whitebox'] = {'block_functions': [{k: hex(v) for k, v in b.items()} for b in blocks],
                               'generators': [hex(g['generator']) for g in gens]}
        done = None
        lifted = {}
        for g in gens:
            try:
                tbl = build_table(im, g, ia, log)
            except Exception as e:
                log('table gen %x failed: %s' % (g['generator'], e)); continue
            for b in blocks:
                fn = b['small']
                if fn not in lifted:
                    lifted[fn] = lift_block(im, fn)
                wb = Whitebox(lifted[fn][0], tbl)
                res = decrypt_config_encrypt(wb, d)
                if res:
                    done = (g, b, tbl, res); break
            if done:
                break
        if done:
            g, b, tbl, res = done
            open(os.path.join(cdir, 'whitebox_table.bin'), 'wb').write(tbl)
            open(os.path.join(cdir, 'whitebox_block.py'), 'w').write(lifted[b['small']][1])
            wb1 = Whitebox(lifted[b['small']][0], tbl)
            others = []
            for g2 in gens:
                if g2['generator'] == g['generator']:
                    continue
                try:
                    others.append((g2['generator'], Whitebox(lifted[b['small']][0], build_table(im, g2, ia, log))))
                except Exception as e:
                    log('table gen %x failed: %s' % (g2['generator'], e))
            auth = semantics.annotate(im, d, res, wb1, others, strs, g['generator'], log)
            res['signature_check'] = auth['signature']; res['record_macs'] = auth['record_macs']
            # AES keys hidden in the whitebox tables (DFA on the lifted block function), checked with plain AES
            src = lifted[b['small']][1]; bfn = lifted[b['small']][0]
            keys = {}
            for gx, wbx in [(g['generator'], wb1)] + others:
                try:
                    keys[hex(gx)] = wbkey.extract_key(bfn, src, wbx.table)
                except Exception as e:
                    keys[hex(gx)] = {'error': str(e)}
                log('whitebox %#x: %s' % (gx, keys[hex(gx)]))
            k1 = keys[hex(g['generator'])].get('key')
            if k1:
                keys[hex(g['generator'])]['check_config'] = keycheck.check_config(bytes.fromhex(k1), d, wb1, res)
            kb = {gx: bytes.fromhex(v['key']) for gx, v in keys.items() if v.get('key')}
            oc = keycheck.check_other_tables(kb, res)
            for c in oc:
                keys[c['table_generator']].setdefault('check_values', []).append(c)
            summary['aes_keys'] = keys
            json.dump(keys, open(os.path.join(cdir, 'aes_keys.json'), 'w'), indent=1)
            json.dump(res, open(os.path.join(cdir, 'config-encrypt.json'), 'w'), indent=1)
            json.dump(semantics.named_view(res), open(os.path.join(cdir, 'config-named.json'), 'w'), indent=1)
            summary['config-encrypt.txt'] = {'generator': hex(g['generator']), 'block': hex(b['small']),
                                             'records': len(res['records']), 'deflated': res['deflated'],
                                             'signature': auth['signature'], 'record_macs': auth['record_macs'],
                                             'schema': res.get('schema'), 'other_whitebox_tables': [hex(x) for x, _ in others]}
            log('config-encrypt: %d records, signature %s, MACs %s' % (len(res['records']), auth['signature'].get('valid'), auth['record_macs']))
        else:
            summary['config-encrypt.txt'] = 'failed'
            log('config-encrypt: failed')
    # jigsaw: protobuf {id, {blob}} ; blob = IV16 | whitebox-CBC | MAC32 (same whitebox as config) ----
    p = f('jigsaw.txt')
    if p and os.path.exists(p):
        wbj = None
        if isinstance(summary.get('config-encrypt.txt'), dict):
            wbj = Whitebox(lifted[done[1]['small']][0], done[2])
        res = decrypt_jigsaw(open(p, 'rb').read(), wbj)
        if wbj:
            res['mac_ok'] = semantics.jigsaw_macs(open(p, 'rb').read(), wbj)
            k1 = summary.get('aes_keys', {}).get(hex(done[0]['generator']), {}).get('key')
            if k1:
                res['aes_check'] = keycheck.check_jigsaw(bytes.fromhex(k1), open(p, 'rb').read(), res)
                summary['aes_keys'][hex(done[0]['generator'])]['check_jigsaw'] = res['aes_check']
        json.dump(res, open(os.path.join(cdir, 'jigsaw.json'), 'w'), indent=1)
        summary['jigsaw.txt'] = {'entries': len(res['entries']), 'decrypted': res['decrypted'], 'pad_ok': res['pad_ok'], 'mac_ok': res.get('mac_ok'), 'aes_check': res.get('aes_check')}
        log('jigsaw: %d entries, %d decrypted' % (len(res['entries']), res['decrypted']))
    if 'aes_keys' in summary:
        json.dump(summary['aes_keys'], open(os.path.join(cdir, 'aes_keys.json'), 'w'), indent=1)
    json.dump(summary, open(os.path.join(cdir, 'summary.json'), 'w'), indent=1)
    return summary


def _varint(d, p):
    r = s = 0
    while True:
        b = d[p]; p += 1; r |= (b & 0x7f) << s; s += 7
        if b < 0x80:
            return r, p


def decrypt_jigsaw(d, wb):
    ents = []
    p = 0
    while p < len(d):
        k, p = _varint(d, p); l, p = _varint(d, p); e = d[p:p + l]; p += l
        q = 0; rec = {}
        while q < len(e):
            kk, q = _varint(e, q)
            if kk & 7 == 0:
                v, q = _varint(e, q); rec[kk >> 3] = v
            else:
                ll, q = _varint(e, q); rec[kk >> 3] = e[q:q + ll]; q += ll
        ent = {'id': hex(rec.get(1, 0) & 0xffffffff)}
        inner = rec.get(2, b'')
        if inner:
            q = 0; kk, q = _varint(inner, q); ll, q = _varint(inner, q); blob = inner[q:q + ll]
            ent['blob_len'] = len(blob)
            if wb and len(blob) >= 64:
                pt, ok = unpad(wb.cbc_decrypt(blob[:16], blob[16:len(blob) - 32]))
                ent['pad_ok'] = ok
                ent['int64'] = list(struct.unpack('<%dq' % (len(pt) // 8), pt[:len(pt) // 8 * 8]))
                ent['mac'] = blob[-32:].hex()
        ents.append(ent)
    return {'entries': ents, 'decrypted': sum('int64' in e for e in ents), 'pad_ok': sum(bool(e.get('pad_ok')) for e in ents)}


def parse_jigsaw(d):
    ents = []
    p = 0
    while p < len(d):
        k, p = _varint(d, p)
        if k & 7 != 2:
            break
        l, p = _varint(d, p)
        e = d[p:p + l]; p += l
        q = 0; rec = {}
        while q < len(e):
            kk, q = _varint(e, q)
            if kk & 7 == 0:
                v, q = _varint(e, q); rec['f%d' % (kk >> 3)] = v
            elif kk & 7 == 2:
                ll, q = _varint(e, q); rec['f%d_len' % (kk >> 3)] = ll; q += ll
            else:
                break
        ents.append(rec)
    return {'entries': len(ents), 'first': ents[:3]}


def _find_app(bundle):
    if not bundle:
        return None
    if os.path.isfile(os.path.join(bundle, 'config-encrypt.txt')) or os.path.isfile(os.path.join(bundle, 'bi.txt')):
        return bundle
    pl = os.path.join(bundle, 'Payload')
    if os.path.isdir(pl):
        for n in os.listdir(pl):
            if n.endswith('.app'):
                return os.path.join(pl, n)
    return bundle
