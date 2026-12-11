"""Static recovery of Promon's private import table (no emulation).

Layout (verified on all samples, see REPORT.md):
  private __stubs (ADRP/LDR/BR through a slot in __DATA,__data that has no bind fixup)
  slot table = three arrays of 200 u64 each (gaps unused):
    A) internal  : enc[i] = target_va + (i+1)*K1          -> pointer into this image (+slide)
    B) import    : enc[j] = got_slot_va + (j+1)*K2        -> *got_slot (alias of a normal import)
    C) by-name   : slot[k] = dlsym-like lookup of name[k] in dylib #ordinal via the dyld shared cache
                   names are stored in __data as one blob, byte cipher c[n] = p[n] + A + B*n (mod 256)
K1/K2/A/B are recovered from the data alone (constraint search), no code is executed.
"""
import struct, bisect, collections, re
from .macho import Image
from . import sysnames

M64 = (1 << 64) - 1


def bl_targets(im):
    t0, ts = im.sec('__text')
    ws = struct.unpack('<%dI' % (ts // 4), im.read(t0, ts))
    out = set()
    for k, u in enumerate(ws):
        if (u & 0xFC000000) == 0x94000000:
            out.add(t0 + 4 * k + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4))
    return out


def runs(sorted_slots):
    g = [[sorted_slots[0]]]
    for s in sorted_slots[1:]:
        if s - g[-1][-1] == 8:
            g[-1].append(s)
        else:
            g.append([s])
    return g


def solve_linear(encs, candidates, valid, maxcheck=None):
    """enc[i] = t[i] + (i+1)*K, t[i] in valid. Try t[0] in candidates. Returns (K, score)."""
    best = (None, -1)
    n = len(encs) if maxcheck is None else min(len(encs), maxcheck)
    for t0 in candidates:
        K = (encs[0] - t0) & M64
        sc = 0
        for i in range(1, n):
            if ((encs[i] - (i + 1) * K) & M64) in valid:
                sc += 1
            elif i < 4:
                break
        if sc > best[1]:
            best = (K, sc)
            if sc == n - 1:
                break
    return best


def _signed(v):
    v &= M64
    return v - (1 << 64) if v >> 63 else v


def solve_interval(encs, lo, hi, score_set, align=4):
    """enc[i] = t[i] + (i+1)*K with lo <= t[i] < hi (all i).  Eliminates K:
    t[i] = D[i] + (i+1)*t0, D[i] = enc[i] - (i+1)*enc[0] (small, signed).
    Intersect the per-i intervals for t0, then score survivors by membership in score_set."""
    n = len(encs)
    D = [_signed(encs[i] - (i + 1) * encs[0]) for i in range(n)]
    a, b = lo, hi - 1
    for i in range(1, n):
        m = i + 1
        a = max(a, -((D[i] - lo) // m))          # ceil((lo - D)/m)
        b = min(b, (hi - 1 - D[i]) // m)
        if a > b:
            return None, -1
    # candidate t0: t0 itself, or derived from slot 1/2 landing on a known function
    cands = set()
    for t in score_set:
        if a <= t <= b:
            cands.add(t)
        for i in (1, 2, 3):
            if i < n and (t - D[i]) % (i + 1) == 0:
                c0 = (t - D[i]) // (i + 1)
                if a <= c0 <= b:
                    cands.add(c0)
    best = (None, -1)
    for t0 in cands:
        if t0 % align:
            continue
        ts = [D[i] + (i + 1) * t0 for i in range(n)]
        if all(t % align == 0 for t in ts):
            sc = sum(t in score_set for t in ts)
            if sc > best[1]:
                best = (((encs[0] - t0) & M64), sc)
    return best


def find_name_blob(im, nnames, hint=None):
    """Search __data for a blob decrypting (c = p + A + B*n) to >= nnames '_ident\\0' names."""
    s = im.sections['__data']
    d = im.read(s[1], s[2])
    ident = set(b'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_')
    best = None
    order = range(len(d) - 64)
    if hint is not None and s[1] <= hint < s[1] + s[2]:
        h = hint - s[1]
        order = list(range(h, min(h + 64, len(d) - 64))) + [o for o in range(len(d) - 64) if not h <= o < h + 64]
    for off in order:
        A = (d[off] - 0x5f) & 255
        for p1 in b'_abcdefghijklmnopqrstuvwxyz':
            B = (d[off + 1] - p1 - A) & 255
            # decode a prefix and validate quickly
            ok = True
            for n in range(2, 12):
                c = (d[off + n] - A - B * n) & 255
                if c not in ident and c != 0:
                    ok = False
                    break
            if not ok:
                continue
            out = bytearray()
            n = 0
            while off + n < len(d) and n < 8192:
                out.append((d[off + n] - A - B * n) & 255)
                n += 1
            names = []
            pos = 0
            while True:
                e = out.find(b'\0', pos)
                if e < 0:
                    break
                nm = bytes(out[pos:e])
                if not re.fullmatch(rb'_[A-Za-z0-9_]{1,80}', nm):
                    break
                names.append(nm.decode())
                pos = e + 1
            if len(names) >= nnames and (best is None or len(names) > len(best[3])):
                best = (s[1] + off, A, B, names)
        if best:
            break
    return best


def recover(im, export_index=None):
    priv = im.private_stubs()
    slots = sorted(set(priv.values()))
    groups = runs(slots)
    t0, ts = im.sec('__text')
    funcs = set(im.functions) | bl_targets(im)
    text_ok = funcs
    got_bound = {va for va in im.binds}
    gotlo, gothi = min(got_bound), max(got_bound) + 8
    res = {'groups': [], 'stubs': {}}
    info = {}
    remaining = []
    for g in groups:
        encs = [im.u64(s) for s in g]
        n = len(g)
        K1, sc1 = solve_interval(encs, t0, t0 + ts, funcs) if n > 1 else (None, -1)
        K2, sc2 = solve_interval(encs, gotlo, gothi, got_bound, align=8) if n > 1 else (None, -1)
        if K2 is not None and sc2 == n:
            kind, K = 'import', K2
        elif K1 is not None and sc1 >= n * 0.5:
            kind, K = 'internal', K1
        else:
            kind, K = 'by_name', None
        res['groups'].append({'kind': kind, 'first_slot': hex(g[0]), 'count': n,
                              'K': hex(K) if K is not None else None})
        info[g[0]] = (kind, K, g)
    # by-name groups: decrypt names
    byname = [v for v in info.values() if v[0] == 'by_name']
    nb = sum(len(v[2]) for v in byname)
    hint = None
    if byname:
        hint = max(v[2][0] for v in byname) + 200 * 8
    blob = find_name_blob(im, nb, hint) if nb else None
    if blob:
        res['name_blob'] = {'va': hex(blob[0]), 'A': blob[1], 'B': blob[2], 'count': len(blob[3])}
    names_iter = iter(blob[3]) if blob else iter(())
    slot_info = {}
    for g0 in sorted(info):
        kind, K, g = info[g0]
        for i, s in enumerate(g):
            enc = im.u64(s)
            if kind == 'internal':
                t = (enc - (i + 1) * K) & M64
                slot_info[s] = {'kind': 'internal', 'target': hex(t)}
                slot_info[s].update(sysnames.describe_internal(im, t))
            elif kind == 'import':
                t = (enc - (i + 1) * K) & M64
                slot_info[s] = {'kind': 'import', 'got': hex(t), 'symbol': im.binds.get(t, ('?',))[0]}
            else:
                nm = next(names_iter, None)
                r = {'kind': 'by_name', 'symbol': nm}
                if export_index and nm:
                    r['library'] = export_index.get(nm)
                slot_info[s] = r
    for st, sl in sorted(priv.items()):
        r = dict(slot_info[sl]); r['slot'] = hex(sl)
        res['stubs'][hex(st)] = r
    res['counts'] = dict(collections.Counter(v['kind'] for v in res['stubs'].values()))
    return res


def stub_name(r):
    if r['kind'] in ('import', 'by_name'):
        return r.get('symbol') or 'unk'
    return r.get('name') or ('internal_%s' % r['target'][2:])


def annotate_alpha(im, res, export_index=None):
    """__stubs are emitted in symbol-name order (verified: 0 inversions over all known names in
    every sample). For internal (re-implemented) stubs, bound the original symbol name by the
    nearest known neighbours and list exported libSystem/libobjc names inside the bound."""
    seq = []
    for st in sorted(im.stubs):
        r = res['stubs'].get(hex(st))
        if r is None:
            seq.append((st, im.stub_name.get(st)))
        elif r['kind'] in ('import', 'by_name'):
            seq.append((st, r.get('symbol')))
        else:
            seq.append((st, None))
    names = sorted(export_index) if export_index else []
    import bisect as _b
    for k, (st, nm) in enumerate(seq):
        r = res['stubs'].get(hex(st))
        if r is None or r['kind'] != 'internal':
            continue
        lo = next((n for s, n in reversed(seq[:k]) if n), '')
        hi = next((n for s, n in seq[k + 1:] if n), '\x7f')
        r['name_after'] = lo
        r['name_before'] = hi
        if names:
            i, j = _b.bisect_right(names, lo), _b.bisect_left(names, hi)
            c = names[i:j]
            r['name_candidates_count'] = len(c)
            if len(c) <= 12:
                r['name_candidates'] = c
