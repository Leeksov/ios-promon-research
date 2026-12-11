"""Locate crypto primitives and Promon crypto plumbing by version-independent signatures."""
import json, os, struct, collections, bisect
from . import configs, iat as _iat

DATA_SIGS = {
    'sha256_K': struct.pack('<4I', 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5),
    'sha512_K': struct.pack('<2Q', 0x428a2f98d728ae22, 0x7137449123ef65cd),
    'md5_T': struct.pack('<4I', 0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee),
    'crc32_table': struct.pack('<4I', 0x00000000, 0x77073096, 0xee0e612c, 0x990951ba),
    'aes_sbox': bytes([0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5]),
    'aes_inv_sbox': bytes([0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38]),
    'aes_Te0': struct.pack('<2I', 0xc66363a5, 0xf87c7c84),
    'aes_Te0_be': struct.pack('>2I', 0xc66363a5, 0xf87c7c84),
    'aes_Td0': struct.pack('<2I', 0x51f4a750, 0x7e416553),
    'chacha_sigma': b'expand 32-byte k',
    'chacha_tau': b'expand 16-byte k',
    'base64_alphabet': b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
    'zlib_version': b'1.2.12\0',
    'sha256_H0': struct.pack('<2I', 0x6a09e667, 0xbb67ae85),
    'xxh64_primes': struct.pack('<Q', 0x9E3779B185EBCA87),
}
CODE_CONSTS = {
    0x6a09e667: 'sha256_H0', 0xbb67ae85: 'sha256_H1', 0x428a2f98: 'sha256_K0',
    0x67452301: 'md5/sha1_A', 0xefcdab89: 'md5/sha1_B', 0xc3d2e1f0: 'sha1_E', 0x5a827999: 'sha1_K0',
    0xd76aa478: 'md5_T0', 0x61707865: 'salsa/chacha_sigma0 (expa)', 0x3320646e: 'sigma1 (nd 3)',
    0x9E3779B185EBCA87: 'xxh64_P1', 0xC2B2AE3D27D4EB4F: 'xxh64_P2', 0x165667B19E3779F9: 'xxh64_P3',
    0x85EBCA77C2B2AE63: 'xxh64_P4', 0x27D4EB2F165667C5: 'xxh64_P5',
    0x9E3779B1: 'xxh32_P1', 0x85EBCA77: 'xxh32_P2', 0xC2B2AE3D: 'xxh32_P3',
    0xedb88320: 'crc32_poly', 0x82f63b78: 'crc32c_poly', 0x01000193: 'fnv1a32_prime',
    0x811c9dc5: 'fnv1a32_basis', 0x100000001b3: 'fnv1a64_prime', 0xcbf29ce484222325: 'fnv1a64_basis',
    0x5bd1e995: 'murmur2_m', 0xcc9e2d51: 'murmur3_c1', 0x1b873593: 'murmur3_c2', 0x6b43a9b5: 'siphash?',
    0x736f6d6570736575: 'siphash_v0', 0x646f72616e646f6d: 'siphash_v1',
}


def _const_sets(im, ws, t0):
    """per function: 32/64-bit immediates built with movz/movn + movk chains."""
    out = collections.defaultdict(set)
    regs = {}
    for k, u in enumerate(ws):
        pc = t0 + 4 * k
        rd = u & 31
        sf = u >> 31
        if (u & 0x7F800000) == 0x52800000:        # movz
            hw = (u >> 21) & 3; regs[rd] = (((u >> 5) & 0xffff) << (16 * hw), sf, pc)
        elif (u & 0x7F800000) == 0x12800000:      # movn
            hw = (u >> 21) & 3; v = ~(((u >> 5) & 0xffff) << (16 * hw)) & ((1 << (64 if sf else 32)) - 1)
            regs[rd] = (v, sf, pc)
        elif (u & 0x7F800000) == 0x72800000 and rd in regs:   # movk
            hw = (u >> 21) & 3; v, s, p0 = regs[rd]
            v = (v & ~(0xffff << (16 * hw))) | (((u >> 5) & 0xffff) << (16 * hw))
            regs[rd] = (v, s, p0)
            if v in CODE_CONSTS:
                out[CODE_CONSTS[v]].add(p0)
        else:
            if rd in regs and (u & 0x1F000000) not in (0x14000000,):
                regs.pop(rd, None)
    return out


def _ror_funcs(im, ws, t0):
    """functions using 32-bit rotates (extr/ror imm) -> set of amounts"""
    out = collections.defaultdict(collections.Counter)
    for k, u in enumerate(ws):
        if (u & 0xFFE00000) == 0x13800000 and ((u >> 5) & 31) == ((u >> 16) & 31):   # extr w (ror)
            amt = (u >> 10) & 63
            out[im.func_of(t0 + 4 * k)][amt] += 1
        elif (u & 0x9F000000) == 0x0A000000 and ((u >> 22) & 3) == 3:            # logical op, ROR shifted reg (32-bit)
            out[im.func_of(t0 + 4 * k)][(u >> 10) & 63] += 1
    return out


def run(im, outdir, log, strs=None):
    t0, ws = configs._words(im)
    res = {'sample': im.name, 'data_signatures': {}, 'code_constants': {}, 'rotation_cores': {}, 'promon': {}}
    for seg, sn, a, s, o, fl, r1 in im.sectlist:
        if seg == '__PAGEZERO' or s == 0 or sn in ('__bss', '__common'):
            continue
        d = im.read(a, s)
        for name, pat in DATA_SIGS.items():
            p = d.find(pat)
            while p >= 0:
                res['data_signatures'].setdefault(name, []).append('%s,%s+%#x = %#x' % (seg, sn, p, a + p))
                p = d.find(pat, p + 1)
                if len(res['data_signatures'][name]) > 8:
                    break
    cs = _const_sets(im, ws, t0)
    for name, pcs in sorted(cs.items()):
        funcs = sorted({im.func_of(p) for p in pcs})
        res['code_constants'][name] = [hex(f) for f in funcs][:20]
    rf = _ror_funcs(im, ws, t0)
    for f, c in rf.items():
        am = set(c)
        if {25, 23, 19, 14} <= am:
            res['rotation_cores'].setdefault('salsa20_core (ror 25/23/19/14)', []).append(hex(f))
        if {16, 20, 24, 25} <= am:
            res['rotation_cores'].setdefault('chacha20_core (ror 16/20/24/25)', []).append(hex(f))
        if {2, 13, 22} <= am and {6, 11, 25} <= am:
            res['rotation_cores'].setdefault('sha256_compress (ror 2/13/22/6/11/25)', []).append(hex(f))
    # promon plumbing
    P = res['promon']
    try:
        P['whitebox_block_functions'] = [{k: hex(v) for k, v in b.items()} for b in configs.find_block_functions(im)]
        P['whitebox_table_generators'] = sorted({hex(g['generator']) for g in configs.find_table_generators(im)})
        P['whitebox_table_ctor'] = sorted({hex(g['ctor']) for g in configs.find_table_generators(im)})
    except Exception as e:
        P['whitebox_error'] = str(e)
    # syscall trampoline: 'svc #0x80 ; ret' outside __text, pointer stored by a tiny CFF setter
    for seg, sn, a, s, o, fl, r1 in im.sectlist:
        if seg == '__TEXT' and sn != '__text':
            d = im.read(a, s)
            p = d.find(struct.pack('<2I', 0xD4001001, 0xD65F03C0))
            if p >= 0 and (a + p) % 4 == 0:
                P['syscall_trampoline'] = '%#x (%s)' % (a + p, sn)
    # wrappers: mov x16,#n ; stp x17,x30,[sp,#-16]! ; adrp x17 ; add x17 ; ldr x17,[x17] ; blr x17
    nwr = 0; ptr = collections.Counter()
    for k in range(len(ws) - 6):
        if ws[k + 1] == 0xA9BF7BF1 and (ws[k + 2] & 0x9F00001F) == 0x90000011 and ws[k + 4] == 0xF9400231 and ws[k + 5] == 0xD63F0220:
            nwr += 1
            pc = t0 + 4 * (k + 2); u = ws[k + 2]
            imm = (((u >> 5) & 0x7FFFF) << 2) | ((u >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            ptr[(pc & ~0xfff) + (imm << 12) + ((ws[k + 3] >> 10) & 0xfff)] += 1
    P['syscall_wrappers'] = nwr
    P['syscall_trampoline_ptr'] = hex(ptr.most_common(1)[0][0]) if ptr else None
    json.dump(res, open(os.path.join(outdir, 'primitives.json'), 'w'), indent=1)
    log('primitives: %d data sigs, %d const groups, rot cores %s' % (len(res['data_signatures']), len(res['code_constants']), list(res['rotation_cores'])))
    return res
