"""Static decryption of Promon protected strings (no emulation).

Producer tree (identical shape in all 7 samples):
  root(buf):  str x0,[sp,#8]; add x1,sp,#4; str wzr,[sp,#4]; ldr x0,[sp,#8]; bl NODE      (pos = 0)
  NODE(buf,&pos): ordered list of `bl child` (children are NODEs, empty `ret` nodes or a byte leaf)
  byte leaf:  bl GEN ; ldr x8,[sp] ; ldr w1,[x8] ; [sxtb w0,w0] ; bl MIX ; strb w0,[buf,pos] ; pos++
  GEN:        mov w0,#k ; ret
  MIX(k,pos): one of ~5 CFF+MBA flattened functions per binary -> lifted symbolically (lift.py)
The tree is parsed from the instruction words; each MIX is lifted once to a closed form and
compiled to Python, then every string is evaluated: out[pos] = MIX(k, pos) & 0xff.
"""
import struct, collections, z3
from . import lift

ROOT_WORDS = (0xF90007E0, 0x910013E1, 0xB90007FF, 0xF94007E0)   # str x0,[sp,#8]; add x1,sp,#4; str wzr,[sp,#4]; ldr x0,[sp,#8]
RET = 0xD65F03C0


def _bl(u, pc):
    if (u & 0xFC000000) == 0x94000000:
        return pc + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)
    return None


def _gen_value(im, g):
    """mov w0,#imm ; ret   (movz / movn / orr-imm forms) -> 32-bit value or None"""
    u, u2 = im.u32(g), im.u32(g + 4)
    if u2 != RET:
        return None
    if (u & 0xFF80001F) == 0x52800000:           # movz w0
        return (((u >> 5) & 0xffff) << (16 * ((u >> 21) & 3))) & 0xffffffff
    if (u & 0xFF80001F) == 0x12800000:           # movn w0
        return (~(((u >> 5) & 0xffff) << (16 * ((u >> 21) & 3)))) & 0xffffffff
    if u == 0x2A1F03E0:                           # mov w0, wzr
        return 0
    if (u & 0xFF8003FF) == 0x320003E0:           # orr w0, wzr, #bitmask
        n = (u >> 22) & 1; immr = (u >> 16) & 63; imms = (u >> 10) & 63
        return _decode_bitmask(n, imms, immr, 32)
    return None


def _decode_bitmask(n, imms, immr, regsize):
    ln = (n << 6) | (~imms & 0x3f)
    length = ln.bit_length() - 1
    if length < 1:
        return None
    levels = (1 << length) - 1
    s = imms & levels; r = immr & levels
    esize = 1 << length
    welem = (1 << (s + 1)) - 1
    welem = ((welem >> r) | (welem << (esize - r))) & ((1 << esize) - 1)
    v = 0
    for i in range(regsize // esize):
        v |= welem << (i * esize)
    return v


class Extractor:
    def __init__(self, im, log=None):
        self.im = im
        t0, ts = im.sec('__text')
        self.t0, self.ts = t0, ts
        self.ws = struct.unpack('<%dI' % (ts // 4), im.read(t0, ts))
        self.memo = {}
        self.mixers = {}
        self.mixer_src = {}
        self.log = log or (lambda *a: None)

    def w(self, a):
        return self.ws[(a - self.t0) // 4]

    def roots(self):
        ws = self.ws
        out = []
        for k in range(3, len(ws) - 5):
            if ws[k] == ROOT_WORDS[0] and ws[k + 1] == ROOT_WORDS[1] and ws[k + 2] == ROOT_WORDS[2] and ws[k + 3] == ROOT_WORDS[3]:
                pc = self.t0 + 4 * (k + 4)
                node = _bl(ws[k + 4], pc)
                if node is not None:
                    # function start = 3 instructions before (sub sp; stp; add x29)
                    out.append((self.t0 + 4 * (k - 3), node))
        return out

    def node(self, f, depth=0):
        """-> list of (k_value_as_passed_in_w0, mixer) or None if f is not a producer node"""
        if f in self.memo:
            return self.memo[f]
        if depth > 200 or not (self.t0 <= f < self.t0 + self.ts):
            return None
        self.memo[f] = None          # recursion guard
        seq = []
        a = f
        pending = None               # (k) after a GEN call awaiting the mixer call
        xform = None
        for _ in range(64):
            u = self.w(a)
            if u == RET:
                break
            t = _bl(u, a)
            if t is not None:
                gv = _gen_value(self.im, t) if self.t0 <= t < self.t0 + self.ts else None
                if pending is None and gv is not None:
                    pending = gv; xform = None
                elif pending is not None:
                    k = pending
                    if xform == 'sxtb':
                        k = (k & 0xff) | (0xffffff00 if k & 0x80 else 0)
                    elif xform == 'uxtb':
                        k &= 0xff
                    seq.append((k, t))
                    pending = None
                else:
                    sub = self.node(t, depth + 1)
                    if sub is None:
                        return None
                    seq.extend(sub)
            elif pending is not None:
                if u == 0x13001C00:
                    xform = 'sxtb'
                elif u == 0x53001C00 or u == 0x12001C00:
                    xform = 'uxtb'
            a += 4
        else:
            return None
        if pending is not None:
            return None
        self.memo[f] = seq
        return seq

    def mixer(self, m):
        if m not in self.mixers:
            k = z3.BitVec('k', 32); p = z3.BitVec('p', 32)
            L = lift.Lifter(self.im)
            paths = L.run(m, [z3.ZeroExt(32, k), z3.ZeroExt(32, p)])
            f, src = lift.compile_paths(paths, ['k', 'p'], retbits=32)
            self.mixers[m] = f
            self.mixer_src[m] = (len(paths), src)
            self.log('  lifted mixer %#x: %d paths' % (m, len(paths)))
        return self.mixers[m]

    def extract(self):
        res = {}
        bad = []
        for root, n in self.roots():
            seq = self.node(n)
            if seq is None:
                bad.append(root)
                continue
            out = bytearray()
            for pos, (k, m) in enumerate(seq):
                try:
                    f = self.mixer(m)
                except lift.LiftError as e:
                    self.mixers[m] = None
                    f = None
                if f is None:
                    out = None
                    break
                out.append(f(k, pos) & 0xff)
            if out is None:
                bad.append(root)
                continue
            res[root] = {'node': n, 'len': len(seq), 'bytes': bytes(out),
                         'mixers': sorted({hex(m) for _, m in seq})}
        return res, bad


def text_of(b):
    """C string semantics: up to the first NUL."""
    z = b.find(b'\0')
    return b if z < 0 else b[:z]
