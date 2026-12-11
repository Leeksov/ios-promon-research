"""Instruction classes added to lift.Lifter (research/crypto3). Installed by lift.py at import time.

Scalar: adc/adcs/sbc/sbcs/ngc/ngcs, rbit/rev/rev16/rev32/clz/cls, smsubl/umsubl/smnegl/umnegl,
        load literal (ldr/ldrsw), acquire/release + exclusive loads/stores (ldar*, ldapr*, ldxr*, ldaxr*,
        stlr*, stxr*, stlxr*, ldxp/ldaxp/stxp/stlxp), non-temporal and unprivileged forms (ldnp/stnp,
        ldtr*/sttr*), LSE atomics (ldadd/ldclr/ldeor/ldset/ld{s,u}{max,min}, st* aliases, swp, cas, casp
        excluded), mrs/msr NZCV, cfinv.
Vector (AdvSIMD integer subset seen in Promon code): movi/mvni, dup (element/general), ins/mov element,
        umov/smov (lift.py), add/sub/mul/neg/not/and/orr/eor/bic/orn, cnt, addv, rev16/32/64, ext,
        ushr/sshr/shl, xtn, zip1/2, uzp1/2, trn1/2, tbl, cmeq/cmhi/cmhs/cmgt/cmge (register and #0),
        ld1/st1 (1-4 registers, no lane form), ldr/str/ldp/stp/ldur/stur q/d/s/h/b, fmov gp<->fp.
Everything is exact on concrete values and on z3 bit-vectors (tests/test_lift_props.py checks both
against Unicorn).
"""
import re
import z3
from capstone import arm64_const as A
# helpers from lift.py are bound by install() (lift.py imports this module at its end; no circular import)
LiftError = is_c = bv = simp = trunc = zext64 = sext = op2 = _REG = _VREG = None

M64 = (1 << 64) - 1


def _mask(bits):
    return (1 << bits) - 1


def _not(v, bits):
    return (~v) & _mask(bits) if is_c(v) else ~bv(v, bits)


def _carry_bv(c, bits):
    if isinstance(c, bool):
        return int(c)
    return z3.If(c, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))


def add_with_carry(a, b, c, bits):
    """AArch64 AddWithCarry; c is bool or z3 Bool. Returns (result, (n, z, c, v))."""
    if is_c(a) and is_c(b) and isinstance(c, bool):
        m = _mask(bits)
        res = (a + b + int(c)) & m
        n = bool(res >> (bits - 1)); z = res == 0
        cc = (a & m) + (b & m) + int(c) > m
        sa, sb = a >> (bits - 1) & 1, b >> (bits - 1) & 1
        v = sa == sb and (res >> (bits - 1)) != sa
        return res, (n, z, cc, v)
    A_, B_ = bv(a, bits), bv(b, bits)
    C1 = _carry_bv(c, bits + 1)
    C1 = C1 if not is_c(C1) else z3.BitVecVal(C1, bits + 1)
    wide = z3.ZeroExt(1, A_) + z3.ZeroExt(1, B_) + C1
    res = z3.Extract(bits - 1, 0, wide)
    n = z3.Extract(bits - 1, bits - 1, res) == 1
    sa = z3.Extract(bits - 1, bits - 1, A_); sb = z3.Extract(bits - 1, bits - 1, B_)
    return simp(res), (n, res == 0, z3.Extract(bits, bits, wide) == 1, z3.And(sa == sb, z3.Extract(bits - 1, bits - 1, res) != sa))


def _bytes_rev(v, bits, chunk):
    """reverse bytes inside every `chunk`-bit container"""
    if is_c(v):
        out = 0
        for c0 in range(0, bits, chunk):
            part = (v >> c0) & _mask(chunk)
            r = int.from_bytes(part.to_bytes(chunk // 8, 'little'), 'big')
            out |= r << c0
        return out
    x = bv(v, bits)
    parts = []
    for c0 in range(0, bits, chunk):
        bs = [z3.Extract(c0 + 8 * k + 7, c0 + 8 * k, x) for k in range(chunk // 8)]
        parts.append(z3.Concat(*bs) if len(bs) > 1 else bs[0])      # first (lowest) byte becomes highest
    return simp(z3.Concat(*reversed(parts)) if len(parts) > 1 else parts[0])


def _rbit(v, bits):
    if is_c(v):
        return int(bin(v & _mask(bits))[2:].zfill(bits)[::-1], 2)
    x = bv(v, bits)
    return simp(z3.Concat(*[z3.Extract(i, i, x) for i in range(bits)]))


def _clz(v, bits):
    if is_c(v):
        v &= _mask(bits)
        return bits - v.bit_length()
    x = bv(v, bits)
    r = z3.BitVecVal(bits, bits)
    for i in range(bits):                       # highest set bit wins (last If applied is bit bits-1)
        r = z3.If(z3.Extract(i, i, x) == 1, z3.BitVecVal(bits - 1 - i, bits), r)
    return r


def _cls(v, bits):
    if is_c(v):
        v &= _mask(bits)
        s = v >> (bits - 1)
        n = 0
        for i in range(bits - 2, -1, -1):
            if (v >> i) & 1 == s:
                n += 1
            else:
                break
        return n
    x = bv(v, bits)
    y = z3.Extract(bits - 1, 1, x) ^ z3.Extract(bits - 2, 0, x)      # bits-1 wide
    r = z3.BitVecVal(bits - 1, bits)
    for i in range(bits - 1):
        r = z3.If(z3.Extract(i, i, y) == 1, z3.BitVecVal(bits - 2 - i, bits), r)
    return r


_LDST_SIZE = {'b': 1, 'h': 2}


def _acc_size(mn, regbits):
    m = mn
    for suf in ('b', 'h'):
        if m.endswith(suf) and not m.endswith(('sb', 'sh')):
            return _LDST_SIZE[suf]
    return regbits // 8


def _ite_bytes(self, c, new, old, size):
    if c is True:
        return new
    if c is False:
        return old
    return z3.If(c, bv(new, 8 * size), bv(old, 8 * size))


_ATOM = re.compile(r'^(ld|st)(add|clr|eor|set|smax|smin|umax|umin)(a|al|l)?(b|h)?$')
_SWP = re.compile(r'^swp(a|al|l)?(b|h)?$')
_CAS = re.compile(r'^cas(a|al|l)?(b|h)?$')
_EXCL_LD = re.compile(r'^(ldxr|ldaxr|ldar|ldapr|ldlar|ldapur)(b|h)?$')
_EXCL_ST = re.compile(r'^(stxr|stlxr)(b|h)?$')
_REL_ST = re.compile(r'^(stlr|stllr|stlur)(b|h)?$')
_UNPRIV = {'ldtr': 'ldr', 'ldtrb': 'ldrb', 'ldtrh': 'ldrh', 'ldtrsb': 'ldrsb', 'ldtrsh': 'ldrsh', 'ldtrsw': 'ldrsw',
           'sttr': 'str', 'sttrb': 'strb', 'sttrh': 'strh', 'ldnp': 'ldp', 'stnp': 'stp',
           'ldapursw': 'ldursw', 'ldapursb': 'ldursb', 'ldapursh': 'ldursh'}


def _rmw(op, old, v, bits):
    if op == 'add':
        return op2(lambda x, y: x + y, old, v, bits)
    if op == 'clr':
        return op2(lambda x, y: x & y, old, _not(v, bits), bits)
    if op == 'eor':
        return op2(lambda x, y: x ^ y, old, v, bits)
    if op == 'set':
        return op2(lambda x, y: x | y, old, v, bits)
    signed = op[0] == 's'; mx = op[1:] == 'max'
    if is_c(old) and is_c(v):
        a, b = old & _mask(bits), v & _mask(bits)
        if signed:
            sa = a - (1 << bits) if a >> (bits - 1) else a; sb = b - (1 << bits) if b >> (bits - 1) else b
            return a if ((sa >= sb) if mx else (sa <= sb)) else b
        return a if ((a >= b) if mx else (a <= b)) else b
    A_, B_ = bv(old, bits), bv(v, bits)
    if signed:
        c = A_ >= B_ if mx else A_ <= B_
    else:
        c = z3.UGE(A_, B_) if mx else z3.ULE(A_, B_)
    return z3.If(c, A_, B_)


def step_ext(self, st, ins, mn, ops):
    n = len(ops)
    # ---- add/sub with carry ---------------------------------------------------------------------
    if mn in ('adc', 'adcs', 'sbc', 'sbcs', 'ngc', 'ngcs'):
        if st.f is None:
            raise LiftError('flags undefined')
        bits = _REG[ops[0].reg][1]
        if mn.startswith('ngc'):
            a, b = 0, self.opval(st, ops[1], bits)
        else:
            a, b = self.opval(st, ops[1], bits), self.opval(st, ops[2], bits)
        if mn[0] in 'sn':
            b = _not(b, bits)
        res, f = add_with_carry(a, b, st.f[2], bits)
        if mn.endswith('s'):
            st.f = f
        self.set(st, ops[0].reg, res)
        return True
    if mn == 'cfinv':
        if st.f is None:
            raise LiftError('flags undefined')
        nn, z, c, v = st.f
        st.f = (nn, z, (not c) if isinstance(c, bool) else z3.Not(c), v)
        return True
    # ---- bit manipulation -----------------------------------------------------------------------
    if mn in ('rbit', 'rev', 'rev16', 'rev32', 'rev64', 'clz', 'cls') and ops[0].reg in _REG:
        bits = _REG[ops[0].reg][1]
        v = self.opval(st, ops[1], bits)
        if mn == 'rbit':
            r = _rbit(v, bits)
        elif mn in ('rev', 'rev64'):
            r = _bytes_rev(v, bits, bits)
        elif mn == 'rev16':
            r = _bytes_rev(v, bits, 16)
        elif mn == 'rev32':
            r = _bytes_rev(v, bits, 32)
        elif mn == 'clz':
            r = _clz(v, bits)
        else:
            r = _cls(v, bits)
        self.set(st, ops[0].reg, r)
        return True
    # ---- long multiply-subtract / negate --------------------------------------------------------
    if mn in ('smsubl', 'umsubl', 'smnegl', 'umnegl'):
        a = self.opval(st, ops[1], 32); b = self.opval(st, ops[2], 32)
        if mn[0] == 's':
            a, b = sext(a, 32, 64), sext(b, 32, 64)
        else:
            a, b = zext64(a, 32), zext64(b, 32)
        p = op2(lambda x, y: x * y, a, b, 64)
        acc = self.opval(st, ops[3], 64) if mn.endswith('subl') else 0
        self.set(st, ops[0].reg, op2(lambda x, y: x - y, acc, p, 64))
        return True
    # ---- NZCV system register -------------------------------------------------------------------
    if mn in ('mrs', 'msr') and 'nzcv' in ins.op_str:
        if mn == 'mrs':
            if st.f is None:
                raise LiftError('flags undefined')
            v = 0
            parts = []
            for k, f in enumerate(st.f):
                if isinstance(f, bool):
                    v |= int(f) << (31 - k)
                else:
                    parts.append(z3.If(f, z3.BitVecVal(1 << (31 - k), 64), z3.BitVecVal(0, 64)))
            r = v
            for p in parts:
                r = op2(lambda x, y: x | y, r, p, 64)
            self.set(st, ops[0].reg, r)
        else:
            v = self.get(st, ops[1].reg)
            st.f = tuple(bool((v >> (31 - k)) & 1) if is_c(v) else (z3.Extract(31 - k, 31 - k, bv(v, 64)) == 1) for k in range(4))
        return True
    # ---- loads/stores ---------------------------------------------------------------------------
    if mn in _UNPRIV:
        return self.step(st, ins, _UNPRIV[mn], ops) or True
    if mn in ('ldr', 'ldrsw') and n == 2 and ops[1].type == A.ARM64_OP_IMM and ops[0].reg in _REG:     # literal
        bits = _REG[ops[0].reg][1]
        v = self.load(st, ops[1].imm, 4 if mn == 'ldrsw' else bits // 8)
        self.set(st, ops[0].reg, sext(v, 32, 64) if mn == 'ldrsw' else v)
        return True
    if mn == 'prfm':
        return True
    m = _EXCL_LD.match(mn)
    if m and ops[0].reg in _REG:
        bits = _REG[ops[0].reg][1]
        size = _acc_size(mn, bits)
        addr, _ = self.addr_of(st, ops[-1], ins)
        self.set(st, ops[0].reg, self.load(st, addr, size))
        return True
    if mn in ('ldxp', 'ldaxp', 'stxp', 'stlxp'):
        if mn.startswith('ld'):
            bits = _REG[ops[0].reg][1]; size = bits // 8
            addr, _ = self.addr_of(st, ops[2], ins)
            self.set(st, ops[0].reg, self.load(st, addr, size))
            self.set(st, ops[1].reg, self.load(st, op2(lambda x, y: x + y, addr, size, 64), size))
        else:
            bits = _REG[ops[1].reg][1]; size = bits // 8
            addr, _ = self.addr_of(st, ops[3], ins)
            for k, r in enumerate((ops[1].reg, ops[2].reg)):
                self.store(st, op2(lambda x, y: x + y, addr, k * size, 64), self.get(st, r) if _REG[r][0] != 'zr' else 0, size)
            self.set(st, ops[0].reg, 0)
        return True
    m = _EXCL_ST.match(mn)
    if m:
        bits = _REG[ops[1].reg][1]
        size = _acc_size(mn, bits)
        addr, _ = self.addr_of(st, ops[2], ins)
        self.store(st, addr, trunc(self.get(st, ops[1].reg), 8 * size) if _REG[ops[1].reg][0] != 'zr' else 0, size)
        self.set(st, ops[0].reg, 0)                                      # exclusive store always succeeds
        return True
    m = _REL_ST.match(mn)
    if m:
        bits = _REG[ops[0].reg][1]
        size = _acc_size(mn, bits)
        addr, _ = self.addr_of(st, ops[1], ins)
        self.store(st, addr, trunc(self.get(st, ops[0].reg), 8 * size) if _REG[ops[0].reg][0] != 'zr' else 0, size)
        return True
    m = _ATOM.match(mn)
    if m:
        kind, op, _, sz = m.groups()
        if kind == 'st':                 # st<op> Rs, [Xn]  ==  ld<op> Rs, zr, [Xn]
            rs, rt, mop = ops[0].reg, None, ops[1]
        else:
            rs, rt, mop = ops[0].reg, ops[1].reg, ops[2]
        bits = _REG[rs][1]
        size = _LDST_SIZE.get(sz, bits // 8); vb = 8 * size
        addr, _ = self.addr_of(st, mop, ins)
        old = self.load(st, addr, size)
        v = trunc(self.get(st, rs), vb) if vb < 64 else self.get(st, rs)
        self.store(st, addr, _rmw(op, old, v, vb), size)
        if rt is not None:
            self.set(st, rt, old)
        return True
    m = _SWP.match(mn)
    if m:
        sz = m.group(2)
        bits = _REG[ops[0].reg][1]; size = _LDST_SIZE.get(sz, bits // 8); vb = 8 * size
        addr, _ = self.addr_of(st, ops[2], ins)
        old = self.load(st, addr, size)
        v = self.get(st, ops[0].reg)
        self.store(st, addr, trunc(v, vb) if vb < 64 else v, size)
        self.set(st, ops[1].reg, old)
        return True
    m = _CAS.match(mn)
    if m:
        sz = m.group(2)
        bits = _REG[ops[0].reg][1]; size = _LDST_SIZE.get(sz, bits // 8); vb = 8 * size
        addr, _ = self.addr_of(st, ops[2], ins)
        old = self.load(st, addr, size)
        cmpv = self.get(st, ops[0].reg); new = self.get(st, ops[1].reg)
        cmpv = trunc(cmpv, vb) if vb < 64 else cmpv
        new = trunc(new, vb) if vb < 64 else new
        if is_c(old) and is_c(cmpv):
            c = (old & _mask(vb)) == (cmpv & _mask(vb))
        else:
            c = simp(bv(old, vb) == bv(cmpv, vb)) if False else (bv(old, vb) == bv(cmpv, vb))
        self.store(st, addr, _ite_bytes(self, c, new, old, size), size)
        self.set(st, ops[0].reg, old)
        return True
    return False


# ==================================================================================================
# AdvSIMD
# ==================================================================================================
_ARR = {'16b': (8, 16), '8b': (8, 8), '8h': (16, 8), '4h': (16, 4), '4s': (32, 4), '2s': (32, 2), '2d': (64, 2), '1d': (64, 1)}


def _arrs(ins):
    return re.findall(r'\.(16b|8b|8h|4h|4s|2s|2d|1d)\b', ins.op_str)


def _elems(self, v, ew, n):
    return [self.extract(v, ew * k + ew - 1, ew * k) for k in range(n)]


def _vreg(op):
    return _VREG[op.reg][0]


def _lanewise(self, st, ins, ops, f, ew, n, nsrc=2):
    srcs = [_elems(self, self.vget(st, _vreg(o)), ew, n) for o in ops[1:1 + nsrc]]
    res = [f(*xs) for xs in zip(*srcs)]
    self.vset(st, _vreg(ops[0]), self.concat_le([trunc(r, ew) if not is_c(r) else r & _mask(ew) for r in res], ew), ew * n)


def _ucmp(op, a, b, ew):
    if is_c(a) and is_c(b):
        m = _mask(ew)
        if op in ('cmgt', 'cmge', 'cmlt', 'cmle'):
            sa = a - (1 << ew) if a >> (ew - 1) else a; sb = b - (1 << ew) if b >> (ew - 1) else b
            r = {'cmgt': sa > sb, 'cmge': sa >= sb, 'cmlt': sa < sb, 'cmle': sa <= sb}[op]
        else:
            r = {'cmeq': a == b, 'cmhi': a > b, 'cmhs': a >= b, 'cmtst': (a & b) != 0}[op]
        return m if r else 0
    A_, B_ = bv(a, ew), bv(b, ew)
    c = {'cmeq': A_ == B_, 'cmhi': z3.UGT(A_, B_), 'cmhs': z3.UGE(A_, B_), 'cmgt': A_ > B_, 'cmge': A_ >= B_,
         'cmlt': A_ < B_, 'cmle': A_ <= B_, 'cmtst': (A_ & B_) != 0}[op]
    return z3.If(c, z3.BitVecVal(_mask(ew), ew), z3.BitVecVal(0, ew))


def _popcnt8(x):
    if is_c(x):
        return bin(x & 0xff).count('1')
    s = z3.BitVecVal(0, 8)
    for i in range(8):
        s = s + z3.ZeroExt(7, z3.Extract(i, i, bv(x, 8)))
    return s


def step_vec_ext(self, st, ins, mn, ops):
    n = len(ops)
    arr = _arrs(ins)
    op_s = ins.op_str
    vops = [o for o in ops if o.type == A.ARM64_OP_REG and o.reg in _VREG]
    # ---- moves of immediates ----
    if mn in ('movi', 'mvni') and arr:
        ew, n = _ARR[arr[0]]
        imm = ops[1].imm & M64
        if ew == 64 and n == 2 or arr[0] == '1d':
            el = imm
        else:
            el = imm & _mask(ew)
            if ops[1].shift.type == A.ARM64_SFT_LSL and ops[1].shift.value:
                el = (el << ops[1].shift.value) & _mask(ew)
            elif ops[1].shift.type == A.ARM64_SFT_MSL:
                sh = ops[1].shift.value
                el = ((el << sh) | _mask(sh)) & _mask(ew)
        if mn == 'mvni':
            el = (~el) & _mask(ew)
        self.vset(st, _vreg(ops[0]), self.concat_le([el] * n, ew), ew * n)
        return True
    if mn == 'movi' and not arr and ops[0].reg in _VREG:       # movi d0, #imm64
        self.vset(st, _vreg(ops[0]), ops[1].imm & M64, 64)
        return True
    # ---- fmov gp <-> fp (fp -> gp is in lift.step_vec) ----
    if mn == 'fmov' and n == 2 and ops[0].reg in _VREG and ops[1].type == A.ARM64_OP_REG and ops[1].reg in _REG:
        i, w = _VREG[ops[0].reg]
        v = self.get(st, ops[1].reg)
        if '.d[1]' in op_s:
            old = self.vget(st, i)
            self.vset(st, i, self.concat_le([self.extract(old, 63, 0), trunc(v, 64) if not is_c(v) else v], 64), 128)
        else:
            self.vset(st, i, trunc(v, w) if not is_c(v) else v & _mask(w), w)
        return True
    if mn == 'fmov' and n == 2 and ops[0].reg in _VREG and ops[1].type == A.ARM64_OP_REG and ops[1].reg in _VREG:
        i, w = _VREG[ops[0].reg]
        self.vset(st, i, trunc(self.vget(st, _vreg(ops[1])), w), w)
        return True
    # ---- dup / ins ----
    if mn == 'dup' and arr and len(arr) >= 1:
        ew, nn = _ARR[arr[0]]
        if ops[1].reg in _REG:
            el = trunc(self.get(st, ops[1].reg), ew) if ew < 64 else self.get(st, ops[1].reg)
        else:
            ew2 = {'b': 8, 'h': 16, 's': 32, 'd': 64}[re.search(r'v\d+\.([bhsd])\[', op_s).group(1)]
            el = self.extract(self.vget(st, _vreg(ops[1])), ew2 * ops[1].vector_index + ew2 - 1, ew2 * ops[1].vector_index)
        self.vset(st, _vreg(ops[0]), self.concat_le([el] * nn, ew), ew * nn)
        return True
    if mn in ('dup', 'mov') and not arr and n == 2 and ops[0].reg in _VREG and ops[0].vector_index == -1 \
            and ops[1].type == A.ARM64_OP_REG and ops[1].reg in _VREG and ops[1].vector_index != -1:   # dup/mov d0, v1.d[1]
        i, w = _VREG[ops[0].reg]
        idx = ops[1].vector_index
        self.vset(st, i, self.extract(self.vget(st, _vreg(ops[1])), w * idx + w - 1, w * idx), w)
        return True
    if mn in ('ins', 'mov') and ops[0].reg in _VREG and ops[0].vector_index != -1:
        ew = {'b': 8, 'h': 16, 's': 32, 'd': 64}[re.search(r'v\d+\.([bhsd])\[', op_s).group(1)]
        di = ops[0].vector_index
        if ops[1].reg in _REG:
            el = self.get(st, ops[1].reg)
            el = trunc(el, ew) if ew < 64 else el
        else:
            si = ops[1].vector_index
            el = self.extract(self.vget(st, _vreg(ops[1])), ew * si + ew - 1, ew * si)
        old = _elems(self, self.vget(st, _vreg(ops[0])), ew, 128 // ew)
        old[di] = el
        self.vset(st, _vreg(ops[0]), self.concat_le(old, ew), 128)
        return True
    if mn == 'mov' and arr and len(vops) == 2:                 # mov v0.16b, v1.16b (orr alias)
        ew, nn = _ARR[arr[0]]
        self.vset(st, _vreg(ops[0]), trunc(self.vget(st, _vreg(ops[1])), ew * nn), ew * nn)
        return True
    # ---- lane-wise arithmetic / logic ----
    LOG = {'and': lambda a, b, w: op2(lambda x, y: x & y, a, b, w), 'orr': lambda a, b, w: op2(lambda x, y: x | y, a, b, w),
           'eor': lambda a, b, w: op2(lambda x, y: x ^ y, a, b, w), 'bic': lambda a, b, w: op2(lambda x, y: x & y, a, _not(b, w), w),
           'orn': lambda a, b, w: op2(lambda x, y: x | y, a, _not(b, w), w), 'add': lambda a, b, w: op2(lambda x, y: x + y, a, b, w),
           'sub': lambda a, b, w: op2(lambda x, y: x - y, a, b, w), 'mul': lambda a, b, w: op2(lambda x, y: x * y, a, b, w)}
    if mn in LOG and arr and len(vops) == 3:
        ew, nn = _ARR[arr[0]]
        _lanewise(self, st, ins, ops, lambda a, b: LOG[mn](a, b, ew), ew, nn)
        return True
    if mn in ('add', 'sub') and not arr and len(vops) == 3 and _VREG[ops[0].reg][1] == 64:     # add d0, d1, d2
        a, b = trunc(self.vget(st, _vreg(ops[1])), 64), trunc(self.vget(st, _vreg(ops[2])), 64)
        self.vset(st, _vreg(ops[0]), LOG[mn](a, b, 64), 64)
        return True
    if mn in ('orr', 'bic') and arr and len(vops) == 1 and ops[1].type == A.ARM64_OP_IMM:   # orr v0.4s, #imm, lsl #8
        ew, nn = _ARR[arr[0]]
        imm = ops[1].imm & _mask(ew)
        if ops[1].shift.type == A.ARM64_SFT_LSL and ops[1].shift.value:
            imm = (imm << ops[1].shift.value) & _mask(ew)
        f = (lambda a: op2(lambda x, y: x | y, a, imm, ew)) if mn == 'orr' else (lambda a: op2(lambda x, y: x & y, a, (~imm) & _mask(ew), ew))
        el = _elems(self, self.vget(st, _vreg(ops[0])), ew, nn)
        self.vset(st, _vreg(ops[0]), self.concat_le([f(x) for x in el], ew), ew * nn)
        return True
    if mn in ('not', 'mvn', 'neg') and arr and len(vops) == 2:
        ew, nn = _ARR[arr[0]]
        if mn == 'neg':
            _lanewise(self, st, ins, ops, lambda a: op2(lambda x, y: y - x, a, 0, ew), ew, nn, 1)
        else:
            _lanewise(self, st, ins, ops, lambda a: _not(a, ew), ew, nn, 1)
        return True
    if mn in ('cmeq', 'cmhi', 'cmhs', 'cmgt', 'cmge', 'cmlt', 'cmle', 'cmtst') and arr:
        ew, nn = _ARR[arr[0]]
        if len(vops) == 3:
            _lanewise(self, st, ins, ops, lambda a, b: _ucmp(mn, a, b, ew), ew, nn)
        else:
            _lanewise(self, st, ins, ops, lambda a: _ucmp(mn, a, 0, ew), ew, nn, 1)
        return True
    if mn == 'cnt' and arr:
        ew, nn = _ARR[arr[0]]
        _lanewise(self, st, ins, ops, _popcnt8, 8, nn, 1)
        return True
    if mn in ('addv', 'uaddlv') and arr:
        ew, nn = _ARR[arr[0]]
        el = _elems(self, self.vget(st, _vreg(ops[1])), ew, nn)
        ow = _VREG[ops[0].reg][1]
        acc = 0
        for x in el:
            acc = op2(lambda a, b: a + b, acc, zext64(x, ew) if not is_c(x) else x, 64)
        self.vset(st, _vreg(ops[0]), trunc(acc, ow), ow)
        return True
    if mn in ('rev16', 'rev32', 'rev64') and arr:
        ew, nn = _ARR[arr[0]]
        cont = int(mn[3:])
        el = _elems(self, self.vget(st, _vreg(ops[1])), ew, nn)
        per = cont // ew
        out = []
        for g in range(0, nn, per):
            out += list(reversed(el[g:g + per]))
        self.vset(st, _vreg(ops[0]), self.concat_le(out, ew), ew * nn)
        return True
    if mn == 'ext' and arr:
        ew, nn = _ARR[arr[0]]
        nb = nn                                      # 16b or 8b
        a = _elems(self, self.vget(st, _vreg(ops[1])), 8, nb)
        b = _elems(self, self.vget(st, _vreg(ops[2])), 8, nb)
        k = ops[3].imm
        self.vset(st, _vreg(ops[0]), self.concat_le((a + b)[k:k + nb], 8), 8 * nb)
        return True
    if mn in ('ushr', 'sshr', 'shl') and arr:
        ew, nn = _ARR[arr[0]]
        sh = ops[2].imm
        t = {'ushr': A.ARM64_SFT_LSR, 'sshr': A.ARM64_SFT_ASR, 'shl': A.ARM64_SFT_LSL}[mn]
        _lanewise(self, st, ins, ops, lambda a: self.shift(a, t, sh, ew) if sh < ew else (0 if mn != 'sshr' else self.shift(a, t, ew - 1, ew)), ew, nn, 1)
        return True
    if mn in ('xtn', 'xtn2') and len(arr) == 2:
        ow, on = _ARR[arr[0]]; iw, inn = _ARR[arr[1]]
        el = [trunc(x, ow) if not is_c(x) else x & _mask(ow) for x in _elems(self, self.vget(st, _vreg(ops[1])), iw, inn)]
        if mn == 'xtn':
            self.vset(st, _vreg(ops[0]), self.concat_le(el, ow), ow * inn)
        else:
            lo = _elems(self, self.vget(st, _vreg(ops[0])), ow, inn)
            self.vset(st, _vreg(ops[0]), self.concat_le(lo + el, ow), 128)
        return True
    if mn in ('zip1', 'zip2', 'uzp1', 'uzp2', 'trn1', 'trn2') and arr:
        ew, nn = _ARR[arr[0]]
        a = _elems(self, self.vget(st, _vreg(ops[1])), ew, nn)
        b = _elems(self, self.vget(st, _vreg(ops[2])), ew, nn)
        h = nn // 2
        if mn.startswith('zip'):
            base = 0 if mn == 'zip1' else h
            out = [x for i in range(h) for x in (a[base + i], b[base + i])]
        elif mn.startswith('uzp'):
            o = 0 if mn == 'uzp1' else 1
            out = (a + b)[o::2]
        else:
            o = 0 if mn == 'trn1' else 1
            out = [x for i in range(h) for x in (a[2 * i + o], b[2 * i + o])]
        self.vset(st, _vreg(ops[0]), self.concat_le(out, ew), ew * nn)
        return True
    if mn in ('tbl', 'tbx') and arr:
        nb = _ARR[arr[0]][1]
        tregs = [o for o in ops[1:-1]]
        tab = []
        for o in tregs:
            tab += _elems(self, self.vget(st, _vreg(o)), 8, 16)
        idx = _elems(self, self.vget(st, _vreg(ops[-1])), 8, nb)
        old = _elems(self, self.vget(st, _vreg(ops[0])), 8, nb)
        out = []
        for j, x in enumerate(idx):
            dflt = old[j] if mn == 'tbx' else 0
            if is_c(x):
                out.append(tab[x] if x < len(tab) else dflt)
            else:
                r = bv(dflt, 8) if not is_c(dflt) else z3.BitVecVal(dflt, 8)
                for k in range(len(tab) - 1, -1, -1):
                    r = z3.If(bv(x, 8) == k, bv(tab[k], 8) if not is_c(tab[k]) else z3.BitVecVal(tab[k], 8), r)
                out.append(r)
        self.vset(st, _vreg(ops[0]), self.concat_le(out, 8), 8 * nb)
        return True
    if mn in ('sli', 'sri') and arr:
        ew, nn = _ARR[arr[0]]
        sh = ops[2].imm
        d = _elems(self, self.vget(st, _vreg(ops[0])), ew, nn)
        a = _elems(self, self.vget(st, _vreg(ops[1])), ew, nn)
        if mn == 'sli':
            keep = _mask(sh)
            out = [op2(lambda x, y: (x & keep) | y, dd, self.shift(aa, A.ARM64_SFT_LSL, sh, ew) if sh else aa, ew) for dd, aa in zip(d, a)]
        else:
            keep = (_mask(ew) << (ew - sh)) & _mask(ew)
            out = [op2(lambda x, y: (x & keep) | y, dd, self.shift(aa, A.ARM64_SFT_LSR, sh, ew) if sh < ew else 0, ew) for dd, aa in zip(d, a)]
        self.vset(st, _vreg(ops[0]), self.concat_le(out, ew), ew * nn)
        return True
    if mn in ('sha256h', 'sha256h2', 'sha256su0', 'sha256su1'):
        _sha256(self, st, mn, ops)
        return True
    r = _fp(self, st, ins, mn, ops)
    if r:
        return True
    # ---- memory ----
    if mn in ('ld1', 'st1') and arr and ops[-1].type in (A.ARM64_OP_MEM, A.ARM64_OP_IMM, A.ARM64_OP_REG) and '[' in op_s and not re.search(r'\}\[\d+\]', op_s):
        regs = [o for o in ops if o.type == A.ARM64_OP_REG and o.reg in _VREG]
        ew, nn = _ARR[arr[0]]
        size = ew * nn // 8
        mop = [o for o in ops if o.type == A.ARM64_OP_MEM][0]
        addr, basereg = self.addr_of(st, mop, ins)
        for k, o in enumerate(regs):
            a = op2(lambda x, y: x + y, addr, k * size, 64)
            if mn == 'ld1':
                self.vset(st, _vreg(o), self.load(st, a, size), 8 * size)
            else:
                self.store(st, a, trunc(self.vget(st, _vreg(o)), 8 * size), size)
        if ins.writeback:
            last = ops[-1]
            inc = (last.imm if last.type == A.ARM64_OP_IMM else self.get(st, last.reg)) if last is not mop else size * len(regs)
            self.set(st, basereg, op2(lambda x, y: x + y, self.get(st, basereg), inc, 64))
        return True
    if mn in ('ldp', 'stp', 'ldnp', 'stnp', 'ldr', 'str', 'ldur', 'stur') and ops[0].reg in _VREG:
        pair = mn in ('ldp', 'stp', 'ldnp', 'stnp')
        regs = [ops[0], ops[1]] if pair else [ops[0]]
        w = _VREG[ops[0].reg][1]; size = w // 8
        mop = ops[2] if pair else ops[1]
        if mop.type == A.ARM64_OP_IMM and not pair:            # literal
            addr, basereg, post = mop.imm, None, 0
        else:
            addr, basereg = self.addr_of(st, mop, ins)
            post = ops[-1].imm if len(ops) > (3 if pair else 2) else 0
        eff = self.get(st, basereg) if post else addr
        for k, o in enumerate(regs):
            a = op2(lambda x, y: x + y, eff, k * size, 64)
            if mn.startswith('ld'):
                self.vset(st, _vreg(o), self.load(st, a, size), w)
            else:
                self.store(st, a, trunc(self.vget(st, _vreg(o)), w), size)
        if basereg is not None and (ins.writeback or post):
            self.set(st, basereg, op2(lambda x, y: x + y, self.get(st, basereg), post, 64) if post else addr)
        return True
    return False


# ---- scalar floating point (concrete values only; symbolic operands raise LiftError) ----------------
import math as _math
import struct as _st


def _f2b(x, w):
    return _st.unpack('<I', _st.pack('<f', x))[0] if w == 32 else _st.unpack('<Q', _st.pack('<d', x))[0]


def _b2f(b, w):
    return _st.unpack('<f', _st.pack('<I', b & 0xFFFFFFFF))[0] if w == 32 else _st.unpack('<d', _st.pack('<Q', b & M64))[0]


def _isnan(b, w):
    e, m = (8, 23) if w == 32 else (11, 52)
    return (b >> m) & _mask(e) == _mask(e) and b & _mask(m)


def _issnan(b, w):
    m = 23 if w == 32 else 52
    return _isnan(b, w) and not (b >> (m - 1)) & 1


def _quiet(b, w):
    return b | (1 << ((23 if w == 32 else 52) - 1))


def _nan_result(bs, w):
    """ARMv8 FPProcessNaNs with FPCR.DN = 0: first signalling NaN, else first quiet NaN, quietened."""
    for b in bs:
        if _issnan(b, w):
            return _quiet(b, w)
    for b in bs:
        if _isnan(b, w):
            return b
    return None


def _fround(x, w):
    if w == 32:
        try:
            return _st.unpack('<f', _st.pack('<f', x))[0]
        except OverflowError:
            return _math.copysign(_math.inf, x)
    return x


def _arith(op, a, b):
    try:
        if op == 'fadd': return a + b
        if op == 'fsub': return a - b
        if op == 'fmul':
            if (_math.isinf(a) and b == 0) or (_math.isinf(b) and a == 0):
                return _math.nan
            return a * b
        if op == 'fdiv':
            if b == 0:
                if a == 0 or _math.isnan(a):
                    return _math.nan
                return _math.copysign(_math.inf, a) * _math.copysign(1.0, b)
            if _math.isinf(a) and _math.isinf(b):
                return _math.nan
            return a / b
    except OverflowError:
        return _math.inf
    raise LiftError(op)


DEFAULT_NAN = {32: 0x7FC00000, 64: 0x7FF8000000000000}


def _fp(self, st, ins, mn, ops):
    fops = [o for o in ops if o.type == A.ARM64_OP_REG and o.reg in _VREG]
    if not fops or _arrs(ins):
        return False
    w = _VREG[fops[0].reg][1]

    def fget(o):
        v = self.vget(st, _vreg(o))
        if not is_c(v):
            v = simp(z3.Extract(_VREG[o.reg][1] - 1, 0, bv(v, 128)))
        if not is_c(v):
            raise LiftError('symbolic fp operand')
        return v & _mask(_VREG[o.reg][1])
    if mn == 'fmov' and len(ops) == 2 and ops[1].type == A.ARM64_OP_FP:
        self.vset(st, _vreg(ops[0]), _f2b(ops[1].fp, w), w)
        return True
    if mn in ('fadd', 'fsub', 'fmul', 'fdiv') and len(fops) == 3:
        a, b = fget(ops[1]), fget(ops[2])
        nr = _nan_result([a, b], w)
        if nr is None:
            r = _arith(mn, _b2f(a, w), _b2f(b, w))
            nr = DEFAULT_NAN[w] if _math.isnan(r) else _f2b(_fround(r, w), w)
        self.vset(st, _vreg(ops[0]), nr, w)
        return True
    if mn in ('fcmp', 'fcmpe'):
        a = fget(ops[0])
        b = fget(ops[1]) if len(ops) > 1 and ops[1].type == A.ARM64_OP_REG else 0
        if _isnan(a, w) or _isnan(b, w):
            st.f = (False, False, True, True)
        else:
            x, y = _b2f(a, w), _b2f(b, w)
            st.f = (x < y, x == y, x >= y, False)
        return True
    if mn == 'fcsel':
        c = self.cond(st, ins.cc)
        if not isinstance(c, bool):
            raise LiftError('symbolic fcsel')
        self.vset(st, _vreg(ops[0]), fget(ops[1]) if c else fget(ops[2]), w)
        return True
    if mn in ('ucvtf', 'scvtf') and ops[1].reg in _REG:
        bits = _REG[ops[1].reg][1]
        v = self.get(st, ops[1].reg)
        if not is_c(v):
            raise LiftError('symbolic fp operand')
        v &= _mask(bits)
        if mn == 'scvtf' and v >> (bits - 1):
            v -= 1 << bits
        from fractions import Fraction
        self.vset(st, _vreg(ops[0]), _f2b(_round_int(v, w), w), w)
        return True
    if mn[:5] in ('fcvtz', 'fcvtp', 'fcvtm', 'fcvta', 'fcvtn') and ops[0].reg in _REG:
        bits = _REG[ops[0].reg][1]
        b = fget(ops[1]); w = _VREG[ops[1].reg][1]
        signed = mn[5] == 's'
        lo, hi = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, _mask(bits))
        if _isnan(b, w):
            r = 0
        else:
            x = _b2f(b, w)
            if _math.isinf(x):
                r = hi if x > 0 else lo
            else:
                mode = mn[4]
                r = {'z': _math.trunc, 'p': _math.ceil, 'm': _math.floor,
                     'a': lambda t: int(_math.copysign(_math.floor(abs(t) + 0.5), t)), 'n': lambda t: int(round(t))}[mode](x)
                r = max(lo, min(hi, r))
        self.set(st, ops[0].reg, r & _mask(bits))
        return True
    if mn in ('frintp', 'frintm', 'frintz', 'frinta', 'frintn') and len(fops) == 2:
        b = fget(ops[1])
        if _isnan(b, w):
            self.vset(st, _vreg(ops[0]), _quiet(b, w), w); return True
        x = _b2f(b, w)
        if _math.isinf(x) or x == 0:
            r = x
        else:
            r = float({'p': _math.ceil, 'm': _math.floor, 'z': _math.trunc,
                       'a': lambda t: _math.copysign(_math.floor(abs(t) + 0.5), t), 'n': round}[mn[5]](x))
            if r == 0:
                r = _math.copysign(0.0, x)
        self.vset(st, _vreg(ops[0]), _f2b(r, w), w)
        return True
    return False


def _round_int(v, w):
    """integer -> float32/64, round to nearest even (Python float() rounds correctly for doubles;
    for single precision round the exact integer, not the double)."""
    if w == 64:
        return float(v)
    from fractions import Fraction
    import numpy as _np  # noqa: F401  (not required; fallback below)
    return float(_np.float32(v)) if False else _st.unpack('<f', _st.pack('<f', _exact_f32(v)))[0]


def _exact_f32(v):
    if v == 0:
        return 0.0
    s = -1 if v < 0 else 1
    a = abs(v)
    e = a.bit_length()
    if e <= 24:
        return float(v)
    sh = e - 24
    m, rem = a >> sh, a & ((1 << sh) - 1)
    half = 1 << (sh - 1)
    if rem > half or (rem == half and m & 1):
        m += 1
    return s * float(m << sh)


# ---- SHA-256 crypto extension (ARM ARM pseudocode: SHA256hash, SHA256SU0, SHA256SU1) ------------------
def _w_add(*xs):
    r = xs[0]
    for x in xs[1:]:
        r = op2(lambda a, b: a + b, r, x, 32)
    return r


def _w_ror(x, n):
    return op2(lambda a, b: ((a >> n) | (a << (32 - n))) & 0xFFFFFFFF if is_c(a) else z3.RotateRight(bv(a, 32), n), x, 0, 32)


def _w_lsr(x, n):
    return op2(lambda a, b: a >> n if is_c(a) else z3.LShR(bv(a, 32), n), x, 0, 32)


def _w_x(*xs):
    r = xs[0]
    for x in xs[1:]:
        r = op2(lambda a, b: a ^ b, r, x, 32)
    return r


def _w_and(a, b):
    return op2(lambda x, y: x & y, a, b, 32)


def _w_or(a, b):
    return op2(lambda x, y: x | y, a, b, 32)


def _sha256(self, st, mn, ops):
    words = lambda o: _elems(self, self.vget(st, _vreg(o)), 32, 4)
    if mn == 'sha256su0':
        d, nn = words(ops[0]), words(ops[1])
        T = d[1:] + [nn[0]]
        res = [_w_add(_w_x(_w_ror(t, 7), _w_ror(t, 18), _w_lsr(t, 3)), d[e]) for e, t in enumerate(T)]
    elif mn == 'sha256su1':
        d, nn, m = words(ops[0]), words(ops[1]), words(ops[2])
        T0 = nn[1:] + [m[0]]
        T1 = m[2:]
        res = [None] * 4
        for e in range(2):
            t = T1[e]
            res[e] = _w_add(_w_x(_w_ror(t, 17), _w_ror(t, 19), _w_lsr(t, 10)), d[e], T0[e])
        for e in range(2, 4):
            t = res[e - 2]
            res[e] = _w_add(_w_x(_w_ror(t, 17), _w_ror(t, 19), _w_lsr(t, 10)), d[e], T0[e])
    else:
        d, nn, W = words(ops[0]), words(ops[1]), words(ops[2])
        X, Y = (d, nn) if mn == 'sha256h' else (nn, d)
        X, Y = list(X), list(Y)
        for e in range(4):
            chs = _w_x(_w_and(_w_x(Y[1], Y[2]), Y[0]), Y[2])
            maj = _w_or(_w_and(X[0], X[1]), _w_and(_w_or(X[0], X[1]), X[2]))
            s1 = _w_x(_w_ror(Y[0], 6), _w_ror(Y[0], 11), _w_ror(Y[0], 25))
            s0 = _w_x(_w_ror(X[0], 2), _w_ror(X[0], 13), _w_ror(X[0], 22))
            t = _w_add(Y[3], s1, chs, W[e])
            X[3] = _w_add(t, X[3])
            Y[3] = _w_add(t, s0, maj)
            X, Y = [Y[3]] + X[:3], [X[3]] + Y[:3]
        res = X if mn == 'sha256h' else Y
    self.vset(st, _vreg(ops[0]), self.concat_le(res, 32), 128)


def install(Lifter, lift_module):
    g = globals()
    for nm in ('LiftError', 'is_c', 'bv', 'simp', 'trunc', 'zext64', 'sext', 'op2', '_REG', '_VREG'):
        g[nm] = getattr(lift_module, nm)
    Lifter.step_ext = step_ext
    old = Lifter.step_vec

    def step_vec(self, st, ins, mn, ops):
        if any(o.type == A.ARM64_OP_REG and o.reg in _VREG for o in ops):
            if step_vec_ext(self, st, ins, mn, ops):
                return True
        return old(self, st, ins, mn, ops)
    Lifter.step_vec = step_vec
