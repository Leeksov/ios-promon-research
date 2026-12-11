"""Static symbolic lifter for small ARM64 functions (Promon string mixers, MBA helpers).

Executes a function *symbolically* (z3 bit-vectors) from its entry: inputs are symbols,
image data is read from the file, control flow that depends only on constants (CFF state
machines, opaque predicates over zero-initialised globals) is resolved, control flow that
depends on the inputs forks into separate paths.  The result is a list of
(path_condition, return_value_expression) pairs -- a closed-form model of the function,
which is then compiled to a Python lambda.  No instruction is ever executed on a CPU or
emulator; the code bytes are only *read*.
"""
import struct
import z3
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone import arm64_const as A

_md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
_md.detail = True
M64 = (1 << 64) - 1

_REG = {}
for _i in range(31):
    _REG[getattr(A, 'ARM64_REG_X%d' % _i)] = (_i, 64)
    _REG[getattr(A, 'ARM64_REG_W%d' % _i)] = (_i, 32)
_REG[A.ARM64_REG_SP] = ('sp', 64)
_REG[A.ARM64_REG_WSP] = ('sp', 32)
_REG[A.ARM64_REG_XZR] = ('zr', 64)
_REG[A.ARM64_REG_WZR] = ('zr', 32)
if hasattr(A, 'ARM64_REG_X29'):
    _REG[A.ARM64_REG_X29] = (29, 64)
    _REG[A.ARM64_REG_X30] = (30, 64)
    _REG[A.ARM64_REG_FP] = (29, 64) if hasattr(A, 'ARM64_REG_FP') else _REG[A.ARM64_REG_X29]
    _REG[A.ARM64_REG_LR] = (30, 64) if hasattr(A, 'ARM64_REG_LR') else _REG[A.ARM64_REG_X30]


class LiftError(Exception):
    pass


def _free_vars(e):
    out, seen, todo = [], set(), [e]
    while todo:
        x = todo.pop()
        if x.get_id() in seen:
            continue
        seen.add(x.get_id())
        if z3.is_const(x) and x.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            out.append(x)
        else:
            todo.extend(x.children())
    return out


def _const_part(e):
    if is_c(e):
        return e
    if z3.is_bv_value(e):
        return e.as_long()
    if e.decl().kind() == z3.Z3_OP_BADD:
        return sum(_const_part(c) for c in e.children())
    return 0


_VREG = {}
for _i in range(32):
    for _p, _w in (('V', 128), ('Q', 128), ('D', 64), ('S', 32), ('H', 16), ('B', 8)):
        _r = getattr(A, 'ARM64_REG_%s%d' % (_p, _i), None)
        if _r is not None:
            _VREG[_r] = (_i, _w)


def is_c(v):
    return isinstance(v, int)


def bv(v, bits):
    if is_c(v):
        return z3.BitVecVal(v & ((1 << bits) - 1), bits)
    if v.size() != bits:
        if v.size() > bits:
            return z3.Extract(bits - 1, 0, v)
        return z3.ZeroExt(bits - v.size(), v)
    return v


def simp(v):
    if is_c(v):
        return v
    s = z3.simplify(v)
    if z3.is_bv_value(s):
        return s.as_long()
    return s


def trunc(v, bits):
    if is_c(v):
        return v & ((1 << bits) - 1)
    if v.size() == bits:
        return v
    if z3.is_bv_value(v):
        return v.as_long() & ((1 << bits) - 1)
    # peel zero/sign extensions instead of simplifying big DAGs
    if v.decl().kind() in (z3.Z3_OP_ZERO_EXT, z3.Z3_OP_SIGN_EXT) and v.children()[0].size() == bits:
        return v.children()[0]
    return z3.Extract(bits - 1, 0, v)


def zext64(v, bits):
    if is_c(v):
        return v & ((1 << bits) - 1)
    v = bv(v, bits)
    return z3.ZeroExt(64 - bits, v) if bits < 64 else v


def zext_to(v, frm, to):
    if is_c(v):
        return v & ((1 << frm) - 1)
    v = bv(v, frm)
    return z3.ZeroExt(to - frm, v) if to > frm else v


def sext(v, frm, to):
    if is_c(v):
        v &= (1 << frm) - 1
        if v >> (frm - 1):
            v -= 1 << frm
        return v & ((1 << to) - 1)
    return z3.SignExt(to - frm, bv(v, frm))


def op2(f, a, b, bits):
    """binary op on hybrid values; f works on python ints and z3 alike."""
    if is_c(a) and is_c(b):
        return f(a, b) & ((1 << bits) - 1)
    return f(bv(a, bits), bv(b, bits))


def b_true(c):
    return c is True or (not isinstance(c, bool) and z3.is_true(c))


class State:
    __slots__ = ('r', 'sp', 'mem', 'f', 'pc', 'cond', 'depth', 'steps', 'lr_stack')

    def copy(self):
        s = State()
        s.r = dict(self.r); s.sp = self.sp; s.mem = dict(self.mem); s.f = self.f
        s.pc = self.pc; s.cond = list(self.cond); s.depth = self.depth; s.steps = self.steps
        s.lr_stack = list(self.lr_stack)
        return s


SP0 = 0x7FF000000000
RET_MAGIC = 0x0DEAD0000


class Lifter:
    def __init__(self, img, call_models=None, max_steps=200000, max_paths=64, inline_calls=True):
        self.img = img
        self.sym_regions = []      # (base, size, z3 function name) -> loads become F(offset) (32-bit words)
        self._uf = {}
        self.call_models = call_models or {}
        self.max_steps = max_steps
        self.max_paths = max_paths
        self.inline_calls = inline_calls
        self._dc = {}
        self.solver = z3.Solver()

    # ------------------------------------------------------------------
    def insn(self, pc):
        i = self._dc.get(pc)
        if i is None:
            b = self.img.read(pc, 4)
            l = list(_md.disasm(b, pc, 1))
            if not l:
                raise LiftError('undecodable at %x' % pc)
            i = l[0]
            self._dc[pc] = i
        return i

    def get(self, st, reg, bits=None):
        idx, w = _REG[reg]
        bits = bits or w
        if idx == 'zr':
            return 0
        if idx == 'sp':
            v = st.sp
        else:
            v = st.r.get(idx, 0)
        return trunc(v, bits) if bits < 64 else v

    def set(self, st, reg, v):
        idx, w = _REG[reg]
        if idx == 'zr':
            return
        v = zext64(v, w) if w == 32 else (v & M64 if is_c(v) else bv(v, 64))
        if idx == 'sp':
            if not is_c(v):
                raise LiftError('symbolic sp')
            st.sp = v
        else:
            st.r[idx] = v

    # memory ---------------------------------------------------------------
    def sym_region(self, base, size, name):
        self.sym_regions.append((base, size, name))
        self._uf[name] = z3.Function(name, z3.BitVecSort(64), z3.BitVecSort(32))

    def _region_load(self, addr, size):
        for base, sz, name in self.sym_regions:
            off = op2(lambda a, b: a - b, addr, base, 64)
            if is_c(off):
                if not (0 <= off < sz):
                    continue
            else:
                lo = _const_part(addr) - base
                if not (is_c(lo) and 0 <= lo < sz):
                    continue
            F = self._uf[name]
            if size % 4:
                raise LiftError('region load size %d' % size)
            words = [F(bv(op2(lambda a, b: a + b, off, 4 * i, 64), 64)) for i in range(size // 4)]
            return z3.Concat(*reversed(words)) if len(words) > 1 else words[0]
        return None

    def load(self, st, addr, size):
        if self.sym_regions:
            r = self._region_load(addr, size)
            if r is not None:
                return r
        if not is_c(addr):
            addr = simp(addr)
            if not is_c(addr):
                raise LiftError('symbolic load address')
        out = []
        for k in range(size):
            a = addr + k
            if a in st.mem:
                out.append(st.mem[a])
            else:
                b = self.img.read(a, 1) if a < SP0 - 0x100000 else b'\0'
                out.append(b[0] if b else 0)
        if all(is_c(x) for x in out):
            return int.from_bytes(bytes(out), 'little')
        parts = [bv(x, 8) for x in reversed(out)]
        return z3.Concat(*parts) if len(parts) > 1 else parts[0]

    def store(self, st, addr, v, size):
        if not is_c(addr):
            addr = simp(addr)
            if not is_c(addr):
                raise LiftError('symbolic store address')
        for k in range(size):
            if is_c(v):
                st.mem[addr + k] = (v >> (8 * k)) & 0xff
            else:
                st.mem[addr + k] = z3.Extract(8 * k + 7, 8 * k, bv(v, 8 * size))

    # operands -------------------------------------------------------------
    def opval(self, st, op, bits):
        if op.type == A.ARM64_OP_REG:
            idx, w = _REG[op.reg]
            v = self.get(st, op.reg)
            ext = op.ext
            if ext:
                eb = {A.ARM64_EXT_UXTB: (8, False), A.ARM64_EXT_UXTH: (16, False), A.ARM64_EXT_UXTW: (32, False),
                      A.ARM64_EXT_UXTX: (64, False), A.ARM64_EXT_SXTB: (8, True), A.ARM64_EXT_SXTH: (16, True),
                      A.ARM64_EXT_SXTW: (32, True), A.ARM64_EXT_SXTX: (64, True)}[ext]
                v = sext(v, eb[0], bits) if eb[1] and eb[0] < bits else trunc(v, min(eb[0], bits))
            else:
                v = trunc(v, bits)
            return self.shift(v, op.shift.type, op.shift.value, bits)
        if op.type in (A.ARM64_OP_IMM, A.ARM64_OP_CIMM):
            v = op.imm & ((1 << bits) - 1)
            if op.shift.type == A.ARM64_SFT_LSL and op.shift.value:
                v = (v << op.shift.value) & ((1 << bits) - 1)
            return v
        raise LiftError('operand type %d' % op.type)

    def shift(self, v, t, n, bits):
        if not t or (n == 0 and t != A.ARM64_SFT_MSL):
            return v
        mask = (1 << bits) - 1
        if t == A.ARM64_SFT_LSL:
            return op2(lambda a, b: a << b, v, n, bits)
        if t == A.ARM64_SFT_LSR:
            return op2(lambda a, b: a >> b if is_c(a) else z3.LShR(a, b), v, n, bits)
        if t == A.ARM64_SFT_ASR:
            if is_c(v):
                x = v - (1 << bits) if v >> (bits - 1) else v
                return (x >> n) & mask
            return bv(v, bits) >> n
        if t == A.ARM64_SFT_ROR:
            if is_c(v):
                return ((v >> n) | (v << (bits - n))) & mask
            return z3.RotateRight(bv(v, bits), n)
        raise LiftError('shift')

    # flags ----------------------------------------------------------------
    def flags_add(self, a, b, bits, carry=0):
        mask = (1 << bits) - 1
        if is_c(a) and is_c(b):
            res = (a + b + carry) & mask
            n = bool(res >> (bits - 1)); z = res == 0
            c = (a & mask) + (b & mask) + carry > mask
            sa, sb = a >> (bits - 1) & 1, b >> (bits - 1) & 1
            v = sa == sb and (res >> (bits - 1)) != sa
            return res, (n, z, c, v)
        A_, B_ = bv(a, bits), bv(b, bits)
        res = A_ + B_ + carry
        wide = z3.ZeroExt(1, A_) + z3.ZeroExt(1, B_) + carry
        n = z3.Extract(bits - 1, bits - 1, res) == 1
        z = res == 0
        c = z3.Extract(bits, bits, wide) == 1
        sa = z3.Extract(bits - 1, bits - 1, A_); sb = z3.Extract(bits - 1, bits - 1, B_)
        sr = z3.Extract(bits - 1, bits - 1, res)
        v = z3.And(sa == sb, sr != sa)
        return simp(res), (n, z, c, v)

    def flags_logic(self, res, bits):
        if is_c(res):
            return (bool(res >> (bits - 1) & 1), res & ((1 << bits) - 1) == 0, False, False)
        r = bv(res, bits)
        return (z3.Extract(bits - 1, bits - 1, r) == 1, r == 0, False, False)

    def cond(self, st, cc):
        if st.f is None:
            raise LiftError('flags undefined')
        n, z, c, v = st.f
        def NOT(x): return (not x) if isinstance(x, bool) else z3.Not(x)
        def AND(x, y):
            if isinstance(x, bool) and isinstance(y, bool): return x and y
            return z3.And(x, y)
        def EQ(x, y):
            if isinstance(x, bool) and isinstance(y, bool): return x == y
            return x == y
        base = {A.ARM64_CC_EQ: z, A.ARM64_CC_NE: NOT(z), A.ARM64_CC_HS: c, A.ARM64_CC_LO: NOT(c),
                A.ARM64_CC_MI: n, A.ARM64_CC_PL: NOT(n), A.ARM64_CC_VS: v, A.ARM64_CC_VC: NOT(v),
                A.ARM64_CC_HI: AND(c, NOT(z)), A.ARM64_CC_LS: NOT(AND(c, NOT(z))),
                A.ARM64_CC_GE: EQ(n, v), A.ARM64_CC_LT: NOT(EQ(n, v)),
                A.ARM64_CC_GT: AND(NOT(z), EQ(n, v)), A.ARM64_CC_LE: NOT(AND(NOT(z), EQ(n, v))),
                A.ARM64_CC_AL: True}
        r = base[cc]
        if not isinstance(r, bool):
            s = z3.simplify(r)
            if z3.is_true(s): return True
            if z3.is_false(s): return False
            return s
        return r

    # ------------------------------------------------------------------
    def run(self, entry, args):
        """args: list of hybrid values for x0..; returns [(cond_list, x0_value)]"""
        st = State()
        st.r = {i: a for i, a in enumerate(args)}
        st.r[30] = RET_MAGIC
        st.sp = SP0
        st.mem = {}
        st.f = None
        st.pc = entry
        st.cond = []
        st.depth = 0
        st.steps = 0
        st.lr_stack = []
        work = [st]
        results = []
        while work:
            s = work.pop()
            r = self._run_path(s, work)
            if r is not None:
                results.append(r)
            if len(results) + len(work) > self.max_paths:
                raise LiftError('too many paths')
        return results

    def _feasible(self, conds):
        self.solver.push()
        self.solver.add(*conds)
        r = self.solver.check()
        self.solver.pop()
        return r != z3.unsat

    def _branch(self, st, work, c, taken, fall):
        if c is True:
            st.pc = taken; return
        if c is False:
            st.pc = fall; return
        c = z3.simplify(c)
        if z3.is_true(c):
            st.pc = taken; return
        if z3.is_false(c):
            st.pc = fall; return
        t_ok = self._feasible(st.cond + [c])
        f_ok = self._feasible(st.cond + [z3.Not(c)])
        if t_ok and f_ok:
            other = st.copy()
            other.cond.append(z3.Not(c)); other.pc = fall
            work.append(other)
            st.cond.append(c); st.pc = taken
        elif t_ok:
            st.pc = taken
        else:
            st.pc = fall

    def _run_path(self, st, work):
        while True:
            st.steps += 1
            if st.steps > self.max_steps:
                raise LiftError('step budget')
            if st.pc == RET_MAGIC:
                return (st.cond, st.r.get(0, 0), st)
            ins = self.insn(st.pc)
            self.exec_insn(st, ins, work)

    def exec_insn(self, st, ins, work):
        """Execute one instruction on st (branches update st.pc; forks are pushed to work)."""
        if True:
            nxt = st.pc + 4
            mn = ins.mnemonic
            ops = ins.operands
            if mn == 'ret':
                tgt = self.get(st, ops[0].reg) if ops else st.r.get(30, 0)
                if not is_c(tgt):
                    raise LiftError('symbolic ret')
                st.pc = tgt; return
            if mn == 'b':
                st.pc = ops[0].imm; return
            if mn == 'b.' or (mn.startswith('b.') and len(mn) > 2):
                self._branch(st, work, self.cond(st, ins.cc), ops[0].imm, nxt); return
            if mn in ('cbz', 'cbnz'):
                v = self.get(st, ops[0].reg)
                bits = _REG[ops[0].reg][1]
                c = (v == 0) if is_c(v) else (bv(v, bits) == 0)
                if mn == 'cbnz':
                    c = (not c) if isinstance(c, bool) else z3.Not(c)
                self._branch(st, work, c, ops[1].imm, nxt); return
            if mn in ('tbz', 'tbnz'):
                v = self.get(st, ops[0].reg); bit = ops[1].imm
                c = ((v >> bit) & 1) == 0 if is_c(v) else (z3.Extract(bit, bit, bv(v, 64)) == 0)
                if mn == 'tbnz':
                    c = (not c) if isinstance(c, bool) else z3.Not(c)
                self._branch(st, work, c, ops[2].imm, nxt); return
            if mn == 'bl':
                tgt = ops[0].imm
                model = self.call_models.get(tgt)
                if model is not None:
                    st.r[0] = model(self, st)
                    for k in range(1, 18):
                        st.r.pop(k, None)
                    st.pc = nxt; return
                tgt = getattr(self, 'redirect', {}).get(tgt, tgt)
                if not self.inline_calls:
                    raise LiftError('call %x' % tgt)
                st.r[30] = nxt
                st.pc = tgt; return
            if mn in ('br', 'blr', 'braa', 'brab', 'blraa', 'blrab', 'braaz', 'brabz', 'blraaz', 'blrabz'):
                tgt = self.get(st, ops[0].reg)
                if not is_c(tgt):
                    tgt = simp(tgt)
                if not is_c(tgt):
                    raise LiftError('indirect branch at %x' % st.pc)
                if mn.startswith('blr'):
                    model = self.call_models.get(tgt)
                    if model is not None:
                        st.r[0] = model(self, st)
                        for k in range(1, 18):
                            st.r.pop(k, None)
                        st.pc = nxt; return
                    tgt = getattr(self, 'redirect', {}).get(tgt, tgt)
                    if not self.inline_calls:
                        raise LiftError('call %x' % tgt)
                    st.r[30] = nxt
                st.pc = tgt; return
            if mn in ('retaa', 'retab'):
                tgt = st.r.get(30, 0)
                if not is_c(tgt):
                    raise LiftError('symbolic ret')
                st.pc = tgt; return
            self.step(st, ins, mn, ops)
            st.pc = nxt

    # ------------------------------------------------------------------
    def addr_of(self, st, op, ins):
        m = op.mem
        base = self.get(st, m.base) if m.base else 0
        a = base
        if m.index:
            idx = self.get(st, m.index)
            iw = _REG[m.index][1]
            if op.ext in (A.ARM64_EXT_SXTW,):
                idx = sext(idx, 32, 64)
            elif op.ext == A.ARM64_EXT_UXTW or iw == 32:
                idx = trunc(idx, 32)
            if op.shift.type == A.ARM64_SFT_LSL and op.shift.value:
                idx = op2(lambda x, y: x << y, idx, op.shift.value, 64)
            a = op2(lambda x, y: x + y, a, idx, 64)
        if m.disp:
            a = op2(lambda x, y: x + y, a, m.disp & M64, 64)
        return a, m.base

    def vget(self, st, i):
        return st.r.get(('v', i), 0)

    def vset(self, st, i, v, bits=128):
        st.r[('v', i)] = zext_to(v, bits, 128)

    def step_vec(self, st, ins, mn, ops):
        if not any(o.type == A.ARM64_OP_REG and o.reg in _VREG for o in ops):
            return False
        if mn in ('ldr', 'ldur', 'str', 'stur') and len(ops) == 2 and ops[0].type == A.ARM64_OP_REG and ops[0].reg in _VREG:
            i, w = _VREG[ops[0].reg]
            addr, basereg = self.addr_of(st, ops[1], ins)
            if mn.startswith('ld'):
                self.vset(st, i, self.load(st, addr, w // 8), w)
            else:
                self.store(st, addr, trunc(self.vget(st, i), w), w // 8)
            if ins.writeback:
                raise LiftError('vector writeback')
            return True
        if mn in ('eor', 'and', 'orr') and ops and ops[0].reg in _VREG:
            a = self.vget(st, _VREG[ops[1].reg][0]); b = self.vget(st, _VREG[ops[2].reg][0])
            f = {'eor': lambda x, y: x ^ y, 'and': lambda x, y: x & y, 'orr': lambda x, y: x | y}[mn]
            w = 128 if ins.op_str.count('16b') else 64
            self.vset(st, _VREG[ops[0].reg][0], op2(f, trunc(a, w), trunc(b, w), w), w)
            return True
        if mn == 'shrn' and ops[0].reg in _VREG:
            # shrn vd.4h, vn.4s, #sh  /  vd.8b, vn.8h / vd.2s, vn.2d
            a = self.vget(st, _VREG[ops[1].reg][0]); sh = ops[2].imm
            txt = ins.op_str
            if '.4h' in txt: ew, n = 32, 4
            elif '.8b' in txt: ew, n = 16, 8
            else: ew, n = 64, 2
            parts = []
            for k in range(n):
                el = self.extract(a, ew * k + ew - 1, ew * k)
                parts.append(trunc(self.shift(el, A.ARM64_SFT_LSR, sh, ew), ew // 2))
            self.vset(st, _VREG[ops[0].reg][0], self.concat_le(parts, ew // 2), 64)
            return True
        if mn in ('mov', 'umov', 'fmov', 'smov') and len(ops) == 2 and ops[1].type == A.ARM64_OP_REG and ops[1].reg in _VREG and ops[0].reg in _REG:
            i, w = _VREG[ops[1].reg]
            v = self.vget(st, i)
            idx = ops[1].vector_index if ops[1].vector_index != -1 else 0
            txt = ins.op_str.split(',')[1]
            ew = {'b': 8, 'h': 16, 's': 32, 'd': 64}.get(txt.strip().split('.')[-1][0] if '.' in txt else '', w)
            if mn == 'fmov':
                ew, idx = w, 0
            el = self.extract(v, ew * idx + ew - 1, ew * idx)
            if mn == 'smov':
                el = sext(el, ew, _REG[ops[0].reg][1])
            self.set(st, ops[0].reg, el)
            return True
        if any(o.type == A.ARM64_OP_REG and o.reg in _VREG for o in ops):
            raise LiftError('unsupported vector %s %s' % (mn, ins.op_str))
        return False

    def extract(self, v, hi, lo):
        if is_c(v):
            return (v >> lo) & ((1 << (hi - lo + 1)) - 1)
        return simp(z3.Extract(hi, lo, bv(v, max(hi + 1, v.size()))))

    def concat_le(self, parts, ew):
        if all(is_c(p) for p in parts):
            r = 0
            for k, p in enumerate(parts):
                r |= (p & ((1 << ew) - 1)) << (ew * k)
            return r
        return z3.Concat(*[bv(p, ew) for p in reversed(parts)])

    def step(self, st, ins, mn, ops):
        n = len(ops)
        if self.step_vec(st, ins, mn, ops):
            return
        if mn in ('nop', 'hint', 'prfm', 'prfum', 'dmb', 'dsb', 'isb', 'pacibsp', 'autibsp', 'paciasp', 'autiasp', 'bti', 'yield', 'clrex', 'xpaclri', 'csdb', 'sb'):
            return
        if mn in ('mov', 'movz', 'movn') and n == 2:
            bits = _REG[ops[0].reg][1]
            v = self.opval(st, ops[1], bits)
            if mn == 'movn':
                v = ~v & ((1 << bits) - 1)
            self.set(st, ops[0].reg, v); return
        if mn == 'movk':
            bits = _REG[ops[0].reg][1]
            old = self.get(st, ops[0].reg)
            sh = ops[1].shift.value if ops[1].shift.type else 0
            imm = (ops[1].imm & 0xFFFF) << sh
            mask = ((1 << bits) - 1) & ~(0xFFFF << sh)
            self.set(st, ops[0].reg, op2(lambda a, b: (a & mask) | b, old, imm, bits)); return
        if mn in ('add', 'adds', 'sub', 'subs', 'cmp', 'cmn'):
            if mn in ('cmp', 'cmn'):
                dst, ao, bo = None, ops[0], ops[1]
            else:
                dst, ao, bo = ops[0], ops[1], ops[2]
            bits = _REG[(dst or ao).reg][1] if (dst or ao).type == A.ARM64_OP_REG else 64
            a = self.opval(st, ao, bits); b = self.opval(st, bo, bits)
            sub = mn in ('sub', 'subs', 'cmp')
            setf = mn in ('adds', 'subs', 'cmp', 'cmn')
            mask = (1 << bits) - 1
            if sub:
                nb = (~b) & mask if is_c(b) else ~bv(b, bits)
                res, f = self.flags_add(a, nb, bits, 1) if setf else (op2(lambda x, y: x - y, a, b, bits), None)
            else:
                res, f = self.flags_add(a, b, bits) if setf else (op2(lambda x, y: x + y, a, b, bits), None)
            if setf:
                st.f = f
            if dst is not None:
                self.set(st, dst.reg, res)
            return
        if mn in ('and', 'ands', 'orr', 'eor', 'bic', 'bics', 'orn', 'eon', 'tst'):
            if mn == 'tst':
                dst, ao, bo = None, ops[0], ops[1]
            else:
                dst, ao, bo = ops[0], ops[1], ops[2]
            bits = _REG[ao.reg][1]
            mask = (1 << bits) - 1
            a = self.opval(st, ao, bits); b = self.opval(st, bo, bits)
            if mn in ('bic', 'bics', 'orn', 'eon'):
                b = (~b) & mask if is_c(b) else ~bv(b, bits)
            if mn in ('and', 'ands', 'tst', 'bic', 'bics'):
                res = op2(lambda x, y: x & y, a, b, bits)
            elif mn in ('orr', 'orn'):
                res = op2(lambda x, y: x | y, a, b, bits)
            else:
                res = op2(lambda x, y: x ^ y, a, b, bits)
            if mn in ('ands', 'bics', 'tst'):
                st.f = self.flags_logic(res, bits)
            if dst is not None:
                self.set(st, dst.reg, res)
            return
        if mn in ('mvn', 'neg', 'negs'):
            bits = _REG[ops[0].reg][1]
            mask = (1 << bits) - 1
            v = self.opval(st, ops[1], bits)
            if mn == 'mvn':
                res = (~v & mask) if is_c(v) else ~bv(v, bits)
            else:
                if mn == 'negs':
                    nb = (~v) & mask if is_c(v) else ~bv(v, bits)
                    res, st.f = self.flags_add(0, nb, bits, 1)
                else:
                    res = ((-v) & mask) if is_c(v) else -bv(v, bits)
            self.set(st, ops[0].reg, res); return
        if mn in ('csel', 'csinc', 'csinv', 'csneg'):
            bits = _REG[ops[0].reg][1]
            mask = (1 << bits) - 1
            c = self.cond(st, ins.cc)
            a = self.opval(st, ops[1], bits); b = self.opval(st, ops[2], bits)
            if mn == 'csinc':
                b = op2(lambda x, y: x + y, b, 1, bits)
            elif mn == 'csinv':
                b = (~b & mask) if is_c(b) else ~bv(b, bits)
            elif mn == 'csneg':
                b = ((-b) & mask) if is_c(b) else -bv(b, bits)
            self.set(st, ops[0].reg, self.ite(c, a, b, bits)); return
        if mn in ('cset', 'csetm'):
            bits = _REG[ops[0].reg][1]
            c = self.cond(st, ins.cc)
            one = 1 if mn == 'cset' else (1 << bits) - 1
            self.set(st, ops[0].reg, self.ite(c, one, 0, bits)); return
        if mn in ('cinc', 'cinv', 'cneg'):
            bits = _REG[ops[0].reg][1]
            mask = (1 << bits) - 1
            c = self.cond(st, ins.cc)
            v = self.opval(st, ops[1], bits)
            if mn == 'cinc':
                w = op2(lambda x, y: x + y, v, 1, bits)
            elif mn == 'cinv':
                w = (~v & mask) if is_c(v) else ~bv(v, bits)
            else:
                w = ((-v) & mask) if is_c(v) else -bv(v, bits)
            self.set(st, ops[0].reg, self.ite(c, w, v, bits)); return
        if mn in ('ccmp', 'ccmn'):
            bits = _REG[ops[0].reg][1]
            mask = (1 << bits) - 1
            c = self.cond(st, ins.cc)
            a = self.opval(st, ops[0], bits); b = self.opval(st, ops[1], bits)
            nz = ops[2].imm
            imm_f = (bool(nz & 8), bool(nz & 4), bool(nz & 2), bool(nz & 1))
            if mn == 'ccmp':
                nb = (~b) & mask if is_c(b) else ~bv(b, bits)
                _, f = self.flags_add(a, nb, bits, 1)
            else:
                _, f = self.flags_add(a, b, bits)
            if c is True:
                st.f = f
            elif c is False:
                st.f = imm_f
            else:
                st.f = tuple(z3.If(c, self._b(x), self._b(y)) for x, y in zip(f, imm_f))
            return
        if mn in ('lsl', 'lsr', 'asr', 'ror'):
            bits = _REG[ops[0].reg][1]
            a = self.opval(st, ops[1], bits)
            if ops[2].type == A.ARM64_OP_IMM:
                b = ops[2].imm
            else:
                b = self.opval(st, ops[2], bits)
                if not is_c(b):
                    b = simp(b)
                if not is_c(b):
                    bb = bv(b, bits) & (bits - 1)
                    av = bv(a, bits)
                    res = {'lsl': lambda: av << bb, 'lsr': lambda: z3.LShR(av, bb),
                           'asr': lambda: av >> bb, 'ror': lambda: z3.RotateRight(av, bb)}[mn]()
                    self.set(st, ops[0].reg, res); return
                b %= bits
            t = {'lsl': A.ARM64_SFT_LSL, 'lsr': A.ARM64_SFT_LSR, 'asr': A.ARM64_SFT_ASR, 'ror': A.ARM64_SFT_ROR}[mn]
            self.set(st, ops[0].reg, self.shift(a, t, b, bits) if b else a); return
        if mn in ('mul', 'madd', 'msub', 'mneg', 'smull', 'umull', 'smaddl', 'umaddl', 'smulh', 'umulh'):
            bits = _REG[ops[0].reg][1]
            if mn in ('smull', 'umull', 'smaddl', 'umaddl'):
                a = self.opval(st, ops[1], 32); b = self.opval(st, ops[2], 32)
                if mn[0] == 's':
                    a, b = sext(a, 32, 64), sext(b, 32, 64)
                r = op2(lambda x, y: x * y, a, b, 64)
                if n == 4:
                    r = op2(lambda x, y: x + y, self.opval(st, ops[3], 64), r, 64)
                self.set(st, ops[0].reg, r); return
            if mn in ('smulh', 'umulh'):
                a = self.opval(st, ops[1], 64); b = self.opval(st, ops[2], 64)
                if is_c(a) and is_c(b):
                    if mn == 'smulh':
                        sa = a - (1 << 64) if a >> 63 else a; sb = b - (1 << 64) if b >> 63 else b
                        r = ((sa * sb) >> 64) & M64
                    else:
                        r = (a * b) >> 64
                else:
                    ext = z3.SignExt if mn == 'smulh' else z3.ZeroExt
                    r = z3.Extract(127, 64, ext(64, bv(a, 64)) * ext(64, bv(b, 64)))
                self.set(st, ops[0].reg, r); return
            a = self.opval(st, ops[1], bits); b = self.opval(st, ops[2], bits)
            p = op2(lambda x, y: x * y, a, b, bits)
            if mn == 'madd':
                p = op2(lambda x, y: x + y, self.opval(st, ops[3], bits), p, bits)
            elif mn == 'msub':
                p = op2(lambda x, y: x - y, self.opval(st, ops[3], bits), p, bits)
            elif mn == 'mneg':
                p = op2(lambda x, y: x - y, 0, p, bits)
            self.set(st, ops[0].reg, p); return
        if mn in ('udiv', 'sdiv'):
            bits = _REG[ops[0].reg][1]
            a = self.opval(st, ops[1], bits); b = self.opval(st, ops[2], bits)
            if is_c(a) and is_c(b):
                if b == 0:
                    r = 0
                elif mn == 'udiv':
                    r = a // b
                else:
                    sa = a - (1 << bits) if a >> (bits - 1) else a
                    sb = b - (1 << bits) if b >> (bits - 1) else b
                    q = abs(sa) // abs(sb)
                    r = (q if (sa < 0) == (sb < 0) else -q) & ((1 << bits) - 1)
            else:
                A_, B_ = bv(a, bits), bv(b, bits)
                r = z3.If(B_ == 0, z3.BitVecVal(0, bits), z3.UDiv(A_, B_) if mn == 'udiv' else A_ / B_)
            self.set(st, ops[0].reg, r); return
        if mn in ('sxtb', 'sxth', 'sxtw', 'uxtb', 'uxth'):
            bits = _REG[ops[0].reg][1]
            fb = {'b': 8, 'h': 16, 'w': 32}[mn[-1]]
            v = self.get(st, ops[1].reg)
            v = sext(v, fb, bits) if mn[0] == 's' else trunc(v, fb)
            self.set(st, ops[0].reg, v); return
        if mn in ('ubfx', 'sbfx', 'ubfiz', 'sbfiz', 'bfi', 'bfxil', 'ubfm', 'sbfm', 'bfm'):
            bits = _REG[ops[0].reg][1]
            v = self.get(st, ops[1].reg, bits)
            lsb, width = ops[2].imm, ops[3].imm
            if mn in ('ubfx', 'sbfx'):
                x = self.shift(v, A.ARM64_SFT_LSR, lsb, bits) if lsb else v
                x = trunc(x, width)
                if mn == 'sbfx':
                    x = sext(x, width, bits)
                self.set(st, ops[0].reg, x); return
            if mn in ('ubfiz', 'sbfiz'):
                x = trunc(v, width)
                if mn == 'sbfiz':
                    x = sext(x, width, bits)
                self.set(st, ops[0].reg, self.shift(zext64(x, width) if mn == 'ubfiz' else x, A.ARM64_SFT_LSL, lsb, bits) if lsb else x)
                return
            if mn == 'bfi':
                old = self.get(st, ops[0].reg, bits)
                fm = ((1 << width) - 1) << lsb
                ins_ = self.shift(trunc(v, width), A.ARM64_SFT_LSL, lsb, bits) if lsb else trunc(v, width)
                self.set(st, ops[0].reg, op2(lambda a, b: (a & (~fm & ((1 << bits) - 1))) | b, old, ins_, bits)); return
            if mn == 'bfxil':
                old = self.get(st, ops[0].reg, bits)
                x = trunc(self.shift(v, A.ARM64_SFT_LSR, lsb, bits) if lsb else v, width)
                fm = (1 << width) - 1
                self.set(st, ops[0].reg, op2(lambda a, b: (a & (~fm & ((1 << bits) - 1))) | b, old, x, bits)); return
            raise LiftError('bitfield %s' % mn)
        if mn in ('extr',):
            bits = _REG[ops[0].reg][1]
            a = self.opval(st, ops[1], bits); b = self.opval(st, ops[2], bits); lsb = ops[3].imm
            if is_c(a) and is_c(b):
                r = (((a << bits) | b) >> lsb) & ((1 << bits) - 1)
            else:
                r = z3.Extract(lsb + bits - 1, lsb, z3.Concat(bv(a, bits), bv(b, bits)))
            self.set(st, ops[0].reg, r); return
        if mn in ('adr', 'adrp'):
            self.set(st, ops[0].reg, ops[1].imm); return
        # memory ------------------------------------------------------------
        if mn in ('ldr', 'ldur', 'ldrb', 'ldurb', 'ldrh', 'ldurh', 'ldrsw', 'ldursw', 'ldrsb', 'ldursb', 'ldrsh', 'ldursh',
                  'str', 'stur', 'strb', 'sturb', 'strh', 'sturh', 'ldp', 'stp', 'ldpsw'):
            pair = mn in ('ldp', 'stp', 'ldpsw')
            mop = ops[2] if pair else ops[1]
            if mop.type != A.ARM64_OP_MEM:
                if self.step_ext(st, ins, mn, ops):       # load literal
                    return
                raise LiftError('mem op %s' % mn)
            addr, basereg = self.addr_of(st, mop, ins)
            post = 0
            if len(ops) > (3 if pair else 2):
                post = ops[-1].imm
            wb = ins.writeback
            eff = addr
            if post:
                eff = self.get(st, basereg)
            regbits = _REG[ops[0].reg][1]
            if mn in ('ldrb', 'ldurb', 'strb', 'sturb', 'ldrsb', 'ldursb'):
                size = 1
            elif mn in ('ldrh', 'ldurh', 'strh', 'sturh', 'ldrsh', 'ldursh'):
                size = 2
            elif mn in ('ldrsw', 'ldursw', 'ldpsw'):
                size = 4
            else:
                size = regbits // 8
            regs = [ops[0].reg, ops[1].reg] if pair else [ops[0].reg]
            for k, rg in enumerate(regs):
                a = op2(lambda x, y: x + y, eff, k * size, 64)
                if mn.startswith('ld'):
                    v = self.load(st, a, size)
                    if mn in ('ldrsw', 'ldursw', 'ldpsw'):
                        v = sext(v, 32, 64)
                    elif mn in ('ldrsb', 'ldursb'):
                        v = sext(v, 8, regbits)
                    elif mn in ('ldrsh', 'ldursh'):
                        v = sext(v, 16, regbits)
                    self.set(st, rg, v)
                else:
                    self.store(st, a, self.get(st, rg) if _REG[rg][0] != 'zr' else 0, size)
            if wb or post:
                newb = op2(lambda x, y: x + y, self.get(st, basereg), post, 64) if post else addr
                self.set(st, basereg, newb)
            return
        if self.step_ext(st, ins, mn, ops):
            return
        raise LiftError('unsupported %s %s at %x' % (mn, ins.op_str, ins.address))

    def _b(self, x):
        return z3.BoolVal(x) if isinstance(x, bool) else x

    def ite(self, c, a, b, bits):
        if c is True:
            return a
        if c is False:
            return b
        return z3.If(c, bv(a, bits), bv(b, bits))


# ---------------------------------------------------------------------------
def to_python(expr, names):
    """Compile a z3 bit-vector expression to python source (ints, masked)."""
    cache = {}
    lines = []

    def emit(e):
        k = e.get_id()
        if k in cache:
            return cache[k]
        s = _conv(e)
        if z3.is_const(e) or z3.is_bv_value(e) or z3.is_true(e) or z3.is_false(e):
            cache[k] = s
            return s
        v = 't%d' % len(lines)
        lines.append('    %s = %s' % (v, s))
        cache[k] = v
        return v

    def _conv(e):
        if z3.is_bv_value(e):
            return str(e.as_long())
        if z3.is_true(e):
            return 'True'
        if z3.is_false(e):
            return 'False'
        if z3.is_const(e):
            return names[str(e)]
        kd = e.decl().kind()
        if kd == z3.Z3_OP_UNINTERPRETED:
            return '%s(%s)' % (names[e.decl().name()], ', '.join(emit(c) for c in e.children()))
        ch = [emit(c) for c in e.children()]
        w = e.size() if z3.is_bv(e) else None
        m = '%d' % ((1 << w) - 1) if w else None
        D = z3
        if kd == D.Z3_OP_BADD: return '(%s) & %s' % ('+'.join(ch), m)
        if kd == D.Z3_OP_BSUB: return '(%s - %s) & %s' % (ch[0], ch[1], m)
        if kd == D.Z3_OP_BMUL: return '(%s) & %s' % ('*'.join(ch), m)
        if kd == D.Z3_OP_BAND: return '(%s)' % '&'.join(ch)
        if kd == D.Z3_OP_BOR: return '(%s)' % '|'.join(ch)
        if kd == D.Z3_OP_BXOR: return '(%s)' % '^'.join(ch)
        if kd == D.Z3_OP_BNOT: return '(~%s & %s)' % (ch[0], m)
        if kd == D.Z3_OP_BNEG: return '(-%s & %s)' % (ch[0], m)
        if kd == D.Z3_OP_BSHL: return '((%s << %s) & %s if %s < %d else 0)' % (ch[0], ch[1], m, ch[1], w)
        if kd == D.Z3_OP_BLSHR: return '((%s >> %s) if %s < %d else 0)' % (ch[0], ch[1], ch[1], w)
        if kd == D.Z3_OP_BASHR: return '(_s(%s,%d) >> min(%s,%d)) & %s' % (ch[0], w, ch[1], w - 1, m)
        if kd == D.Z3_OP_EXTRACT:
            hi, lo = e.params()
            return '((%s >> %d) & %d)' % (ch[0], lo, (1 << (hi - lo + 1)) - 1)
        if kd == D.Z3_OP_CONCAT:
            out = ch[0]
            for c, sub in zip(ch[1:], e.children()[1:]):
                out = '((%s << %d) | %s)' % (out, sub.size(), c)
            return out
        if kd == D.Z3_OP_ZERO_EXT: return ch[0]
        if kd == D.Z3_OP_SIGN_EXT:
            sw = e.children()[0].size()
            return '(_s(%s,%d) & %s)' % (ch[0], sw, m)
        if kd == D.Z3_OP_ITE: return '(%s if %s else %s)' % (ch[1], ch[0], ch[2])
        if kd == D.Z3_OP_EQ: return '(%s == %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_DISTINCT: return '(%s != %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_NOT: return '(not %s)' % ch[0]
        if kd == D.Z3_OP_AND: return '(%s)' % ' and '.join(ch)
        if kd == D.Z3_OP_OR: return '(%s)' % ' or '.join(ch)
        if kd == D.Z3_OP_XOR: return '(%s != %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_ULEQ: return '(%s <= %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_ULT: return '(%s < %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_UGEQ: return '(%s >= %s)' % (ch[0], ch[1])
        if kd == D.Z3_OP_UGT: return '(%s > %s)' % (ch[0], ch[1])
        cw = e.children()[0].size() if e.children() and z3.is_bv(e.children()[0]) else 0
        if kd == D.Z3_OP_SLEQ: return '(_s(%s,%d) <= _s(%s,%d))' % (ch[0], cw, ch[1], cw)
        if kd == D.Z3_OP_SLT: return '(_s(%s,%d) < _s(%s,%d))' % (ch[0], cw, ch[1], cw)
        if kd == D.Z3_OP_SGEQ: return '(_s(%s,%d) >= _s(%s,%d))' % (ch[0], cw, ch[1], cw)
        if kd == D.Z3_OP_SGT: return '(_s(%s,%d) > _s(%s,%d))' % (ch[0], cw, ch[1], cw)
        if kd in (D.Z3_OP_BUDIV, D.Z3_OP_BUDIV_I): return '(%s // %s if %s else 0)' % (ch[0], ch[1], ch[1])
        if kd in (D.Z3_OP_BUREM, D.Z3_OP_BUREM_I): return '(%s %% %s if %s else %s)' % (ch[0], ch[1], ch[1], ch[0])
        if kd in (D.Z3_OP_BSDIV, D.Z3_OP_BSDIV_I): return '(_sdiv(%s,%s,%d))' % (ch[0], ch[1], w)
        if kd in (D.Z3_OP_BSREM, D.Z3_OP_BSREM_I): return '(_srem(%s,%s,%d))' % (ch[0], ch[1], w)
        if kd in (D.Z3_OP_BSMOD, D.Z3_OP_BSMOD_I): return '(_smod(%s,%s,%d))' % (ch[0], ch[1], w)
        if kd == D.Z3_OP_EXT_ROTATE_RIGHT: return '_rotr(%s,%s,%d)' % (ch[0], ch[1], w)
        if kd == D.Z3_OP_ROTATE_RIGHT: return '_rotr(%s,%d,%d)' % (ch[0], e.params()[0], w)
        if kd == D.Z3_OP_ROTATE_LEFT: return '_rotr(%s,%d,%d)' % (ch[0], w - e.params()[0], w)
        raise LiftError('to_python: op %s' % e.decl())

    r = emit(expr)
    return lines, r


_HELPERS = '''
def _s(v, w):
    v &= (1 << w) - 1
    return v - (1 << w) if v >> (w - 1) else v
def _sdiv(a, b, w):
    a, b = _s(a, w), _s(b, w)
    if b == 0: return 0
    q = abs(a) // abs(b)
    return (q if (a < 0) == (b < 0) else -q) & ((1 << w) - 1)
def _srem(a, b, w):
    sa, sb = _s(a, w), _s(b, w)
    if sb == 0: return a
    r = abs(sa) % abs(sb)
    return (r if sa >= 0 else -r) & ((1 << w) - 1)
def _smod(a, b, w):
    sa, sb = _s(a, w), _s(b, w)
    if sb == 0: return a
    return (sa - sb * (sa // sb)) & ((1 << w) - 1) if False else ((sa % sb) if (sa % sb == 0 or (sa % sb > 0) == (sb > 0)) else (sa % sb + sb)) & ((1 << w) - 1)
def _rotr(v, n, w):
    n %= w
    return ((v >> n) | (v << (w - n))) & ((1 << w) - 1)
'''


def compile_paths(paths, argnames, retbits=32):
    """paths: [(conds, value)] -> python function(*args)"""
    names = {a: a for a in argnames}
    body = ['def f(%s):' % ', '.join(argnames)]
    for item in paths:
        conds, val = item[0], item[1]
        lines = []
        if conds:
            c = z3.simplify(z3.And(*conds)) if len(conds) > 1 else z3.simplify(conds[0])
            cl, cr = to_python(c, names)
        else:
            cl, cr = [], 'True'
        if is_c(val):
            vl, vr = [], str(val & ((1 << retbits) - 1))
        else:
            v = z3.simplify(bv(val, retbits))
            vl, vr = to_python(v, names)
        body.append('    if True:')
        body += ['    ' + l for l in cl]
        body.append('        if %s:' % cr)
        body += ['        ' + l for l in vl]
        body.append('            return %s' % vr)
    body.append('    raise ValueError("no path")')
    src = _HELPERS + '\n'.join(body)
    ns = {}
    exec(compile(src, '<lifted>', 'exec'), ns)
    return ns['f'], src


# instruction classes added in research/crypto3 (scalar carry/bit/atomic/exclusive ops, AdvSIMD subset)
from . import lift_ext as _lift_ext   # noqa: E402
import sys as _sys  # noqa: E402
_lift_ext.install(Lifter, _sys.modules[__name__])
