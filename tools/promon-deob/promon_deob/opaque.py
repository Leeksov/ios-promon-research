"""Opaque-predicate prover (bogus control flow).

Promon (like OLLVM's BCF) guards code with predicates that are constant for
every input, e.g. ``(x*(x-1)) % 2 == 0 || y < 10`` over two mutable globals.
The explorer's constant interpreter cannot decide them (x and y are unknown),
so when an undecided branch / CSEL is reached inside a node whose straight-line
code contains a multiply or divide, the node's instructions are re-evaluated
symbolically with z3: every value not proved by the explorer (registers at node
entry, loads, results of unmodelled instructions) is a fresh unconstrained
variable.  The branch is decided only if z3 proves the condition has the same
value for *all* assignments, so the decision is valid on every path through
the node.
"""
from __future__ import annotations
import z3
from capstone import arm64_const as A
from .arm64 import reg, MASK64
from .absint import SP

TIMEOUT_MS = 300
TRIGGER = frozenset(("mul", "madd", "msub", "mneg", "udiv", "sdiv", "umulh", "smulh",
                     "umull", "smull"))


class _Unsup(Exception):
    pass


class Prover:
    def __init__(self, dec):
        self.dec = dec
        self.n = 0
        self.stats = {"queries": 0, "decided": 0, "unknown": 0}
        self.cache = {}

    def fresh(self, bits=64):
        self.n += 1
        return z3.BitVec("v%d" % self.n, bits)

    # ------------------------------------------------------------------
    def decide(self, entry_st, items, test, prefix=()):
        """entry_st: explorer State at node entry; items: node body so far
        (addresses / folded tuples); test: ("cc", cc) | ("cbz", reg, is_nz) |
        ("tbz", reg, bit, is_nz).  prefix: original-CFG segments that every
        execution reaching the node must have run immediately before it
        (unique-predecessor chain), as [(addrs, edge_test, edge_value)].
        -> True / False / None."""
        self.stats["queries"] += 1
        try:
            S = _Sym(self, entry_st, prefix)
            for addrs, et, ev in prefix:
                for x in addrs:
                    S.item(x)
                if et is not None:
                    c = S.test(et)
                    if c is None:
                        raise _Unsup()
                    S.assume.append(c if ev else z3.Not(c))
            S.enter(entry_st)
            for it in items:
                S.item(it)
            c = S.test(test)
        except _Unsup:
            self.stats["unknown"] += 1
            return None
        if c is None:
            self.stats["unknown"] += 1
            return None
        c = z3.simplify(c)
        if not S.assume:
            if z3.is_true(c):
                self.stats["decided"] += 1
                return True
            if z3.is_false(c):
                self.stats["decided"] += 1
                return False
        s = z3.Solver()
        s.set("timeout", TIMEOUT_MS)
        s.add(*S.assume)
        s.add(c)
        r1 = s.check()
        if r1 == z3.unsat:
            self.stats["decided"] += 1
            return False
        s = z3.Solver()
        s.set("timeout", TIMEOUT_MS)
        s.add(*S.assume)
        s.add(z3.Not(c))
        r2 = s.check()
        if r2 == z3.unsat:
            self.stats["decided"] += 1
            return True
        self.stats["unknown"] += 1
        return None


def _bv(v, bits=64):
    if isinstance(v, int):
        return z3.BitVecVal(v & ((1 << bits) - 1), bits)
    return v


class _Sym:
    def __init__(self, P, st, prefix=()):
        self.P = P
        self.dec = P.dec
        self.assume = []
        # values proved at node entry also hold at the start of the prefix
        # chain for every register the chain never writes
        from .arm64 import rw
        written = set()
        for addrs, _, _ in prefix:
            for x in addrs:
                ins = self.dec.at(x)
                _, wr, exact = rw(ins)
                if not exact or ins.mn in ("bl", "blr", "svc"):
                    written |= set(range(0, 19)) | {30, "sp"}
                written |= set(wr)
        self.r = {}
        self.spr = {}
        for k, v in st.r.items():
            if k in written:
                continue
            if isinstance(v, int):
                self.r[k] = z3.BitVecVal(v & MASK64, 64)
            elif isinstance(v, SP):
                self.spr[k] = v
        if prefix and "sp" in written:
            raise _Unsup()
        self.sp = st.sp
        self.escaped = st.escaped
        self.mem = {}            # frame offset -> (size, z3 value)
        if not prefix:
            self.enter(st)
        self.f = None            # (n, z, c, v) z3 Bools

    def enter(self, st):
        """Node entry: overlay the facts the explorer proved there."""
        for k, v in st.r.items():
            if isinstance(v, int):
                self.spr.pop(k, None)
                self.r[k] = z3.BitVecVal(v & MASK64, 64)
            elif isinstance(v, SP):
                self.spr[k] = v
                self.r.pop(k, None)
        for o, (sz, v) in st.mem.items():
            if isinstance(v, int):
                self.mem[o] = (sz, z3.BitVecVal(v, 8 * sz))

    # registers ---------------------------------------------------------
    def get(self, r, bits):
        m = reg(r)
        if m is None:
            raise _Unsup()
        i, is64 = m
        if i == "zr":
            return z3.BitVecVal(0, bits)
        if i == "sp":
            raise _Unsup()
        if i in self.spr:
            raise _Unsup()
        v = self.r.get(i)
        if v is None:
            v = self.r[i] = self.P.fresh(64)
        return z3.Extract(bits - 1, 0, v) if bits < 64 else v

    def set(self, r, v, bits):
        m = reg(r)
        if m is None:
            raise _Unsup()
        i, is64 = m
        if i == "zr":
            return
        if i == "sp":
            raise _Unsup()
        self.spr.pop(i, None)
        if v is None:
            self.r[i] = self.P.fresh(64)
            return
        v = _bv(v, bits)
        self.r[i] = z3.ZeroExt(64 - bits, v) if bits < 64 else v

    def forget(self, i):
        if isinstance(i, int) and i < 31:
            self.spr.pop(i, None)
            self.r[i] = self.P.fresh(64)

    def opval(self, op, bits):
        if op.type == A.ARM64_OP_REG:
            m = reg(op.reg)
            if m is None:
                raise _Unsup()
            src_bits = 64 if m[1] else 32
            v = self.get(op.reg, src_bits)
            ext = op.ext
            if ext:
                eb = {A.ARM64_EXT_UXTB: (8, 0), A.ARM64_EXT_UXTH: (16, 0), A.ARM64_EXT_UXTW: (32, 0),
                      A.ARM64_EXT_UXTX: (64, 0), A.ARM64_EXT_SXTB: (8, 1), A.ARM64_EXT_SXTH: (16, 1),
                      A.ARM64_EXT_SXTW: (32, 1), A.ARM64_EXT_SXTX: (64, 1)}.get(ext)
                if eb is None:
                    raise _Unsup()
                w, sg = eb
                x = z3.Extract(min(w, src_bits) - 1, 0, v)
                xb = x.size()
                if xb < bits:
                    v = z3.SignExt(bits - xb, x) if sg else z3.ZeroExt(bits - xb, x)
                else:
                    v = z3.Extract(bits - 1, 0, x)
            else:
                if src_bits > bits:
                    v = z3.Extract(bits - 1, 0, v)
                elif src_bits < bits:
                    v = z3.ZeroExt(bits - src_bits, v)
            t, n = op.shift.type, op.shift.value
            if t and n:
                if t == A.ARM64_SFT_LSL:
                    v = v << n
                elif t == A.ARM64_SFT_LSR:
                    v = z3.LShR(v, n)
                elif t == A.ARM64_SFT_ASR:
                    v = v >> n
                elif t == A.ARM64_SFT_ROR:
                    v = z3.RotateRight(v, n)
                else:
                    raise _Unsup()
            return v
        if op.type in (A.ARM64_OP_IMM, A.ARM64_OP_CIMM):
            v = op.imm & ((1 << bits) - 1)
            if op.shift.type == A.ARM64_SFT_LSL and op.shift.value:
                v = (v << op.shift.value) & ((1 << bits) - 1)
            return z3.BitVecVal(v, bits)
        raise _Unsup()

    # flags ---------------------------------------------------------------
    def addflags(self, a, b, bits, carry):
        res = a + b + carry
        wide = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + carry
        n = z3.Extract(bits - 1, bits - 1, res) == 1
        z = res == 0
        c = z3.Extract(bits, bits, wide) == 1
        sa, sb, sr = (z3.Extract(bits - 1, bits - 1, x) for x in (a, b, res))
        v = z3.And(sa == sb, sr != sa)
        return res, (n, z, c, v)

    def cond(self, cc):
        if cc == 14:
            return z3.BoolVal(True)
        if self.f is None:
            return None
        n, z, c, v = self.f
        base = cc >> 1
        r = [z, c, n, v, z3.And(c, z3.Not(z)), n == v, z3.And(z3.Not(z), n == v), z3.BoolVal(True)][base]
        if (cc & 1) and cc != 15:
            r = z3.Not(r)
        return r

    # memory ---------------------------------------------------------------
    def _slot(self, memop):
        m = memop.mem
        if m.index:
            return None
        b = reg(m.base)
        if b is None:
            return None
        if b[0] == "sp":
            base = self.sp
        else:
            base = self.spr.get(b[0])
        if not isinstance(base, SP) or base.off is None:
            return None
        return base.off + m.disp

    # ----------------------------------------------------------------------
    def item(self, it):
        if isinstance(it, tuple):
            if it[0] == "imm":
                self.set_idx(it[2], z3.BitVecVal(it[3] & ((1 << (64 if it[4] else 32)) - 1), 64 if it[4] else 32),
                             64 if it[4] else 32)
            elif it[0] == "movreg":
                bits = 64 if it[4] else 32
                v = self.r.get(it[3])
                if v is None:
                    v = self.r[it[3]] = self.P.fresh(64)
                self.set_idx(it[2], z3.Extract(bits - 1, 0, v) if bits < 64 else v, bits)
            else:
                self.call()
            return
        self.insn(self.dec.at(it))

    def set_idx(self, i, v, bits):
        self.spr.pop(i, None)
        self.r[i] = z3.ZeroExt(64 - bits, v) if bits < 64 else v

    def call(self):
        for i in list(range(0, 19)) + [30]:
            self.forget(i)
        self.f = None
        if self.escaped:
            self.mem = {}

    def clobber(self, ins):
        from .arm64 import rw, FLAGS
        _, wr, exact = rw(ins)
        if not exact:
            raise _Unsup()
        for w in wr:
            if w == FLAGS:
                self.f = None
            elif w == "sp":
                raise _Unsup()
            else:
                self.forget(w)

    def insn(self, ins):
        mn, ops = ins.mn, ins.ops
        if mn in ("bl", "blr", "svc"):
            self.call()
            return
        if mn in ("nop", "prfm", "prfum"):
            return
        if not ops or ops[0].type != A.ARM64_OP_REG:
            if mn.startswith("st"):
                self.store(ins)
                return
            self.clobber(ins)
            return
        bits = 64 if (reg(ops[0].reg) or (0, True))[1] else 32
        try:
            if mn in ("mov", "movz", "movn") and len(ops) == 2:
                if ops[1].type == A.ARM64_OP_REG and reg(ops[1].reg) and reg(ops[1].reg)[0] == "sp":
                    self.clobber(ins)
                    return
                v = self.opval(ops[1], bits)
                if mn == "movn":
                    v = ~v
                self.set(ops[0].reg, v, bits)
                return
            if mn == "movk":
                old = self.get(ops[0].reg, bits)
                sh = ops[1].shift.value if ops[1].shift.type else 0
                mask = ((1 << bits) - 1) ^ (0xFFFF << sh)
                v = (old & mask) | z3.BitVecVal(((ops[1].imm & 0xFFFF) << sh), bits)
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("add", "adds", "sub", "subs", "cmp", "cmn"):
                if mn in ("cmp", "cmn"):
                    a, b, dst = self.opval(ops[0], bits), self.opval(ops[1], bits), None
                else:
                    if any(o.type == A.ARM64_OP_REG and reg(o.reg) and reg(o.reg)[0] == "sp" for o in ops):
                        self.clobber(ins)
                        return
                    a, b, dst = self.opval(ops[1], bits), self.opval(ops[2], bits), ops[0]
                if mn in ("sub", "subs", "cmp"):
                    res, f = self.addflags(a, ~b, bits, 1)
                else:
                    res, f = self.addflags(a, b, bits, 0)
                if mn in ("adds", "subs", "cmp", "cmn"):
                    self.f = f
                if dst is not None:
                    self.set(dst.reg, res, bits)
                return
            if mn in ("and", "ands", "orr", "eor", "bic", "bics", "orn", "eon", "tst"):
                if mn == "tst":
                    a, b, dst = self.opval(ops[0], bits), self.opval(ops[1], bits), None
                else:
                    a, b, dst = self.opval(ops[1], bits), self.opval(ops[2], bits), ops[0]
                if mn in ("bic", "bics", "orn", "eon"):
                    b = ~b
                if mn in ("and", "ands", "tst", "bic", "bics"):
                    res = a & b
                elif mn in ("orr", "orn"):
                    res = a | b
                else:
                    res = a ^ b
                if mn in ("ands", "bics", "tst"):
                    self.f = (z3.Extract(bits - 1, bits - 1, res) == 1, res == 0,
                              z3.BoolVal(False), z3.BoolVal(False))
                if dst is not None:
                    self.set(dst.reg, res, bits)
                return
            if mn in ("mvn", "neg"):
                v = self.opval(ops[1], bits)
                self.set(ops[0].reg, ~v if mn == "mvn" else -v, bits)
                return
            if mn in ("mul", "madd", "msub", "mneg"):
                vs = [self.opval(o, bits) for o in ops[1:]]
                p = vs[0] * vs[1]
                v = {"mul": p, "madd": vs[2] + p if len(vs) > 2 else p,
                     "msub": vs[2] - p if len(vs) > 2 else p, "mneg": -p}[mn]
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("udiv", "sdiv"):
                a, b = self.opval(ops[1], bits), self.opval(ops[2], bits)
                zero = z3.BitVecVal(0, bits)
                if mn == "udiv":
                    v = z3.If(b == zero, zero, z3.UDiv(a, b))
                else:
                    v = z3.If(b == zero, zero, a / b)     # z3 '/' is signed division
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("lsl", "lsr", "asr", "ror"):
                a = self.opval(ops[1], bits)
                if ops[2].type == A.ARM64_OP_IMM:
                    n = ops[2].imm % bits
                    v = {"lsl": lambda: a << n, "lsr": lambda: z3.LShR(a, n), "asr": lambda: a >> n,
                         "ror": lambda: z3.RotateRight(a, n)}[mn]()
                else:
                    b = self.opval(ops[2], bits) & (bits - 1)
                    v = {"lsl": lambda: a << b, "lsr": lambda: z3.LShR(a, b), "asr": lambda: a >> b,
                         "ror": lambda: z3.RotateRight(a, b)}[mn]()
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("cset", "csetm"):
                c = self.cond(ins.cc)
                if c is None:
                    self.set(ops[0].reg, None, bits)
                    return
                one = z3.BitVecVal(1 if mn == "cset" else (1 << bits) - 1, bits)
                self.set(ops[0].reg, z3.If(c, one, z3.BitVecVal(0, bits)), bits)
                return
            if mn in ("csel", "csinc", "csinv", "csneg"):
                c = self.cond(ins.cc)
                a, b = self.opval(ops[1], bits), self.opval(ops[2], bits)
                if mn == "csinc":
                    b = b + 1
                elif mn == "csinv":
                    b = ~b
                elif mn == "csneg":
                    b = -b
                if c is None:
                    self.set(ops[0].reg, None, bits)
                    return
                self.set(ops[0].reg, z3.If(c, a, b), bits)
                return
            if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
                w = {"uxtb": 8, "uxth": 16, "sxtb": 8, "sxth": 16, "sxtw": 32}[mn]
                src = self.opval(ops[1], 64 if mn == "sxtw" else bits)
                x = z3.Extract(w - 1, 0, src)
                v = z3.SignExt(bits - w, x) if mn[0] == "s" else z3.ZeroExt(bits - w, x)
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("ubfx", "sbfx"):
                src = self.opval(ops[1], bits)
                lsb, width = ops[2].imm, ops[3].imm
                x = z3.Extract(lsb + width - 1, lsb, src)
                v = z3.SignExt(bits - width, x) if mn == "sbfx" else z3.ZeroExt(bits - width, x)
                self.set(ops[0].reg, v, bits)
                return
            if mn in ("adrp", "adr"):
                self.set(ops[0].reg, None, bits)      # image address: not a constant
                return
            if mn.startswith("ld"):
                self.load(ins)
                return
            if mn.startswith("st"):
                self.store(ins)
                return
        except (z3.Z3Exception, KeyError, IndexError, AttributeError):
            raise _Unsup()
        self.clobber(ins)

    def load(self, ins):
        mn, ops = ins.mn, ins.ops
        pair = mn in ("ldp", "ldpsw")
        memop = ops[2] if pair else ops[1]
        if memop.type != A.ARM64_OP_MEM:
            raise _Unsup()
        wb = ins.writeback or len(ops) > (3 if pair else 2)
        off = self._slot(memop) if not wb else None
        regs_ = [ops[0], ops[1]] if pair else [ops[0]]
        for k, r in enumerate(regs_):
            m = reg(r.reg)
            if m is None:
                continue          # FP/SIMD load
            bits = 64 if m[1] else 32
            sz = {"ldrb": 1, "ldurb": 1, "ldrh": 2, "ldurh": 2, "ldrsw": 4, "ldursw": 4}.get(mn, bits // 8)
            e = self.mem.get(off + k * sz) if off is not None else None
            if e is not None and e[0] == sz and mn in ("ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldp"):
                v = e[1]
                self.set(r.reg, z3.ZeroExt(bits - 8 * sz, v) if 8 * sz < bits else v, bits)
            else:
                self.set(r.reg, None, bits)       # unknown memory: fresh value
        if wb:
            b = reg(memop.mem.base)
            if b is None or b[0] == "sp":
                raise _Unsup()
            self.forget(b[0])

    def store(self, ins):
        mn, ops = ins.mn, ins.ops
        pair = mn in ("stp",)
        memop = ops[2] if pair else ops[1]
        if memop.type != A.ARM64_OP_MEM:
            raise _Unsup()
        wb = ins.writeback or len(ops) > (3 if pair else 2)
        off = self._slot(memop) if not wb else None
        if wb:
            b = reg(memop.mem.base)
            if b is None or b[0] == "sp":
                raise _Unsup()
            self.forget(b[0])
        sz = {"strb": 1, "sturb": 1, "strh": 2, "sturh": 2}.get(mn)
        if off is None:
            b = reg(memop.mem.base)
            if (b is not None and b[0] in ("sp", 29)) or memop.mem.index:
                self.mem = {}
            else:
                # unknown pointer (registers coming from before the node are
                # not frame-tracked here): may alias any slot
                self.mem = {}
            return
        regs_ = [ops[0], ops[1]] if pair else [ops[0]]
        for k, r in enumerate(regs_):
            m = reg(r.reg)
            w = sz or (8 if (m and m[1]) else 4)
            o = off + k * w
            for x in [x for x in self.mem if x < o + w and x + self.mem[x][0] > o]:
                del self.mem[x]
            if m is None or m[0] == "sp" or m[0] in self.spr:
                continue
            v = self.get(r.reg, 64 if m[1] else 32) if m[0] != "zr" else z3.BitVecVal(0, 64 if m[1] else 32)
            if 8 * w < v.size():
                v = z3.Extract(8 * w - 1, 0, v)
            self.mem[o] = (w, v)

    # ----------------------------------------------------------------------
    def test(self, t):
        if t[0] == "cc":
            return self.cond(t[1])
        if t[0] == "cbz":
            m = reg(t[1])
            bits = 64 if m[1] else 32
            v = self.get(t[1], bits)
            c = v == 0
            return z3.Not(c) if t[2] else c
        if t[0] == "tbz":
            m = reg(t[1])
            bits = 64 if m[1] else 32
            v = self.get(t[1], bits)
            c = z3.Extract(t[2], t[2], v) == 0
            return z3.Not(c) if t[3] else c
        return None
