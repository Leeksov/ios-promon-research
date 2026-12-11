"""Path-sensitive constant interpreter for ARM64 (subset).

A value is either an int (concrete 64-bit), a StackPtr (offset from the
function-entry SP), or absent (unknown).  Only facts that are *proved* along
the current path are kept, so every decision taken from them is sound for that
path.  Unknown instructions conservatively forget the registers they write.
"""
from __future__ import annotations
from capstone import arm64_const as A
from .arm64 import reg, cc_eval, MASK32, MASK64

ARGREGS = range(0, 9)      # x0-x7 + x8 (indirect result / syscall arg)
KEEP = frozenset()     # set by the explorer: state constants of the current function
SYSCALL_SLOTS = {}     # trampoline pointer slot -> trampoline address (set by the explorer)


def _tag(*vals):
    return any(isinstance(v, int) and (v & MASK32) in KEEP for v in vals)
CALLER_SAVED = list(range(0, 19)) + [30]


class SP:
    """Pointer into the current stack frame: entry_sp + off.  off=None: a
    frame/stack pointer whose offset is unknown (paths with different dynamic
    allocas joined) -- still tracked for escape purposes, never dereferenced
    as a known slot."""
    __slots__ = ("off", "hi")

    def __init__(self, off, hi=None):
        self.off = off
        self.hi = off if off is not None else hi    # upper bound on the offset

    def __eq__(self, o):
        return isinstance(o, SP) and o.off == self.off and o.hi == self.hi

    def __hash__(self):
        return hash(("SP", self.off))

    def __repr__(self):
        if self.off is None:
            return "SP?" if self.hi is None else "SP<=%d" % self.hi
        return "SP%+d" % self.off


class IMG:
    """Image-relative address (from ADR/ADRP): known, but never materialised as
    an absolute constant (the image is position independent)."""
    __slots__ = ("a",)

    def __init__(self, a):
        self.a = a

    def __eq__(self, o):
        return isinstance(o, IMG) and o.a == self.a

    def __hash__(self):
        return hash(("IMG", self.a))

    def __repr__(self):
        return "IMG(%x)" % self.a


class State:
    __slots__ = ("r", "sp", "mem", "flags", "escaped")

    def __init__(self):
        self.r = {}          # idx -> int | SP
        self.sp = SP(0)
        self.mem = {}        # stack offset -> (size, int)
        self.flags = None    # ("v", nzcv) | ("a", cc, bool) | None
        self.escaped = False

    def copy(self):
        s = State.__new__(State)
        s.r = dict(self.r)
        s.sp = self.sp
        s.mem = dict(self.mem)
        s.flags = self.flags
        s.escaped = self.escaped
        return s

    # -- key used to merge exploration nodes ------------------------------
    def key(self, keep, with_sp=False):
        items = []
        for k, v in self.r.items():
            if isinstance(v, IMG):
                continue
            if isinstance(v, SP):
                if with_sp or k == 29:
                    items.append((k, v))
                continue
            if (v & MASK32) in keep:
                items.append((k, v & MASK32))
        for k, (sz, v) in self.mem.items():
            if isinstance(v, SP):
                continue           # frame pointers in slots: joined on rejoin
            elif (v & MASK32) in keep:
                items.append(("m", k, v & MASK32))
        fl = self.flags
        return (tuple(sorted(items, key=repr)), self.sp if with_sp else None, fl, self.escaped)

    def prune(self, keep):
        """Forget concrete values that are not state-like (bounds exploration)."""
        self.r = {k: v for k, v in self.r.items()
                  if isinstance(v, SP) or (isinstance(v, int) and (v & MASK32) in keep)}
        self.mem = {k: sv for k, sv in self.mem.items()
                    if isinstance(sv[1], SP) or (sv[1] & MASK32) in keep}
        if self.flags is not None and self.flags[0] == "v":
            # concrete flags are only interesting right before a branch; keep
            pass


# ---------------------------------------------------------------------------
def _get(st, r):
    m = reg(r)
    if m is None:
        return None
    i, is64 = m
    if i == "zr":
        return 0
    if i == "sp":
        return st.sp
    v = st.r.get(i)
    if v is None:
        return None
    if isinstance(v, (SP, IMG)):
        return v if is64 else None
    return v if is64 else v & MASK32


def _set(st, r, v):
    m = reg(r)
    if m is None:
        return
    i, is64 = m
    if i == "zr":
        return
    if i == "sp":
        st.sp = v if isinstance(v, SP) else None
        if st.sp is None:
            st.escaped = True
        return
    if v is None:
        st.r.pop(i, None)
        return
    if isinstance(v, (SP, IMG)):
        if is64:
            st.r[i] = v
        else:
            st.r.pop(i, None)
        return
    st.r[i] = v & (MASK64 if is64 else MASK32)


def _width(r):
    m = reg(r)
    return 64 if (m and m[1]) else 32


def _shift(v, op, bits):
    if v is None:
        return None
    mask = (1 << bits) - 1
    st = op.shift.type
    sv = op.shift.value
    if st == A.ARM64_SFT_LSL:
        v = (v << sv) & mask
    elif st == A.ARM64_SFT_LSR:
        v = (v & mask) >> sv
    elif st == A.ARM64_SFT_ASR:
        x = v & mask
        if x >> (bits - 1):
            x -= 1 << bits
        v = (x >> sv) & mask
    elif st == A.ARM64_SFT_ROR:
        x = v & mask
        v = ((x >> sv) | (x << (bits - sv))) & mask
    elif st == A.ARM64_SFT_MSL:
        v = ((v << sv) | ((1 << sv) - 1)) & mask
    ext = op.ext
    if ext:
        E = A
        if ext == E.ARM64_EXT_UXTB:
            v &= 0xFF
        elif ext == E.ARM64_EXT_UXTH:
            v &= 0xFFFF
        elif ext == E.ARM64_EXT_UXTW:
            v &= MASK32
        elif ext == E.ARM64_EXT_SXTB:
            v &= 0xFF; v = v - 0x100 if v & 0x80 else v
        elif ext == E.ARM64_EXT_SXTH:
            v &= 0xFFFF; v = v - 0x10000 if v & 0x8000 else v
        elif ext == E.ARM64_EXT_SXTW:
            v &= MASK32; v = v - (1 << 32) if v & 0x80000000 else v
        v &= mask
        if st == A.ARM64_SFT_LSL:
            v = (v << sv) & mask
    return v & mask


def _opval(st, op, bits):
    if op.type == A.ARM64_OP_REG:
        v = _get(st, op.reg)
        if isinstance(v, (SP, IMG)):
            return v if not (op.shift.type or op.ext) else None
        return _shift(v, op, bits) if v is not None else None
    if op.type == A.ARM64_OP_IMM or op.type == A.ARM64_OP_CIMM:
        v = op.imm & ((1 << bits) - 1)
        if op.shift.type == A.ARM64_SFT_LSL and op.shift.value:
            v = (v << op.shift.value) & ((1 << bits) - 1)
        return v
    return None


def _nzcv_add(a, b, bits, carry=0):
    mask = (1 << bits) - 1
    res = (a + b + carry) & mask
    n = res >> (bits - 1)
    z = 1 if res == 0 else 0
    c = 1 if (a & mask) + (b & mask) + carry > mask else 0
    sa, sb, sr = a >> (bits - 1) & 1, b >> (bits - 1) & 1, n
    v = 1 if (sa == sb and sr != sa) else 0
    return res, (n << 3) | (z << 2) | (c << 1) | v


def _nzcv_logic(res, bits):
    n = (res >> (bits - 1)) & 1
    z = 1 if res & ((1 << bits) - 1) == 0 else 0
    return (n << 3) | (z << 2)


def flag_cond(st, cc):
    """True/False if condition cc is decided by known flags, else None."""
    f = st.flags
    if f is None or cc == 14:
        return True if cc == 14 else None
    if f[0] == "v":
        return cc_eval(cc, f[1])
    _, acc, aval = f
    if acc == cc:
        return aval
    if (acc ^ 1) == cc and acc < 14:
        return not aval
    return None


# ---------------------------------------------------------------------------
LOADS = {"ldr": None, "ldur": None, "ldrb": 1, "ldurb": 1, "ldrh": 2, "ldurh": 2,
         "ldrsw": 4, "ldursw": 4}
STORES = {"str": None, "stur": None, "strb": 1, "sturb": 1, "strh": 2, "sturh": 2}


def _mem_base(st, op):
    """Return stack offset addressed by mem operand, or None if not stack."""
    m = op.mem
    base = _get(st, m.base) if m.base else None
    if not isinstance(base, SP):
        return None
    if m.index:
        return None
    if base.off is None:
        return None
    return base.off + m.disp


_RW = {}


def _rw(ins):
    c = _RW.get(ins.addr)
    if c is None or c[0] is not ins:
        from .arm64 import rw
        rd, wr, exact = rw(ins)
        c = _RW[ins.addr] = (ins, rd, wr, exact)
    return c[1], c[2], c[3]


def _sp_reads(st, ins):
    """Registers read by a non-memory instruction that currently hold a frame pointer."""
    rd, _, _ = _rw(ins)
    out = []
    for i in rd:
        if i == "sp":
            if st.sp is not None:
                out.append("sp")
        elif isinstance(i, int) and isinstance(st.r.get(i), SP):
            out.append(i)
    return out


def step(st: State, ins) -> None:
    """Apply instruction semantics in place (non-control-flow part).

    Frame-escape rule: as long as `escaped` is False, every pointer into the
    current frame is tracked exactly (register or stack slot holding an SP
    value).  Whenever such a pointer flows somewhere we stop tracking it
    (unknown arithmetic, a non-stack store, a call argument, a join) the frame
    is marked escaped, after which unknown stores and calls clobber all
    memory facts."""
    mn = ins.mn
    ops = ins.ops
    chk = None
    if not st.escaped and not (mn in LOADS or mn in STORES or mn in _PAIR):
        chk = _sp_reads(st, ins)
    try:
        _step(st, ins, mn, ops)
    except Exception:
        _clobber(st, ins)
    if chk:
        # a frame pointer was an input: the result must still be a tracked
        # frame pointer (add/sub/mov/csel), otherwise we lost track of it
        _, wr, exact = _rw(ins)
        if not exact:
            st.escaped = True
        for w in wr:
            if w == "sp":
                if st.sp is None:
                    st.escaped = True
            elif isinstance(w, int) and w < 31 and not isinstance(st.r.get(w), SP):
                st.escaped = True


_PAIR = ("ldp", "stp", "ldpsw", "ldrsb", "ldrsh", "ldursb", "ldursh")


def sp_join(a, b):
    """Join of two pointer facts (None = no fact / not a pointer)."""
    if a == b:
        return a
    if isinstance(a, SP) and isinstance(b, SP):
        if a.hi is None or b.hi is None:
            return SP(None)
        if a.off is None and b.hi > a.hi:
            return SP(None)      # bound already joined once and still growing: widen
        return SP(None, max(a.hi, b.hi))
    return SP(None)          # "may be a frame pointer"


def _clobber(st, ins):
    from .arm64 import rw, FLAGS
    _, wr, _ = rw(ins)
    for w in ins.writes:
        if w == A.ARM64_REG_NZCV:
            st.flags = None
        else:
            _set(st, w, None)
    for w in wr:
        if w == FLAGS:
            st.flags = None
        elif w == "sp":
            st.sp = None
        elif isinstance(w, int):
            st.r.pop(w, None)
    if ins.mn.startswith("st") or ins.mn.startswith("ld") or ins.mn in ("swp", "cas", "casa"):
        # unmodelled memory access with writeback / unknown store
        if st.escaped:
            st.mem.clear()


def _step(st, ins, mn, ops):
    n = len(ops)
    if mn in ("svc", "hvc", "smc"):
        on_call(st)          # kernel may clobber x0-x18 (x0/x1 + carry for sure)
        return
    if mn in ("nop", "hint", "prfm", "prfum", "dmb", "dsb", "isb", "pacibsp", "autibsp",
              "paciasp", "autiasp", "bti", "clrex"):
        return
    if mn in ("mov", "movz", "movn") and n == 2:
        bits = _width(ops[0].reg)
        v = _opval(st, ops[1], bits)
        if mn == "movn" and isinstance(v, int):
            v = ~v & ((1 << bits) - 1)
        _set(st, ops[0].reg, v)
        return
    if mn == "movk":
        bits = _width(ops[0].reg)
        old = _get(st, ops[0].reg)
        if old is None or isinstance(old, SP):
            _set(st, ops[0].reg, None)
            return
        sh = ops[1].shift.value if ops[1].shift.type else 0
        v = (old & ~(0xFFFF << sh)) | ((ops[1].imm & 0xFFFF) << sh)
        _set(st, ops[0].reg, v & ((1 << bits) - 1))
        return
    if mn in ("add", "adds", "sub", "subs", "cmp", "cmn") :
        if mn in ("cmp", "cmn"):
            dst, a_op, b_op = None, ops[0], ops[1]
            bits = _width(ops[0].reg)
        else:
            dst, a_op, b_op = ops[0], ops[1], ops[2]
            bits = _width(ops[0].reg)
        a = _opval(st, a_op, bits) if a_op.type != A.ARM64_OP_REG or not a_op.shift.type else _opval(st, a_op, bits)
        b = _opval(st, b_op, bits)
        sub = mn in ("sub", "subs", "cmp")
        setf = mn in ("adds", "subs", "cmp", "cmn")
        res = None
        if isinstance(a, SP) and isinstance(b, int):
            if bits == 64:
                if a.off is None:
                    res = SP(None, None if a.hi is None else (a.hi - b if sub else a.hi + b))
                else:
                    res = SP(a.off - b if sub else a.off + b)
            else:
                res = None
        elif isinstance(a, SP) and b is None and bits == 64:
            res = SP(None)          # variable-size alloca: still a stack pointer
        elif isinstance(b, SP) and a is None and bits == 64 and not sub:
            res = SP(None)
        elif isinstance(a, IMG) and isinstance(b, int) and not setf:
            res = IMG(a.a - b if sub else a.a + b) if bits == 64 else None
        elif isinstance(a, int) and isinstance(b, int):
            mask = (1 << bits) - 1
            if sub:
                res, f = _nzcv_add(a, (~b) & mask, bits, 1)
            else:
                res, f = _nzcv_add(a, b, bits)
            if setf:
                st.flags = ("v", f, _tag(a, b))
        if setf and not (isinstance(a, int) and isinstance(b, int)):
            st.flags = None
        if dst is not None:
            _set(st, dst.reg, res)
        return
    if mn in ("and", "ands", "orr", "eor", "bic", "bics", "orn", "eon", "tst"):
        if mn == "tst":
            dst, a_op, b_op = None, ops[0], ops[1]
        else:
            dst, a_op, b_op = ops[0], ops[1], ops[2]
        bits = _width(a_op.reg)
        mask = (1 << bits) - 1
        a = _opval(st, a_op, bits)
        b = _opval(st, b_op, bits)
        res = None
        if isinstance(a, int) and isinstance(b, int):
            if mn in ("bic", "bics", "orn", "eon"):
                b = ~b & mask
            if mn in ("and", "ands", "tst", "bic", "bics"):
                res = a & b
            elif mn in ("orr", "orn"):
                res = a | b
            else:
                res = a ^ b
        elif mn in ("and", "ands", "tst") and (a == 0 or b == 0):
            res = 0
        if mn in ("ands", "bics", "tst"):
            st.flags = ("v", _nzcv_logic(res, bits)) if isinstance(res, int) else None
        if dst is not None:
            _set(st, dst.reg, res)
        return
    if mn in ("mvn", "neg", "negs"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        v = _opval(st, ops[1], bits)
        res = None
        if isinstance(v, int):
            res = (~v & mask) if mn == "mvn" else ((-v) & mask)
        if mn == "negs":
            st.flags = None if res is None else ("v", _nzcv_add(0, (~v) & mask, bits, 1)[1])
        _set(st, ops[0].reg, res)
        return
    if mn in ("csel", "csinc", "csinv", "csneg"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        c = flag_cond(st, ins.cc)
        a = _opval(st, ops[1], bits)
        b = _opval(st, ops[2], bits)
        if c is None:
            _set(st, ops[0].reg, None)
            return
        if c:
            v = a
        else:
            v = b
            if mn != "csel" and isinstance(v, SP):
                v = None
            if isinstance(v, int):
                if mn == "csinc":
                    v = (v + 1) & mask
                elif mn == "csinv":
                    v = ~v & mask
                elif mn == "csneg":
                    v = (-v) & mask
        _set(st, ops[0].reg, v)
        return
    if mn in ("cset", "csetm"):
        bits = _width(ops[0].reg)
        c = flag_cond(st, ins.cc)
        if c is None:
            _set(st, ops[0].reg, None)
        else:
            _set(st, ops[0].reg, ((1 if mn == "cset" else (1 << bits) - 1) if c else 0))
        return
    if mn in ("cinc", "cinv", "cneg"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        c = flag_cond(st, ins.cc)
        v = _opval(st, ops[1], bits)
        if c is None or not isinstance(v, int):
            _set(st, ops[0].reg, None)
            return
        if c:
            v = (v + 1) & mask if mn == "cinc" else (~v & mask if mn == "cinv" else (-v) & mask)
        _set(st, ops[0].reg, v)
        return
    if mn in ("ccmp", "ccmn"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        c = flag_cond(st, ins.cc)
        a = _opval(st, ops[0], bits)
        b = _opval(st, ops[1], bits)
        nzcv_imm = ops[2].imm if n > 2 else 0
        if c is None:
            st.flags = None
        elif not c:
            st.flags = ("v", nzcv_imm & 0xF)
        elif isinstance(a, int) and isinstance(b, int):
            if mn == "ccmp":
                st.flags = ("v", _nzcv_add(a, (~b) & mask, bits, 1)[1], _tag(a, b))
            else:
                st.flags = ("v", _nzcv_add(a, b, bits)[1], _tag(a, b))
        else:
            st.flags = None
        return
    if mn in ("lsl", "lsr", "asr", "ror"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        a = _opval(st, ops[1], bits)
        b = _opval(st, ops[2], bits)
        if not (isinstance(a, int) and isinstance(b, int)):
            _set(st, ops[0].reg, None)
            return
        b %= bits
        if mn == "lsl":
            v = (a << b) & mask
        elif mn == "lsr":
            v = a >> b
        elif mn == "asr":
            x = a - (1 << bits) if a >> (bits - 1) else a
            v = (x >> b) & mask
        else:
            v = ((a >> b) | (a << (bits - b))) & mask
        _set(st, ops[0].reg, v)
        return
    if mn in ("ubfx", "sbfx", "ubfiz", "sbfiz", "uxtb", "uxth", "sxtb", "sxth", "sxtw"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        a = _opval(st, ops[1], 64 if mn == "sxtw" else bits)
        if not isinstance(a, int):
            _set(st, ops[0].reg, None)
            return
        if mn in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            w = {"uxtb": 8, "uxth": 16, "sxtb": 8, "sxth": 16, "sxtw": 32}[mn]
            v = a & ((1 << w) - 1)
            if mn[0] == "s" and v >> (w - 1):
                v -= 1 << w
            _set(st, ops[0].reg, v & mask)
            return
        lsb, width = ops[2].imm, ops[3].imm
        if mn in ("ubfx", "sbfx"):
            v = (a >> lsb) & ((1 << width) - 1)
            if mn == "sbfx" and v >> (width - 1):
                v -= 1 << width
        else:
            v = (a & ((1 << width) - 1))
            if mn == "sbfiz" and v >> (width - 1):
                v -= 1 << width
            v <<= lsb
        _set(st, ops[0].reg, v & mask)
        return
    if mn in ("mul", "madd", "msub", "mneg"):
        bits = _width(ops[0].reg)
        mask = (1 << bits) - 1
        vals = [_opval(st, o, bits) for o in ops[1:]]
        if not all(isinstance(v, int) for v in vals):
            _set(st, ops[0].reg, None)
            return
        if mn == "mul":
            v = vals[0] * vals[1]
        elif mn == "madd":
            v = vals[2] + vals[0] * vals[1]
        elif mn == "msub":
            v = vals[2] - vals[0] * vals[1]
        else:
            v = -(vals[0] * vals[1])
        _set(st, ops[0].reg, v & mask)
        return
    # ---------------- memory ------------------------------------------------
    if mn in LOADS or mn in STORES or mn in ("ldp", "stp", "ldpsw"):
        _mem(st, ins, mn, ops)
        return
    if mn in ("adr", "adrp"):
        _set(st, ops[0].reg, IMG(ops[1].imm))
        return
    _clobber(st, ins)


def _mem(st, ins, mn, ops):
    is_pair = mn in ("ldp", "stp", "ldpsw")
    memop = ops[2] if is_pair else ops[1]
    off = _mem_base(st, memop)
    # post/pre index writeback
    post_imm = None
    if is_pair and len(ops) > 3 and ops[3].type == A.ARM64_OP_IMM:
        post_imm = ops[3].imm
    elif not is_pair and len(ops) > 2 and ops[2].type == A.ARM64_OP_IMM:
        post_imm = ops[2].imm
    if post_imm is not None:
        off = _mem_base_raw(st, memop)  # post-index: access at base
    regs_ = [ops[0], ops[1]] if is_pair else [ops[0]]
    sizes = []
    for r in regs_:
        if r.type != A.ARM64_OP_REG:
            sizes.append(None)
            continue
        m = reg(r.reg)
        if m is None:  # SIMD/FP register
            sizes.append(_simd_size(r.reg))
            continue
        sizes.append(8 if m[1] else 4)
    if mn in LOADS and LOADS[mn]:
        sizes = [LOADS[mn]]
    if mn in STORES and STORES[mn]:
        sizes = [STORES[mn]]
    if mn == "ldpsw":
        sizes = [4, 4]
    is_load = mn.startswith("ld")
    cur = off
    for r, sz in zip(regs_, sizes):
        if sz is None:
            sz = 8
        if is_load:
            v = None
            if cur is not None:
                e = st.mem.get(cur)
                if e and e[0] == sz:
                    v = e[1]
                    if isinstance(v, SP):
                        if mn not in ("ldr", "ldur", "ldp"):
                            v = None
                    elif mn in ("ldrsw", "ldursw", "ldpsw") and v & 0x80000000:
                        v = v - (1 << 32)
            if v is None and cur is None and sz == 8 and not is_pair and SYSCALL_SLOTS \
                    and memop.mem.base and not memop.mem.index and post_imm is None:
                b = _get(st, memop.mem.base)
                if isinstance(b, IMG) and b.a + memop.mem.disp in SYSCALL_SLOTS:
                    v = IMG(SYSCALL_SLOTS[b.a + memop.mem.disp])   # raw-syscall trampoline
            if r.type == A.ARM64_OP_REG and reg(r.reg):
                _set(st, r.reg, v)
        else:
            val = _get(st, r.reg) if r.type == A.ARM64_OP_REG and reg(r.reg) else None
            if r.type == A.ARM64_OP_REG and reg(r.reg) and isinstance(reg(r.reg)[0], int) \
                    and isinstance(st.r.get(reg(r.reg)[0]), SP) and not isinstance(val, SP):
                st.escaped = True          # truncated frame pointer stored
            if isinstance(val, SP) and (cur is None or sz != 8):
                st.escaped = True          # frame pointer leaves the tracked frame
                val = None
            elif isinstance(val, IMG):
                val = None
            if cur is None:
                b = reg(memop.mem.base) if memop.mem.base else None
                bv_ = _get(st, memop.mem.base) if memop.mem.base else None
                stackish = (b is not None and b[0] in ("sp", 29)) or isinstance(bv_, SP)
                if isinstance(bv_, SP) and bv_.off is None and bv_.hi is not None and not memop.mem.index \
                        and post_imm is None and not st.escaped:
                    # store below a known bound (dynamic alloca area): only
                    # slots that may overlap [.., hi + disp + size) are lost
                    lim = bv_.hi + memop.mem.disp + sz
                    st.mem = {k_: e_ for k_, e_ in st.mem.items() if k_ >= lim}
                elif st.escaped or stackish or memop.mem.index:
                    st.mem.clear()
            else:
                for k in [k for k in st.mem if k < cur + sz and k + st.mem[k][0] > cur]:
                    del st.mem[k]
                if isinstance(val, SP):
                    st.mem[cur] = (8, val)
                elif isinstance(val, int):
                    st.mem[cur] = (sz, val & ((1 << (8 * sz)) - 1))
        if cur is not None:
            cur += sz
    # writeback
    if ins.writeback or post_imm is not None:
        base = memop.mem.base
        bv = _get(st, base)
        if isinstance(bv, SP):
            delta = post_imm if post_imm is not None else memop.mem.disp
            _set(st, base, SP(None, None if bv.hi is None else bv.hi + delta) if bv.off is None
                 else SP(bv.off + delta))
        else:
            _set(st, base, None)


def _mem_base_raw(st, op):
    m = op.mem
    base = _get(st, m.base) if m.base else None
    if not isinstance(base, SP):
        return None
    return base.off      # may be None (unknown-offset frame pointer)


def _simd_size(r):
    name = None
    for pfx, sz in (("ARM64_REG_Q", 16), ("ARM64_REG_D", 8), ("ARM64_REG_S", 4),
                    ("ARM64_REG_H", 2), ("ARM64_REG_B", 1)):
        for i in range(32):
            if getattr(A, "%s%d" % (pfx, i), None) == r:
                return sz
    return 8


def on_syscall(st: State):
    """Promon raw syscall through the `svc #0x80; ret` trampoline: the kernel
    returns x0/x1 (+flags) and preserves every other register; x30 is the link."""
    for i in ARGREGS:
        if isinstance(st.r.get(i), SP):
            st.escaped = True
    for i in (0, 1, 30):
        st.r.pop(i, None)
    st.flags = None
    if st.escaped:
        st.mem.clear()


def on_call(st: State, args=ARGREGS):
    """Effects of BL/BLR on the abstract state (AAPCS64).  `args`: registers
    the callee may read (a frame pointer in one of them escapes)."""
    for i in args:
        if isinstance(st.r.get(i), SP):
            st.escaped = True
    if st.sp is None:
        st.escaped = True
    for i in CALLER_SAVED:
        st.r.pop(i, None)
    st.flags = None
    if st.escaped:
        st.mem.clear()
