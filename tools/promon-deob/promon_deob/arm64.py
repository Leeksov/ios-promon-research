"""ARM64 decoding helpers built on capstone + a small bit-level encoder."""
from __future__ import annotations
import struct
from functools import lru_cache
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone import arm64_const as A

_md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
_md.detail = True

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

# capstone condition codes -> ARM encoding (0..15)
CC_CS2ARM = {
    A.ARM64_CC_EQ: 0, A.ARM64_CC_NE: 1, A.ARM64_CC_HS: 2, A.ARM64_CC_LO: 3,
    A.ARM64_CC_MI: 4, A.ARM64_CC_PL: 5, A.ARM64_CC_VS: 6, A.ARM64_CC_VC: 7,
    A.ARM64_CC_HI: 8, A.ARM64_CC_LS: 9, A.ARM64_CC_GE: 10, A.ARM64_CC_LT: 11,
    A.ARM64_CC_GT: 12, A.ARM64_CC_LE: 13, A.ARM64_CC_AL: 14, A.ARM64_CC_NV: 15,
}
CC_NAMES = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
            "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]


def cc_eval(cc: int, nzcv: int) -> bool:
    n, z, c, v = (nzcv >> 3) & 1, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1
    base = cc >> 1
    if base == 0:
        r = z == 1
    elif base == 1:
        r = c == 1
    elif base == 2:
        r = n == 1
    elif base == 3:
        r = v == 1
    elif base == 4:
        r = c == 1 and z == 0
    elif base == 5:
        r = n == v
    elif base == 6:
        r = n == v and z == 0
    else:
        return True
    if (cc & 1) and cc != 15:
        r = not r
    return r


# ---------------------------------------------------------------------------
# register normalisation: map capstone reg id -> (index 0..31, is64) ; 31 = sp/zr
# ---------------------------------------------------------------------------
def _build_regmap():
    m = {}
    for i in range(31):
        m[getattr(A, "ARM64_REG_X%d" % i if i not in (29, 30) else ("ARM64_REG_X29" if i == 29 else "ARM64_REG_X30"))] = (i, True)
        m[getattr(A, "ARM64_REG_W%d" % i)] = (i, False)
    m[A.ARM64_REG_SP] = ("sp", True)
    m[A.ARM64_REG_WSP] = ("sp", False)
    m[A.ARM64_REG_XZR] = ("zr", True)
    m[A.ARM64_REG_WZR] = ("zr", False)
    for alias in ("ARM64_REG_FP", "ARM64_REG_LR"):
        if hasattr(A, alias):
            m[getattr(A, alias)] = (29 if alias.endswith("FP") else 30, True)
    return m


REGMAP = _build_regmap()


def reg(r):
    return REGMAP.get(r)


class Insn:
    __slots__ = ("addr", "raw", "mn", "ops", "cc", "cs", "writes", "reads",
                 "size", "op_str", "update_flags", "writeback")

    def __init__(self, cs, raw):
        self.cs = cs
        self.addr = cs.address
        self.raw = raw
        self.mn = cs.mnemonic
        self.op_str = cs.op_str
        self.ops = cs.operands
        self.cc = CC_CS2ARM.get(cs.cc, 14) if cs.cc else 14
        self.size = 4
        try:
            rr, ww = cs.regs_access()
        except Exception:
            rr, ww = [], []
        self.reads = rr
        self.writes = ww
        self.update_flags = bool(getattr(cs, "update_flags", False))
        self.writeback = bool(getattr(cs, "writeback", False))

    def __repr__(self):
        return "%x: %s %s" % (self.addr, self.mn, self.op_str)


class Decoder:
    def __init__(self, img):
        self.img = img
        self.cache = {}

    def at(self, addr):
        i = self.cache.get(addr)
        if i is not None:
            return i
        raw = self.img.u32(addr)
        b = struct.pack("<I", raw)
        got = list(_md.disasm(b, addr, 1))
        if not got:
            i = None
        else:
            i = Insn(got[0], raw)
        self.cache[addr] = i
        return i


# ---------------------------------------------------------------------------
# raw-encoding classifiers / encoders used by the emitter
# ---------------------------------------------------------------------------
def sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def is_b(u):       return (u & 0xFC000000) == 0x14000000
def is_bl(u):      return (u & 0xFC000000) == 0x94000000
def is_bcond(u):   return (u & 0xFF000010) == 0x54000000
def is_cbz(u):     return (u & 0x7E000000) == 0x34000000
def is_tbz(u):     return (u & 0x7E000000) == 0x36000000
def is_adr(u):     return (u & 0x9F000000) == 0x10000000
def is_adrp(u):    return (u & 0x9F000000) == 0x90000000
def is_ldr_lit(u): return (u & 0x3B000000) == 0x18000000   # LDR/LDRSW/PRFM/SIMD literal
def is_br(u):      return (u & 0xFFFFFC1F) == 0xD61F0000
def is_blr(u):     return (u & 0xFFFFFC1F) == 0xD63F0000
def is_ret(u):     return (u & 0xFFFFFC1F) == 0xD65F0000


def b_target(u, pc):     return pc + sx(u & 0x3FFFFFF, 26) * 4
def bcond_target(u, pc): return pc + sx((u >> 5) & 0x7FFFF, 19) * 4
def tbz_target(u, pc):   return pc + sx((u >> 5) & 0x3FFF, 14) * 4


def adr_target(u, pc):
    imm = ((u >> 5) & 0x7FFFF) << 2 | ((u >> 29) & 3)
    imm = sx(imm, 21)
    if is_adrp(u):
        return (pc & ~0xFFF) + (imm << 12)
    return pc + imm


def enc_b(frm, to, link=False):
    d = to - frm
    assert d % 4 == 0 and -(1 << 27) <= d < (1 << 27), (hex(frm), hex(to))
    return (0x94000000 if link else 0x14000000) | ((d >> 2) & 0x3FFFFFF)


def enc_bcond(frm, to, cc):
    d = to - frm
    assert -(1 << 20) <= d < (1 << 20)
    return 0x54000000 | (((d >> 2) & 0x7FFFF) << 5) | cc


def enc_adrp(frm, target, rd):
    d = (target & ~0xFFF) - (frm & ~0xFFF)
    imm = (d >> 12) & 0x1FFFFF
    return 0x90000000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd


def enc_add_imm(rd, rn, imm12, x=True):
    return (0x91000000 if x else 0x11000000) | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd


def retarget_imm19(u, frm, to):
    d = to - frm
    if not (-(1 << 20) <= d < (1 << 20)):
        return None
    return (u & ~(0x7FFFF << 5)) | (((d >> 2) & 0x7FFFF) << 5)


def retarget_imm14(u, frm, to):
    d = to - frm
    if not (-(1 << 15) <= d < (1 << 15)):
        return None
    return (u & ~(0x3FFF << 5)) | (((d >> 2) & 0x3FFF) << 5)


def invert_cbz_tbz(u):
    return u ^ 0x01000000


NOP = 0xD503201F


# ---------------------------------------------------------------------------
# precise register read/write sets (capstone's regs_access is wrong for
# aliases such as cmp/tst, so we derive them from operands per class)
# ---------------------------------------------------------------------------
FLAGS = 32
_CMP = {"cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "fcmpe", "fccmp", "fccmpe"}
_SETS_FLAGS = {"adds", "subs", "ands", "bics", "negs", "adcs", "sbcs", "ngcs"}
_READS_FLAGS = {"csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv",
                "cneg", "ccmp", "ccmn", "adc", "adcs", "sbc", "sbcs", "ngc", "ngcs",
                "fcsel", "fccmp", "fccmpe"}
_LDST = {"ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsw", "ldursw", "ldrsb",
         "ldursb", "ldrsh", "ldursh", "ldp", "ldpsw", "ldnp", "str", "stur", "strb",
         "sturb", "strh", "sturh", "stp", "stnp"}
_READS_DEST = {"movk", "bfi", "bfxil", "bfm", "bfc"}
_KNOWN_ALU = {
    "mov", "movz", "movk", "movn", "mvn", "orr", "orn", "and", "ands", "bic", "bics",
    "eor", "eon", "add", "adds", "sub", "subs", "neg", "negs", "csel", "csinc", "csinv",
    "csneg", "cset", "csetm", "cinc", "cinv", "cneg", "lsl", "lsr", "asr", "ror", "ubfx",
    "sbfx", "ubfiz", "sbfiz", "sxtw", "sxtb", "sxth", "uxtb", "uxth", "mul", "madd",
    "msub", "mneg", "adr", "adrp", "bfi", "bfxil", "bfm", "ubfm", "sbfm", "extr", "rbit",
    "rev", "rev16", "rev32", "clz", "cls", "udiv", "sdiv", "umulh", "smulh", "umull",
    "smull", "umaddl", "smaddl", "umsubl", "smsubl", "adc", "sbc", "ngc", "lslv", "lsrv",
    "asrv", "rorv"}


def _gpr(r):
    m = REGMAP.get(r)
    if m is None:
        return None
    return m[0]          # int, "sp" or "zr"


def rw(ins):
    """-> (reads:set, writes:set, exact:bool). Register ids are 0..30, "sp",
    FLAGS; "zr" is dropped. `exact` is True when writes are known precisely."""
    mn = ins.mn
    ops = ins.ops
    reads, writes = set(), set()
    exact = False

    def rd_op(o):
        if o.type == A.ARM64_OP_REG:
            g = _gpr(o.reg)
            if g is not None and g != "zr":
                reads.add(g)
        elif o.type == A.ARM64_OP_MEM:
            for r in (o.mem.base, o.mem.index):
                if r:
                    g = _gpr(r)
                    if g is not None and g != "zr":
                        reads.add(g)

    if mn in ("svc", "hvc", "smc"):
        # raw system call: args x0-x8, number in x16; returns x0/x1 + carry
        reads.update(range(0, 9))
        reads.add(16)
        writes.update((0, 1, FLAGS))
        return reads, writes, False
    if mn in _CMP:
        for o in ops:
            rd_op(o)
        writes.add(FLAGS)
        exact = True
    elif mn in _LDST:
        is_load = mn.startswith("ld")
        nregs = 2 if mn in ("ldp", "ldpsw", "ldnp", "stp", "stnp") else 1
        for k, o in enumerate(ops):
            if o.type == A.ARM64_OP_MEM:
                rd_op(o)
                if ins.writeback or (k + 1 < len(ops) and ops[k + 1].type == A.ARM64_OP_IMM):
                    g = _gpr(o.mem.base)
                    if g is not None:
                        writes.add(g)
            elif o.type == A.ARM64_OP_REG and k < nregs:
                g = _gpr(o.reg)
                if is_load:
                    if g is not None:
                        writes.add(g)
                else:
                    rd_op(o)
        exact = True
    elif mn in _KNOWN_ALU and ops and ops[0].type == A.ARM64_OP_REG and _gpr(ops[0].reg) is not None:
        d = _gpr(ops[0].reg)
        for o in ops[1:]:
            rd_op(o)
        if mn in _READS_DEST:
            reads.add(d)
        if d != "zr":
            writes.add(d)
        if mn in _SETS_FLAGS:
            writes.add(FLAGS)
        exact = True
    else:
        for o in ops:
            rd_op(o)
        # over-approximate writes from capstone + first operand
        for w in ins.writes:
            if w == A.ARM64_REG_NZCV:
                writes.add(FLAGS)
            else:
                g = _gpr(w)
                writes.add(g if g is not None else "other")
        if ops and ops[0].type == A.ARM64_OP_REG and (
                not mn.startswith("st") or mn in ("stxr", "stlxr", "stxp", "stlxp",
                                                   "stxrb", "stlxrb", "stxrh", "stlxrh")):
            g = _gpr(ops[0].reg)
            writes.add(g if g is not None else "other")
        if mn in ("ldp", "ldpsw", "ldnp") and len(ops) > 1 and ops[1].type == A.ARM64_OP_REG:
            g = _gpr(ops[1].reg)
            writes.add(g if g is not None else "other")
    if mn in _READS_FLAGS:
        reads.add(FLAGS)
    writes.discard("zr")
    reads.discard("zr")
    return reads, writes, exact


def enc_movimm(rd, value, is64):
    """Shortest MOVZ/MOVN(+MOVK) sequence materialising `value` into rd."""
    bits = 64 if is64 else 32
    value &= (1 << bits) - 1
    n = bits // 16
    hw = [(value >> (16 * k)) & 0xFFFF for k in range(n)]
    sf = 0x80000000 if is64 else 0
    nz = [k for k in range(n) if hw[k] != 0]
    nf = [k for k in range(n) if hw[k] != 0xFFFF]
    out = []
    if len(nf) < len(nz):           # mostly ones -> MOVN
        first = nf[0] if nf else 0
        out.append(sf | 0x12800000 | (first << 21) | ((~hw[first] & 0xFFFF) << 5) | rd)
        for k in nf[1:]:
            out.append(sf | 0x72800000 | (k << 21) | (hw[k] << 5) | rd)
    else:
        first = nz[0] if nz else 0
        out.append(sf | 0x52800000 | (first << 21) | (hw[first] << 5) | rd)
        for k in nz[1:]:
            out.append(sf | 0x72800000 | (k << 21) | (hw[k] << 5) | rd)
    return out


def enc_movreg(rd, rm, is64):
    """MOV Rd, Rm (ORR Rd, ZR, Rm)."""
    return (0xAA0003E0 if is64 else 0x2A0003E0) | (rm << 16) | rd
