"""Instruction-class coverage helpers for lift.py (used by research/crypto3/scripts/scan_mnemonics.py and
tests/test_lift_props.py).

iclass(ins)  -> 'mnemonic[/shape]' key: vector arrangement, memory addressing form, scalar width.
probe(b, pc) -> 'ok' | error text: executes one instruction concretely on a synthetic state.
"""
import re
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone import arm64_const as A
from . import lift

_md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
_md.detail = True
MEMBASE = lift.SP0 - 0x4000


def iclass(ins):
    mn = ins.mnemonic
    s = ins.op_str
    parts = [mn]
    arr = sorted(set(re.findall(r'\.(16b|8b|8h|4h|4s|2s|2d|1d|1q|b|h|s|d)\b', s)))
    vreg = re.search(r'\b[vqdsbh]\d+\b', s) and not mn.startswith(('b', 'cb', 'tb'))
    if arr:
        parts.append('v' + '.'.join(arr))
    elif vreg and re.search(r'\b[qdsbh]\d+\b', s) and mn not in ('bl',):
        m = re.search(r'\b([qdsbh])\d+\b', s)
        parts.append('fp' + m.group(1))
    elif re.match(r'^[wx]', s) and mn not in ('b', 'bl'):
        parts.append(s[0])
    if '[' in s:
        if s.endswith('!'):
            parts.append('pre')
        elif re.search(r'\], #', s):
            parts.append('post')
        elif re.search(r'\[\w+, [wx]\d+', s):
            parts.append('regoff')
        else:
            parts.append('imm')
    return '/'.join(parts)


class _Img:
    def read(self, a, n):
        return bytes(n)


def fresh_state(regs=None, flags=(True, False, True, False), vregs=None, pc=0x100000):
    st = lift.State()
    st.r = dict(regs or {i: MEMBASE + 0x100 * i for i in range(31)})
    for i, v in (vregs or {}).items():
        st.r[('v', i)] = v
    st.sp = MEMBASE + 0x2000
    st.mem = {}
    st.f = flags
    st.pc = pc; st.cond = []; st.depth = 0; st.steps = 0; st.lr_stack = []
    return st


def probe(b, pc):
    ins = list(_md.disasm(b, pc, 1))
    if not ins:
        return 'undecodable'
    L = lift.Lifter(_Img())
    st = fresh_state(pc=pc, vregs={i: (0x0123456789abcdef0fedcba987654321 * (i + 1)) & ((1 << 128) - 1) for i in range(32)})
    try:
        L.exec_insn(st, ins[0], [])
        return 'ok'
    except lift.LiftError as e:
        return 'LiftError: %s' % e
    except Exception as e:
        return '%s: %s' % (type(e).__name__, e)


# ---------------------------------------------------------------------------------------------------
# Property check: one instruction, random state, lifter vs Unicorn
# ---------------------------------------------------------------------------------------------------
import random
import struct as _struct
import z3 as _z3

CODE = 0x100000
DATA = 0x400000            # random data the lifter reads through the fake image
DSZ = 0x40000
_BRANCH = ('b', 'bl', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz')


def _page(seed, pg):
    return random.Random((seed << 64) ^ pg).randbytes(0x1000)


class _MemImg:
    def __init__(self, regions, seed=0):
        self.regions = regions; self.seed = seed

    def read(self, a, n):
        out = bytearray()
        for k in range(n):
            for base, buf in self.regions:
                if base <= a + k < base + len(buf):
                    out.append(buf[a + k - base]); break
            else:
                pg = (a + k) & ~0xfff
                out.append(_page(self.seed, pg)[(a + k) - pg])
        return bytes(out)


_EXCL_PREFIX = {'stxr': 0, 'stlxr': 0, 'stxrb': 1, 'stlxrb': 1, 'stxrh': 2, 'stlxrh': 2}


def _mem_regs(ins):
    base, index = set(), set()
    for o in ins.operands:
        if o.type == A.ARM64_OP_MEM:
            if o.mem.base:
                base.add(o.mem.base)
            if o.mem.index:
                index.add(o.mem.index)
    return base, index


def _regno(r):
    return lift._REG[r][0] if r in lift._REG else None


def _val(v, bits=64):
    if isinstance(v, bool):
        return int(v)
    if lift.is_c(v):
        return v & ((1 << bits) - 1)
    s = _z3.simplify(v)
    if _z3.is_true(s):
        return 1
    if _z3.is_false(s):
        return 0
    return s.as_long() & ((1 << bits) - 1)


def check(enc, seed=0, symbolic=False):
    """Returns 'ok', 'unsupported: ...', 'skip: ...' or 'MISMATCH: ...'."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UcError
    from unicorn import arm64_const as U
    rnd = random.Random(seed)
    ins = list(_md.disasm(enc, CODE, 1))
    if not ins:
        return 'skip: undecodable'
    ins = ins[0]
    if ins.mnemonic in ('svc', 'brk', 'udf', 'hlt', 'hvc', 'smc') or (ins.mnemonic.startswith(('mrs', 'msr', 'sys', 'dc', 'ic', 'tlbi', 'at')) and 'nzcv' not in ins.op_str):
        return 'skip: system'
    if symbolic and ins.mnemonic in ('b', 'bl', 'br', 'blr', 'ret'):
        return 'skip: branch (symbolic)'
    code = bytearray(rnd.randbytes(0x10000))
    prefix = b''
    if ins.mnemonic in _EXCL_PREFIX or ins.mnemonic in ('stxp', 'stlxp'):
        rn = (_struct.unpack('<I', enc)[0] >> 5) & 31
        sz = _struct.unpack('<I', enc)[0] >> 30
        prefix = _struct.pack('<I', 0x085F7C00 | (sz << 30) | (rn << 5) | 31)       # ldxr{b,h} zr, [Xn]
    code[0:len(prefix) + 4] = prefix + enc
    data = bytearray(rnd.randbytes(DSZ))
    base_r, idx_r = _mem_regs(ins)
    regs = {}
    for i in range(31):
        regs[i] = rnd.getrandbits(64) if rnd.random() < 0.7 else rnd.choice([0, 1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x8000000000000000, 0x7FFFFFFF, 0x80000000, rnd.getrandbits(8), rnd.getrandbits(32)])
    for r in base_r:
        n = _regno(r)
        if n is not None and n != 'sp':
            regs[n] = DATA + 0x10000 + 16 * rnd.randrange(0x1000)
    for r in idx_r:
        n = _regno(r)
        if n is not None:
            regs[n] = rnd.randrange(0x100) * (1 if rnd.random() < 0.5 else 1) & 0xff
    sp = DATA + 0x30000 + 16 * rnd.randrange(0x800)
    nzcv = rnd.getrandbits(4)
    vregs = {i: rnd.getrandbits(128) for i in range(32)}
    # ---- Unicorn
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    if re.match(r'^(ld|st)(add|clr|eor|set|smax|smin|umax|umin)|^swp|^cas|^ldapr|^ldapur|^stlur|^cfinv', ins.mnemonic):
        try:
            uc.ctl_set_cpu_model(U.UC_CPU_ARM64_MAX)    # LSE atomics, LDAPR, CFINV need ARMv8.1+; PAC hints stay NOPs otherwise
        except Exception:
            pass
    uc.mem_map(CODE, 0x10000); uc.mem_write(CODE, bytes(code))
    uc.mem_map(DATA, DSZ); uc.mem_write(DATA, bytes(data))
    for i in range(29):
        uc.reg_write(U.UC_ARM64_REG_X0 + i, regs[i])
    uc.reg_write(U.UC_ARM64_REG_X29, regs[29]); uc.reg_write(U.UC_ARM64_REG_X30, regs[30])
    uc.reg_write(U.UC_ARM64_REG_SP, sp)
    uc.reg_write(U.UC_ARM64_REG_NZCV, nzcv << 28)
    try:
        uc.reg_write(U.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    except Exception:
        pass
    for i in range(32):
        uc.reg_write(U.UC_ARM64_REG_Q0 + i, vregs[i])
    from unicorn import UC_HOOK_MEM_UNMAPPED

    def _map(uc_, access, addr, size, value, ud):
        try:
            pg = addr & ~0xfff
            uc_.mem_map(pg, 0x1000); uc_.mem_write(pg, _page(seed, pg))
            return True
        except UcError:
            return False
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, _map)
    ninsn = 1 + len(prefix) // 4
    try:
        uc.emu_start(CODE, CODE + 0x10000, count=ninsn)
    except UcError as e:
        return 'skip: unicorn %s' % e
    # ---- lifter
    L = lift.Lifter(_MemImg([(CODE, bytes(code)), (DATA, bytes(data))], seed))
    st = lift.State()
    flags = tuple(bool(nzcv >> (3 - k) & 1) for k in range(4))
    if symbolic:
        avoid = {_regno(r) for r in base_r | idx_r}
        st.r = {i: (_z3.BitVec('x%d' % i, 64) if i not in avoid else regs[i]) for i in range(31)}
        fl = [_z3.Bool(n) for n in 'nzcv']
        st.f = tuple(fl)
        for i in range(32):
            st.r[('v', i)] = _z3.BitVec('v%d' % i, 128)
        sub = [(_z3.BitVec('x%d' % i, 64), _z3.BitVecVal(regs[i], 64)) for i in range(31)] + \
              [(_z3.BitVec('v%d' % i, 128), _z3.BitVecVal(vregs[i], 128)) for i in range(32)]
        bsub = [(b, _z3.BoolVal(f)) for b, f in zip(fl, flags)]
    else:
        st.r = dict(regs); st.f = flags
        for i in range(32):
            st.r[('v', i)] = vregs[i]
        sub = bsub = []
    st.sp = sp; st.mem = {}; st.pc = CODE; st.cond = []; st.depth = 0; st.steps = 0; st.lr_stack = []
    try:
        for pi in range(0, len(prefix), 4):
            L.exec_insn(st, list(_md.disasm(prefix[pi:pi + 4], CODE + pi, 1))[0], [])
        st.pc = CODE + len(prefix)
        ins = list(_md.disasm(enc, CODE + len(prefix), 1))[0]
        work = []
        L.exec_insn(st, ins, work)
    except lift.LiftError as e:
        return 'unsupported: %s' % e
    except Exception as e:
        return 'unsupported: %s: %s' % (type(e).__name__, e)

    def ev(v, bits=64):
        if symbolic and not lift.is_c(v) and not isinstance(v, bool):
            v = _z3.substitute(v, *sub)
            if bsub:
                v = _z3.substitute(v, *bsub)
        return _val(v, bits)
    if work:                                      # symbolic branch forked: keep the path whose condition holds
        for cand in [st] + work:
            if all(ev(c, 1) for c in cand.cond):
                st = cand; break
    bad = []
    for i in range(31):
        u = uc.reg_read(U.UC_ARM64_REG_X0 + i) if i < 29 else uc.reg_read(U.UC_ARM64_REG_X29 + (i - 29))
        l = ev(st.r.get(i, regs[i]))
        if u != l:
            bad.append('x%d u=%x l=%x' % (i, u, l))
    if uc.reg_read(U.UC_ARM64_REG_SP) != st.sp:
        bad.append('sp')
    un = uc.reg_read(U.UC_ARM64_REG_NZCV) >> 28
    if st.f is not None:
        ln = sum(ev(f, 1) << (3 - k) for k, f in enumerate(st.f))
        if un != ln:
            bad.append('nzcv u=%x l=%x' % (un, ln))
    elif un != nzcv:
        bad.append('nzcv changed but lifter flags undefined')
    upc = uc.reg_read(U.UC_ARM64_REG_PC)
    lpc = st.pc if ins.mnemonic in _BRANCH or ins.mnemonic.startswith('b.') else ins.address + 4
    if upc != _val(lpc):
        bad.append('pc u=%x l=%x' % (upc, _val(lpc)))
    for i in range(32):
        u = uc.reg_read(U.UC_ARM64_REG_Q0 + i)
        l = ev(st.r.get(('v', i), vregs[i]), 128)
        if u != l:
            bad.append('v%d u=%032x l=%032x' % (i, u, l))
    um = bytes(uc.mem_read(DATA, DSZ))
    for a, v in st.mem.items():
        if DATA <= a < DATA + DSZ and um[a - DATA] != ev(v, 8):
            bad.append('mem %x' % a); break
    lw = {a for a in st.mem}
    diff = []
    if um != bytes(data):
        for c0 in range(0, DSZ, 4096):
            if um[c0:c0 + 4096] != data[c0:c0 + 4096]:
                diff += [DATA + k for k in range(c0, c0 + 4096) if um[k] != data[k]]
    if any(a not in lw for a in diff):
        bad.append('unicorn wrote %d bytes lifter did not' % sum(a not in lw for a in diff))
    return 'ok' if not bad else 'MISMATCH: ' + '; '.join(bad[:4])
