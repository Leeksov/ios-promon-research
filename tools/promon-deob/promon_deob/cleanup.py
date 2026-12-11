"""Dead state-bookkeeping removal + jump threading on an explored node graph.

Only side-effect-free register/flag instructions whose results are provably
dead on the *rewritten* CFG are dropped, so the transformation is semantics
preserving.  Liveness is conservative at calls, returns and tail calls.
"""
from __future__ import annotations
from capstone import arm64_const as A
from .arm64 import reg, rw as _rw3
from . import syscalls

PURE = {
    "mov", "movz", "movk", "movn", "mvn", "orr", "orn", "and", "ands", "bic", "bics",
    "eor", "eon", "add", "adds", "sub", "subs", "cmp", "cmn", "tst", "neg", "negs",
    "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
    "lsl", "lsr", "asr", "ror", "ubfx", "sbfx", "ubfiz", "sbfiz", "sxtw", "sxtb",
    "sxth", "uxtb", "uxth", "ccmp", "ccmn", "mul", "madd", "msub", "adr", "adrp", "nop",
}
FLAGS = 32
FRAME_LOADS = {"ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsw", "ldursw",
               "ldrsb", "ldursb", "ldrsh", "ldursh", "ldp", "ldpsw"}
ALL = frozenset(range(31)) | {FLAGS}
# x16/x17 are inputs at Promon inline raw-syscall sites (syscall nr in x16, trampoline in x17)
CALL_USES = frozenset(list(range(0, 8)) + [16, 17])
CALL_DEFS = frozenset(list(range(0, 19)) + [30, FLAGS])
RET_USES = frozenset([0, 1] + list(range(19, 31)))


class Cleaner:
    def __init__(self, dec, sys_slots=None):
        self.dec = dec
        self.sys_slots = sys_slots or {}
        self.cache = {}

    def info(self, item):
        if isinstance(item, tuple):
            if item[0] == "imm":
                return "pure", set(), {item[2]}
            if item[0] == "movreg":
                return "pure", {item[3]}, {item[2]}
            return "call", set(CALL_USES), set(CALL_DEFS)   # resolved indirect call
        c = self.cache.get(item)
        if c:
            return c
        ins = self.dec.at(item)
        rd, wr, exact = _rw3(ins)
        rd = {r for r in rd if isinstance(r, int)}
        if syscalls.site(self.dec, item, self.sys_slots):
            # raw syscall: kernel preserves everything but x0/x1/flags (x30 = link)
            c = ("other", rd | set(syscalls.SYS_USES), {0, 1, 30, FLAGS})
        elif ins.mn in ("bl", "blr", "blraa", "blrab", "blraaz", "blrabz"):
            c = ("call", rd | set(CALL_USES), set(CALL_DEFS))
        elif ins.mn in ("svc", "hvc", "smc"):
            c = ("other", rd, set())      # uses x0-x8,x16; kills nothing (conservative)
        elif ins.mn == "nop":
            c = ("pure", set(), set())
        elif ins.mn in FRAME_LOADS and self._frame_load(ins):
            # load from the own stack frame (sp-relative, no writeback): cannot
            # fault and has no side effect, so a dead one may go
            c = ("pure", rd, {w for w in wr if isinstance(w, int)})
        elif exact and ins.mn in PURE and wr and wr <= (set(range(31)) | {FLAGS}):
            c = ("pure", rd, wr)
        elif exact:
            c = ("other", rd, {w for w in wr if isinstance(w, int)})
        else:
            # unknown write set: kill nothing (conservative for liveness)
            c = ("other", rd, set())
        self.cache[item] = c
        return c

    @staticmethod
    def _frame_load(ins):
        if ins.writeback:
            return False
        ops = ins.ops
        mem = [o for o in ops if o.type == A.ARM64_OP_MEM]
        if len(mem) != 1 or mem[0].mem.index or ops[-1].type == A.ARM64_OP_IMM:
            return False
        if any(o.type == A.ARM64_OP_REG and reg(o.reg) is None for o in ops):
            return False          # SIMD/FP destination
        b = reg(mem[0].mem.base)
        return b is not None and b[0] == "sp"

    def term_uses(self, node):
        t = node.term[0]
        if t == "bcond":
            return {FLAGS}
        if t == "cbr":
            ins = self.dec.at(node.term[1])
            m = reg(ins.ops[0].reg)
            return {m[0]} if m and isinstance(m[0], int) else set()
        if t == "ret":
            if not self.dec.at(node.term[1]).mn.startswith("ret"):
                return set(ALL)          # indirect jump kept verbatim
            return set(RET_USES)
        if t in ("tail", "noreturn"):
            return set(ALL)
        return set()

    def _x8_arg(self, body, k):
        """Is x8 an indirect-result pointer for the call at body[k]?"""
        for it in reversed(body[:k]):
            if isinstance(it, tuple):
                if it[0] in ("imm", "movreg") and it[2] == 8:
                    return False
                if it[0] == "call":
                    return False
                continue
            ins = self.dec.at(it)
            rd, wr, exact = _rw3(ins)
            if 8 in wr:
                if ins.mn in ("add", "sub", "mov") and any(
                        o.type == A.ARM64_OP_REG and reg(o.reg) and reg(o.reg)[0] in ("sp", 29)
                        for o in ins.ops[1:]):
                    return True
                return ins.mn in ("adr", "adrp", "ldr", "ldur")
            if ins.mn in ("bl", "blr"):
                return False
        return False

    def _call_uses(self, body, k, base):
        if self._x8_arg(body, k):
            return base | {8}
        return base

    def run(self, res):
        nodes = res.nodes
        n = len(nodes)
        preds = [[] for _ in range(n)]
        for nd in nodes:
            for s in nd.succ:
                preds[s].append(nd.nid)
        live_in = [set() for _ in range(n)]
        work = list(range(n))
        inq = [True] * n
        while work:
            i = work.pop()
            inq[i] = False
            nd = nodes[i]
            live = self.term_uses(nd)
            for s in nd.succ:
                live |= live_in[s]
            for k in range(len(nd.body) - 1, -1, -1):
                kind, rd, wr = self.info(nd.body[k])
                if kind == "pure" and not (wr & live):
                    continue            # faint: its operands are not really used
                live -= wr
                live |= self._call_uses(nd.body, k, rd) if kind == "call" else rd
            if live != live_in[i]:
                live_in[i] = live
                for p in preds[i]:
                    if not inq[p]:
                        inq[p] = True
                        work.append(p)
        removed = 0
        for nd in nodes:
            live = self.term_uses(nd)
            for s in nd.succ:
                live |= live_in[s]
            keep = []
            for k in range(len(nd.body) - 1, -1, -1):
                it = nd.body[k]
                kind, rd, wr = self.info(it)
                if kind == "pure" and not (wr & live):
                    removed += 1
                    continue
                keep.append(it)
                live -= wr
                live |= self._call_uses(nd.body, k, rd) if kind == "call" else rd
            nd.body = keep[::-1]
        res.removed = removed
        res.removed_total = getattr(res, "removed_total", 0) + removed
        self.thread(res)
        return removed

    @staticmethod
    def thread(res):
        """Redirect edges that go through empty unconditional-jump nodes."""
        nodes = res.nodes

        def fwd(s):
            seen = set()
            while nodes[s].term[0] == "jmp" and not nodes[s].body and s != 0:
                if s in seen:
                    return s
                seen.add(s)
                s = nodes[s].succ[0]
            return s

        for nd in nodes:
            nd.succ = [fwd(s) for s in nd.succ]
        # collapse two-way branches whose arms became identical
        for nd in nodes:
            if nd.term[0] in ("bcond", "cbr") and nd.succ[0] == nd.succ[1]:
                nd.term = ("jmp",)
                nd.succ = [nd.succ[0]]
        # drop unreachable nodes
        reach = set()
        st = [0]
        while st:
            x = st.pop()
            if x in reach:
                continue
            reach.add(x)
            st.extend(nodes[x].succ)
        res.reachable = reach
