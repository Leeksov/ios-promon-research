"""State-aware path exploration: rebuilds a function's CFG with every branch
that is decided by proven state-variable values removed."""
from __future__ import annotations
from dataclasses import dataclass, field
from capstone import arm64_const as A
from .absint import State, SP, IMG, step, on_call, on_syscall, flag_cond, _get, _opval, _width, sp_join
from .arm64 import MASK32, reg
from . import opaque, syscalls
from .absint import ARGREGS as absint_ARGS

NORETURN_NAMES = {
    "___stack_chk_fail", "_abort", "_exit", "__exit", "___assert_rtn", "__Unwind_Resume",
    "___cxa_throw", "_objc_exception_throw", "___cxa_rethrow", "__ZSt9terminatev",
    "_pthread_exit", "___cxa_bad_cast", "___cxa_bad_typeid", "__ZSt17__throw_bad_allocv",
    "_longjmp", "_siglongjmp", "__Exit", "_err", "_errx",
}


_NOARG_STUBS = {"___stack_chk_fail", "_abort", "__ZSt9terminatev"}


class Bail(Exception):
    pass


@dataclass
class Node:
    nid: int
    addr: int
    body: list = field(default_factory=list)     # instruction addrs copied verbatim
    term: tuple = ("none",)                      # terminator description
    succ: list = field(default_factory=list)     # successor node ids
    term_addr: int = 0                           # address of terminating instruction


@dataclass
class Result:
    entry: int
    nodes: list
    decided: int = 0          # conditional branches removed
    state_decided: int = 0    # ... of which compared a flattening-state constant
    raw_br: int = 0           # unresolved BR kept verbatim
    rejoins: int = 0          # nodes re-explored after joining stack facts
    kept_cond: int = 0        # conditional branches kept
    splits: int = 0           # CSEL splits
    widened: int = 0
    resolved_calls: int = 0
    resolved_jumps: int = 0
    opaque: int = 0           # branches decided by the opaque-predicate prover
    orig_insns: int = 0


class Explorer:
    def __init__(self, img, dec, func_starts, noreturn_addrs, max_nodes=60000,
                 max_variants=48, sys_slots=None):
        self.img = img
        self.dec = dec
        self.func_starts = func_starts
        self.noreturn = noreturn_addrs
        self.max_nodes = max_nodes
        self.max_variants = max_variants
        self._inputs_cache = {}
        self.var_cap = None       # hard per-address variant limit (growth fallback)
        self.sys_slots = dict(sys_slots or {})      # slot -> trampoline
        self.prover = opaque.Prover(dec)

    # -- discovery of state constants (pre-pass over reachable code) ----------
    def _collect_keep(self, entry):
        keep = set()
        seen = set()
        succ = {}
        self._succ = succ
        leaders = {entry}
        self._leaders = leaders
        self._has_br = False
        work = [entry]
        cnt = 0
        while work:
            a = work.pop()
            while a not in seen:
                seen.add(a)
                cnt += 1
                if cnt > 400000:
                    raise Bail("prepass too big")
                i = self.dec.at(a)
                if i is None:
                    raise Bail("undecodable %x" % a)
                u = i.raw
                if (u & 0x7FE00000) == 0x72A00000 and i.ops and i.ops[1].imm:
                    # movk Wd/Xd, #hi, lsl #16 -> full value known only with previous movz
                    p = self.dec.at(a - 4)
                    if p is not None and p.mn in ("mov", "movz") and len(p.ops) == 2 \
                            and p.ops[0].reg == i.ops[0].reg and p.ops[1].type == A.ARM64_OP_IMM:
                        keep.add(((i.ops[1].imm & 0xFFFF) << 16 | (p.ops[1].imm & 0xFFFF)) & MASK32)
                elif i.mn in ("mov", "movz", "movn") and len(i.ops) == 2 and i.ops[1].type == A.ARM64_OP_IMM:
                    v = i.ops[1].imm & MASK32
                    if v >> 16 and (v & 0xFFFF0000) != 0xFFFF0000:
                        keep.add(v)
                mn = i.mn
                if mn == "b":
                    t = i.ops[0].imm
                    if (t in self.func_starts and t != entry) or not self.img.in_text(t):
                        succ[a] = ("tail",)
                        break
                    succ[a] = (t,)
                    leaders.add(t)
                    a = t
                    continue
                if mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                    work.append(i.ops[-1].imm)
                    leaders.add(i.ops[-1].imm)
                    leaders.add(a + 4)
                    succ[a] = (i.ops[-1].imm, a + 4)
                    a += 4
                    continue
                if mn in ("ret", "br", "retaa", "retab", "braa", "brab", "braaz", "brabz"):
                    succ[a] = ("ret",) if mn.startswith("ret") else ("tail",)
                    if not mn.startswith("ret"):
                        self._has_br = True
                    break
                if mn == "bl":
                    t = i.ops[0].imm
                    if t in self.noreturn or (a + 4) in self.func_starts:
                        succ[a] = ("noret",)
                        break
                succ[a] = (a + 4,)
                a += 4
        # values one apart are BST pivots of real states; keep both
        return keep, len(seen)

    @staticmethod
    def _slot_access(i):
        """Frame slots (('fp'|'sp', disp) in 4-byte chunks) used / defined by i."""
        from .absint import LOADS, STORES
        mn = i.mn
        if not (mn in LOADS or mn in STORES or mn in ("ldp", "stp", "ldpsw", "ldrsb",
                                                     "ldrsh", "ldursb", "ldursh")):
            return set(), set()
        mem = None
        nregs = 2 if mn in ("ldp", "stp", "ldpsw") else 1
        for o in i.ops:
            if o.type == A.ARM64_OP_MEM:
                mem = o
        if mem is None or mem.mem.index:
            return set(), set()
        b = reg(mem.mem.base)
        if b is None or b[0] not in ("sp", 29):
            return set(), set()
        base = "sp" if b[0] == "sp" else "fp"
        size = 8
        r0 = reg(i.ops[0].reg) if i.ops[0].type == A.ARM64_OP_REG else None
        if r0 is not None:
            size = 8 if r0[1] else 4
        if mn in ("ldrb", "ldurb", "strb", "sturb", "ldrsb", "ldursb"):
            size = 1
        elif mn in ("ldrh", "ldurh", "strh", "sturh", "ldrsh", "ldursh"):
            size = 2
        disp = mem.mem.disp if not (len(i.ops) > nregs + 1 and i.ops[-1].type == A.ARM64_OP_IMM) else 0
        span = range(disp & ~3, disp + size * nregs, 4)
        chunks = {(base, d) for d in span}
        if mn.startswith("ld"):
            return chunks, set()
        # partial-width stores do not fully define a chunk
        return set(), (chunks if size >= 4 else set())

    _ARGS = frozenset(range(0, 9))

    def callee_inputs(self, t):
        """Argument registers (x0-x8) a direct-call target may read before it
        writes them: linear walk of the callee's entry path.  Heuristic only --
        used solely to decide which facts the explorer forgets."""
        c = self._inputs_cache.get(t)
        if c is not None:
            return c
        from .arm64 import rw
        need, done = set(), set()
        a = t
        res = None
        if not self.img.in_text(t):
            res = frozenset() if self.img.stubs.get(t) in _NOARG_STUBS else self._ARGS
        for _ in range(64):
            if res is not None:
                break
            i = self.dec.at(a)
            if i is None:
                res = self._ARGS
                break
            mn = i.mn
            rd, wr, exact = rw(i)
            for r in rd:
                if isinstance(r, int) and r <= 8 and r not in done:
                    need.add(r)
            if mn == "b":
                a = i.ops[0].imm
                continue
            if mn in ("ret", "retaa", "retab"):
                res = frozenset(need)
                break
            if mn.startswith("b") or mn in ("cbz", "cbnz", "tbz", "tbnz") or not exact:
                # unknown continuation: everything not yet overwritten may be read
                res = frozenset(need | (self._ARGS - done))
                break
            for w in wr:
                if isinstance(w, int) and w <= 8:
                    done.add(w)
            a += 4
        if res is None:
            res = frozenset(need | (self._ARGS - done))
        self._inputs_cache[t] = res
        return res

    def _liveness(self):
        """Plain register liveness over the original (obfuscated) CFG."""
        from .arm64 import rw, FLAGS
        succ = self._succ
        ALLR = frozenset(list(range(31)) + [FLAGS])
        RET = frozenset([0, 1] + list(range(19, 31)))
        CALLU = frozenset(list(range(0, 9)) + [16, 17])
        CALLD = frozenset(list(range(0, 19)) + [30, FLAGS])
        use, kill = {}, {}
        for a in succ:
            i = self.dec.at(a)
            rd, wr, exact = rw(i)
            rd = {r for r in rd if isinstance(r, int)}
            wr = {w for w in wr if isinstance(w, int)} if exact else set()
            if syscalls.site(self.dec, a, self.sys_slots):
                rd |= syscalls.SYS_USES
                wr = {0, 1, 30, FLAGS}
            elif i.mn in ("bl", "blr", "blraa", "blrab", "blraaz", "blrabz"):
                # x16/x17 are inputs only of Promon's inline raw syscalls
                # (blr through the trampoline); for a direct BL they are
                # scratch.  This liveness only decides which facts the
                # explorer may forget, so it never affects correctness.
                rd |= CALLU if i.mn != "bl" else self.callee_inputs(i.ops[0].imm)
                wr = set(CALLD)
            su, sk = self._slot_access(i)
            use[a], kill[a] = rd | su, wr | sk
        preds = {}
        for a, ss in succ.items():
            for t in ss:
                if isinstance(t, int):
                    preds.setdefault(t, []).append(a)
        live = {a: set() for a in succ}
        work = list(succ)
        inq = set(work)
        while work:
            a = work.pop()
            inq.discard(a)
            out = set()
            for t in succ[a]:
                if t == "ret":
                    out |= RET
                elif t == "noret":
                    pass      # nothing after a no-return call; its inputs are in use[a]
                elif t == "tail":
                    out |= ALLR
                else:
                    out |= live.get(t, ALLR)
            new = (out - kill[a]) | use[a]
            if new != live[a]:
                live[a] = new
                for p in preds.get(a, ()):
                    if p not in inq:
                        inq.add(p)
                        work.append(p)
        return live

    # ------------------------------------------------------------------------
    def explore(self, entry):
        keep, n_orig = self._collect_keep(entry)
        self._preds = None
        self._entry = entry
        self._keep = keep
        res = Result(entry, [], orig_insns=n_orig)
        if not keep:
            raise Bail("no state constants")
        from .arm64 import FLAGS
        from . import absint
        absint.KEEP = keep
        absint.SYSCALL_SLOTS = self.sys_slots
        live = self._liveness()
        nodes = []
        entry_st = {}         # nid -> joined entry state
        by_addr = {}          # addr -> [nid]
        max_var = self.var_cap or max(self.max_variants, 2 * len(keep) + 16)
        index = {}            # (addr, key) -> nid
        variants = {}         # addr -> count
        widened_at = set()
        work = []

        def get_node(addr, st):
            st.prune(keep)
            big = [k for k, v in st.r.items() if isinstance(v, SP) and k < 19 and v.off is not None and abs(v.off) >= 0x10000]
            if big:
                st.escaped = True        # forgetting a frame pointer = losing track of it
                for k in big:
                    del st.r[k]
            lv = live.get(addr)
            if lv is not None:
                # dead registers (frame pointers included: a dead pointer can
                # never be dereferenced, so dropping it loses no alias fact)
                st.r = {k: v for k, v in st.r.items() if k in lv or k == 29}
                if FLAGS not in lv:
                    st.flags = None
                fp = st.r.get(29)
                if st.mem:
                    keepm = {}
                    for o, e in st.mem.items():
                        alive = False
                        if isinstance(fp, SP) and fp.off is not None and ("fp", (o - fp.off) & ~3) in lv:
                            alive = True
                        if st.sp is not None and st.sp.off is not None and ("sp", (o - st.sp.off) & ~3) in lv:
                            alive = True
                        if alive:
                            keepm[o] = e
                    st.mem = keepm
            if addr in widened_at or variants.get(addr, 0) >= max_var:
                if addr not in widened_at:
                    widened_at.add(addr)
                    res.widened += 1
                # join: keep only facts every variant seen here agrees on
                peers = [entry_st[n] for n in by_addr.get(addr, ())]
                for p_ in peers:
                    r2 = {k: v for k, v in st.r.items() if p_.r.get(k) == v}
                    m2 = {o: e for o, e in st.mem.items() if p_.mem.get(o) == e}
                    if any(isinstance(v, SP) for k, v in st.r.items() if k not in r2) or \
                            any(isinstance(e[1], SP) for o, e in st.mem.items() if o not in m2):
                        st.escaped = True
                    st.r, st.mem = r2, m2
                    if p_.flags != st.flags:
                        st.flags = None
                    if p_.sp != st.sp and st.sp is not None:
                        if isinstance(p_.sp, SP):
                            st.sp = sp_join(p_.sp, st.sp)
                        else:
                            st.sp = None
                            st.escaped = True
            k = (addr, st.key(keep))
            nid = index.get(k)
            if nid is not None:
                # same flattening state, possibly different stack layout (allocas
                # on different paths): join the pointer facts and re-explore
                ent = entry_st[nid]
                changed = False
                # int facts are all part of the key, so only frame-pointer facts
                # can differ: equal -> keep, both pointers -> unknown-offset
                # pointer, otherwise forget it (and the frame escapes)
                if ent.sp != st.sp and ent.sp is not None:
                    if isinstance(st.sp, SP):
                        j_ = sp_join(ent.sp, st.sp)
                        if j_ != ent.sp:
                            ent.sp = j_
                            changed = True
                    else:
                        ent.sp = None
                        ent.escaped = True
                        changed = True
                for r_ in set(k_ for k_, v_ in ent.r.items() if isinstance(v_, SP)) | \
                        set(k_ for k_, v_ in st.r.items() if isinstance(v_, SP)):
                    if r_ == 29:
                        continue
                    a_, b_ = ent.r.get(r_), st.r.get(r_)
                    # one side not a pointer (or unknown): "may be a frame
                    # pointer" is represented by an unknown-offset pointer,
                    # which every consumer treats conservatively
                    j_ = sp_join(a_, b_)
                    if j_ != a_:
                        ent.r[r_] = j_
                        changed = True
                for o_ in set(k_ for k_, e_ in ent.mem.items() if isinstance(e_[1], SP)) | \
                        set(k_ for k_, e_ in st.mem.items() if isinstance(e_[1], SP)):
                    a_, b_ = ent.mem.get(o_), st.mem.get(o_)
                    if a_ == b_:
                        continue
                    if (a_ is None or isinstance(a_[1], SP)) and (b_ is None or isinstance(b_[1], SP)):
                        j_ = sp_join(a_ and a_[1], b_ and b_[1])
                        if a_ is None or j_ != a_[1]:
                            ent.mem[o_] = (8, j_)
                            changed = True
                    else:
                        # an int fact (part of the key) vs a pointer cannot
                        # happen; be safe anyway
                        ent.mem.pop(o_, None)
                        ent.escaped = True
                        changed = True
                if changed:
                    res.rejoins += 1
                    if res.rejoins > 4 * self.max_nodes:
                        raise Bail("rejoin budget exceeded")
                    work.append((nid, ent.copy()))
                return nid
            if len(nodes) >= self.max_nodes:
                raise Bail("node budget exceeded")
            nid = len(nodes)
            nodes.append(Node(nid, addr))
            index[k] = nid
            entry_st[nid] = st.copy()
            by_addr.setdefault(addr, []).append(nid)
            variants[addr] = variants.get(addr, 0) + 1
            work.append((nid, st))
            return nid

        get_node(entry, State())
        while work:
            nid, st = work.pop()
            nd = nodes[nid]
            nd.body, nd.succ, nd.term = [], [], ("none",)
            self._run(nd, st, get_node, res)
        res.nodes = nodes
        return res

    # ------------------------------------------------------------------------
    _FOLDABLE = {"mov", "movz", "movk", "movn", "mvn", "orr", "orn", "and", "bic", "eor",
                 "eon", "add", "sub", "neg", "csel", "csinc", "csinv", "csneg", "cset",
                 "csetm", "cinc", "cinv", "cneg", "lsl", "lsr", "asr", "ror", "ubfx",
                 "sbfx", "ubfiz", "sbfiz", "sxtw", "sxtb", "sxth", "uxtb", "uxth", "mul",
                 "madd", "msub"}

    def _fold(self, st, i):
        """If the result of pure instruction i is known on this path, return a
        replacement body item ("imm", addr, rd, value, is64) or ("movreg", ...)."""
        if i.mn not in self._FOLDABLE or not i.ops or i.ops[0].type != A.ARM64_OP_REG:
            return None
        m = reg(i.ops[0].reg)
        if m is None or not isinstance(m[0], int):
            return None
        rd, is64 = m
        # already a plain immediate move: nothing to gain
        if i.mn in ("mov", "movz", "movn") and len(i.ops) == 2 and i.ops[1].type == A.ARM64_OP_IMM:
            return None
        if i.mn == "movk":
            return None       # its movz partner is folded instead via value tracking
        probe = st.copy()
        step(probe, i)
        v = probe.r.get(rd)
        if isinstance(v, int):
            if i.mn in ("mov",) and len(i.ops) == 2 and i.ops[1].type == A.ARM64_OP_REG \
                    and (v & MASK32) not in self._keep:
                return None   # keep register copies of ordinary data readable
            return ("imm", i.addr, rd, v, is64)
        if i.mn == "csel" and flag_cond(st, i.cc) is not None:
            src = i.ops[1] if flag_cond(st, i.cc) else i.ops[2]
            sm = reg(src.reg)
            if sm is not None and isinstance(sm[0], int):
                return ("movreg", i.addr, rd, sm[0], is64)
            if sm is not None and sm[0] == "zr":
                return ("imm", i.addr, rd, 0, is64)
        return None

    def _opaque(self, node, st0, test, res):
        """Try to prove an undecided condition constant (opaque predicate)."""
        if self.prover is None:
            return None
        dec = self.dec
        T = opaque.TRIGGER
        c = None
        if any(not isinstance(it, tuple) and dec.at(it).mn in T for it in node.body):
            c = self.prover.decide(st0, node.body, test)
        if c is None and node.addr in self._leaders:
            pre = self._prefix(node.addr)
            if pre and any(dec.at(x).mn in T for seg in pre for x in seg[0]):
                c = self.prover.decide(st0, node.body, test, pre)
        if c is not None:
            res.opaque += 1
        return c

    def _prefix(self, addr, max_segs=4, max_insns=400):
        """Chain of original-CFG blocks that every execution reaching `addr`
        runs right before it (each block's only way in is the next one's
        unique predecessor edge).  -> [(addrs, edge_test, edge_value)] in
        execution order."""
        if self._preds is None:
            pr = {}
            for a, ss in self._succ.items():
                for t in ss:
                    if isinstance(t, int):
                        pr.setdefault(t, []).append(a)
            self._preds = pr
        if self._has_br:
            return None
        segs = []
        n = 0
        cur = addr
        while len(segs) < max_segs:
            ps = self._preds.get(cur, ())
            if len(ps) != 1 or cur == self._entry:
                break
            p = ps[0]
            i = self.dec.at(p)
            mn = i.mn
            et = ev = None
            if mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                t = i.ops[-1].imm
                if t == p + 4:
                    break               # both edges reach cur
                ev = (cur == t)
                if mn.startswith("b."):
                    et = ("cc", i.cc)
                elif mn in ("cbz", "cbnz"):
                    et = ("cbz", i.ops[0].reg, mn == "cbnz")
                else:
                    et = ("tbz", i.ops[0].reg, i.ops[1].imm, mn == "tbnz")
                body_end = p           # branch itself is not part of the body
            elif mn == "b":
                body_end = p
            else:
                body_end = p + 4        # fall-through (incl. after a call)
            # walk back to the block leader
            st_ = p
            while st_ not in self._leaders:
                q = self._preds.get(st_)
                if not q or len(q) != 1 or q[0] != st_ - 4:
                    break
                st_ -= 4
            if st_ not in self._leaders:
                break
            addrs = list(range(st_, body_end, 4))
            n += len(addrs)
            if n > max_insns:
                break
            segs.append((addrs, et, ev))
            cur = st_
        segs.reverse()
        return segs

    def _run(self, node, st, get_node, res):
        a = node.addr
        entry = res.entry
        steps = 0
        st0 = st.copy() if self.prover is not None else None
        while True:
            steps += 1
            if steps > 100000:
                raise Bail("runaway block")
            if a != node.addr and a in self._leaders:
                # join point: share the block with every path in the same state
                node.term_addr = a
                node.term = ("jmp",)
                node.succ = [get_node(a, st)]
                return
            i = self.dec.at(a)
            if i is None:
                raise Bail("undecodable %x" % a)
            mn = i.mn
            node.term_addr = a
            if mn == "b":
                t = i.ops[0].imm
                if (t in self.func_starts and t != entry) or not self.img.in_text(t):
                    node.term = ("tail", t)
                    return
                node.term = ("jmp",)
                node.succ = [get_node(t, st)]
                return
            if mn.startswith("b."):
                t = i.ops[0].imm
                c = flag_cond(st, i.cc)
                if c is None:
                    c = self._opaque(node, st0, ("cc", i.cc), res)
                if c is not None:
                    res.decided += 1
                    if st.flags is not None and st.flags[0] == "v" and len(st.flags) > 2 and st.flags[2]:
                        res.state_decided += 1
                    node.term = ("jmp",)
                    node.succ = [get_node(t if c else a + 4, st)]
                    return
                res.kept_cond += 1
                s1, s2 = st.copy(), st
                if s1.flags is None or s1.flags[0] != "v":
                    s1.flags = ("a", i.cc, True)
                    s2.flags = ("a", i.cc, False)
                node.term = ("bcond", i.cc)
                node.succ = [get_node(t, s1), get_node(a + 4, s2)]
                return
            if mn in ("cbz", "cbnz", "tbz", "tbnz"):
                t = i.ops[-1].imm
                v = _get(st, i.ops[0].reg)
                taken = None
                if isinstance(v, int):
                    if mn in ("cbz", "cbnz"):
                        z = (v == 0)
                        taken = z if mn == "cbz" else not z
                    else:
                        bit = (v >> i.ops[1].imm) & 1
                        taken = (bit == 0) if mn == "tbz" else (bit == 1)
                elif not isinstance(v, (SP, IMG)):
                    if mn in ("cbz", "cbnz"):
                        taken = self._opaque(node, st0, ("cbz", i.ops[0].reg, mn == "cbnz"), res)
                    else:
                        taken = self._opaque(node, st0, ("tbz", i.ops[0].reg, i.ops[1].imm, mn == "tbnz"), res)
                if taken is not None:
                    res.decided += 1
                    node.term = ("jmp",)
                    node.succ = [get_node(t if taken else a + 4, st)]
                    return
                res.kept_cond += 1
                s1 = st.copy()
                node.term = ("cbr", a)
                node.succ = [get_node(t, s1), get_node(a + 4, st)]
                return
            if mn in ("ret", "retaa", "retab"):
                node.term = ("ret", a)
                return
            if mn in ("br", "braa", "brab", "braaz", "brabz"):
                v = _get(st, i.ops[0].reg)
                v = v.a if isinstance(v, IMG) else None
                if isinstance(v, int) and self.img.in_text(v):
                    res.resolved_jumps += 1
                    if (v in self.func_starts and v != entry) or not self.img.in_text(v):
                        node.term = ("tail", v)
                        return
                    node.term = ("jmp",)
                    node.succ = [get_node(v, st)]
                    return
                # indirect tail call / jump table: keep the original BR verbatim
                # (targets stay in the untouched original code -> still correct)
                res.raw_br += 1
                node.term = ("ret", a)
                return
            if mn == "blr" and syscalls.site(self.dec, a, self.sys_slots):
                node.body.append(a)
                on_syscall(st)
                a += 4
                continue
            if mn in ("bl", "blr", "blraa", "blrab", "blraaz", "blrabz"):
                node.body.append(a)
                tgt = i.ops[0].imm if mn == "bl" else None
                if mn != "bl":
                    v = _get(st, i.ops[0].reg)
                    v = v.a if isinstance(v, IMG) else None
                    if isinstance(v, int) and self.img.in_text(v):
                        res.resolved_calls += 1
                        node.body[-1] = ("call", a, v)
                        tgt = v
                on_call(st, self.callee_inputs(tgt) if (mn == "bl" and tgt is not None) else absint_ARGS)
                if tgt is not None and (tgt in self.noreturn) or (a + 4) in self.func_starts:
                    node.term = ("noreturn",)
                    return
                a += 4
                continue
            # CSEL split: real condition selecting between two state constants
            if mn in ("csel", "csinc", "csinv", "csneg") and flag_cond(st, i.cc) is None:
                bits = _width(i.ops[0].reg)
                x = _opval(st, i.ops[1], bits)
                y = _opval(st, i.ops[2], bits)
                if isinstance(x, int) and isinstance(y, int) and x != y \
                        and (x & MASK32) in self._keep and (y & MASK32) in self._keep:
                    c = self._opaque(node, st0, ("cc", i.cc), res)
                    if c is not None:
                        # proved constant: select the operand, no split
                        st.flags = ("a", i.cc, c)
                        folded = self._fold(st, i)
                        node.body.append(folded if folded is not None else a)
                        step(st, i)
                        a += 4
                        continue
                    node.body.append(a)
                    res.splits += 1
                    s1, s2 = st.copy(), st
                    s1.flags = ("a", i.cc, True)
                    s2.flags = ("a", i.cc, False)
                    step(s1, i)
                    step(s2, i)
                    node.term = ("bcond", i.cc)
                    node.succ = [get_node(a + 4, s1), get_node(a + 4, s2)]
                    return
            folded = self._fold(st, i)
            node.body.append(folded if folded is not None else a)
            if folded is None:
                step(st, i)
            else:
                step(st, i)
            a += 4
