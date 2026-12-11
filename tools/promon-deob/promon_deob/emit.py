"""Relocating code emitter: turns explored node graphs into fresh ARM64 code."""
from __future__ import annotations
import struct
from . import arm64 as R


class EmitError(Exception):
    pass


class FuncLayout:
    def __init__(self, res):
        self.res = res
        self.order = []
        self.addr = {}        # nid -> address
        self.size = 0
        self.base = 0


def _node_order(res):
    """DFS order preferring fall-through successors to minimise jumps."""
    nodes = res.nodes
    seen = set()
    order = []
    stack = [0]
    while stack:
        n = stack.pop()
        while n is not None and n not in seen:
            seen.add(n)
            order.append(n)
            succ = nodes[n].succ
            nxt = None
            if succ:
                # fall-through = last successor (false edge / only edge)
                nxt = succ[-1]
                for s in succ[:-1][::-1]:
                    if s not in seen:
                        stack.append(s)
            n = nxt
    return order


def _insn_size(dec, item):
    if isinstance(item, tuple):
        if item[0] == "imm":
            return 4 * len(R.enc_movimm(item[2], item[3], item[4]))
        return 4                         # resolved call -> BL, movreg -> ORR
    i = dec.at(item)
    u = i.raw
    if R.is_adr(u):
        return 8
    if R.is_ldr_lit(u):
        opc = u >> 30
        v = (u >> 26) & 1
        if v:
            raise EmitError("SIMD literal load at %x" % item)
        if opc == 3:   # PRFM literal
            return 0
        return 12
    if R.is_bcond(u) or R.is_cbz(u) or R.is_tbz(u):
        raise EmitError("unexpected conditional branch in body %x" % item)
    return 4


def _term_size(node, nxt):
    t = node.term[0]
    if t == "jmp":
        return 0 if node.succ[0] == nxt else 4
    if t in ("bcond", "cbr"):
        return 12
    if t in ("tail", "ret"):
        return 4
    if t == "noreturn":
        return 0
    return 4


def layout(dec, res, base):
    L = FuncLayout(res)
    L.base = base
    L.order = _node_order(res)
    a = base
    for k, nid in enumerate(L.order):
        node = res.nodes[nid]
        L.addr[nid] = a
        nxt = L.order[k + 1] if k + 1 < len(L.order) else None
        for it in node.body:
            a += _insn_size(dec, it)
        a += _term_size(node, nxt)
    L.size = a - base
    return L


def encode(dec, L, fmap, out):
    """Write function code into bytearray `out` (indexed from L.base - seg_base
    by caller through the `put` closure).  fmap: old function entry -> new."""
    res = L.res
    words = []
    a = L.base
    L.srcmap = []          # (new_addr, orig_addr)
    cur_src = [0]

    def put(w):
        nonlocal a
        words.append(w & 0xFFFFFFFF)
        L.srcmap.append((a, cur_src[0]))
        a += 4

    for k, nid in enumerate(L.order):
        node = res.nodes[nid]
        assert a == L.addr[nid], (hex(a), hex(L.addr[nid]))
        nxt = L.order[k + 1] if k + 1 < len(L.order) else None
        for it in node.body:
            cur_src[0] = it[1] if isinstance(it, tuple) else it
            if isinstance(it, tuple):
                if it[0] == "imm":
                    for w in R.enc_movimm(it[2], it[3], it[4]):
                        put(w)
                elif it[0] == "movreg":
                    put(R.enc_movreg(it[2], it[3], it[4]))
                else:                           # ("call", orig_addr, target)
                    tgt = fmap.get(it[2], it[2])
                    put(R.enc_b(a, tgt, link=True))
                continue
            i = dec.at(it)
            u = i.raw
            if R.is_bl(u):
                tgt = R.b_target(u, it)
                tgt = fmap.get(tgt, tgt)
                put(R.enc_b(a, tgt, link=True))
            elif R.is_adr(u):
                tgt = R.adr_target(u, it)
                rd = u & 31
                put(R.enc_adrp(a, tgt, rd))
                put(R.enc_add_imm(rd, rd, tgt & 0xFFF))
            elif R.is_adrp(u):
                put(R.enc_adrp(a, R.adr_target(u, it), u & 31))
            elif R.is_ldr_lit(u):
                opc = u >> 30
                if opc == 3:
                    continue
                tgt = it + R.sx((u >> 5) & 0x7FFFF, 19) * 4
                rt = u & 31
                put(R.enc_adrp(a, tgt, rt))
                put(R.enc_add_imm(rt, rt, tgt & 0xFFF))
                if opc == 0:      # LDR Wt
                    put(0xB9400000 | (rt << 5) | rt)
                elif opc == 1:    # LDR Xt
                    put(0xF9400000 | (rt << 5) | rt)
                else:             # LDRSW Xt
                    put(0xB9800000 | (rt << 5) | rt)
            else:
                put(u)
        t = node.term
        kind = t[0]
        cur_src[0] = node.term_addr
        if kind == "jmp":
            s = node.succ[0]
            if s != nxt:
                put(R.enc_b(a, L.addr[s]))
        elif kind == "tail":
            tgt = fmap.get(t[1], t[1])
            put(R.enc_b(a, tgt))
        elif kind == "ret":
            put(dec.at(t[1]).raw)
        elif kind == "bcond":
            # b.cc +8 ; b false ; b true
            put(R.enc_bcond(a, a + 8, t[1]))
            put(R.enc_b(a, L.addr[node.succ[1]]))
            put(R.enc_b(a, L.addr[node.succ[0]]))
        elif kind == "cbr":
            u = dec.at(t[1]).raw
            if R.is_cbz(u):
                w = R.retarget_imm19(u, a, a + 8)
            else:
                w = R.retarget_imm14(u, a, a + 8)
            put(w)
            put(R.enc_b(a, L.addr[node.succ[1]]))
            put(R.enc_b(a, L.addr[node.succ[0]]))
        elif kind == "noreturn":
            pass
        else:
            raise EmitError("bad terminator %r" % (t,))
    assert a == L.base + L.size
    return words
