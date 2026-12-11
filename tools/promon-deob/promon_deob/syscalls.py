"""Promon inline raw-syscall sites.

Promon issues system calls through a tiny trampoline `svc #0x80; ret` that
lives in __TEXT,__const.  Its address is stored at run time (by a setter
`adrp x8,slot; adr x9,tramp; str x9,[x8,#lo]`) into a pointer slot in
__DATA, and every syscall site looks like

    mov  x16, <nr>            ; syscall number (often computed)
    stp  x17, x30, [sp,#-16]!
    adrp x17, slot@PAGE ; add x17, x17, slot@PAGEOFF ; ldr x17, [x17]
    blr  x17
    ldp  x17, x30, [sp], #16

This is NOT an AAPCS call: the kernel returns in x0/x1 (+carry) and preserves
every other register, and the compiler relies on that (constants live across
the site in x2..x15).  Treating it as a normal call (x0-x18 clobbered) makes
liveness think values set before the site are dead -> wrong code.  So these
sites get exact semantics: uses x0-x8, x16, x17; defines x0, x1, x30, NZCV.
"""
from __future__ import annotations
import struct
from . import arm64 as R

TRAMP = bytes.fromhex("011000d4c0035fd6")      # svc #0x80 ; ret
SYS_USES = frozenset(list(range(0, 9)) + [16, 17])


def find(img):
    """-> (trampolines, slots).  A slot qualifies when at least one store in
    __text writes a trampoline address to it and no recognised store writes
    anything else."""
    tramps = set()
    for name, vm, vs, fo, fs in img.segments:
        if name != "__TEXT":
            continue
        d = img.read(vm, fs)
        i = d.find(TRAMP)
        while i >= 0:
            if i % 4 == 0:
                tramps.add(vm + i)
            i = d.find(TRAMP, i + 4)
    if not tramps:
        return set(), set()
    t = img.sec("__text")
    data = img.read(t.addr, t.size)
    ws = struct.unpack("<%dI" % (len(data) // 4), data)
    good, bad = set(), set()
    for k, u in enumerate(ws):
        if not R.is_adrp(u):
            continue
        pc = t.addr + 4 * k
        page = R.adr_target(u, pc)
        base = u & 31
        for j in range(1, 6):
            if k + j >= len(ws):
                break
            w = ws[k + j]
            # STR Xt, [Xbase, #imm12*8]
            if (w & 0xFFC00000) == 0xF9000000 and ((w >> 5) & 31) == base:
                slot = page + ((w >> 10) & 0xFFF) * 8
                src = w & 31
                val = _reg_value(ws, k + j, src, t.addr)
                (good if val in tramps else bad).add(slot)
                break
            if (_writes(w) == base):
                break
    # flattened setters (laserx, newstatex) hide the store; fall back to the
    # inline-asm signature of the sites themselves:
    #   stp x17,x30,[sp,#-16]! ; adrp x17 ; add x17 ; ldr x17,[x17] ; blr x17 ; ldp x17,x30,[sp],#16
    sig = set()
    for k in range(1, len(ws) - 5):
        if ws[k] == 0xA9BF7BF1 and R.is_adrp(ws[k + 1]) and (ws[k + 1] & 31) == 17 \
                and ws[k + 2] & 0xFFC003FF == 0x91000231 and ws[k + 3] == 0xF9400231 \
                and ws[k + 4] == 0xD63F0220 and ws[k + 5] == 0xA8C17BF1:
            pc = t.addr + 4 * (k + 1)
            sig.add(R.adr_target(ws[k + 1], pc) + ((ws[k + 2] >> 10) & 0xFFF))
    slots = (good - bad) | (sig - bad)
    return tramps, slots


def _writes(w):
    # destination register of common ALU/load forms (approximate; only used to
    # stop the forward scan)
    return w & 31


def _reg_value(ws, k, r, t0):
    """Value of Xr materialised by adrp/add or adr in the 4 instructions before k."""
    for j in range(k - 1, max(-1, k - 5), -1):
        u = ws[j]
        pc = t0 + 4 * j
        if R.is_adr(u) and (u & 31) == r:
            return R.adr_target(u, pc)
        if (u & 0xFFC00000) == 0x91000000 and (u & 31) == r and ((u >> 5) & 31) == r:
            imm = (u >> 10) & 0xFFF
            for i in range(j - 1, max(-1, j - 4), -1):
                v = ws[i]
                if R.is_adrp(v) and (v & 31) == r:
                    return R.adr_target(v, t0 + 4 * i) + imm
            return None
        if (u & 31) == r:
            return None
    return None


def site(dec, a, slots):
    """Is the instruction at `a` a `blr xN` through a trampoline slot?"""
    if not slots:
        return False
    i = dec.at(a)
    if i is None or i.mn != "blr":
        return False
    u = i.raw
    n = (u >> 5) & 31
    # ldr xN,[xN] ; add xN,xN,#lo ; adrp xN,page   (immediately before)
    l, ad, ap = dec.at(a - 4), dec.at(a - 8), dec.at(a - 12)
    if l is None or ad is None or ap is None:
        return False
    if l.raw != (0xF9400000 | (n << 5) | n):
        return False
    ua = ad.raw
    if (ua & 0xFFC00000) != 0x91000000 or (ua & 31) != n or ((ua >> 5) & 31) != n:
        return False
    if not R.is_adrp(ap.raw) or (ap.raw & 31) != n:
        return False
    slot = R.adr_target(ap.raw, a - 12) + ((ua >> 10) & 0xFFF)
    return slot in slots
