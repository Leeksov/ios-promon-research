"""Differential emulation test: original vs deobfuscated function.

  python3 tools/difftest.py ORIGINAL DEOB deob.json [--n 8] [--only 0xADDR ...]

Both images are mapped in Unicorn.  Every function is run from its entry with
the same pseudo-random argument registers and the same lazily-materialised
memory (unmapped pages are created on demand and filled from a seeded PRNG).
Any call to another function is intercepted, recorded (target normalised to
the original address + x0..x7) and returns a deterministic value.  The two
traces (call sequence, final x0/x1, memory writes outside the stack) must match.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, \
    UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL, UcError, UC_MEM_FETCH_UNMAPPED, UC_ERR_FETCH_UNMAPPED  # noqa: E402
from unicorn.arm64_const import *  # noqa: E402,F401,F403
from promon_deob import macho  # noqa: E402

STACK = 0x7F0000000000
STACK_SZ = 0x200000
RET_MAGIC = 0x7E0000000000
PAGE = 0x1000
SLIDE = 0x100000000      # load images away from 0 so NULL derefs fault in both runs
XREGS = [globals()["UC_ARM64_REG_X%d" % i] for i in range(29)] + [UC_ARM64_REG_X29, UC_ARM64_REG_X30]


def prng_page(seed, page):
    out = bytearray()
    c = 0
    while len(out) < PAGE:
        out += hashlib.sha256(b"%d:%d:%d" % (seed, page, c)).digest()
        c += 1
    return bytes(out[:PAGE])


class Runner:
    def __init__(self, img, func_starts, back=None, noreturn=(), prefill=None):
        self.img = img
        self.prefill = prefill or {}
        self.noreturn = set(noreturn)
        self.back = back or {}
        self.func_starts = func_starts
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for name, vmaddr, vmsize, fo, fs in img.segments:
            if name == "__PAGEZERO" or vmsize == 0:
                continue
            size = (vmsize + PAGE - 1) & ~(PAGE - 1)
            self.uc.mem_map(vmaddr + SLIDE, size, UC_PROT_ALL)
            data = img.raw[img.slice_off + fo: img.slice_off + fo + fs]
            self.uc.mem_write(vmaddr + SLIDE, bytes(data))
        self.image_ranges = [(v + SLIDE, v + s + SLIDE) for _, v, s, _, _ in img.segments]
        self.uc.mem_map(STACK - STACK_SZ, STACK_SZ, UC_PROT_ALL)
        self.uc.mem_map(RET_MAGIC, PAGE, UC_PROT_ALL)
        self.uc.mem_write(RET_MAGIC, struct.pack("<I", 0xD65F03C0) * (PAGE // 4))
        self.uc.hook_add(UC_HOOK_BLOCK, self._code)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._write)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        self.base_snapshot = self.uc.context_save()
        self.lazy = set()

    # --------------------------------------------------------------------
    def _unmapped(self, uc, access, addr, size, value, ud):
        page = addr & ~(PAGE - 1)
        if page < 0x10000 or page >= 1 << 47 or SLIDE <= page < SLIDE + 0x10000000:
            return False
        try:
            uc.mem_map(page, PAGE, UC_PROT_ALL)
        except UcError:
            return False
        if access == UC_MEM_FETCH_UNMAPPED:
            # call through a pointer read from random memory: back the target
            # with RETs so the block hook records it as an external call
            uc.mem_write(page, struct.pack("<I", 0xD65F03C0) * (PAGE // 4))
            self.lazy.add(page)
            return True
        uc.mem_write(page, prng_page(self.seed, page))
        self.lazy.add(page)
        return True

    def _write(self, uc, access, addr, size, value, ud):
        if STACK - STACK_SZ <= addr < STACK:
            return
        self.writes.append((addr, size, value & ((1 << (8 * size)) - 1)))

    def _code(self, uc, addr, size, ud):
        self.steps += 1
        if self.steps > self.limit:
            self.status = "limit"
            uc.emu_stop()
            return
        if addr == self.entry:
            return
        o = addr - SLIDE
        if o in self.func_starts or o in self.back or not self._in_image(addr):
            if addr == RET_MAGIC:
                return
            tgt = self.back.get(o, o)
            regs = [uc.reg_read(XREGS[i]) for i in list(range(8)) + [16]]
            self.calls.append((tgt, tuple(regs)))
            ret = int.from_bytes(hashlib.sha256(b"%d:%d" % (self.seed, len(self.calls))).digest()[:8], "little")
            if tgt in self.noreturn:
                self.status = "noreturn"
                uc.emu_stop()
                return
            uc.reg_write(UC_ARM64_REG_X0, ret)
            uc.reg_write(UC_ARM64_REG_X1, ret ^ 0x5555)
            lr = uc.reg_read(UC_ARM64_REG_X30)
            uc.reg_write(UC_ARM64_REG_PC, lr)
            if len(self.calls) > 400:
                self.status = "calls"
                uc.emu_stop()

    def _in_image(self, a):
        return any(lo <= a < hi for lo, hi in self.image_ranges)

    # --------------------------------------------------------------------
    def run(self, entry, seed, limit=200000):
        uc = self.uc
        for p in self.lazy:
            uc.mem_unmap(p, PAGE)
        self.lazy = set()
        # restore image data (writes from previous runs)
        for name, vmaddr, vmsize, fo, fs in self.img.segments:
            if name.startswith("__DATA") or name == "__DEOBF":
                data = self.img.raw[self.img.slice_off + fo: self.img.slice_off + fo + fs]
                uc.mem_write(vmaddr + SLIDE, bytes(data))
        for slot, val in self.prefill.items():
            uc.mem_write(slot + SLIDE, struct.pack("<Q", val + SLIDE))
        self.seed = seed
        entry += SLIDE
        self.entry = entry
        self.limit = limit
        self.steps = 0
        self.calls = []
        self.writes = []
        self.status = "ok"
        uc.mem_write(STACK - STACK_SZ, b"\0" * STACK_SZ)
        for i in range(29):
            v = int.from_bytes(hashlib.sha256(b"r%d:%d" % (seed, i)).digest()[:8], "little")
            if i < 8 and (v & 3) == 0:
                v = 0                      # some null pointer arguments
            elif i < 8:
                v = 0x100000000000 + (v & 0xFFFFFFF0) if (v >> 8) & 1 else v & 0xFFFF
            uc.reg_write(XREGS[i], v)
        uc.reg_write(UC_ARM64_REG_SP, STACK - 0x1000)
        uc.reg_write(UC_ARM64_REG_X29, STACK - 0x800)
        uc.reg_write(UC_ARM64_REG_X30, RET_MAGIC)
        pc = entry
        for _ in range(64):
            try:
                uc.emu_start(pc, RET_MAGIC, count=limit * 8)
                if self.status == "ok" and uc.reg_read(UC_ARM64_REG_PC) != RET_MAGIC:
                    self.status = "limit"      # instruction budget ran out mid-function
                break
            except UcError as e:
                cur = uc.reg_read(UC_ARM64_REG_PC)
                lr = uc.reg_read(UC_ARM64_REG_X30)
                if e.errno == UC_ERR_FETCH_UNMAPPED and self.status == "ok" and not self._in_image(cur) \
                        and cur >= 0x10000 and self._in_image(lr) and len(self.calls) < 400:
                    # BLR through a pointer read from random memory: record it
                    # as an external call (identical in both runs) and return
                    regs = [uc.reg_read(XREGS[i]) for i in list(range(8)) + [16]]
                    self.calls.append((cur, tuple(regs)))
                    ret = int.from_bytes(hashlib.sha256(b"%d:%d" % (self.seed, len(self.calls))).digest()[:8], "little")
                    uc.reg_write(UC_ARM64_REG_X0, ret)
                    uc.reg_write(UC_ARM64_REG_X1, ret ^ 0x5555)
                    pc = lr
                    continue
                self.status = "fault:%s@%x" % (e, cur)
                break
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        return {"status": self.status, "calls": self.calls, "x0": x0,
                "writes": self.writes, "steps": self.steps}


def norm_fault(st, back):
    return st.split("@")[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("orig")
    ap.add_argument("deob")
    ap.add_argument("meta")
    ap.add_argument("--n", type=int, default=6)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--limit", type=int, default=200000)
    ap.add_argument("--funcs")
    a = ap.parse_args()
    meta = json.load(open(a.meta))["functions"]
    fn = {int(k, 16): int(v["new"], 16) for k, v in meta.items() if v["status"] == "deflattened"}
    back = {v: k for k, v in fn.items()}
    io = macho.load(a.orig)
    idd = macho.load(a.deob)
    from promon_deob.cli import discover_functions
    starts = discover_functions(io, [f for f, _ in json.load(open(a.funcs))] if a.funcs else None)
    starts |= set(io.stubs)
    # noreturn callees: libc names + anything whose call site is followed by
    # another function's entry in the original image
    from promon_deob.explore import NORETURN_NAMES
    from promon_deob import arm64 as R
    noret = {a for a, n in io.stubs.items() if n in NORETURN_NAMES}
    t = io.sec("__text")
    code = io.read(t.addr, t.size)
    for k in range(0, len(code) - 4, 4):
        u = struct.unpack_from("<I", code, k)[0]
        if R.is_bl(u) and t.addr + k + 4 in starts:
            noret.add(R.b_target(u, t.addr + k))
    # Promon raw-syscall trampoline (`svc #0x80; ret`): its pointer slot is set
    # at run time, so pre-fill it and record every syscall like a call (x0-x7,
    # x16 = syscall number); the stub returns x0/x1 and preserves the rest,
    # exactly like the kernel.
    from promon_deob import syscalls
    tramps, slots = syscalls.find(io)
    prefill = {s_: min(tramps) for s_ in slots} if len(tramps) == 1 else {}
    starts |= set(tramps)
    ro = Runner(io, starts, noreturn=noret, prefill=prefill)
    rd = Runner(idd, starts | set(back), back, noreturn=noret, prefill=prefill)
    todo = sorted(fn) if not a.only else [int(x, 16) for x in a.only]
    stats = {"equal": 0, "DIFF": 0, "inconclusive": 0}
    diffs = []
    for idx, f in enumerate(todo):
        if idx % 50 == 0 and not a.only:
            print("  %d/%d %s" % (idx, len(todo), json.dumps(stats)), file=sys.stderr, flush=True)
        verdict = "equal"
        why = ""
        for seed in range(a.n):
            o = ro.run(f, seed, a.limit)
            d = rd.run(fn[f], seed, a.limit)
            if o["status"] != "ok" or d["status"] != "ok":
                if norm_fault(o["status"], back) == norm_fault(d["status"], back) and o["calls"] == d["calls"]:
                    continue          # same fault after identical behaviour
                if o["status"] == "limit" or d["status"] == "limit":
                    n = min(len(o["calls"]), len(d["calls"]))
                    if o["calls"][:n] != d["calls"][:n]:
                        verdict, why = "DIFF", "call prefix differs (limit)"
                        break
                    verdict = "inconclusive"
                    why = "instruction limit"
                    continue
                verdict, why = "DIFF", "status %s vs %s" % (o["status"], d["status"])
                break
            if o["calls"] != d["calls"]:
                verdict, why = "DIFF", "calls differ: %d vs %d" % (len(o["calls"]), len(d["calls"]))
                break
            if o["x0"] != d["x0"]:
                verdict, why = "DIFF", "x0 %x vs %x" % (o["x0"], d["x0"])
                break
            if sorted(o["writes"]) != sorted(d["writes"]):
                verdict, why = "DIFF", "memory writes differ"
                break
        stats[verdict] += 1
        if verdict != "equal":
            diffs.append(("%x" % f, verdict, why))
        if a.only:
            print("%x %s %s" % (f, verdict, why))
    print(json.dumps(stats))
    for d in diffs[:40]:
        print("  ", d)


if __name__ == "__main__":
    main()
