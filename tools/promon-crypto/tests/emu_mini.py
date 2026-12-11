"""Minimal Unicorn harness for calling single functions of an original Promon dylib.
Image mapped at its vmaddrs, chained-fixup rebases applied, every bound import and Promon private-import
slot pointed at a trap address modelled in Python (malloc/memcpy/... ; deterministic random bytes).
No initialisers run. Used to test the Python reimplementations against the original code."""
import sys, os, struct, collections
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UcError
from unicorn.arm64_const import *
from promon_crypto import macho, iat

TRAP = 0x7000000000
HEAP = 0x7100000000
STACK = 0x7200000000
DATA = 0x7300000000
RET = TRAP + 0xFFF0


class Emu:
    def __init__(self, path, rng_bytes=None):
        self.im = im = macho.Image(path)
        self.uc = uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        for name, va, vs, fo, fs in im.segments:
            if not vs or name == '__PAGEZERO':
                continue
            lo = va & ~0xfff; hi = (va + vs + 0xfff) & ~0xfff
            uc.mem_map(lo, hi - lo)
            uc.mem_write(va, im.raw[fo:fo + fs])
        for va, t in im.rebases.items():
            uc.mem_write(va, struct.pack('<Q', t & 0xFFFFFFFFFFFFFF))
        self.names = []; self.trap_of = {}
        uc.mem_map(TRAP, 0x10000); uc.mem_write(TRAP, b'\xc0\x03\x5f\xd6' * 0x4000)   # ret
        uc.mem_map(HEAP, 0x4000000); uc.mem_map(STACK, 0x200000); uc.mem_map(DATA, 0x10000)
        uc.mem_write(DATA, struct.pack('<Q', 0x5a5a5a5a5a5a5a5a))
        for va, (nm, add) in im.binds.items():
            if nm == '___stack_chk_guard':
                uc.mem_write(va, struct.pack('<Q', DATA)); continue
            uc.mem_write(va, struct.pack('<Q', self.trap(nm) + add))
        r = iat.recover(im)
        for st, v in r['stubs'].items():
            slot = int(v['slot'], 16)
            if v['kind'] == 'internal':
                t = int(v['target'], 16)
            elif v['kind'] == 'import':
                t = struct.unpack('<Q', bytes(uc.mem_read(int(v['got'], 16), 8)))[0]
            else:
                t = self.trap(v['symbol'])
            uc.mem_write(slot, struct.pack('<Q', t))
        self.brk = HEAP
        self.calls = collections.Counter()
        self.rng = rng_bytes or (lambda n: bytes((0x11 * (i + 1)) & 0xff for i in range(n)))
        uc.hook_add(UC_HOOK_CODE, self._trap, begin=TRAP, end=TRAP + 0xFFFF)

    def trap(self, nm):
        if nm not in self.trap_of:
            self.trap_of[nm] = TRAP + 4 * len(self.names); self.names.append(nm)
        return self.trap_of[nm]

    # memory helpers ------------------------------------------------------------------------------
    def malloc(self, n):
        a = (self.brk + 15) & ~15; self.brk = a + max(n, 1) + 16
        return a

    def put(self, b):
        a = self.malloc(len(b)); self.uc.mem_write(a, b); return a

    def rd(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def q(self, a):
        return struct.unpack('<Q', self.rd(a, 8))[0]

    # import models -------------------------------------------------------------------------------
    def _trap(self, uc, addr, size, ud):
        if addr == RET:
            uc.emu_stop(); return
        i = (addr - TRAP) // 4
        nm = self.names[i] if i < len(self.names) else '?'
        x = [uc.reg_read(UC_ARM64_REG_X0 + k) for k in range(4)]
        self.calls[nm] += 1
        n = nm.lstrip('_')
        r = 0
        if n in ('malloc', 'Znwm', 'Znam', 'prm_malloc'):
            r = self.malloc(x[0])
        elif n == 'calloc':
            r = self.malloc(x[0] * x[1]); uc.mem_write(r, bytes(x[0] * x[1]))
        elif n == 'realloc':
            r = self.malloc(x[1])
            if x[0]:
                uc.mem_write(r, self.rd(x[0], x[1]))
        elif n in ('memcpy', 'memmove'):
            if x[2]:
                uc.mem_write(x[0], self.rd(x[1], x[2]))
            r = x[0]
        elif n == 'memset':
            uc.mem_write(x[0], bytes([x[1] & 0xff]) * x[2]); r = x[0]
        elif n == 'bzero':
            uc.mem_write(x[0], bytes(x[1]))
        elif n == 'memcmp' or n == 'timingsafe_bcmp':
            a, b = self.rd(x[0], x[2]), self.rd(x[1], x[2]); r = 0 if a == b else (1 if a > b else 0xFFFFFFFF)
        elif n == 'strlen':
            k = 0
            while self.rd(x[0] + k, 1) != b'\0':
                k += 1
            r = k
        elif n in ('arc4random_buf', 'CCRandomGenerateBytes'):
            uc.mem_write(x[0], self.rng(x[1])); r = 0
        elif n == 'SecRandomCopyBytes':
            uc.mem_write(x[2], self.rng(x[1])); r = 0
        elif n == 'stack_chk_fail':
            raise RuntimeError('stack_chk_fail')
        uc.reg_write(UC_ARM64_REG_X0, r)

    def call(self, fn, args=(), x8=0, max_insn=0):
        uc = self.uc
        for k, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + k, a)
        uc.reg_write(UC_ARM64_REG_X8, x8)
        uc.reg_write(UC_ARM64_REG_SP, STACK + 0x1F0000)
        uc.reg_write(UC_ARM64_REG_LR, RET)
        uc.reg_write(UC_ARM64_REG_X29, 0)
        uc.emu_start(fn, RET, count=max_insn)
        return uc.reg_read(UC_ARM64_REG_X0)
