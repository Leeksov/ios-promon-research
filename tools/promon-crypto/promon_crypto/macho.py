"""Standalone Mach-O arm64 loader for Promon samples: segments, sections, chained fixups,
symbols, stubs, function starts. No dependency on promon-deob (lief only for nothing)."""
import struct, os, bisect

SAMPLES = os.environ.get('PROMON_SAMPLES', 'samples')
NAMES = ['laserx', 'scrollx', 'magicx', 'reefx', 'soilx', 'mobileappx', 'newstatex']


def sample_path(name):
    if os.path.exists(name):
        return name
    return os.path.join(SAMPLES, name + '.framework', name)


def uleb(d, p):
    r = s = 0
    while True:
        b = d[p]; p += 1
        r |= (b & 0x7f) << s; s += 7
        if b < 0x80:
            return r, p


class Image:
    def __init__(self, path):
        self.path = sample_path(path)
        self.name = os.path.basename(self.path)
        raw = open(self.path, 'rb').read()
        if struct.unpack_from('>I', raw)[0] in (0xCAFEBABE,):
            n = struct.unpack_from('>I', raw, 4)[0]
            for i in range(n):
                cpu, sub, off, size, al = struct.unpack_from('>5I', raw, 8 + 20 * i)
                if cpu == 0x0100000C:
                    raw = raw[off:off + size]
        self.raw = raw
        magic, cpu, sub, ft, ncmds, sz, flags, _ = struct.unpack_from('<8I', raw)
        assert magic == 0xFEEDFACF
        self.segments = []   # (name, vmaddr, vmsize, fileoff, filesize)
        self.sections = {}   # name -> (seg, addr, size, offset)
        self.sectlist = []
        self.dylibs = []
        self.fixups = None
        self.symtab = None
        self.funcstarts = None
        self.indirect = None
        p = 32
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from('<II', raw, p)
            if cmd == 0x19:
                seg = raw[p + 8:p + 24].rstrip(b'\0').decode()
                vm, vs, fo, fs, mp, ip, ns, fl = struct.unpack_from('<4Q4I', raw, p + 24)
                self.segments.append((seg, vm, vs, fo, fs))
                q = p + 72
                for _ in range(ns):
                    sn = raw[q:q + 16].rstrip(b'\0').decode()
                    a, s, o, al, ro, nr, fl2, r1, r2, r3 = struct.unpack_from('<2Q8I', raw, q + 32)
                    self.sections.setdefault(sn, (seg, a, s, o))
                    self.sectlist.append((seg, sn, a, s, o, fl2, r1))
                    q += 80
            elif cmd in (0xC, 0x18, 0x80000018, 0x1F):
                no = struct.unpack_from('<I', raw, p + 8)[0]
                self.dylibs.append(raw[p + no:p + csz].split(b'\0')[0].decode())
            elif cmd == 0x80000034:
                self.fixups = struct.unpack_from('<II', raw, p + 8)
            elif cmd == 0x2:
                self.symtab = struct.unpack_from('<4I', raw, p + 8)
            elif cmd == 0xB:
                self.dysymtab = struct.unpack_from('<18I', raw, p + 8)
            elif cmd == 0x26:
                self.funcstarts = struct.unpack_from('<II', raw, p + 8)
            elif cmd == 0x2C:
                self.cryptinfo = struct.unpack_from('<3I', raw, p + 8)
            p += csz
        self.base_text = [s for s in self.segments if s[0] == '__TEXT'][0][1]
        self._parse_fixups()
        self._parse_funcstarts()
        self._parse_unwind()
        self._parse_stubs()

    # ------------------------------------------------------------------
    def sec(self, name):
        s = self.sections.get(name)
        if s is None:
            return None
        return s[1], s[2]

    def va2off(self, va):
        for n, vm, vs, fo, fs in self.segments:
            if vm <= va < vm + fs and n != '__PAGEZERO':
                return fo + va - vm
        return None

    def read(self, va, n):
        o = self.va2off(va)
        if o is None:
            return b'\0' * n
        return self.raw[o:o + n]

    def u32(self, va):
        return struct.unpack('<I', self.read(va, 4))[0]

    def u64(self, va):
        return struct.unpack('<Q', self.read(va, 8))[0]

    def cstr(self, va, maxn=4096):
        b = self.read(va, maxn)
        return b.split(b'\0')[0]

    # ------------------------------------------------------------------
    def _parse_fixups(self):
        """rebases: va -> target va ; binds: va -> (import name, addend)"""
        self.rebases = {}
        self.binds = {}
        self.imports = []
        if not self.fixups:
            return
        raw = self.raw
        off = self.fixups[0]
        ver, so, io, syo, ic, ifmt, sfmt = struct.unpack_from('<7I', raw, off)
        for i in range(ic):
            if ifmt == 1:
                v = struct.unpack_from('<I', raw, off + io + 4 * i)[0]
                lib = v & 0xff; weak = (v >> 8) & 1; no = v >> 9; add = 0
            elif ifmt == 2:
                v, add = struct.unpack_from('<Ii', raw, off + io + 8 * i)
                lib = v & 0xff; weak = (v >> 8) & 1; no = v >> 9
            else:
                v, add = struct.unpack_from('<Qq', raw, off + io + 16 * i)
                lib = v & 0xffff; weak = (v >> 16) & 1; no = v >> 32
            nm = raw[off + syo + no:off + syo + no + 512].split(b'\0')[0].decode()
            self.imports.append((nm, lib, add))
        segc = struct.unpack_from('<I', raw, off + so)[0]
        for si in range(segc):
            so2 = struct.unpack_from('<I', raw, off + so + 4 + 4 * si)[0]
            if so2 == 0:
                continue
            b = off + so + so2
            size, psz, pfmt, segoff, maxst, pc = struct.unpack_from('<IHHQIH', raw, b)
            seg = self.segments[si]
            for pi in range(pc):
                ps = struct.unpack_from('<H', raw, b + 22 + 2 * pi)[0]
                if ps == 0xFFFF:
                    continue
                a = seg[3] + pi * psz + ps       # file offset (segoff==fileoff basis)
                va = seg[1] + pi * psz + ps
                while True:
                    v = struct.unpack_from('<Q', raw, a)[0]
                    stride = 8 if pfmt in (1, 9, 12) else 4
                    if pfmt in (2, 6):   # DYLD_CHAINED_PTR_64 / 64_OFFSET
                        bind = v >> 63
                        nxt = (v >> 51) & 0xfff
                        if bind:
                            ordn = v & 0xffffff; addend = (v >> 24) & 0xff
                            self.binds[va] = (self.imports[ordn][0], addend)
                        else:
                            tgt = v & 0xfffffffff; high8 = (v >> 36) & 0xff
                            if pfmt == 6:
                                tgt += self.base_text
                            self.rebases[va] = tgt | (high8 << 56)
                    elif pfmt == 1:      # arm64e
                        bind = (v >> 62) & 1; auth = v >> 63
                        nxt = (v >> 51) & 0x7ff
                        if bind:
                            ordn = v & 0xffff
                            self.binds[va] = (self.imports[ordn][0], 0)
                        else:
                            tgt = v & (0xffffffff if auth else 0x7ffffffffff)
                            self.rebases[va] = tgt + (self.base_text if auth else 0)
                    else:
                        raise NotImplementedError(pfmt)
                    if nxt == 0:
                        break
                    a += nxt * stride
                    va += nxt * stride

    def _parse_funcstarts(self):
        self.functions = []
        if not self.funcstarts:
            return
        o, n = self.funcstarts
        d = self.raw[o:o + n]
        p = 0; a = self.base_text
        while p < len(d):
            v, p = uleb(d, p)
            if v == 0:
                break
            a += v
            self.functions.append(a)

    def _parse_unwind(self):
        s = self.sec('__unwind_info')
        if not s:
            return
        d = self.read(s[0], s[1])
        ver, cso, csc, po, pc, io, ic = struct.unpack_from('<7I', d, 0)
        starts = set()
        for i in range(ic):
            fo, so, lso = struct.unpack_from('<3I', d, io + i * 12)
            if so == 0:
                continue
            kind = struct.unpack_from('<I', d, so)[0]
            if kind == 2:
                _, eoff, ecnt = struct.unpack_from('<IHH', d, so)
                for j in range(ecnt):
                    starts.add(struct.unpack_from('<I', d, so + eoff + j * 8)[0])
            elif kind == 3:
                _, eoff, ecnt, _, _ = struct.unpack_from('<IHHHH', d, so)
                for j in range(ecnt):
                    e = struct.unpack_from('<I', d, so + eoff + j * 4)[0]
                    starts.add(fo + (e & 0xFFFFFF))
        t = self.sec('__text')
        self.functions = sorted(set(self.functions) | {self.base_text + a for a in starts if t[0] <= self.base_text + a < t[0] + t[1]})

    def func_of(self, a):
        i = bisect.bisect_right(self.functions, a) - 1
        return self.functions[i] if i >= 0 else None

    def func_end(self, f):
        i = bisect.bisect_right(self.functions, f)
        return self.functions[i] if i < len(self.functions) else self.sec('__text')[0] + self.sec('__text')[1]

    def _parse_stubs(self):
        """stub va -> slot va; named via bind/indirect symbol table."""
        self.stubs = {}
        self.stub_name = {}
        st = self.sec('__stubs')
        if not st:
            return
        # indirect symbols
        names = {}
        if self.symtab:
            so, ns, stro, strs = self.symtab
            syms = []
            for i in range(ns):
                nx, ty, sc, de, va = struct.unpack_from('<IBBHQ', self.raw, so + 16 * i)
                syms.append(self.raw[stro + nx:stro + nx + 256].split(b'\0')[0].decode(errors='replace'))
            self.symnames = syms
            ind_off, nind = self.dysymtab[12], self.dysymtab[13]
            ind = struct.unpack_from('<%dI' % nind, self.raw, ind_off)
            for seg, sn, a, s, o, fl, r1 in self.sectlist:
                if sn == '__stubs':
                    for k in range(s // 12):
                        ix = ind[r1 + k]
                        if ix < len(syms) and not ix & 0xC0000000:
                            names[a + 12 * k] = syms[ix]
        for a in range(st[0], st[0] + st[1], 12):
            i0, i1 = self.u32(a), self.u32(a + 4)
            immlo = (i0 >> 29) & 3; immhi = (i0 >> 5) & 0x7FFFF
            imm = ((immhi << 2) | immlo)
            if imm & (1 << 20):
                imm -= 1 << 21
            slot = (a & ~0xfff) + (imm << 12) + ((i1 >> 10) & 0xfff) * 8
            self.stubs[a] = slot
            if slot in self.binds:
                self.stub_name[a] = self.binds[slot][0]
        self.stub_indirect_name = names

    def private_stubs(self):
        return {a: s for a, s in self.stubs.items() if s not in self.binds}
