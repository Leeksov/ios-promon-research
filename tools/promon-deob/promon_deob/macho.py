"""Minimal Mach-O loader for thin/fat arm64 images (uses LIEF for parsing)."""
from __future__ import annotations
import struct
from dataclasses import dataclass, field
import lief

lief.logging.disable()


@dataclass
class Section:
    seg: str
    name: str
    addr: int
    size: int
    offset: int  # file offset inside the *slice*


@dataclass
class Image:
    path: str
    raw: bytearray          # whole file (fat or thin)
    slice_off: int          # file offset of the arm64 slice inside raw
    binary: object          # lief.MachO.Binary
    sections: list = field(default_factory=list)
    segments: list = field(default_factory=list)   # (name, vmaddr, vmsize, fileoff, filesize)
    stubs: dict = field(default_factory=dict)       # stub addr -> symbol name
    got: dict = field(default_factory=dict)         # got slot addr -> symbol name
    functions: list = field(default_factory=list)   # sorted function starts
    data_code_ptrs: set = field(default_factory=set)

    # ---- address translation -------------------------------------------------
    def sec(self, name):
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def va2off(self, va: int):
        for name, vmaddr, vmsize, fileoff, filesize in self.segments:
            if vmaddr <= va < vmaddr + filesize:
                return self.slice_off + fileoff + (va - vmaddr)
        return None

    def read(self, va: int, n: int) -> bytes:
        o = self.va2off(va)
        if o is None:
            return b"\x00" * n
        return bytes(self.raw[o:o + n])

    def u32(self, va: int) -> int:
        return struct.unpack("<I", self.read(va, 4))[0]

    def u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read(va, 8))[0]

    def write(self, va: int, data: bytes):
        o = self.va2off(va)
        assert o is not None, hex(va)
        self.raw[o:o + len(data)] = data

    def in_text(self, va: int) -> bool:
        t = self.sec("__text")
        return t.addr <= va < t.addr + t.size


def _parse_unwind_function_starts(img: Image) -> list:
    """Function starts from __unwind_info (compact unwind) second-level pages."""
    s = img.sec("__unwind_info")
    if s is None:
        return []
    d = img.read(s.addr, s.size)
    ver, cso, csc, po, pc, io, ic = struct.unpack_from("<7I", d, 0)
    starts = set()
    for i in range(ic):
        fo, so, lso = struct.unpack_from("<3I", d, io + i * 12)
        if so == 0:
            continue
        kind = struct.unpack_from("<I", d, so)[0]
        if kind == 2:  # regular
            _, eoff, ecnt = struct.unpack_from("<IHH", d, so)
            for j in range(ecnt):
                f, _enc = struct.unpack_from("<II", d, so + eoff + j * 8)
                starts.add(f)
        elif kind == 3:  # compressed
            _, eoff, ecnt, _, _ = struct.unpack_from("<IHHHH", d, so)
            for j in range(ecnt):
                e = struct.unpack_from("<I", d, so + eoff + j * 4)[0]
                starts.add(fo + (e & 0xFFFFFF))
    t = img.sec("__text")
    return sorted(a for a in starts if t.addr <= a < t.addr + t.size)


def load(path: str) -> Image:
    raw = bytearray(open(path, "rb").read())
    fat = lief.MachO.parse(path)
    binary = None
    for i in range(fat.size):
        b = fat.at(i)
        if b.header.cpu_type == lief.MachO.Header.CPU_TYPE.ARM64:
            binary = b
            break
    if binary is None:
        raise SystemExit("no arm64 slice")
    slice_off = binary.fat_offset if hasattr(binary, "fat_offset") else 0
    magic = struct.unpack_from(">I", raw, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        n = struct.unpack_from(">I", raw, 4)[0]
        for i in range(n):
            cpu, sub, off, size, al = struct.unpack_from(">5I", raw, 8 + i * 20)
            if cpu == 0x0100000C:
                slice_off = off
    img = Image(path, raw, slice_off, binary)
    for seg in binary.segments:
        img.segments.append((seg.name, seg.virtual_address, seg.virtual_size,
                             seg.file_offset, seg.file_size))
        for s in seg.sections:
            img.sections.append(Section(seg.name, s.name, s.virtual_address, s.size, s.offset))
    # stubs -> symbols
    for sym in binary.symbols:
        pass
    try:
        for bi in binary.bindings:
            if bi.has_symbol and bi.address:
                img.got[bi.address] = bi.symbol.name
    except Exception:
        pass
    st = img.sec("__stubs")
    if st:
        for a in range(st.addr, st.addr + st.size, 12):
            # ADRP x16, page ; LDR x16, [x16, #off] ; BR x16
            i0, i1 = img.u32(a), img.u32(a + 4)
            if (i0 & 0x9F00001F) == 0x90000010:
                immlo = (i0 >> 29) & 3
                immhi = (i0 >> 5) & 0x7FFFF
                imm = ((immhi << 2) | immlo) << 12
                if imm & (1 << 32):
                    imm -= 1 << 33
                page = (a & ~0xFFF) + imm
                off = ((i1 >> 10) & 0xFFF) * 8
                slot = page + off
                img.stubs[a] = img.got.get(slot, "stub_%x" % a)
    img.functions = _parse_unwind_function_starts(img)
    # code pointers stored in data (chained-fixup rebases): vtables, objc, callbacks
    t = img.sec("__text")
    img.data_code_ptrs = set()
    try:
        for r in binary.relocations:
            tgt = getattr(r, "target", None)
            if tgt is not None and t.addr <= tgt < t.addr + t.size and tgt % 4 == 0:
                img.data_code_ptrs.add(tgt)
    except Exception:
        pass
    return img
