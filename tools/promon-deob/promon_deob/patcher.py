"""Builds the deobfuscated Mach-O: new __DEOBF segment + caller redirection."""
from __future__ import annotations
import struct
import lief
from . import arm64 as R

SEG_NAME = "__DEOBF"


def next_seg_base(img):
    """VM address where LIEF will place a segment inserted before __LINKEDIT."""
    for name, vmaddr, vmsize, fo, fs in img.segments:
        if name == "__LINKEDIT":
            return vmaddr
    end = max(v + s for _, v, s, _, _ in img.segments)
    return (end + 0x3FFF) & ~0x3FFF


def build(img, code: bytes, seg_base: int, redirects: dict, out_path: str, symbols=None):
    """redirects: old entry -> new entry.  Patches BL sites + old entry thunks,
    then appends the code segment and writes the result."""
    # 1. patch BL call sites in original __text
    t = img.sec("__text")
    data = img.read(t.addr, t.size)
    n = len(data) // 4
    words = list(struct.unpack("<%dI" % n, data))
    patched = 0
    for k, u in enumerate(words):
        if R.is_bl(u) or R.is_b(u):
            pc = t.addr + 4 * k
            tgt = R.b_target(u, pc)
            if tgt in redirects and pc != tgt:
                words[k] = R.enc_b(pc, redirects[tgt], link=R.is_bl(u))
                patched += 1
    # 2. thunks at old entries (covers function pointers / vtables / objc)
    for old, new in redirects.items():
        off = (old - t.addr) // 4
        words[off] = R.enc_b(old, new)
    img.write(t.addr, struct.pack("<%dI" % n, *words))

    # 3. write patched bytes to a temporary file and let LIEF append the segment
    tmp = out_path + ".tmp"
    open(tmp, "wb").write(bytes(img.raw))
    fat = lief.MachO.parse(tmp)
    b = None
    for i in range(fat.size):
        if fat.at(i).header.cpu_type == lief.MachO.Header.CPU_TYPE.ARM64:
            b = fat.at(i)
    pad = (-len(code)) % 0x4000
    content = list(code + b"\x00" * pad)
    seg = lief.MachO.SegmentCommand(SEG_NAME, content)
    seg.init_protection = 5
    seg.max_protection = 5
    sec = lief.MachO.Section("__text", content)
    sec.flags = 0x80000400   # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    sec.alignment = 2
    seg.add_section(sec)
    s = b.add(seg)
    if s.virtual_address != seg_base:
        raise RuntimeError("segment landed at %x, expected %x" % (s.virtual_address, seg_base))
    try:
        b.remove_signature()
    except Exception:
        pass
    for addr, name in (symbols or {}).items():
        try:
            b.add_local_symbol(addr, name)
        except Exception:
            pass
    b.write(out_path)
    import os
    os.unlink(tmp)
    return patched
