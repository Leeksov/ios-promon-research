"""Exported-symbol -> library index (from an extracted iOS rootfs; cached as exports_ios.json)."""
import gzip, json, os, struct, glob
from .macho import Image

ROOTFS = os.environ.get('PROMON_IOS_ROOTFS', os.environ.get('PROMON_ROOTFS', 'rootfs/ios'))
CACHE = os.path.join(os.path.dirname(__file__), 'exports_ios.json.gz')
CANDIDATES = [CACHE, os.path.join(os.path.dirname(__file__), '..', '..', '..', 'promon-crypto', 'promon_crypto', 'exports_ios.json.gz')]
LIBS = ['usr/lib/system/*.dylib', 'usr/lib/libobjc.A.dylib', 'usr/lib/libc++.1.dylib', 'usr/lib/libz.1.dylib']


def build(rootfs=ROOTFS):
    idx = {}
    for pat in LIBS:
        for p in sorted(glob.glob(os.path.join(rootfs, pat))):
            try:
                im = Image(p)
            except Exception:
                continue
            so, ns, stro, strs = im.symtab
            iext, next_ = im.dysymtab[2], im.dysymtab[3]
            lib = '/' + os.path.relpath(p, rootfs)
            for i in range(iext, iext + next_):
                nx, ty, sc, de, va = struct.unpack_from('<IBBHQ', im.raw, so + 16 * i)
                if (ty & 0x0e) == 0x0e and (ty & 1):
                    nm = im.raw[stro + nx:stro + nx + 256].split(b'\0')[0].decode(errors='replace')
                    idx.setdefault(nm, lib)
    return idx


def load():
    for p in CANDIDATES:
        if os.path.exists(p):
            opener = gzip.open if p.endswith('.gz') else open
            with opener(p, 'rt') as f:
                return json.load(f)
    if os.path.isdir(ROOTFS):
        idx = build()
        with gzip.open(CACHE, 'wt') as f:
            json.dump(idx, f, separators=(',', ':'))
        return idx
    return {}
