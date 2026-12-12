"""XPC wire format (libxpc serializer, version 5) -- decoder for requests the protector sends to launchd and
encoder for the launchd replies the harness models.

Layout after the mach header (+ descriptors when complex):  u32 magic 0x40585043 ('CPX@'), u32 version 5, root object.
Object = u32 type, payload:
  null 0x1000 | bool 0x2000 u32 | int64 0x3000 i64 | uint64 0x4000 u64 | double 0x5000 f64 | date 0x7000 i64 |
  data 0x8000 u32 len + bytes (pad 4) | string 0x9000 u32 len(incl NUL) + bytes (pad 4) | uuid 0xa000 16 bytes |
  fd 0xb000 / mach_send 0xd000 / mach_recv 0x15000 : port carried in a descriptor (payload empty) |
  array 0xe000 u32 bytelen u32 count items | dictionary 0xf000 u32 bytelen u32 count (key cstring pad4, object)*
"""
import struct

MAGIC = 0x40585043
T = {0x1000: 'null', 0x2000: 'bool', 0x3000: 'int64', 0x4000: 'uint64', 0x5000: 'double', 0x7000: 'date',
     0x8000: 'data', 0x9000: 'string', 0xa000: 'uuid', 0xb000: 'fd', 0xc000: 'shmem', 0xd000: 'mach_send',
     0xe000: 'array', 0xf000: 'dictionary', 0x10000: 'error', 0x11000: 'connection', 0x12000: 'endpoint',
     0x15000: 'mach_recv'}


def _pad(n):
    return (n + 3) & ~3


class Port:
    def __init__(self, kind):
        self.kind = kind

    def __repr__(self):
        return f'<{self.kind}>'


def _obj(b, o):
    t, = struct.unpack_from('<I', b, o)
    o += 4
    if t == 0x1000:
        return None, o
    if t == 0x2000:
        return bool(struct.unpack_from('<I', b, o)[0]), o + 4
    if t in (0x3000, 0x7000):
        return struct.unpack_from('<q', b, o)[0], o + 8
    if t == 0x4000:
        return ('u64', struct.unpack_from('<Q', b, o)[0]), o + 8
    if t == 0x5000:
        return struct.unpack_from('<d', b, o)[0], o + 8
    if t in (0x8000, 0x9000):
        n, = struct.unpack_from('<I', b, o)
        raw = b[o + 4:o + 4 + n]
        o += 4 + _pad(n)
        return (raw.rstrip(b'\0').decode('utf-8', 'replace') if t == 0x9000 else ('data', raw.hex())), o
    if t == 0xa000:
        return ('uuid', b[o:o + 16].hex()), o + 16
    if t in (0xb000, 0xd000, 0x15000, 0xc000):
        return Port(T[t]), o
    if t == 0xe000:
        ln, cnt = struct.unpack_from('<II', b, o)
        end = o + 4 + ln
        o += 8
        out = []
        for _ in range(cnt):
            v, o = _obj(b, o)
            out.append(v)
        return out, end
    if t == 0xf000:
        ln, cnt = struct.unpack_from('<II', b, o)
        end = o + 4 + ln
        o += 8
        d = {}
        for _ in range(cnt):
            k = b[o:b.index(b'\0', o)].decode('utf-8', 'replace')
            o += _pad(len(k) + 1)
            v, o = _obj(b, o)
            d[k] = v
        return d, end
    raise ValueError(f'xpc type {t:#x} at {o - 4}')


def decode(body):
    """body starts at the 'CPX@' magic. Returns (version, root)."""
    magic, ver = struct.unpack_from('<II', body, 0)
    if magic != MAGIC:
        raise ValueError(f'magic {magic:#x}')
    root, _ = _obj(body, 8)
    return ver, root


def _enc(v):
    if v is None:
        return struct.pack('<I', 0x1000)
    if isinstance(v, bool):
        return struct.pack('<II', 0x2000, int(v))
    if isinstance(v, int):
        return struct.pack('<Iq', 0x3000, v)
    if isinstance(v, tuple) and v[0] == 'u64':
        return struct.pack('<IQ', 0x4000, v[1])
    if isinstance(v, str):
        s = v.encode() + b'\0'
        return struct.pack('<II', 0x9000, len(s)) + s.ljust(_pad(len(s)), b'\0')
    if isinstance(v, list):
        items = b''.join(_enc(x) for x in v)
        return struct.pack('<III', 0xe000, len(items) + 4, len(v)) + items
    if isinstance(v, dict):
        items = b''
        for k, x in v.items():
            kb = k.encode() + b'\0'
            items += kb.ljust(_pad(len(kb)), b'\0') + _enc(x)
        return struct.pack('<III', 0xf000, len(items) + 4, len(v)) + items
    raise TypeError(type(v))


def encode(root, version=5):
    return struct.pack('<II', MAGIC, version) + _enc(root)


def show(v):
    """compact printable form (u64 shown as int with 'u')."""
    if isinstance(v, dict):
        return {k: show(x) for k, x in v.items()}
    if isinstance(v, list):
        return [show(x) for x in v]
    if isinstance(v, tuple) and v and v[0] == 'u64':
        return f'u64:{v[1]}'
    if isinstance(v, Port):
        return repr(v)
    return v
