"""Syscall / mach-trap naming for Promon's inline syscall wrappers (table built from iOS libsystem_kernel)."""
import json, os, struct

_T = None


def table():
    global _T
    if _T is None:
        d = json.load(open(os.path.join(os.path.dirname(__file__), 'syscalls_ios.json')))
        _T = {int(k): v[0].lstrip('_') for k, v in d.items()}
    return _T


def syscall_name(n):
    return table().get(n, 'syscall_%d' % n if n >= 0 else 'mach_trap_%d' % -n)


def _x16_imm(u):
    if (u & 0xFFE0001F) == 0xD2800010:      # movz x16,#imm{,lsl}
        return ((u >> 5) & 0xffff) << (16 * ((u >> 21) & 3))
    if (u & 0xFFE0001F) == 0x92800010:      # movn x16
        return ~(((u >> 5) & 0xffff) << (16 * ((u >> 21) & 3)))
    return None


def describe_internal(im, t, maxlen=0x600):
    """Find syscalls issued by an internal function (mov x16,#n ... blr x17 via the trampoline pointer)."""
    end = min(im.func_end(t), t + maxlen) if hasattr(im, 'func_end') else t + maxlen
    scs = []
    nins = (end - t) // 4
    ws = [im.u32(t + 4 * k) for k in range(nins)]
    for k, u in enumerate(ws):
        n = _x16_imm(u)
        if n is None:
            continue
        for j in range(k + 1, min(k + 8, len(ws))):
            if ws[j] == 0xD63F0220:          # blr x17
                scs.append(n)
                break
    r = {}
    if scs:
        r['syscalls'] = [syscall_name(n) for n in scs]
        if len(set(scs)) == 1 and nins <= 32 and _x16_imm(ws[0]) is not None or (len(set(scs)) == 1 and nins <= 24):
            r['name'] = 'sys_' + syscall_name(scs[0])
    return r
