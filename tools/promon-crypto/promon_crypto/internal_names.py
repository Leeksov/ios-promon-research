"""Exact names for internal private-import stubs (Promon re-implementations of libc / MIG routines).

The __stubs table is sorted by symbol name, so every internal stub sits between two named neighbours
(name_after, name_before).  Inside one such gap the internal stubs appear in alphabetical order of their
real names.  The names per gap were established from the target code of newstatex (Hex-Rays):
behaviour (memcpy/strlcat/...), the MIG message id (task/thread/mach_vm subsystems), the dlsym'd name
(getcwd, realpath) or the sysctl MIB ({CTL_HW, HW_PAGESIZE} -> getpagesize).  Group sizes are identical
in all 7 builds (mobileappx has slightly different gap bounds, listed separately).

Each assignment is checked where a mechanical check exists:
  * MIG stubs: the message id must appear as an immediate in the target function,
  * dlsym stubs: the target must reference the C string with the function name,
otherwise the evidence is 'gap+order'.
"""
import struct

# gap -> ordered list of real names; None = slot already named by syscall analysis (sys_*)
GAPS = {
    ('___maskrune_l', '___memmove_chk'): ['___memcpy_chk'],
    ('___memmove_chk', '___stack_chk_fail'): ['___memset_chk', None],
    ('_arc4random_uniform', '_atexit'): ['_asprintf', '_asprintf_l'],
    ('_bzero', '_catclose'): ['_calloc'],
    ('_class_respondsToSelector', '_clock_gettime'): ['_clock'],
    ('_getaddrinfo', '_getenv'): ['_getcwd'],
    ('_getnameinfo', '_getprogname'): ['_getpagesize', None, None],
    ('_inflateInit2_', '_kevent'): ['_ioctl'],
    ('_mach_port_destroy', '_malloc'): ['_mach_ports_lookup', None],
    ('_mach_port_deallocate', '_malloc'): ['_mach_ports_lookup', None],
    ('_mbtowc_l', '_memmove'): ['_memchr', '_memcmp', '_memcpy'],
    ('_memmove', '_method_exchangeImplementations'): ['_memset'],
    ('_mktime', '_modf'): ['_mmap'],
    ('_modf', '_newlocale'): [None, None, '_nanosleep'],
    ('_object_getClassName', '_opendir'): ['_open'],
    ('_object_getClass', '_opendir'): ['_open', '_openat'],
    ('_posix_memalign', '_proc_regionfilename'): ['_pread'],
    ('_poll', '_proc_regionfilename'): ['_pread'],
    ('_realloc', '_recv'): ['_realpath$DARWIN_EXTSN'],
    ('_sigsetjmp', '_snprintf'): ['_sleep'],
    ('_sscanf_l', '_strcoll_l'): [None, '_strcasecmp', '_strchr', '_strcmp'],
    ('_strcoll_l', '_strcspn'): ['_strcpy'],
    ('_strcspn', '_strerror'): ['_strdup'],
    ('_strftime_l', '_strnstr'): ['_strlcat', '_strlcpy', '_strlen', '_strncasecmp', '_strncmp', '_strndup'],
    ('_strpbrk', '_strsep'): ['_strrchr'],
    ('_strspn', '_strtod'): ['_strstr'],
    ('_sysctl', '_syslog'): ['_sysctlbyname'],
    ('_syslog', '_tcgetattr'): ['_task_get_exception_ports', '_task_threads'],
    ('_tcsetattr', '_time'): ['_thread_get_state', '_thread_resume', '_thread_set_state', '_thread_suspend', '_thread_terminate'],
    ('_uname', '_usleep'): {1: ['_unlink'], 2: ['_unlink', '_unlinkat']},
    ('_utimensat', '_vfprintf'): ['_vasprintf'],
    ('_vfprintf', '_vm_region_64'): ['_vm_deallocate', '_vm_protect', '_vm_read', '_vm_read_overwrite'],
    ('_vm_region_recurse_64', '_vsnprintf'): ['_vm_write'],
}

MIG = {'_mach_ports_lookup': 3404, '_task_threads': 3402, '_task_get_exception_ports': 3414,
       '_thread_terminate': 3600, '_thread_get_state': 3603, '_thread_set_state': 3604,
       '_thread_suspend': 3605, '_thread_resume': 3606, '_vm_deallocate': 4801, '_vm_protect': 4802,
       '_vm_read': 4804, '_vm_write': 4806, '_vm_read_overwrite': 4808}
DLSYM = {'_getcwd': b'getcwd\0', '_realpath$DARWIN_EXTSN': b'realpath\0'}


def _imm_in_func(im, f, val, maxlen=0x600):
    end = min(im.func_end(f), f + maxlen)
    for a in range(f, end, 4):
        u = im.u32(a)
        if (u & 0x7F800000) == 0x52800000 and ((u >> 5) & 0xFFFF) == val and ((u >> 21) & 3) == 0:
            return True
    return False


def _cstr_ref(im, f, s):
    end = min(im.func_end(f), f + 0x400)
    pend = {}
    for a in range(f, end, 4):
        u = im.u32(a)
        if (u & 0x9F000000) == 0x90000000:
            imm = ((u >> 29) & 3) | (((u >> 5) & 0x7FFFF) << 2)
            if imm & (1 << 20):
                imm -= 1 << 21
            pend[u & 31] = (a & ~0xFFF) + (imm << 12)
        elif (u & 0xFFC00000) == 0x91000000 and ((u >> 5) & 31) in pend:
            t = pend[(u >> 5) & 31] + ((u >> 10) & 0xFFF)
            try:
                if im.read(t, len(s)) == s:
                    return True
            except Exception:
                pass
    return False


def apply(im, r):
    """r = iat.recover() result after annotate_alpha. Renames internal_* stubs in place; returns stats."""
    groups = {}
    for sa, v in sorted(r['stubs'].items(), key=lambda kv: int(kv[0], 16)):
        if v['kind'] == 'internal':
            groups.setdefault((v.get('name_after'), v.get('name_before')), []).append(v)
    st = {'named': 0, 'verified': 0, 'syscall_named': 0, 'unmatched_groups': []}
    # pass 1: a stub whose wrapper issues syscalls gets the one syscall name that fits its alphabetical gap
    for g, lst in groups.items():
        for v in lst:
            if not (v.get('name') or 'internal_').startswith('internal_') or not v.get('syscalls'):
                continue
            fit = [c for c in set(v['syscalls']) if any((g[0] or '') < p + c < (g[1] or '~') for p in ('_', '__'))]
            if len(fit) == 1:
                v['name'] = 'sys_' + fit[0]; v['name_evidence'] = 'syscall in gap'
                st['syscall_named'] += 1
    for g, lst in groups.items():
        names = GAPS.get(g)
        if isinstance(names, dict):
            names = names.get(len(lst))
        if names is None or len(names) != len(lst):
            if any((v.get('name') or 'internal_').startswith('internal_') for v in lst):
                st['unmatched_groups'].append(list(g))
            continue
        for v, n in zip(lst, names):
            cur = v.get('name') or ''
            if n is None or not cur.startswith('internal_'):
                continue
            tgt = int(v['target'], 16)
            ev = 'gap+order'
            if n in MIG:
                ev = 'mig_id_%d' % MIG[n] if _imm_in_func(im, tgt, MIG[n]) else 'gap+order (mig id not found)'
            elif n in DLSYM:
                ev = 'dlsym("%s")' % DLSYM[n][:-1].decode() if _cstr_ref(im, tgt, DLSYM[n]) else 'gap+order (dlsym string not found)'
            v['name'] = n.lstrip('_')
            v['libc_name'] = n
            v['name_evidence'] = ev
            st['named'] += 1
            st['verified'] += ev.startswith(('mig_id', 'dlsym'))
    return st
