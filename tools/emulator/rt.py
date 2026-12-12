"""Promon SHIELD runtime harness (chomper + iOS rootfs).

Runs the protector dylib's real init chain (+[PRMShieldEventManager load] -> load_body -> ...) inside
chomper's iOS user-space emulation, with
  * the real bundle files (config-encrypt.txt, bi.txt, ii.txt, jigsaw.txt, Info.plist, main executable)
    placed in an overlay rootfs that represents a stock (non-jailbroken) device,
  * the private import table filled the way setup_IAT would: class A = decoded internal target,
    class B = *GOT (dyld-bound by the loader), class C = real export from the iOS system libraries,
  * a raw-syscall model for the svc trampoline (errno/carry semantics of XNU),
  * cooperative "green" threads: pthread_create is recorded, the new thread is run (nested) at the
    next sleep/yield point of a running thread, each thread with a bounded number of loop iterations,
  * exhaustive logging (JSONL): nodes entered, private-import calls, syscalls, file probes, threads,
    config getter results, detection-state writes, report_fatal / kill paths, observer notifications.

usage: /usr/bin/python3 rt.py SAMPLE [--env clean|<scenario>] [--phase load|all] [--out DIR]
"""
import os, sys, json, time, struct, argparse, logging, traceback, plistlib
HERE = os.path.dirname(os.path.abspath(__file__))
RT = os.path.dirname(HERE)  # research/runtime3
RES = os.path.dirname(RT)
ROOTFS = os.environ.get('PROMON_RT_ROOTFS', os.path.join(RT, 'rootfs'))
IOS_ROOTFS = os.environ.get('PROMON_ROOTFS', 'rootfs/ios')
import uuid as _uuid
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xpcwire


def bundle_uuid(sample):
    if sample == 'laserx':
        return '2305AA14-F491-40E0-BF02-88BDBABF51AE'
    return str(_uuid.uuid5(_uuid.NAMESPACE_DNS, 'promon-rt-' + sample)).upper()
DYLD_FILE = os.path.expanduser('~/Library/Developer/Xcode/iOS DeviceSupport/iPhone16,2 17.2.1 (21C66)/Symbols/usr/lib/dyld')
DATA_UUID = '7C1D2E8A-4B5F-4C3D-9E2A-1F0B6D5C4A39'

import chomper.os.ios.ios as iosmod
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
from chomper.exceptions import EmulatorCrashed, ProgramTerminated
from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *

# ---- clean environment (stock app launched by SpringBoard/launchd) -------------------------------------
CLEAN_ENV = "\n".join([
    f"HOME=/private/var/mobile/Containers/Data/Application/{DATA_UUID}",
    f"CFFIXED_USER_HOME=/private/var/mobile/Containers/Data/Application/{DATA_UUID}",
    f"TMPDIR=/private/var/mobile/Containers/Data/Application/{DATA_UUID}/tmp/",
    "SHELL=/bin/sh", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LOGNAME=mobile", "USER=mobile",
    "__CF_USER_TEXT_ENCODING=0x1F5:0:0", "XPC_SERVICE_NAME=UIKitApplication:{bid}[0x1a2b][rb-legacy]",
    "XPC_FLAGS=0x1",
])


class Killed(Exception):
    """The protected process terminated itself (exit / kill / crash path)."""


class ThreadAbort(Exception):
    pass


class ResumeAfterKill(Exception):
    """internal: termination recorded, registers already restored to the terminating routine's caller."""


def u64(b, o=0):
    return struct.unpack_from('<Q', b, o)[0]


class Harness:
    # detection scenarios: one environment property is made to look like a compromised device, everything else
    # stays stock. Used only to observe which check fires and how the protection reacts.
    SCENARIOS = {
        'clean': {}, 'long_clean': {}, 'mon4_trace': {},
        'jb_path': {'paths': ('/bin/bash', '/Applications/Cydia.app', '/var/jb', '/usr/sbin/sshd')},
        'debugger': {'traced': 1},
        'ppid': {'ppid': 4242},
        'tty': {'tty': 1},
        'csr': {'csr': 0x7f},
        'hook_image': {'image': '/usr/lib/TweakInject/SubstrateLoader.dylib'},
        'frida_file': {'paths': ('/usr/sbin/frida-server', '/dev/cu.frida-uart', '/usr/libexec/corelliumd')},
        'devmode': {'sysctlbyname': {'security.mac.amfi.developer_mode_status': 1}},
        'vpn': {'vpn': True},
        # runtime3: task exception-port registrations, (mask, handler port, behavior, flavor). XNU coalesces them
        'exc_bkpt': {'exc_handlers': [(0x40, 0x2a03, 0x80000001, 6)]},                       # EXC_MASK_BREAKPOINT handler
        'exc_lldb': {'exc_handlers': [(0x5e, 0x2a03, 0x80000001, 6)]},                       # BAD_ACCESS|BAD_INSTR|ARITH|SOFTWARE|BREAKPOINT
        'exc_full': {'exc_handlers': [(0x1bfe, 0x2a03, 0x80000001, 6)]},                     # one handler for the whole requested mask
        'exc_crash': {'exc_handlers': [(0x400, 0x2a03, 0x80000001, 6)]},                     # EXC_MASK_CRASH only (not requested)
        # runtime3: launchd answers as a jailbroken device's launchd would (scenario value = which probe sees a JB reply)
        'xpc_jbdomain': {'launchd': 'jbdomain'}, 'xpc_joblabel': {'launchd': 'joblabel'},
        'xpc_prefix': {'launchd': 'prefix'}, 'xpc_services': {'launchd': 'services'},
        'xpc_all': {'launchd': 'all'},
        'mpl_fail': {'mpl_fail': 1},
        'mac': {'dyld': '/usr/lib/dyld'},
        'frida_port': {'listen': {27042: 'frida', 32: 'frida'}},
        'screenshot': {}, 'capture': {},
        # config-override experiments (RT_CFG_SET): same environment as the base scenario
        'cfg30_shot': {}, 'cfg18_capture': {}, 'cfgm66_vpn': {'vpn': True}, 'mac_csr': {'dyld': '/usr/lib/dyld', 'csr': 0x7f},
        'cfg50_devmode': {'sysctlbyname': {'security.mac.amfi.developer_mode_status': 1}},
        'cfg56_jb_path': {'paths': ('/bin/bash', '/Applications/Cydia.app', '/var/jb', '/usr/sbin/sshd')},
        'sim': {'sysctlbyname': {'hw.machine': 'x86_64', 'hw.model': 'MacBookPro18,1'}},
    }

    def __init__(self, sample, scenario='clean', out=None, log_insn_budget=None):
        self.s = sample
        self.scenario = scenario
        self.out = out or os.path.join(RT, 'out', sample, os.environ.get('RT_OUTNAME') or scenario)
        os.makedirs(self.out, exist_ok=True)
        self.ev = open(os.path.join(self.out, 'events.jsonl'), 'w')
        self.t0 = time.time()
        self.t0_ns = time.time_ns()
        self.seq = 0
        arch = json.load(open(os.path.join(RES, 'rasp-response', 'architecture.json')))
        self.nodes = {}
        for name, n in arch['nodes'].items():
            a = n['addr'].get(sample)
            if a:
                self.nodes[int(a, 16)] = name
        imp = json.load(open(os.path.join(RES, 'crypto', f'imports_{sample}.json')))
        self.stubs = {int(k, 16): v for k, v in imp['stubs'].items()}
        self.node_addr = {v: k for k, v in self.nodes.items()}
        self.extra_names = {}
        self.threads = []          # all created threads
        self.pending = []          # created, not started
        self.cur = ['main']        # thread stack (nesting)
        self.yields = {}
        self.max_yields = {'default': 6}
        self.stop_reason = None
        self.files = {}
        self.events = []
        self.hooked_addrs = {}
        self.observe = os.environ.get('RT_OBSERVE', '1') == '1'
        self.SC = self.SCENARIOS.get(scenario, {})
        self.term_frames = {}
        self.cfg_override = {kv.split('=')[0]: int(kv.split('=')[1], 0)
                             for kv in os.environ.get('RT_CFG_SET', '').split(',') if '=' in kv}

    # ------------------------------------------------------------------------------------------------
    def log(self, kind, **kw):
        self.seq += 1
        rec = {'i': self.seq, 't': round(time.time() - self.t0, 3), 'th': self.cur[-1], 'k': kind}
        rec.update(kw)
        self.ev.write(json.dumps(rec) + '\n')
        self.ev.flush()
        if kind not in ('imp', 'node', 'sys') or os.environ.get('RT_VERBOSE'):
            print(json.dumps(rec)[:400], flush=True)

    def rel(self, a):
        if self.base <= a < self.base + self.size:
            return a - self.base
        return None

    def sym(self, a):
        r = self.rel(a)
        if r is not None:
            n = self.nodes.get(r)
            return f'{self.s}!{hex(r)}' + (f'({n})' if n else '')
        try:
            return self.emu.debug_symbol(a)
        except Exception:
            return hex(a)

    def chain(self, n=10):
        uc = self.emu.uc
        out = [self.sym(uc.reg_read(UC_ARM64_REG_LR))]
        fp = uc.reg_read(UC_ARM64_REG_FP)
        for _ in range(n):
            try:
                nfp, lr = struct.unpack('<QQ', bytes(uc.mem_read(fp, 16)))
            except UcError:
                break
            out.append(self.sym(lr))
            if not nfp or nfp == fp:
                break
            fp = nfp
        return out

    def promon_caller(self):
        """first return address inside the protector (LR or frame chain)."""
        uc = self.emu.uc
        lr = uc.reg_read(UC_ARM64_REG_LR)
        if self.rel(lr) is not None:
            return lr
        fp = uc.reg_read(UC_ARM64_REG_FP)
        for _ in range(16):
            try:
                nfp, lr = struct.unpack('<QQ', bytes(uc.mem_read(fp, 16)))
            except UcError:
                return None
            if self.rel(lr) is not None:
                return lr
            if not nfp or nfp == fp:
                return None
            fp = nfp
        return None

    def rstr(self, a, n=512):
        try:
            return self.emu.read_string(a)[:n] if a else None
        except Exception:
            return None

    # ------------------------------------------------------------------------------------------------
    def boot(self):
        info = plistlib.load(open(os.path.join(RES, 'crypto', 'bundles', self.s, 'Info.plist'), 'rb'))
        self.exe_name = info['CFBundleExecutable']
        self.bundle_id = info['CFBundleIdentifier']
        iosmod.ENVIRON_VARIABLES = CLEAN_ENV.replace('{bid}', self.bundle_id)
        iosmod.BUNDLE_EXECUTABLE = self.exe_name
        BUNDLE_UUID = bundle_uuid(self.s)
        iosmod.BUNDLE_UUID = BUNDLE_UUID
        for d in ('Documents', 'Library/Caches', 'Library/Preferences', 'tmp'):
            os.makedirs(os.path.join(ROOTFS, f'private/var/mobile/Containers/Data/Application/{DATA_UUID}/{d}'),
                        exist_ok=True)
        self.app_dir_ios = (f'/private/var/containers/Bundle/Application/{BUNDLE_UUID}/{self.exe_name}.app')
        self.app_dir_host = os.path.join(ROOTFS, self.app_dir_ios[1:])
        assert os.path.exists(self.app_dir_host), 'run mkbundle.sh first'
        logging.getLogger('chomper').setLevel(logging.WARNING)
        logging.disable(logging.INFO)
        lg = logging.getLogger('rt-chomper')
        lg.setLevel(logging.WARNING)
        lg.addHandler(logging.FileHandler(os.path.join(self.out, 'chomper.log'), 'w'))
        t = time.time()
        self.emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=ROOTFS, logger=lg)
        self.log('boot', what='chomper system ready', secs=round(time.time() - t, 1), modules=len(self.emu.modules))
        emu = self.emu
        emu.ios_os.set_executable_file(os.path.join(self.app_dir_host, self.exe_name))
        # main executable: mapped (no initialisers run; it is the host image 0 the RASP inspects)
        if os.environ.get('RT_NO_MAIN') is None:
            t = time.time()
            self.main = emu.os.loader.load(module_file=os.path.join(self.app_dir_host, self.exe_name), module_base=0x200000000)
            emu.modules.append(self.main)
            self.log('boot', what='main executable mapped', base=hex(self.main.base), secs=round(time.time() - t, 1))
        else:
            self.main = None
        fw = os.path.join(self.app_dir_host, 'Frameworks', f'{self.s}.framework', self.s)
        t = time.time()
        self.mod = emu.os.loader.load(module_file=fw, module_base=0x240000000)
        emu.modules.append(self.mod)
        self.base = self.mod.base
        self.size = self.mod.size
        self.log('boot', what='protector mapped', base=hex(self.base), size=hex(self.size), secs=round(time.time() - t, 1))
        self.ios_path = {}
        for m in emu.modules:
            p = m.path
            if p.startswith(ROOTFS):
                p = p[len(ROOTFS):]
            elif self.app_dir_host in p:
                p = p.replace(self.app_dir_host, self.app_dir_ios)
            else:
                rp = os.path.realpath(p)
                rr = os.path.realpath(IOS_ROOTFS)
                if rp.startswith(rr):
                    p = rp[len(rr):]
            self.ios_path[m.name] = p
        self.ios_path[self.mod.name] = f'{self.app_dir_ios}/Frameworks/{self.s}.framework/{self.s}'
        if self.main:
            self.ios_path[self.main.name] = f'{self.app_dir_ios}/{self.exe_name}'
        # dyld image list as dyld would present it: main exe first, then libraries, then the framework
        self.images = ([self.main] if self.main else []) + [m for m in emu.modules if m not in (self.main, self.mod)] + [self.mod]
        self.make_shared_cache()
        self.build_regions()
        self.fill_imports()
        self.install_hooks()

    # ---- dyld shared cache header (the system libraries are mapped at their cache addresses) -------------
    CACHE_BASE = 0x0FF00000

    def make_shared_cache(self):
        emu = self.emu
        sysmods = sorted([m for m in emu.modules if m not in (self.mod, self.main)], key=lambda m: m.base)
        size = 0x40000
        try:
            emu.uc.mem_map(self.CACHE_BASE, size)
        except UcError as e:
            self.log('warn', msg=f'cache header map failed {e}')
            return
        hi = max(m.base + m.size for m in sysmods)
        self.cache_range = (self.CACHE_BASE, hi)
        hdr = bytearray(size)
        hdr[0:16] = b'dyld_v1  arm64e\0'
        mapping_off = 0x200
        mappings = [(self.CACHE_BASE, hi - self.CACHE_BASE, 0, 5, 5)]
        img_off = mapping_off + 32 * len(mappings)
        str_off = img_off + 32 * len(sysmods)
        struct.pack_into('<II', hdr, 16, mapping_off, len(mappings))
        struct.pack_into('<II', hdr, 24, img_off, len(sysmods))          # imagesOffsetOld / imagesCountOld
        struct.pack_into('<Q', hdr, 32, 0)                               # dyldBaseAddress (dyld not mapped)
        hdr[0x58:0x68] = bytes.fromhex('6b1f6e2a9d4c3b8a7e5f4d3c2b1a0918')  # uuid
        struct.pack_into('<QQQ', hdr, 0xE0, self.CACHE_BASE, hi - self.CACHE_BASE, 0)  # sharedRegionStart/Size, maxSlide
        struct.pack_into('<II', hdr, 0x1C0, img_off, len(sysmods))       # imagesOffset / imagesCount
        for i, (a, sz, fo, mp, ip) in enumerate(mappings):
            struct.pack_into('<QQQII', hdr, mapping_off + 32 * i, a, sz, fo, mp, ip)
        so = str_off
        self.cache_images = []
        # runtime2: dyld itself. On iOS >= 16 /usr/lib/dyld is an image of the shared cache; on older releases it is a
        # separate MH_DYLINKER mapping. chomper maps neither, so the protector's platform probe (find dyld -> read its
        # LC_BUILD_VERSION) returned platform 0 and every device-only check block was skipped. The header + load
        # commands of a real iOS dyld are mapped (read-only, r-x region) and listed in the cache image table.
        self.dyld_hdr = None
        dyld_file = self.SC.get('dyld') or os.environ.get('RT_DYLD', DYLD_FILE)
        if dyld_file and os.environ.get('RT_NO_DYLD') is None and os.path.exists(dyld_file):
            raw = open(dyld_file, 'rb').read()
            if raw[:4] == b'\xca\xfe\xba\xbe':          # fat: take the first arm64(e) slice
                n_arch, = struct.unpack_from('>I', raw, 4)
                for i in range(n_arch):
                    ct, cst, off, sz, al = struct.unpack_from('>IIIII', raw, 8 + 20 * i)
                    if ct == 0x0100000C:
                        raw = raw[off:off + sz]
                        break
            ncmds, sizeofcmds = struct.unpack_from('<II', raw, 16)
            addr = self.CACHE_BASE + size
            segs = []
            o = 32
            for _ in range(ncmds):
                cmd, csz = struct.unpack_from('<II', raw, o)
                if cmd == 0x19:
                    nm_ = raw[o + 8:o + 24].rstrip(b'\0').decode()
                    vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', raw, o + 24)
                    segs.append((nm_, vmaddr, vmsize, fileoff, filesize))
                o += csz
            text = [x for x in segs if x[0] == '__TEXT'][0]
            span = max(x[1] + x[2] for x in segs) - min(x[1] for x in segs)
            if span < 0x1000000 and (addr + span) > 0x10000000:
                addr = 0x380000000      # contiguous (non-cache layout) dyld would overlap the system images
            slide = addr - text[1]
            n = (text[2] + 0x3fff) & ~0x3fff
            try:
                self.dyld_segs = []
                spans = []
                for nm_, vmaddr, vmsize, fileoff, filesize in sorted(segs, key=lambda x: x[1]):
                    if not vmsize:
                        continue
                    lo = (vmaddr + slide) & ~0x3fff
                    hi_ = (vmaddr + slide + vmsize + 0x3fff) & ~0x3fff
                    if spans and lo <= spans[-1][1]:
                        spans[-1][1] = max(spans[-1][1], hi_)
                    else:
                        spans.append([lo, hi_])
                    self.dyld_segs.append((nm_, hex(lo), hex(hi_)))
                for lo, hi_ in spans:
                    emu.uc.mem_map(lo, hi_ - lo)
                for nm_, vmaddr, vmsize, fileoff, filesize in segs:
                    if filesize:
                        emu.write_bytes(vmaddr + slide, raw[fileoff:fileoff + filesize])
                self.dyld_hdr = (addr, n, dyld_file)
                sysmods = sysmods + [None]
                struct.pack_into('<II', hdr, 24, img_off, len(sysmods))
                struct.pack_into('<II', hdr, 0x1C0, img_off, len(sysmods))
                str_off = img_off + 32 * len(sysmods)
                so = str_off
            except UcError as e:
                self.log('warn', msg=f'dyld header map failed {e}')
        for i, m in enumerate(sysmods):
            if m is None:
                path = b'/usr/lib/dyld\0'
                hdr[so:so + len(path)] = path
                struct.pack_into('<QQQII', hdr, img_off + 32 * i, self.dyld_hdr[0], 0, 0, so, 0)
                self.cache_images.append((hex(self.dyld_hdr[0]), '/usr/lib/dyld'))
                so += len(path)
                continue
            path = self.ios_path_for(m).encode() + b'\0'
            hdr[so:so + len(path)] = path
            struct.pack_into('<QQQII', hdr, img_off + 32 * i, m.macho_info.image_header, 0, 0, so, 0)
            self.cache_images.append((hex(m.macho_info.image_header), path[:-1].decode()))
            so += len(path)
        emu.write_bytes(self.CACHE_BASE, bytes(hdr))
        if self.dyld_hdr:
            self.log('boot', what='dyld image mapped (all segments, one slide) and listed in the cache image table',
                     addr=hex(self.dyld_hdr[0]), size=hex(self.dyld_hdr[1]), file=self.dyld_hdr[2], segs=self.dyld_segs)
        self.log('boot', what='synthetic dyld shared cache header', base=hex(self.CACHE_BASE), end=hex(hi), images=len(sysmods))

    def ios_path_for(self, m):
        p = m.path
        rr = os.path.realpath(IOS_ROOTFS)
        for pre in (ROOTFS, rr, IOS_ROOTFS):
            rp = os.path.realpath(p)
            if rp.startswith(pre):
                return rp[len(pre):]
        return p

    # ---- virtual memory map ------------------------------------------------------------------------------
    def build_regions(self):
        import lief
        regs = []
        covered = []
        for m in self.emu.modules:
            try:
                b = lief.parse(m.path)
            except Exception:
                continue
            slide = m.base - m.macho_info.image_base
            for sg in b.segments:
                if sg.name in ('__PAGEZERO',) or not sg.virtual_size:
                    continue
                lo = slide + sg.virtual_address
                hi = lo + sg.virtual_size
                regs.append([lo, hi, sg.init_protection, sg.max_protection, m.name])
        regs.sort()
        mods = regs
        extra = []
        for lo, hi, perm in sorted(self.emu.uc.mem_regions()):
            hi += 1
            cur = lo
            for m in mods:
                if m[1] <= cur or m[0] >= hi:
                    continue
                if m[0] > cur:
                    extra.append([cur, m[0], 3, 7, None])
                cur = max(cur, m[1])
            if cur < hi:
                extra.append([cur, hi, 3, 7, None])
        out = sorted(mods + extra)
        if getattr(self, 'dyld_hdr', None):
            a, n, _ = self.dyld_hdr
            out = [r for r in out if not (r[0] <= a < r[1])] + [[a, a + n, 5, 5, None]] + \
                  [[r[0], a, r[2], r[3], r[4]] for r in out if r[0] < a < r[1]] + \
                  [[a + n, r[1], r[2], r[3], r[4]] for r in out if r[0] < a + n < r[1]]
            out.sort()
        self.regions = [r for r in out if r[1] > r[0]]

    def module_at(self, addr):
        """owning image by segment ranges (chomper interleaves the segments of different images)."""
        import bisect
        if not hasattr(self, '_segidx'):
            segs = sorted((r[0], r[1], r[4]) for r in self.regions if r[4])
            self._segidx = ([x[0] for x in segs], segs, {m.name: m for m in self.emu.modules})
        starts, segs, byname = self._segidx
        i = bisect.bisect_right(starts, addr) - 1
        if i >= 0 and segs[i][0] <= addr < segs[i][1]:
            return byname.get(segs[i][2])
        return None

    def region_at(self, addr):
        for r in self.regions:
            if r[1] > addr:
                return r
        return None

    def _h_vm_region_recurse(self, nm):
        emu = self.emu
        task, paddr, psize, pdepth, info, pcnt = (emu.get_arg(i) for i in range(6))
        addr = emu.read_u64(paddr)
        r = self.region_at(addr)
        if not r:
            return 1  # KERN_INVALID_ADDRESS
        emu.write_u64(paddr, r[0]); emu.write_u64(psize, r[1] - r[0])
        if pdepth: emu.write_u32(pdepth, 0)
        # vm_region_submap_info_64: prot, maxprot, inheritance, offset(u64), user_tag, pages_resident,
        # pages_shared_now_private, pages_swapped_out, pages_dirtied, ref_count, shadow_depth, external_pager(u8),
        # share_mode(u8), is_submap(i32), behavior, object_id, user_wired_count, ...
        b = bytearray(19 * 4)
        struct.pack_into('<iiIQ', b, 0, r[2], r[3], 1, 0)
        struct.pack_into('<I', b, 48, 0)  # is_submap at dword 12
        emu.write_bytes(info, bytes(b))
        if pcnt: emu.write_u32(pcnt, 19)
        return 0

    def _h_vm_region(self, nm):
        emu = self.emu
        task, paddr, psize, flavor, info, pcnt, pobj = (emu.get_arg(i) for i in range(7))
        addr = emu.read_u64(paddr)
        r = self.region_at(addr)
        if not r:
            return 1
        emu.write_u64(paddr, r[0]); emu.write_u64(psize, r[1] - r[0])
        b = bytearray(36)
        struct.pack_into('<iiIIIQ', b, 0, r[2], r[3], 1, 0, 0, 0)
        emu.write_bytes(info, bytes(b))
        if pcnt: emu.write_u32(pcnt, 9)
        if pobj: emu.write_u32(pobj, 0)
        self.log('vm_region', fn=nm, addr=hex(addr), found=hex(r[0]), prot=r[2], owner=r[4],
                 caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
        return 0

    def _h_dlsym(self, nm):
        emu = self.emu
        handle, name = emu.get_arg(0), self.rstr(emu.get_arg(1))
        a = self.export_index().get('_' + name, 0) if name else 0
        self.log('dlsym', handle=hex(handle), name=name, ret=self.sym(a) if a else None,
                 caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
        return a

    def _h_realpath(self, nm):
        emu = self.emu
        src, dst = emu.get_arg(0), emu.get_arg(1)
        p = self.rstr(src)
        r = os.path.normpath(p) if p else None
        if r:
            for a, b in (('/var/', '/private/var/'), ('/tmp/', '/private/var/tmp/'), ('/etc/', '/private/etc/')):
                if r.startswith(a):
                    r = b + r[len(a):]
        host = os.path.join(ROOTFS, r[1:]) if r else None
        ok = bool(host and os.path.lexists(host))
        self.log('realpath', path=p, result=r if ok else None, caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
        if not ok:
            emu.os.set_errno(2)
            return 0
        if not dst:
            dst = emu.create_buffer(1024)
        emu.write_string(dst, r)
        return dst

    def _h_proc_regionfilename(self, nm):
        emu = self.emu
        pid, addr, buf, size = (emu.get_arg(i) for i in range(4))
        mm = self.module_at(addr)
        for m in ([mm] if mm else []):
            if True:
                p = self.ios_path.get(m.name, m.name).encode()[:size]
                emu.write_bytes(buf, p)
                self.log('regionfilename', addr=hex(addr), path=p.decode(), caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
                return len(p)
        self.log('regionfilename', addr=hex(addr), path=None, caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
        return 0

    # ------------------------------------------------------------------------------------------------
    def export_index(self):
        if not hasattr(self, '_symidx'):
            self._symidx = {}
            for m in self.images:
                if m is self.mod:
                    continue
                lo, hi = m.base, m.base + m.size
                for sy in m.symbols:
                    if lo <= sy.address < hi and sy.name not in self._symidx:
                        self._symidx[sy.name] = sy.address
        return self._symidx

    def fill_imports(self):
        """dyld binds (rebound to the real exports, not chomper's hook buffers) + private import slots."""
        import lief
        emu = self.emu
        idx = self.export_index()
        b = lief.parse(self.mod.path)
        nb = 0
        unres = set()
        for bd in b.bindings:
            nm = str(bd.symbol.name)
            t = idx.get(nm)
            if t:
                emu.write_pointer(self.base + bd.address, (t + bd.addend) & 0xffffffffffffffff)
                nb += 1
            else:
                unres.add(nm)
        miss = []
        self.slot_target = {}
        for st, v in self.stubs.items():
            slot = self.base + int(v['slot'], 16)
            if v['kind'] == 'internal':
                tgt = self.base + int(v['target'], 16)
            elif v['kind'] == 'import':
                tgt = emu.read_pointer(self.base + int(v['got'], 16))
            else:
                tgt = idx.get(v['symbol'], 0)
            if not tgt:
                miss.append(v.get('name'))
            emu.write_pointer(slot, tgt)
            self.slot_target[st] = tgt
        dbg = {n: hex(emu.find_symbol(n).address) for n in ('_dlsym', '_dladdr') if emu.find_symbol(n)}
        dbg['slot_dlsym'] = hex(emu.read_pointer(self.base + 0x998da8)) if self.s == 'laserx' else None
        dbg['idx_dlsym'] = hex(idx.get('_dlsym', 0))
        self.log('imports_dbg', **dbg)
        self.log('imports', binds_rebound=nb, binds_unresolved=sorted(unres)[:50], slots=len(self.stubs), missing=miss)

    # ------------------------------------------------------------------------------------------------
    def addr(self, name):
        return self.base + self.node_addr[name]

    def intercept(self, addr, fn):
        self.emu.add_interceptor(addr, fn)

    def install_hooks(self):
        emu, uc = self.emu, self.emu.uc
        B = self.base
        # setup_IAT: import table already filled exactly as the decoder would (class A/B/C)
        def setup_iat(uc_, a, s, ud):
            self.log('node', name='setup_IAT', note='replaced: slots pre-filled (A=internal, B=*GOT, C=export)')
            return 0
        self.intercept(self.addr('setup_IAT'), setup_iat)
        # termination routines: remember the caller frame (observation mode resumes there)
        for n in self.TERM_NODES:
            if n in self.node_addr:
                emu.add_hook(B + self.node_addr[n], self._term_enter)
        # node tracing
        for off, name in self.nodes.items():
            if name in ('setup_IAT',):
                continue
            emu.add_hook(B + off, self._on_node, user_data={'node': name})
        # config getters (pointer-to-member targets) : log caller, field and result
        cg = json.load(open(os.path.join(RES, 'rasp-response', 'out', f'{self.s}.cg.json')))
        self.pmf_targets = {}
        for c in cg['pmf_calls']:
            if c.get('target'):
                self.pmf_targets.setdefault(int(c['target'], 16), set()).add(int(c['site'], 16))
        self.cfg_global = {'laserx': 0x9adc00}.get(self.s)
        # runtime2: every getter listed by config-readers/fields_readers.json (complete reference scan), with field id
        self.getter_field = {}
        try:
            fr = json.load(open(os.path.join(RES, 'config-readers', 'fields_readers.json')))['fields']
            for fid, f in fr.items():
                x = f['samples'].get(self.s) or {}
                for g in x.get('getters') or []:
                    self.getter_field[int(g, 16)] = (fid, f.get('name'))
                    self.pmf_targets.setdefault(int(g, 16), set())
        except Exception as e:
            self.log('warn', msg=f'fields_readers: {e!r}')
        for t in self.pmf_targets:
            emu.add_hook(B + t, self._on_getter, user_data={'g': t}, return_callback=self._on_getter_ret)
        self._gstack = []
        # private-import stub tracing
        st_lo = min(self.stubs)
        st_hi = max(self.stubs) + 12
        uc.hook_add(UC_HOOK_CODE, self._on_stub, begin=B + st_lo, end=B + st_hi)
        # syscalls
        sh = emu.os.syscall_handler
        orig = sh.handle_syscall
        self._orig_syscall = orig
        sh.handle_syscall = self._on_syscall
        # dyld image API (image list incl. main executable)
        for nm, fn in (('__dyld_image_count', self._h_image_count), ('__dyld_get_image_header', self._h_image_header),
                       ('__dyld_get_image_name', self._h_image_name), ('__dyld_get_image_vmaddr_slide', self._h_image_slide),
                       ('_dladdr', self._h_dladdr), ('__dyld_register_func_for_add_image', self._h_reg_add_image),
                       ('__dyld_register_func_for_remove_image', self._h_reg_add_image),
                       ('_dispatch_after', self._h_dispatch_after), ('_dispatch_async', self._h_dispatch_async),
                       ('_dispatch_once', None), ('_abort', self._h_abort), ('___stack_chk_fail', self._h_abort),
                       ('_raise', self._h_raise), ('_pthread_kill', self._h_raise), ('_killpg', self._h_killpg),
                       ('_exit', self._h_exit), ('__exit', self._h_exit),
                       ('_sigaction', self._h_sigaction), ('_signal', self._h_signal),
                       ('_task_threads', None), ('_thread_suspend', None),
                       ('_socket', self._h_net), ('_connect', self._h_net), ('_getaddrinfo', self._h_net),
                       ('_sendto', self._h_net), ('_send', self._h_net), ('_recv', self._h_net), ('_recvfrom', self._h_net),
                       ('_pipe', self._h_pipe),
                       ('_vm_region_recurse_64', self._h_vm_region_recurse), ('_vm_region_64', self._h_vm_region),
                       ('_mach_vm_region', self._h_vm_region), ('_mach_vm_region_recurse', self._h_vm_region_recurse),
                       ('_proc_regionfilename', self._h_proc_regionfilename),
                       ('_realpath', self._h_realpath), ('_dlsym', self._h_dlsym), ('_realpath$DARWIN_EXTSN', self._h_realpath),
                       ('_objc_msgSend', None)):
            if fn is None:
                continue
            s = emu.find_symbol(nm)
            if not s:
                self.log('warn', msg=f'no symbol {nm}')
                continue
            if s.address in self.hooked_addrs:
                continue
            self.hooked_addrs[s.address] = nm
            self.intercept(s.address, self._wrap(nm, fn))
        self.sockets = []
        self.pipes = []
        self.install_network_model()
        self.xpc_dicts = {}
        self.xpc_reply_cache = {}
        for off_, v_ in self.stubs.items():   # runtime3: launchd model at the protector's xpc_pipe_routine import stub
            if (v_.get('name') or v_.get('symbol')) == '_xpc_pipe_routine' and os.environ.get('RT_XPC_MSGLEVEL') != '1':
                self.intercept(self.base + off_, self._h_xpc_pipe_routine)
                self.no_preempt = getattr(self, 'no_preempt', set()) | {self.base + off_}   # interceptor reads x0..x2
        from gthreads import GThreads
        self.gt = GThreads(self)
        self.gt.install()

    def trace_calls(self, lo, hi, tag):
        """log every call instruction executed inside [lo,hi) (orig VAs) with its target."""
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        cache = {}
        def cb(uc, a, sz, ud):
            ins = cache.get(a)
            if ins is None:
                b = bytes(uc.mem_read(a, 4))
                i = next(md.disasm(b, a), None)
                ins = (i.mnemonic, i.op_str) if i else ('?', '')
                cache[a] = ins
            m, op = ins
            if m in ('bl', 'blr', 'br') or (m == 'b' and False):
                if m == 'bl':
                    t = int(op.lstrip('#'), 16)
                else:
                    t = uc.reg_read(getattr(__import__('unicorn.arm64_const', fromlist=['x']), 'UC_ARM64_REG_' + op.upper()))
                self.log('call', tag=tag, at=hex(a - self.base), to=self.sym(t),
                         x0=hex(uc.reg_read(UC_ARM64_REG_X0)), x1=hex(uc.reg_read(UC_ARM64_REG_X1)))
        self.emu.uc.hook_add(UC_HOOK_CODE, cb, begin=self.base + lo, end=self.base + hi - 1)

    def cfgmap(self, tagfn, setter):
        """config parse instrumentation: record tag -> field id (tag lookup) -> bytes written in the config object
        by the setter for that record."""
        st = {'tag': None, 'obj': None, 'id': None, 'writes': None, 'hook': None}
        self.cfg_records = []
        def tag_ent(uc, a, s, ud):
            st['tag'] = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), 16)).hex()
        def tag_ret(uc, a, s, ud):
            st['id'] = uc.reg_read(UC_ARM64_REG_X0) & 0xffffffff
        def wr(uc, access, addr, size, value, ud):
            if st['writes'] is not None:
                st['writes'].append((addr - st['obj'], size, value))
        def set_ent(uc, a, s, ud):
            obj = uc.reg_read(UC_ARM64_REG_X0)
            fid = uc.reg_read(UC_ARM64_REG_X1) & 0xffffffff
            if st['obj'] != obj:
                st['obj'] = obj
                if st['hook']:
                    self.emu.uc.hook_del(st['hook'])
                st['hook'] = self.emu.uc.hook_add(UC_HOOK_MEM_WRITE, wr, begin=obj, end=obj + 0x6a0 - 1)
            st['writes'] = []
            st['id'] = fid
        def set_ret(uc, a, s, ud):
            w = st['writes'] or []
            offs = sorted({o for o, _, _ in w if 0 <= o < 0x6a0})
            rec = {'tag': st['tag'], 'field_id': st['id'], 'ok': uc.reg_read(UC_ARM64_REG_X0) & 1,
                   'offsets': [hex(o) for o in offs], 'values': [hex(v) for o, sz, v in w if 0 <= o < 0x6a0][:8]}
            self.cfg_records.append(rec)
            self.log('cfg_record', **rec)
            st['writes'] = None
        self.emu.add_hook(self.base + tagfn, tag_ent, return_callback=tag_ret)
        self.emu.add_hook(self.base + setter, set_ent, return_callback=set_ret)

    def watch_mem(self, off, n):
        """log writes to protector globals [off, off+n) (orig VAs)."""
        def cb(uc, access, addr, size, value, ud):
            pc = uc.reg_read(UC_ARM64_REG_PC)
            self.log('memw', addr=hex(addr - self.base), size=size, value=hex(value), pc=self.sym(pc),
                     lr=self.sym(uc.reg_read(UC_ARM64_REG_LR)))
        self.emu.uc.hook_add(UC_HOOK_MEM_WRITE, cb, begin=self.base + off, end=self.base + off + n - 1)

    def watch_ptr(self, g, o, n):
        """when global g receives a pointer P, log every later write to [P+o, P+o+n)."""
        def obj_cb(uc, access, addr, size, value, ud):
            self.log('objw', obj=hex(ud['p']), off=hex(addr - ud['p']), size=size, value=hex(value),
                     pc=self.sym(uc.reg_read(UC_ARM64_REG_PC)), chain=self.chain(5))
        def g_cb(uc, access, addr, size, value, ud):
            if value and size == 8:
                self.log('objw', note='global set', g=hex(g), value=hex(value))
                self.emu.uc.hook_add(UC_HOOK_MEM_WRITE, obj_cb, begin=value + o, end=value + o + n - 1, user_data={'p': value})
        self.emu.uc.hook_add(UC_HOOK_MEM_WRITE, g_cb, begin=self.base + g, end=self.base + g + 7)

    def dump_at(self, off, reg, n):
        import unicorn.arm64_const as ac
        r = getattr(ac, 'UC_ARM64_REG_' + reg.upper())
        def cb(uc, a, s, ud):
            p = uc.reg_read(r)
            try:
                data = bytes(uc.mem_read(p, n)).hex()
            except UcError:
                data = None
            self.log('dump', at=self.sym(a), reg=reg, ptr=hex(p), data=data, lr=self.sym(uc.reg_read(UC_ARM64_REG_LR)))
        self.emu.add_hook(self.base + off, cb)

    def reglog(self, off, regs):
        import unicorn.arm64_const as ac
        rr = [(r, getattr(ac, 'UC_ARM64_REG_' + r.upper())) for r in regs]
        def cb(uc, a, s, ud):
            self.log('reg', at=hex(off), **{n: self.sym(uc.reg_read(r)) for n, r in rr})
        self.emu.add_hook(self.base + off, cb)

    def stdstr_at(self, off, reg, offs):
        """at function entry: log bytes/std::strings found at reg+offsets (spec off kinds: s=std::string, b=byte, q=u64)."""
        import unicorn.arm64_const as ac
        r = getattr(ac, 'UC_ARM64_REG_' + reg.upper())
        def cb(uc, a, s, ud):
            p = uc.reg_read(r)
            out = {}
            for o in offs:
                k, v = o[-1], int(o[:-1], 16)
                try:
                    if k == 's':
                        out[o] = self.rstr_std(p + v)
                    elif k == 'b':
                        out[o] = uc.mem_read(p + v, 1)[0]
                    else:
                        out[o] = hex(struct.unpack('<Q', bytes(uc.mem_read(p + v, 8)))[0])
                except UcError:
                    out[o] = None
            self.log('rec', at=hex(off), ptr=hex(p), lr=self.sym(uc.reg_read(UC_ARM64_REG_LR)), f=out)
        self.emu.add_hook(self.base + off, cb)

    def cstr_at(self, off, regs, only_lr=None):
        """at entry of off: log the C strings pointed to by regs (e.g. strcmp operands)."""
        import unicorn.arm64_const as ac
        rr = [(r, getattr(ac, 'UC_ARM64_REG_' + r.upper())) for r in regs]
        def cb(uc, a, s, ud):
            lr = uc.reg_read(UC_ARM64_REG_LR)
            if only_lr and not (only_lr[0] <= (self.rel(lr) or -1) < only_lr[1]):
                return
            self.log('cstr', at=hex(off), lr=self.sym(lr), **{n: self.rstr(uc.reg_read(r), 300) for n, r in rr})
        self.emu.add_hook(self.base + off, cb)

    def detector_returns(self, cats):
        """log entry args and return value of every detector function of the given categories (detectors2/detectors.json)."""
        d = json.load(open(os.path.join(RES, 'detectors2', 'detectors.json')))['detectors']
        n = 0
        self.det_names = {}
        for x in d:
            if cats != ['all'] and x['category'] not in cats:
                continue
            v = x.get('per_sample', {}).get(self.s) or []
            for e in v:
                a = e.get('orig') if isinstance(e, dict) else None
                if not a:
                    continue
                off = int(a, 16)
                if off in self.det_names:
                    continue
                self.det_names[off] = x['id']
                self.watch_ret(off, tag=x['id'])
                n += 1
        self.log('boot', what='detector return logging', categories=cats, functions=n)

    def watch_ret(self, off, tag=None):
        st = []
        def ent(uc, a, s, ud):
            st.append([hex(uc.reg_read(r)) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)])
        def ret(uc, a, s, ud):
            args = st.pop() if st else None
            rec = {'fn': self.sym(self.base + off), 'args': args, 'ret': hex(uc.reg_read(UC_ARM64_REG_X0))}
            if tag:
                rec['det'] = tag
            self.log('ret', **rec)
        self.emu.add_hook(self.base + off, ent, return_callback=ret)

    def _wrap(self, nm, fn):
        def w(uc_, a, s, ud):
            return fn(nm)
        return w

    # ---- tracing callbacks ------------------------------------------------------------------------------
    def _on_node(self, uc, a, s, ud):
        name = ud['node']
        x = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        extra = {}
        if name in ('report_fatal',):
            extra['msg'] = self.rstr_std(x[1])
        if name == 'detstate_set':
            self.ctx_obj = x[0]
            extra = {'id': x[1] & 0xffffffff, 'set': x[2] & 0xff, 'clear': uc.reg_read(UC_ARM64_REG_X3) & 0xff}
        self.log('node', name=name, x0=hex(x[0]), x1=hex(x[1]), x2=hex(x[2]), lr=self.sym(uc.reg_read(UC_ARM64_REG_LR)), **extra)
        hook = getattr(self, 'on_' + name, None)
        if hook:
            hook(uc, x)

    def cfg_base(self):
        return getattr(self, 'cfg_obj', None)

    def _on_getter(self, uc, a, s, ud):
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        if getattr(self, 'cfg_obj', None) is None:
            self.cfg_obj = x0
        cb = self.cfg_base()
        off = x0 - cb if cb and 0 <= x0 - cb < 0x1000 else None
        self._gstack.append((ud['g'], self.sym(uc.reg_read(UC_ARM64_REG_LR)), off, x0))

    def _on_getter_ret(self, uc, a, s, ud):
        if not self._gstack:
            return
        g, lr, off, x0 = self._gstack.pop()
        r = uc.reg_read(UC_ARM64_REG_X0)
        rec = {'getter': hex(g), 'caller': lr, 'ret': hex(r)}
        gf = self.getter_field.get(g)
        if gf:
            rec['fid'] = gf[0]
            rec['fname'] = gf[1]
            ov = self.cfg_override.get(gf[0])
            if ov is not None:
                # config-override experiment (runtime2, RT_CFG_SET): the getter answers as if the signed config set
                # this field; models another customer's configuration, the protector code itself is unchanged
                uc.reg_write(UC_ARM64_REG_X0, ov)
                rec['override'] = hex(ov)
        if off is not None:
            rec['obj_off'] = hex(off)
        cb = self.cfg_base()
        if cb and 0 <= r - cb < 0x1000:
            rec['field'] = hex(r - cb)
            sv = self.rstr_std(r)
            if sv is not None:
                rec['str'] = sv[:200]
        self.log('cfg', **rec)

    TICK = 150
    NSSTR_ARGS = {'addObserver:selector:name:object:': (UC_ARM64_REG_X4,), 'postNotificationName:object:': (UC_ARM64_REG_X2,),
                  'stringWithUTF8String:': (), 'objectForKey:': (UC_ARM64_REG_X2,), 'URLWithString:': (UC_ARM64_REG_X2,),
                  'initWithURL:': (), 'dataTaskWithRequest:completionHandler:': (), 'setValue:forHTTPHeaderField:': (UC_ARM64_REG_X2, UC_ARM64_REG_X3)}

    def nsstr(self, o):
        if not o or not self.gt or self.gt.nested() is None:
            return None
        try:
            buf = self.emu.create_buffer(512)
            ok = self.emu.call_symbol('_CFStringGetCString', o, buf, 512, 0x08000100)
            r = self.emu.read_string(buf) if ok else None
            self.emu.free(buf)
            return r
        except Exception:
            return None
    NOISY = {'_malloc', '_free', '_pthread_mutex_lock', '_pthread_mutex_unlock', '_pthread_self', '_pthread_mach_thread_np',
             'internal_6723d4', '_memcpy', '_memset', '_bzero', '_calloc', '_realloc', '_strlen', '_objc_retain',
             '_objc_release', 'internal_3634d0', 'internal_86f4ec', 'internal_fdbc4', 'internal_6559ac', 'internal_1d5ac0',
             'internal_552464', 'internal_360d98', 'internal_3b3db8', 'internal_1f2dc8', 'internal_553aec', '_pthread_equal',
             'internal_81bf28', '_vm_region_recurse_64', '_pthread_once', '_objc_autoreleasePoolPush', '_objc_autoreleasePoolPop',
             '_os_unfair_lock_lock', '_os_unfair_lock_unlock', 'internal_360d48', '_strcmp', '_memcmp'}

    def on_crash_encoded_regs(self, uc, x):
        self.kill(f'crash_encoded_regs(code={x[0]})')

    def on_kill_exit(self, uc, x):
        self.log('note', msg='kill_exit entered', chain=self.chain(10))

    def rstr_std(self, p):
        """best-effort read of a libc++ std::string (short/long) or C string."""
        if not p:
            return None
        try:
            b = bytes(self.emu.uc.mem_read(p, 24))
        except UcError:
            return None
        if b[23] & 0x80:  # long
            ptr, ln = u64(b, 0), u64(b, 8)
            if ln < 4096:
                try:
                    return bytes(self.emu.uc.mem_read(ptr, ln)).decode('utf-8', 'replace')
                except UcError:
                    return None
        ln = b[23]
        if ln < 23:
            return b[:ln].decode('utf-8', 'replace')
        return None

    def _on_stub(self, uc, a, s, ud):
        v = self.stubs.get(a - self.base)
        if not v:
            return
        self.ticks = getattr(self, 'ticks', 0) + 1
        if self.ticks % self.TICK == 0 and hasattr(self, 'gt') and a not in getattr(self, 'no_preempt', ()) and self.gt.preempt(a):
            return
        name = v.get('name') or v.get('symbol')
        self.imp_counts = getattr(self, 'imp_counts', {})
        self.imp_counts[name] = self.imp_counts.get(name, 0) + 1
        if name in self.NOISY and not os.environ.get('RT_VERBOSE'):
            return
        args = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        lr = uc.reg_read(UC_ARM64_REG_LR)
        rec = {'name': name, 'lr': self.sym(lr)}
        if name in ('_class_getInstanceMethod', '_class_getClassMethod', '_method_getImplementation'):
            if name != '_method_getImplementation':
                rec['sel'] = self.rstr(args[1], 120)
                try:
                    rec['cls'] = self.rstr(self.emu.call_symbol('_class_getName', args[0]), 120)
                except Exception:
                    pass
        if name == '_objc_msgSend':
            sel = self.rstr(args[1], 120)
            rec['sel'] = sel
            if sel in self.NSSTR_ARGS:
                rec['nsargs'] = [self.nsstr(uc.reg_read(r)) for r in self.NSSTR_ARGS[sel]]
            if sel == 'addObserver:selector:name:object:' and rec.get('nsargs'):
                self.obs_objects = getattr(self, 'obs_objects', {})
                self.obs_objects[rec['nsargs'][0]] = uc.reg_read(UC_ARM64_REG_X5)
                self.obs_targets = getattr(self, 'obs_targets', {})
                self.obs_targets[rec['nsargs'][0]] = (uc.reg_read(UC_ARM64_REG_X2), uc.reg_read(UC_ARM64_REG_X3))
                rec['object'] = hex(uc.reg_read(UC_ARM64_REG_X5))
        if name in ('_access', '_stat', '_lstat', '_opendir', '_open', '_fopen', '_realpath', '_readlink', '_statfs',
                    '_dlopen', '_getenv', '_strcmp', '_sysctlbyname', '_mkstemp', '_unlink', '_remove',
                    'sys_access', 'sys_stat', 'sys_open', 'sys_unlink', 'sys_mkdir', '_objc_getClass',
                    '_sel_registerName', '_NSClassFromString', '_dlsym', '_class_getInstanceMethod',
                    '_class_getClassMethod', '_xpc_dictionary_get_string', '_xpc_dictionary_set_string',
                    '_strstr', '_fopen', '_getaddrinfo', '_inet_pton', '_if_nametoindex'):
            i = 1 if name in ('_dlsym', '_strstr', '_xpc_dictionary_get_string', '_xpc_dictionary_set_string') else 0
            rec['s'] = self.rstr(args[i])
            if name in ('_strstr', '_strcmp'):
                rec['s2'] = self.rstr(args[1 - i])
        if name == '_xpc_release' and hasattr(self, 'xpc_dicts'):
            self.xpc_dicts.pop(args[0], None)
        if name in ('_xpc_dictionary_get_int64', '_xpc_dictionary_get_uint64', '_xpc_dictionary_get_value',
                    '_xpc_dictionary_get_string', '_xpc_dictionary_get_bool', '_xpc_dictionary_set_uint64',
                    '_xpc_dictionary_set_int64', '_xpc_dictionary_set_string'):   # runtime3: which reply key is read
            rec['key'] = self.rstr(args[1])
            lr_ = getattr(self, 'xpc_last_reply', None)
            if 'get' in name and isinstance(lr_, dict):
                def find(d, k):
                    if k in d:
                        return d[k]
                    for v in d.values():
                        if isinstance(v, dict):
                            r_ = find(v, k)
                            if r_ is not None:
                                return r_
                    return None
                rec['reply_val'] = xpcwire.show(find(lr_, rec['key']))
            if 'set' in name:   # runtime3: track request dictionaries (fast path for xpc_pipe_routine)
                d_ = self.xpc_dicts.setdefault(args[0], {}) if hasattr(self, 'xpc_dicts') else None
                if d_ is not None:
                    d_[rec['key']] = (('u64', args[2]) if name.endswith('uint64') else
                                      (args[2] - (1 << 64) if args[2] >> 63 else args[2]) if name.endswith('int64') else
                                      self.rstr(args[2]))
            self.log('xpc_get' if 'get' in name else 'xpc_set', name=name, key=rec['key'], val=rec.get('reply_val'),
                     lr=rec['lr'])
        rec['a'] = [hex(x) for x in args]
        self.log('imp', **rec)

    # ---- syscalls -------------------------------------------------------------------------------------
    SYSNAMES = {1: 'exit', 3: 'read', 4: 'write', 5: 'open', 6: 'close', 10: 'unlink', 20: 'getpid', 24: 'getuid',
                26: 'ptrace', 33: 'access', 37: 'kill', 39: 'getppid', 54: 'ioctl', 73: 'munmap', 74: 'mprotect',
                92: 'fcntl', 116: 'gettimeofday', 117: 'getrusage', 128: 'rename', 136: 'mkdir', 153: 'pread',
                154: 'pwrite', 197: 'mmap', 199: 'lseek', 202: 'sysctl', 236: 'setxattr', 274: 'sysctlbyname',
                294: 'shared_region_check_np', 338: 'stat64', 339: 'fstat64', 345: 'statfs64', 347: 'getfsstat64',
                483: 'csrctl', 463: 'openat', 472: 'getattrlistbulk?', 169: 'csops', 336: 'proc_info',
                -26: 'mach_reply_port', -27: 'thread_self_trap', -28: 'task_self_trap', -29: 'host_self_trap',
                -31: 'mach_msg_trap', -47: 'mach_msg2_trap', -62: 'clock_sleep_trap', -36: 'semaphore_wait_trap',
                -33: 'semaphore_signal_trap', -38: 'semaphore_timedwait_trap', -16: 'mach_port_allocate',
                -24: 'mach_port_construct', -21: 'mach_port_insert_right', -19: 'mach_port_mod_refs',
                -76: 'mach_port_type', -3: 'mach_absolute_time'}

    def _set_err(self, errno):
        uc = self.emu.uc
        uc.reg_write(UC_ARM64_REG_X0, errno)
        uc.reg_write(UC_ARM64_REG_NZCV, uc.reg_read(UC_ARM64_REG_NZCV) | (1 << 29))

    def _set_ok(self, v=0):
        uc = self.emu.uc
        uc.reg_write(UC_ARM64_REG_X0, v & 0xffffffffffffffff)
        uc.reg_write(UC_ARM64_REG_NZCV, uc.reg_read(UC_ARM64_REG_NZCV) & ~(1 << 29))

    def _on_syscall(self, no):
        uc = self.emu.uc
        pc = uc.reg_read(UC_ARM64_REG_PC)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        from_p = self.rel(pc) is not None or self.rel(lr) is not None
        if no in (3, 4, 6, 92, 396, 397, 133, 29) and uc.reg_read(UC_ARM64_REG_X0) in getattr(self, 'sockets', ()):
            a_ = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
            rec_ = {'no': no, 'name': self.SYSNAMES.get(no, str(no)), 'fd': a_[0], 'caller': self.sym(self.promon_caller() or uc.reg_read(UC_ARM64_REG_LR))}
            if self.sock_syscall(no, a_, rec_):
                self.log('sys', **rec_)
                return
        if not from_p and no == 274 and self.promon_caller() is not None:
            from_p = True        # sysctlbyname reached through libc on behalf of the protector: same device model
        if not from_p and no in self.SANDBOX_SYS and self.promon_caller() is not None:
            if self.sandbox_check(no):
                return
        if no in (-31, -47) and (self.promon_caller() is not None or getattr(self, '_pipe_forced', False)):   # runtime3: XPC pipe to launchd on the protector's behalf
            if self.launchd_msg(no):
                return
        if not from_p:
            if no in (515, 516) and hasattr(self, 'gt') and not self.gt.nested():   # __ulock_wait(2): lock held by a parked thread
                self._orig_syscall(no)
                self.gt.yield_syscall('ulock_wait')
                return
            return self._orig_syscall(no)
        args = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                          UC_ARM64_REG_X4, UC_ARM64_REG_X5)]
        caller = lr if self.rel(lr) is not None else pc
        rec = {'no': no, 'name': self.SYSNAMES.get(no, str(no)), 'caller': self.sym(caller), 'a': [hex(x) for x in args[:4]]}
        handled = self.promon_syscall(no, args, rec)
        if not handled:
            # chomper model, but with XNU error semantics (carry set, x0=errno)
            try:
                self._orig_syscall(no)
            except EmulatorCrashed as e:
                rec['unhandled'] = True
                self._set_err(78)  # ENOSYS
                self.log('sys', **rec)
                return
            r = uc.reg_read(UC_ARM64_REG_X0)
            if r == 0xffffffffffffffff:
                err = self.emu.os.get_errno() or 1
                if rec.get('path') and err == 1 and not self.host_exists(rec['path']):
                    err = 2   # ENOENT, as XNU answers for a path that does not exist
                    rec['model'] = 'ENOENT'
                self._set_err(err)
                rec['err'] = err
            else:
                self._set_ok(r)
                rec['ret'] = hex(r)
        if not (handled and rec.get('ret') in ('yield', 'handled')):
            self.log('sys', **rec)
        if getattr(self.gt, 'pending_yield', None):
            self.gt.pending_yield = None
            self.gt.yield_syscall('clock-spin')

    SANDBOX_SYS = {5: 'open', 398: 'open_nocancel', 463: 'openat', 464: 'openat_nocancel', 136: 'mkdir', 128: 'rename',
                   57: 'symlink', 9: 'link', 10: 'unlink'}

    def sandbox_check(self, no):
        """stock app sandbox: creating/modifying files outside the data container fails with EPERM. Returns True when
        the syscall was answered here (EPERM)."""
        uc = self.emu.uc
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        if no in (463, 464):
            path, flags = self.rstr(a[1]), a[2]
        elif no in (5, 398):
            path, flags = self.rstr(a[0]), a[1]
        else:
            path, flags = self.rstr(a[0]), 0x200
        write = (flags & 0x203) != 0 if no in (5, 398, 463, 464) else True   # O_WRONLY|O_RDWR|O_CREAT
        if not path or self.in_container(path) or path.startswith('/dev/') or self.SC.get('sandbox_open'):
            return False
        if not write and not self.read_denied(path):
            return False
        if no == 128:
            dst = self.rstr(a[1])
        self.log('sandbox', no=no, name=self.SANDBOX_SYS[no], path=path, flags=hex(flags), ret='EPERM',
                 caller=self.sym(self.promon_caller()))
        self._set_err(1)
        return True

    # stock iPhone (iOS >= 16) answers for sysctls the protector reads by name and chomper does not know
    SYSCTL_DEFAULTS = {'security.mac.amfi.developer_mode_status': 0}

    def promon_syscall(self, no, a, rec):
        """XNU answers for a stock, non-jailbroken, non-debugged device. Return True if handled."""
        emu = self.emu
        if no in self.SANDBOX_SYS and self.sandbox_check(no):
            rec['ret'] = 'EPERM (sandbox)'
            return True
        if no == 1:
            rec['ret'] = 'EXIT'
            self.log('sys', **rec)
            if self.kill(f'exit({a[0]})', no):
                rec['ret'] = 'handled'
                return True
        if no == 37:  # kill
            rec['ret'] = 'kill'
            if a[1] in (9, 6, 11) and a[0] in (0, emu.ios_os.getpid()):
                self.log('sys', **rec)
                if self.kill(f'kill({a[0]},{a[1]})', no):
                    rec['ret'] = 'handled'
                    return True
            if a[1] == 0:
                # pid existence probe: launchd (1) exists, nothing else
                if a[0] == 1 or a[0] == emu.ios_os.getpid():
                    self._set_ok(0)
                else:
                    self._set_err(3)  # ESRCH
                rec['probe_pid'] = a[0]
                return True
            self._set_err(1)
            return True
        if no in (-62, 334, 335, -36, -38):  # clock_sleep_trap / __semwait_signal / semaphore waits
            self._set_ok(0)
            rec['ret'] = 'yield'
            self.log('sys', **rec)
            self.gt.yield_syscall(self.SYSNAMES.get(no, str(no)))
            return True
        if no == -27:  # thread_self_trap
            self._set_ok(self.gt.cur['port'])
            return True
        if no in (-31, -47):  # mach_msg / mach_msg2 trap issued by the protector's own MIG code
            msg = a[0]
            try:
                bits, size, rport, lport, vport, mid = struct.unpack('<IIIIII', bytes(emu.uc.mem_read(msg, 24)))
            except UcError:
                return False
            rec['msgh_id'] = mid
            rec['rport'] = rport
            self.mig_counts = getattr(self, 'mig_counts', {})
            self.mig_counts[mid] = self.mig_counts.get(mid, 0) + 1
            r = self.promon_mig(mid, msg, rport, a, rec)
            if r is not None:
                self._set_ok(r)
                rec['ret'] = 'handled' if mid == 4808 else hex(r)
                return True
            return False
        pf = {fd: i for i, pr in enumerate(getattr(self, 'pipes', [])) for fd in pr}
        if no in (3, 4, 92, 6) and a[0] in pf:   # the protector's self-pipe (modelled kernel buffer)
            self.pipebuf = getattr(self, 'pipebuf', {})
            k = pf[a[0]]
            buf = self.pipebuf.setdefault(k, bytearray())
            if no == 4:
                data = bytes(emu.uc.mem_read(a[1], a[2]))
                buf += data
                rec['pipe_write'] = {'n': a[2], 'head': data[:32].hex()}
                self._set_ok(a[2])
            elif no == 3:
                n = min(a[2], len(buf))
                emu.write_bytes(a[1], bytes(buf[:n]))
                del buf[:n]
                rec['pipe_read'] = n
                self._set_ok(n)
            else:
                self._set_ok(0)
            return True
        if no == 116 and a[0]:  # gettimeofday from the protector: virtual clock
            ns = self.vclock()
            emu.write_bytes(a[0], struct.pack('<qi', ns // 10**9, (ns % 10**9) // 1000))
            self._set_ok(0)
            return True
        if no == 26:  # ptrace
            rec['req'] = a[0]
            self._set_ok(0)
            return True
        if no == 483:  # csrctl: stock iOS rejects the call from a sandboxed app? -> report default config 0
            if a[0] == 1 and a[1] and a[2] >= 4:
                emu.write_u32(a[1], self.SC.get('csr', 0))
            self._set_ok(0)
            rec['ret'] = 'cfg=0'
            return True
        if no == 294:  # shared_region_check_np -> base of the (synthetic) shared cache header
            if a[0]:
                emu.write_u64(a[0], self.CACHE_BASE)
            self._set_ok(0)
            rec['ret'] = hex(self.CACHE_BASE)
            return True
        if no == 39:
            self._set_ok(self.SC.get('ppid', 1))
            return True
        if no == 20:
            self._set_ok(emu.ios_os.getpid())
            rec['ret'] = emu.ios_os.getpid()
            return True
        if no == 54:  # ioctl
            if a[1] == 0x4004667A:  # FIODTYPE
                if a[0] in (0, 1, 2) and self.SC.get('tty') and a[2]:
                    emu.write_u32(a[2], 3)  # D_TTY
                    self._set_ok(0)
                    rec['ret'] = 'D_TTY (scenario)'
                    return True
                if a[0] in (0, 1, 2):
                    self._set_err(25)  # ENOTTY : stdio is /dev/null for an app launched by SpringBoard
                    rec['ret'] = 'ENOTTY'
                    return True
            return False
        if no == 202:  # sysctl
            mib = [emu.read_u32(a[0] + 4 * i) for i in range(min(a[1], 6))]
            rec['mib'] = mib
            if mib[:3] == [1, 14, 1]:
                oldp, oldlenp = a[2], a[3]
                if oldp:
                    emu.write_bytes(oldp, b'\0' * 648)
                    emu.write_u32(oldp + 0x20, 0x4004 | (0x800 if self.SC.get('traced') else 0))  # p_flag: P_LP64|P_EXEC (+P_TRACED in the debugger scenario)
                    emu.write_u32(oldp + 0x28, emu.ios_os.getpid())  # p_pid
                    emu.write_u32(oldp + 0x230, 1)            # e_ppid
                if oldlenp:
                    emu.write_u64(oldlenp, 648)
                self._set_ok(0)
                rec['ret'] = 'kinfo_proc(clean)'
                return True
            return False
        if no == 347:  # getfsstat64 : stock mount table
            return self.sys_getfsstat(a, rec)
        if no in (33, 338, 340, 5, 345):
            p = self.rstr(a[0])
            rec['path'] = p
            self.files.setdefault(p, []).append(self.SYSNAMES.get(no))
            if p in self.SC.get('paths', ()):
                rec['scenario'] = 'path present'
                if no == 33:
                    self._set_ok(0)
                    return True
                if no in (338, 340, 345):
                    emu.write_bytes(a[1], b'\0' * 144)
                    emu.write_u16(a[1] + 4, 0o100755)
                    self._set_ok(0)
                    return True
            return False
        if no == 274:
            nm_ = self.rstr(a[0])
            rec['name_s'] = nm_
            over = dict(self.SYSCTL_DEFAULTS)
            over.update(self.SC.get('sysctlbyname', {}))
            if nm_ in over and a[2]:
                v = over[nm_]
                if isinstance(v, int):
                    emu.write_u32(a[2], v)
                    if a[3]:
                        emu.write_u64(a[3], 4)
                else:
                    emu.write_bytes(a[2], v.encode() + b'\0')
                    if a[3]:
                        emu.write_u64(a[3], len(v) + 1)
                self._set_ok(0)
                rec['scenario'] = f'{nm_}={v}'
                return True
            return False
        return False

    def promon_mig(self, mid, msg, rport, a, rec):
        """MIG requests the protector builds by hand. Returns kern_return or None (fall back to chomper)."""
        emu = self.emu
        if mid in (4808, 3825):  # mach_vm_read_overwrite / vm_read_overwrite
            if mid == 4808:
                addr, size, data = struct.unpack('<QQQ', bytes(emu.uc.mem_read(msg + 32, 24)))
            else:
                addr, size, data = struct.unpack('<QQQ', bytes(emu.uc.mem_read(msg + 32, 24)))
            rec['rd'] = [hex(addr), hex(size)]
            try:
                emu.write_bytes(data, bytes(emu.uc.mem_read(addr, size)))
                kr = 0
            except UcError:
                kr = 1  # KERN_INVALID_ADDRESS
            reply = struct.pack('<IIIIII', 0x1200, 44, 0, 0, 0, mid + 100) + b'\0' * 8 + struct.pack('<iQ', kr, size if kr == 0 else 0)
            emu.write_bytes(msg, reply)
            return 0
        def reply_ret(kr, extra=b''):
            emu.write_bytes(msg, struct.pack('<IIIIII', 0x1200, 36 + len(extra), 0, 0, 0, mid + 100) + b'\0' * 8 +
                            struct.pack('<i', kr) + extra)
            return 0
        if mid == 4806:  # mach_vm_write(task, address, data(ool), cnt)
            data, = struct.unpack('<Q', bytes(emu.uc.mem_read(msg + 28, 8)))
            dsize, = struct.unpack('<I', bytes(emu.uc.mem_read(msg + 40, 4)))
            addr, cnt = struct.unpack('<QI', bytes(emu.uc.mem_read(msg + 52, 12)))
            rec['wr'] = [hex(addr), hex(cnt), self.sym(addr)]
            try:
                emu.write_bytes(addr, bytes(emu.uc.mem_read(data, cnt)))
                kr = 0
            except UcError:
                kr = 1
            self.log('vm_write', addr=hex(addr), where=self.sym(addr), size=cnt, kr=kr, chain=self.chain(6))
            return reply_ret(kr)
        if mid == 3404:  # mach_ports_lookup(task) -- runtime3
            return self.mig_ports_lookup(msg, a, rec)
        if mid == 3414:  # task_get_exception_ports -- runtime3: XNU-exact packed reply
            return self.mig_exc_ports(msg, a, rec)
        if mid == -3414:  # runtime2 model (kept for reference)
            mask, = struct.unpack('<I', bytes(emu.uc.mem_read(msg + 32, 4)))
            rec['exc_mask'] = hex(mask)
            # XNU: with no handler registered for any requested type, the kernel coalesces the request into a single
            # entry {mask = requested mask, handler = MACH_PORT_NULL, behavior 0, flavor 0}. A debugger (or any tool that
            # installs task exception ports) makes the handler non-null / splits the mask.
            handler = self.SC.get('exc_port', 0)
            desc = b''.join(struct.pack('<IIHBB', handler if i == 0 else 0, 0, 0, 0x11 if (i == 0 and handler) else 0, 0)
                            for i in range(32))
            body = struct.pack('<I', 32) + desc + b'\0' * 8 + struct.pack('<IIII', 1, mask, self.SC.get('exc_behavior', 0),
                                                                           self.SC.get('exc_flavor', 0))
            emu.write_bytes(msg, struct.pack('<IIIIII', 0x80001200, 24 + len(body), 0, 0, 0, mid + 100) + body)
            return 0
        if mid == 4800:  # mach_vm_allocate(task, *address, size, flags)
            addr, size, flags = struct.unpack('<QQi', bytes(emu.uc.mem_read(msg + 32, 20)))
            p = emu.create_buffer(max(size, 0x4000))
            rec['alloc'] = [hex(size), hex(flags), hex(p)]
            return reply_ret(0, struct.pack('<Q', p))
        if mid == 4801:  # mach_vm_deallocate
            return reply_ret(0)
        if mid == 4802:  # mach_vm_protect
            addr, size, setmax, prot = struct.unpack('<QQii', bytes(emu.uc.mem_read(msg + 32, 24)))
            rec['prot'] = [hex(addr), hex(size), setmax, prot, self.sym(addr)]
            return reply_ret(0)
        if mid == 206:  # host_get_clock_service -> clock port
            emu.write_bytes(msg, struct.pack('<IIIIII', 0x80001200, 40, 0, 0, 0, 306) + struct.pack('<I', 1) +
                            struct.pack('<IIHBB', 6, 0, 0, 17, 0))
            return 0
        if mid == 1000:  # clock_get_time (virtual clock: advances 20 ms per query, so timed spin-waits terminate)
            ns = self.vclock()
            r = reply_ret(0, struct.pack('<Ii', ns // 10**9, ns % 10**9))
            self._clock_spins = getattr(self, '_clock_spins', 0) + 1
            if self._clock_spins % 50 == 0:
                self.gt.pending_yield = 'clock'
            return r
        if mid in (4804, 3828):  # mach_vm_read: out-of-line copy
            addr, size = struct.unpack('<QQ', bytes(emu.uc.mem_read(msg + 32, 16)))
            rec['rd'] = [hex(addr), hex(size)]
            try:
                buf = emu.create_buffer(max(size, 16))
                emu.write_bytes(buf, bytes(emu.uc.mem_read(addr, size)))
                kr = 0
            except UcError:
                buf, kr = 0, 1
            # complex reply: header(24) body(4) ool descriptor(16) NDR(8) count(4)
            reply = struct.pack('<IIIIII', 0x80001200, 56, 0, 0, 0, mid + 100) + struct.pack('<I', 1) + \
                struct.pack('<QII', buf, 0x01000100, size) + b'\0' * 8 + struct.pack('<I', size)
            if kr:
                reply = struct.pack('<IIIIII', 0x1200, 36, 0, 0, 0, mid + 100) + b'\0' * 8 + struct.pack('<i', kr)
            emu.write_bytes(msg, reply)
            return 0
        return None

    # ---- runtime3: mach_ports_lookup, exception ports (XNU-exact), launchd XPC pipe model ---------------------
    LAUNCHD_PORT = 4   # chomper's bootstrap port name; also registered port 0 (see mig_ports_lookup)

    def mig_ports_lookup(self, msg, a, rec):
        """mach_ports_lookup (MIG 3404). XNU always answers TASK_PORT_REGISTER_MAX (3) entries as an out-of-line
        port array (MOVE_SEND); unset slots are MACH_PORT_NULL. Slot 0 = the port launchd registered for the task
        (the bootstrap port) [I]."""
        emu = self.emu
        if self.SC.get('mpl_fail'):
            emu.write_bytes(msg, struct.pack('<IIIIII', 0x1200, 36, 0, 0, 0, 3504) + b'\0' * 8 + struct.pack('<i', 5))
            rec['ret_kr'] = 5
            return 0
        ports = [self.LAUNCHD_PORT, 0, 0]
        buf = emu.create_buffer(16)
        emu.write_bytes(buf, struct.pack('<III', *ports))
        body = struct.pack('<I', 1) + struct.pack('<QBBBBI', buf, 0, 1, 17, 2, len(ports)) + \
            struct.pack('<II', 0, 1) + struct.pack('<I', len(ports))
        emu.write_bytes(msg, struct.pack('<IIIIII', 0x80001200, 24 + len(body), 0, 0, 0, 3504) + body)
        rec['ports'] = ports
        self.log('mig', id=3404, name='mach_ports_lookup', ports=ports, caller=self.sym(self.promon_caller()))
        return 0

    def mig_exc_ports(self, msg, a, rec):
        """task_get_exception_ports (MIG 3414) answered exactly as XNU's MIG server does:
        entries = registrations coalesced per (port, behavior, flavor) over the requested exception types
        (FIRST_EXCEPTION=1 .. EXC_TYPES_COUNT-1=13); reply = header, 32 port descriptors, NDR, masksCnt, then the
        variable arrays masks[cnt], old_behaviors[cnt], old_flavors[cnt] PACKED back to back (msgh_size =
        0x1a8 + 12*cnt), followed by the receive trailer."""
        emu = self.emu
        mask, = struct.unpack('<I', bytes(emu.uc.mem_read(msg + 32, 4)))
        regs = {}
        for m, port, beh, fl in self.SC.get('exc_handlers', ()):
            for i in range(1, 14):
                if m & (1 << i):
                    regs[i] = (port, beh, fl)
        ent = []
        for i in range(1, 14):
            if not mask & (1 << i):
                continue
            cur = regs.get(i, (0, 0, 0))
            for e in ent:
                if tuple(e[1:]) == cur:
                    e[0] |= 1 << i
                    break
            else:
                if len(ent) < 32:
                    ent.append([1 << i, *cur])
        n = len(ent)
        desc = b''.join(struct.pack('<IIHBB', ent[i][1] if i < n else 0, 0, 0, 17, 0) for i in range(32))
        arr = b''.join(struct.pack('<I', e[0]) for e in ent) + b''.join(struct.pack('<I', e[2]) for e in ent) + \
            b''.join(struct.pack('<I', e[3]) for e in ent)
        body = struct.pack('<I', 32) + desc + struct.pack('<II', 0, 1) + struct.pack('<I', n) + arr
        size = 24 + len(body)
        emu.write_bytes(msg, struct.pack('<IIIIII', 0x80001200, size, 0, 0, 0, 3514) + body + struct.pack('<II', 0, 8))
        info = dict(id=3414, name='task_get_exception_ports', mask=hex(mask), count=n, msgh_size=size,
                    entries=[[hex(x) for x in e] for e in ent], caller=self.sym(self.promon_caller()))
        rec['exc'] = info
        self.log('mig', **info)
        # what the protector's fixed-offset reader will see (masks @0x1a8, behaviors @0x228, flavors @0x2a8)
        try:
            fixed = struct.unpack('<III', bytes(emu.uc.mem_read(msg + 0x1a8, 4)) + bytes(emu.uc.mem_read(msg + 0x228, 4)) +
                                  bytes(emu.uc.mem_read(msg + 0x2a8, 4)))
            self.log('exc_fixed_view', mask0=hex(fixed[0]), behavior0=hex(fixed[1]), flavor0=hex(fixed[2]))
        except UcError:
            pass
        return 0

    TRAILER = {0: 8, 1: 12, 2: 20, 3: 52, 4: 56, 5: 60, 6: 68, 7: 68}

    def launchd_msg(self, no):
        """mach_msg from libxpc to the launchd port while the protector is on the stack (xpc_pipe_routine).
        Decodes the XPC request, logs it, and answers as launchd would (see launchd_reply)."""
        uc, emu = self.emu.uc, self.emu
        a = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                      UC_ARM64_REG_X4)]
        msg, opt = a[0], a[1]
        try:
            bits, size, rport, lport, vport, mid = struct.unpack('<IIIIII', bytes(uc.mem_read(msg, 24)))
        except UcError:
            return False
        if rport != self.LAUNCHD_PORT or not (opt & 1) or not (opt & 2):
            return False
        raw = bytes(uc.mem_read(msg, size))
        o = 24
        ports = 0
        if bits & 0x80000000:
            dc, = struct.unpack_from('<I', raw, o)
            o += 4
            for _ in range(dc):
                t = raw[o + 11]
                o += 12 if t == 0 else 16
                ports += 1
        try:
            ver, req = xpcwire.decode(raw[o:])
            dreq = xpcwire.show(req)
        except Exception as ex:
            ver, req, dreq = None, None, {'undecoded': raw[o:o + 256].hex(), 'err': str(ex)}
        kind, rep, why = self.launchd_reply(req if isinstance(req, dict) else {})
        caller = self.promon_caller()
        self.log('xpc_msg', msgh_id=hex(mid), version=ver, descriptors=ports, req=dreq,
                 reply_kind=kind, reply=xpcwire.show(rep) if rep is not None else None, why=why,
                 caller=self.sym(caller) if caller else None, chain=self.chain(8))
        tsz = self.TRAILER.get((opt >> 24) & 0xf, 8) if (opt >> 24) & 0xf else 8
        # format-0 trailer; audit token: euid 0, pid 1 (launchd)
        trailer = (struct.pack('<IIIII', 0, tsz, 0, 0, 0) + struct.pack('<8I', 0, 0, 0, 0, 0, 1, 0, 1) + b'\0' * 16)[:tsz]
        self.xpc_last_reply = rep
        if kind == 'drop':
            # launchd destroys a request it does not route: the client's send-once reply right dies and the kernel
            # delivers MACH_NOTIFY_SEND_ONCE (msgh_id 71) on the reply port.
            hdr = struct.pack('<IIIIII', 0x12, 24 + 8, 0, lport, 0, 71) + struct.pack('<II', 0, 1)
            emu.write_bytes(msg, hdr + trailer)
        else:
            payload = xpcwire.encode(rep)
            sz = 24 + len(payload)
            emu.write_bytes(msg, struct.pack('<IIIIII', 0x12, sz, 0, lport, 0, 0x20000000) + payload + trailer)
        self._set_ok(0)
        return True

    # stock launchd answers [I: modelled from launchd's routine semantics, not captured on a device]
    ENOSERVICE = 113

    def launchd_reply(self, req):
        """Returns (kind, reply_dict, why). kind 'drop' = no reply (send-once notification); 'reply' = dictionary."""
        jb = self.SC.get('launchd')
        keys = set(req)
        if 'subsystem' not in keys and 'routine' not in keys:
            if jb in ('jbdomain', 'all'):
                return 'reply', {'error': 0}, 'jailbroken launchd (hooked) answers the jb-domain request'
            return 'drop', None, 'stock launchd does not route a request without subsystem/routine'
        hook = getattr(self, 'launchd_jb_reply', None)
        if hook:
            r = hook(req, jb)
            if r:
                return r
        return 'reply', {'error': self.ENOSERVICE}, 'stock launchd: routine fails (no such service / not permitted)'

    def xpc_build(self, v):
        """build a reply object with libxpc's own constructors (nested calls)."""
        emu = self.emu
        def cs(t):
            b = emu.create_buffer(len(t) + 1)
            emu.write_bytes(b, t.encode() + b'\0')
            return b
        if isinstance(v, dict):
            d = emu.call_symbol('_xpc_dictionary_create', 0, 0, 0)
            for k, x in v.items():
                if isinstance(x, bool):
                    emu.call_symbol('_xpc_dictionary_set_bool', d, cs(k), int(x))
                elif isinstance(x, int):
                    emu.call_symbol('_xpc_dictionary_set_int64', d, cs(k), x & 0xffffffffffffffff)
                elif isinstance(x, tuple) and x[0] == 'u64':
                    emu.call_symbol('_xpc_dictionary_set_uint64', d, cs(k), x[1])
                elif isinstance(x, str):
                    emu.call_symbol('_xpc_dictionary_set_string', d, cs(k), cs(x))
                else:
                    sub = self.xpc_build(x)
                    emu.call_symbol('_xpc_dictionary_set_value', d, cs(k), sub)
            return d
        raise TypeError(type(v))

    def _h_xpc_pipe_routine(self, uc, a, s_, ud):
        """xpc_pipe_routine(pipe, request, &reply) issued by the protector. The request is serialized by libxpc itself
        (xpc_make_serialization) and decoded; launchd's answer is modelled (launchd_reply). A dropped request goes
        through the real libxpc + mach_msg path (send-once notification, launchd_msg) so the return code is libxpc's;
        a reply is built with libxpc constructors and returned with rc 0."""
        emu = self.emu
        pipe, req, outp = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        lr = uc.reg_read(UC_ARM64_REG_LR)
        lenp = emu.create_buffer(8)
        try:
            if os.environ.get('RT_XPC_FAST', '1') == '1' and req in self.xpc_dicts:
                raise StopIteration
            p = emu.call_symbol('_xpc_make_serialization', req, lenp)
            n = emu.read_u64(lenp)
            raw = bytes(uc.mem_read(p, n))
            _, dreq = xpcwire.decode(struct.pack('<I', xpcwire.MAGIC) + raw[4:])
        except StopIteration:
            dreq = dict(self.xpc_dicts[req])   # built from the protector's own xpc_dictionary_set_* calls
        except Exception as ex:
            dreq = {'undecoded': repr(ex)[:200]}
        kind, rep, why = self.launchd_reply(dreq if isinstance(dreq, dict) else {})
        self.xpc_seq = getattr(self, 'xpc_seq', 0) + 1
        if kind == 'drop':
            self._pipe_forced = True
            try:
                rc = emu.call_symbol('_xpc_pipe_routine', pipe, req, outp)
            finally:
                self._pipe_forced = False
            obj = None
        else:
            ck = json.dumps(xpcwire.show(rep), sort_keys=True)
            obj = self.xpc_reply_cache.get(ck)
            if obj is None:
                obj = self.xpc_build(rep)
                emu.call_symbol('_xpc_retain', obj)      # cached: one reference kept by the harness
                self.xpc_reply_cache[ck] = obj
            emu.call_symbol('_xpc_retain', obj)          # the protector releases the reply it receives
            emu.write_u64(outp, obj)
            rc = 0
        self.xpc_last_reply = rep
        self.log('xpc_req', n=self.xpc_seq, req=xpcwire.show(dreq), reply_kind=kind,
                 reply=xpcwire.show(rep) if rep is not None else None, rc=rc, why=why, caller=self.sym(lr))
        return rc

    def launchd_jb_reply(self, req, jb):
        """Replies of a launchd that knows a jailbreak's jobs/processes (one probe at a time, or all).
        Values follow what each probe reads (V-emu: xpc_get log); the job/process names are the protector's own."""
        if not jb:
            return None
        sub = req.get('subsystem'); rt_ = req.get('routine')
        sub = sub[1] if isinstance(sub, tuple) else sub
        rt_ = rt_[1] if isinstance(rt_, tuple) else rt_
        if (sub, rt_) == (2, 708) and jb in ('joblabel', 'all') and req.get('name') == 'com.opa334.Dopamine.startup':
            return 'reply', {'error': 0, 'pid': 77}, 'job with this label is loaded in launchd'
        if (sub, rt_) == (6, 301) and jb in ('prefix', 'all'):
            self.xpc_pid_seen = getattr(self, 'xpc_pid_seen', 0) + 1
            if self.xpc_pid_seen == 5:
                return 'reply', {'error': 0, 'out': {'XPC_SERVICE_NAME': 'com.opa334.Dopamine.idownloadd'}}, \
                    'process info: a running process belongs to a jailbreak job'
            return 'reply', {'error': 0, 'out': {'XPC_SERVICE_NAME': 'com.apple.mobile.storage_mounter'}}, \
                'process info: ordinary system job'
        if (sub, rt_) == (3, 829) and jb in ('services', 'all'):
            cid = req.get('cid'); cid = cid[1] if isinstance(cid, tuple) else cid
            if cid == 7:
                return 'reply', {'error': 0, 'bundle_identifier': 'com.roothide.manager'}, 'service entry of a jailbreak app'
            if cid < 7:
                return 'reply', {'error': 0, 'bundle_identifier': 'com.apple.Preferences'}, 'ordinary service entry'
        return None

    def vclock(self, step=20_000_000):
        self.vt = getattr(self, 'vt', 1_765_000_000 * 10**9) + step
        return self.vt

    def sys_getfsstat(self, a, rec):
        buf, size = a[0], a[1]
        mounts = [('/dev/disk0s1s1', '/', 'apfs', 0x4809001), ('devfs', '/dev', 'devfs', 0x4000001),
                  ('/dev/disk0s1s2', '/private/var', 'apfs', 0x14809080),
                  ('/dev/disk0s1s7', '/private/preboot', 'apfs', 0x14809001)]
        ST = 2168
        if buf:
            n = min(len(mounts), size // ST)
            for i in range(n):
                f, on, t, fl = mounts[i]
                b = bytearray(ST)
                struct.pack_into('<IIQQQQQqIIIII', b, 0, 4096, 1048576, 1, 1, 1, 1, 1, 0, 0, 0x18, fl, 0, 0)
                b[72:72 + len(t)] = t.encode()
                b[88:88 + len(on)] = on.encode()
                b[88 + 1024:88 + 1024 + len(f)] = f.encode()
                self.emu.write_bytes(buf + i * ST, bytes(b))
            self._set_ok(n)
        else:
            self._set_ok(len(mounts))
        rec['ret'] = 'stock mounts'
        return True

    # ---- process termination ----------------------------------------------------------------------------
    TERM_NODES = ('report_fatal', 'kill_or_crash', 'kill_exit', 'random_kill', 'multi_exit')

    def kill(self, how, extra=None):
        self.kills = getattr(self, 'kills', [])
        self.kills.append({'how': how, 'th': self.cur[-1]})
        self.log('KILL', how=how, chain=self.chain(14), observe=self.observe)
        if self.observe:
            fr = self.term_frames.get(self.cur[-1])
            if fr:
                regs = fr[0]          # outermost termination routine: resume at its caller
                fr.clear()
                uc = self.emu.uc
                for r, v in regs.items():
                    uc.reg_write(r, v)
                uc.reg_write(UC_ARM64_REG_X0, 0)
                self.log('observe_resume', how=how, at=self.sym(regs[UC_ARM64_REG_PC]))
                return True
            if self.cur[-1] != 'main' and hasattr(self, 'gt'):
                # no caller frame: the terminating thread ends here, the others continue
                self.gt.cur['state'] = 'killed'
                self.log('observe_thread_killed', tid=self.cur[-1], how=how)
                self.gt.switch(why='killed')
                return True
        self.stop_reason = how
        raise Killed(how)

    def _term_enter(self, uc, a, s, ud):
        regs = {r: uc.reg_read(r) for r in ([getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_X{i}') for i in range(19, 29)]
                                            + [UC_ARM64_REG_FP, UC_ARM64_REG_SP])}
        regs[UC_ARM64_REG_PC] = uc.reg_read(UC_ARM64_REG_LR)
        regs[UC_ARM64_REG_LR] = uc.reg_read(UC_ARM64_REG_LR)
        self.term_frames.setdefault(self.cur[-1], []).append(regs)

    def _h_exit(self, nm):
        self.kill(f'{nm}({self.emu.get_arg(0)})')

    def _h_abort(self, nm):
        self.kill(nm)

    def _h_raise(self, nm):
        self.log('signal', fn=nm, a=[hex(self.emu.get_arg(i)) for i in range(2)], chain=self.chain())
        return 0

    def _h_killpg(self, nm):
        self.kill(f'killpg({self.emu.get_arg(0)},{self.emu.get_arg(1)})')

    def _h_sigaction(self, nm):
        sig, act, old = (self.emu.get_arg(i) for i in range(3))
        h = self.emu.read_pointer(act) if act else 0
        self.log('sigaction', sig=sig, handler=self.sym(h) if h else None, caller=self.sym(self.emu.uc.reg_read(UC_ARM64_REG_LR)))
        if old:
            self.emu.write_bytes(old, b'\0' * 16)
        self.sighandlers = getattr(self, 'sighandlers', {})
        if h:
            self.sighandlers[sig] = h
        return 0

    def _h_signal(self, nm):
        self.log('signal_install', sig=self.emu.get_arg(0), handler=self.sym(self.emu.get_arg(1)))
        return 0

    # ---- dyld -----------------------------------------------------------------------------------------
    def _h_image_count(self, nm):
        return len(self.images)

    def _h_image_header(self, nm):
        i = self.emu.get_arg(0)
        return self.images[i].macho_info.image_header if i < len(self.images) else 0

    def _h_image_slide(self, nm):
        i = self.emu.get_arg(0)
        if i >= len(self.images):
            return 0
        m = self.images[i]
        return m.base - m.macho_info.image_base

    def _h_image_name(self, nm):
        i = self.emu.get_arg(0)
        if i >= len(self.images):
            return 0
        if not hasattr(self, '_imgname'):
            self._imgname = {}
        m = self.images[i]
        if m.name not in self._imgname:
            self._imgname[m.name] = self.emu.create_string(self.ios_path.get(m.name, m.name))
        if self.SC.get('image') and m is self.images[-2]:
            return self.emu.create_string(self.SC['image'])
        return self._imgname[m.name]

    def _h_dladdr(self, nm):
        emu = self.emu
        addr, info = emu.get_arg(0), emu.get_arg(1)
        mm = self.module_at(addr)
        for m in ([mm] if mm else []):
            if True:
                if not hasattr(self, '_imgname'):
                    self._imgname = {}
                if m.name not in self._imgname:
                    self._imgname[m.name] = emu.create_string(self.ios_path.get(m.name, m.name))
                best = None
                for sy in m.symbols:
                    if sy.address <= addr and (best is None or sy.address > best.address):
                        best = sy
                sname = sad = 0
                if best:
                    sname = emu.create_const_string(best.name[1:] if best.name.startswith('_') else best.name)
                    sad = best.address
                emu.write_bytes(info, struct.pack('<QQQQ', self._imgname[m.name], m.macho_info.image_header, sname, sad))
                self.log('dladdr', addr=hex(addr), image=self.ios_path.get(m.name, m.name), sym=best.name if best else None,
                         caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
                return 1
        emu.write_bytes(info, b'\0' * 32)
        return 0

    def _h_reg_add_image(self, nm):
        cb = self.emu.get_arg(0)
        self.log('dyld_callback', fn=nm, cb=self.sym(cb))
        self.add_image_cbs = getattr(self, 'add_image_cbs', [])
        self.add_image_cbs.append(cb)
        return 0

    # ---- threads --------------------------------------------------------------------------------------
    def _h_pthread_create(self, nm):
        emu = self.emu
        tptr, attr, start, arg = (emu.get_arg(i) for i in range(4))
        tid = f'T{len(self.threads) + 1}'
        t = {'id': tid, 'start': start, 'arg': arg, 'start_sym': self.sym(start), 'creator': self.cur[-1],
             'from': self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)), 'state': 'pending'}
        self.threads.append(t)
        self.pending.append(t)
        if tptr:
            emu.write_pointer(tptr, 0x7100000 + len(self.threads))
        self.log('thread_create', tid=tid, start=t['start_sym'], arg=hex(arg), chain=self.chain(6))
        return 0

    def _h_pthread_join(self, nm):
        self.run_pending('join')
        return 0

    def run_pending(self, why):
        while self.pending:
            t = self.pending.pop(0)
            self.run_thread(t, why)

    def run_thread(self, t, why):
        emu = self.emu
        t['state'] = 'running'
        self.cur.append(t['id'])
        self.log('thread_run', tid=t['id'], start=t['start_sym'], why=why)
        ctx = emu.uc.context_save()
        sp = emu.uc.reg_read(UC_ARM64_REG_SP)
        try:
            # run on a fresh stack area below the current one
            emu.uc.reg_write(UC_ARM64_REG_SP, (sp - 0x40000) & ~0xf)
            r = emu.call_address(t['start'], t['arg'])
            t['state'] = 'returned'
            self.log('thread_end', tid=t['id'], ret=hex(r & 0xffffffffffffffff))
        except ThreadAbort as e:
            t['state'] = 'parked'
            self.log('thread_park', tid=t['id'], why=str(e))
        except Killed:
            raise
        except (EmulatorCrashed, UcError) as e:
            t['state'] = 'crashed'
            self.log('thread_crash', tid=t['id'], err=repr(e)[:300])
        finally:
            emu.uc.context_restore(ctx)
            self.cur.pop()

    def yield_point(self, nm, dur=None):
        """called at sleep/wait points; runs pending threads, bounds loop iterations of the caller."""
        me = self.cur[-1]
        self.yields[me] = self.yields.get(me, 0) + 1
        n = self.yields[me]
        rec = {'fn': nm, 'n': n, 'caller': self.sym(self.promon_caller() or self.emu.uc.reg_read(UC_ARM64_REG_LR))}
        if dur is not None:
            rec['dur'] = dur
        self.log('yield', **rec)
        if self.pending:
            self.run_pending(f'{me} {nm}')
        lim = self.max_yields.get(me, self.max_yields['default'])
        if me != 'main' and n >= lim:
            raise ThreadAbort(f'{n} yields ({nm}) - loop bounded by harness')
        if me == 'main' and n >= self.max_yields.get('main', 400):
            raise ThreadAbort('main yields exhausted')

    def _h_sleep(self, nm):
        self.yield_point(nm, self.emu.get_arg(0))
        return 0

    def _h_cond_wait(self, nm):
        self.yield_point(nm)
        return 0 if nm == '_pthread_cond_wait' else 60  # ETIMEDOUT for timedwait

    def _h_sem_wait(self, nm):
        self.yield_point(nm)
        return 0

    def _h_dispatch_after(self, nm):
        emu = self.emu
        when, q, blk = emu.get_arg(0), emu.get_arg(1), emu.get_arg(2)
        blk = emu.call_symbol('__Block_copy', blk) if blk else 0
        inv = emu.read_pointer(blk + 16) if blk else 0
        self.log('dispatch_after', when=hex(when), block=self.sym(inv), chain=self.chain(5))
        self.deferred = getattr(self, 'deferred', [])
        self.deferred.append(('after', blk, inv))
        return 0

    def _h_dispatch_async(self, nm):
        emu = self.emu
        q, blk = emu.get_arg(0), emu.get_arg(1)
        blk = emu.call_symbol('__Block_copy', blk) if blk else 0
        inv = emu.read_pointer(blk + 16) if blk else 0
        self.log('dispatch_async', queue=hex(q), block=self.sym(inv), caller=self.sym(emu.uc.reg_read(UC_ARM64_REG_LR)))
        self.deferred = getattr(self, 'deferred', [])
        self.deferred.append(('async', blk, inv))
        return 0

    # ---- network / ipc ---------------------------------------------------------------------------------
    def _h_net(self, nm):
        emu = self.emu
        a = [emu.get_arg(i) for i in range(4)]
        rec = {'fn': nm, 'a': [hex(x) for x in a], 'caller': self.sym(self.promon_caller() or emu.uc.reg_read(UC_ARM64_REG_LR))}
        if nm == '_getaddrinfo':
            rec['host'] = self.rstr(a[0])
            rec['port'] = self.rstr(a[1])
            self.log('net', **rec)
            return 8  # EAI_NONAME
        if nm == '_connect' and a[1]:
            sa = bytes(emu.uc.mem_read(a[1], 16))
            rec['sockaddr'] = sa.hex()
            if sa[1] == 2:
                rec['ip'] = '.'.join(str(x) for x in sa[4:8])
                rec['port_n'] = struct.unpack('>H', sa[2:4])[0]
            svc = self.SC.get('listen', {}).get(rec.get('port_n')) if rec.get('ip') == '127.0.0.1' else None
            if svc and a[0] in self.sockets:
                self.conns = getattr(self, 'conns', {})
                self.conns[a[0]] = {'svc': svc, 'rx': bytearray(), 'n_tx': 0}
                rec['scenario'] = f'{svc} listening -> connected'
                self.log('net', **rec)
                return 0
            self.log('net', **rec)
            emu.os.set_errno(61)  # ECONNREFUSED: nothing listens on a stock device
            return -1 & 0xffffffffffffffff
        if nm == '_socket':
            self.log('net', **rec)
            fd = 900 + len(self.sockets)
            self.sockets.append(fd)
            return fd
        self.log('net', **rec)
        emu.os.set_errno(57)
        return -1 & 0xffffffffffffffff

    # ---- loopback services (runtime2 scenarios) ------------------------------------------------------------
    def sock_syscall(self, no, a, rec):
        """read/write/fcntl/close on a socket fd created through the socket() model."""
        emu = self.emu
        c = getattr(self, 'conns', {}).get(a[0])
        if no == 92:                      # fcntl: F_GETFL/F_SETFL/F_SETFD succeed
            self._set_ok(0x6 if a[1] == 3 else 0)
            return True
        if no in (6, 397):
            self._set_ok(0)
            return True
        if not c:
            self._set_err(57)             # ENOTCONN
            return True
        if no in (4, 133):                # write / sendto
            data = bytes(emu.uc.mem_read(a[1], a[2]))
            c['n_tx'] += 1
            self.log('net_tx', fd=a[0], svc=c['svc'], n=len(data), text=data[:400].decode('latin1'), hex=data[:96].hex(),
                     ws=self.ws_decode(data))
            self.service_reply(c, data)
            self._set_ok(a[2])
            return True
        if no in (3, 396, 29):            # read / recvfrom
            n = min(a[2], len(c['rx']))
            if n == 0:
                self._set_ok(0)           # peer closed
            else:
                emu.write_bytes(a[1], bytes(c['rx'][:n]))
                del c['rx'][:n]
                self._set_ok(n)
            rec['sock_read'] = n
            return True
        return False

    @staticmethod
    def ws_decode(d):
        if len(d) < 2 or d[:3] in (b'GET', b'HTT'):
            return None
        b1 = d[1]
        ln = b1 & 0x7f
        o = 2
        if ln == 126:
            ln = struct.unpack('>H', d[2:4])[0]; o = 4
        elif ln == 127:
            ln = struct.unpack('>Q', d[2:10])[0]; o = 10
        if b1 & 0x80:
            mk = d[o:o + 4]; o += 4
            pl = bytes(x ^ mk[i % 4] for i, x in enumerate(d[o:o + ln]))
        else:
            pl = d[o:o + ln]
        return {'opcode': d[0] & 0xf, 'len': ln, 'payload': pl[:200].decode('latin1')}

    @staticmethod
    def ws_frame(buf):
        """complete client frame at the start of buf -> (opcode, payload, consumed) or None."""
        if len(buf) < 2:
            return None
        ln = buf[1] & 0x7f
        o = 2
        if ln == 126:
            if len(buf) < 4:
                return None
            ln = struct.unpack('>H', bytes(buf[2:4]))[0]; o = 4
        elif ln == 127:
            if len(buf) < 10:
                return None
            ln = struct.unpack('>Q', bytes(buf[2:10]))[0]; o = 10
        mk = None
        if buf[1] & 0x80:
            if len(buf) < o + 4:
                return None
            mk = bytes(buf[o:o + 4]); o += 4
        if len(buf) < o + ln:
            return None
        pl = bytes(buf[o:o + ln])
        if mk:
            pl = bytes(x ^ mk[i % 4] for i, x in enumerate(pl))
        return buf[0] & 0xf, pl, o + ln

    def service_reply(self, c, data):
        """loopback service model for the frida_port scenario: an HTTP server that accepts the WebSocket upgrade on
        any path and answers each client text frame with a text frame (payload RT_FRIDA_REPLY, default: echo)."""
        if c['svc'] != 'frida':
            return
        import base64, hashlib
        c.setdefault('txbuf', bytearray())
        c['txbuf'] += data
        if not c.get('upgraded'):
            if b'\r\n\r\n' not in c['txbuf']:
                return
            req, _, rest = bytes(c['txbuf']).partition(b'\r\n\r\n')
            key = b''
            for ln in req.split(b'\r\n'):
                if ln.lower().startswith(b'sec-websocket-key:'):
                    key = ln.split(b':', 1)[1].strip()
            acc = base64.b64encode(hashlib.sha1(key + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            c['rx'] += (b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                        b'Sec-WebSocket-Accept: ' + acc + b'\r\n\r\n')
            c['upgraded'] = True
            c['txbuf'] = bytearray(rest)
            self.log('net_model', svc='frida', what='HTTP request complete -> 101 Switching Protocols', request=req.decode('latin1')[:300])
        while True:
            fr = self.ws_frame(c['txbuf'])
            if not fr:
                return
            op, pl, n = fr
            del c['txbuf'][:n]
            out = os.environ.get('RT_FRIDA_REPLY', pl.decode('latin1')).encode('latin1')
            self.log('net_model', svc='frida', what='client frame', opcode=op, payload=pl.decode('latin1')[:200],
                     reply=out.decode('latin1')[:200])
            if op == 1:
                c['rx'] += bytes([0x81, len(out)]) + out

    # ---- app sandbox (runtime2) ----------------------------------------------------------------------------
    def host_exists(self, p):
        p = os.path.normpath(p)
        for a, b in (('/var/', '/private/var/'), ('/tmp/', '/private/var/tmp/'), ('/etc/', '/private/etc/')):
            if p.startswith(a):
                p = b + p[len(a):]
        return os.path.lexists(os.path.join(ROOTFS, p.lstrip('/')))

    SANDBOX_READ_DENY = ('/private/var/mobile', '/private/var/root', '/private/var/containers/Shared',
                         '/private/var/containers/Data', '/private/var/log', '/private/var/tmp', '/private/var/lib',
                         '/private/var/cache', '/private/var/jb')

    def read_denied(self, p):
        """container sandbox profile (subset): another user's home, other containers and system state directories under
        /private/var cannot be read or listed by an App Store app."""
        p = os.path.normpath(p)
        for a, b in (('/var/', '/private/var/'), ('/tmp/', '/private/var/tmp/')):
            if p.startswith(a) or p + '/' == a:
                p = b + p[len(a):] if p.startswith(a) else b.rstrip('/')
        if p == '/var':
            p = '/private/var'
        return any(p == d or p.startswith(d + '/') for d in self.SANDBOX_READ_DENY)

    def in_container(self, p):
        """paths a sandboxed App Store app may create files in: its data container (and its bundle is read-only)."""
        if not p:
            return False
        p = os.path.normpath(p)
        for a, b in (('/var/', '/private/var/'), ('/tmp/', '/private/var/tmp/')):
            if p.startswith(a):
                p = b + p[len(a):]
        return p.startswith(f'/private/var/mobile/Containers/Data/Application/{DATA_UUID}/')

    def _h_mkstemp(self, nm):
        emu = self.emu
        t = self.rstr(emu.get_arg(0))
        if self.in_container(t) or self.SC.get('sandbox_open'):
            return self._passthrough(nm)
        self.log('sandbox', fn=nm, path=t, ret='EPERM (write outside the data container denied)',
                 caller=self.sym(self.promon_caller() or emu.uc.reg_read(UC_ARM64_REG_LR)))
        emu.os.set_errno(1)
        return -1 & 0xffffffffffffffff

    def _passthrough(self, nm):
        raise NotImplementedError(nm)

    def _h_pipe(self, nm):
        fds = self.emu.get_arg(0)
        r = 800 + 2 * len(self.pipes)
        self.pipes.append((r, r + 1))
        self.emu.write_u32(fds, r)
        self.emu.write_u32(fds + 4, r + 1)
        self.log('pipe', fds=[r, r + 1], caller=self.sym(self.emu.uc.reg_read(UC_ARM64_REG_LR)))
        return 0

    # ------------------------------------------------------------------------------------------------
    def run_load(self):
        """dyld: map_images + load_images for the protector -> +[PRMShieldEventManager load]."""
        emu = self.emu
        self.log('phase', name='objc map_images/load_images (+load)')
        try:
            self._init_objc()
            self.log('phase_end', name='+load returned')
            self.dump_state('+load')
        except Killed as e:
            self.log('phase_end', name='+load', killed=str(e))
            return False
        return True

    # ---- later phases -------------------------------------------------------------------------------------
    def cstr(self, t):
        return self.emu.create_string(t)

    def nsstring(self, t):
        return self.emu.call_symbol('_CFStringCreateWithCString', 0, self.cstr(t), 0x08000100)

    def msg(self, obj, sel, *args):
        s_ = self.emu.call_symbol('_sel_registerName', self.cstr(sel))
        return self.emu.call_symbol('_objc_msgSend', obj, s_, *args)

    def cls(self, name):
        return self.emu.call_symbol('_objc_getClass', self.cstr(name))

    def phase(self, name, fn):
        self.log('phase', name=name)
        try:
            r = fn()
            self.log('phase_end', name=name, ret=str(r)[:100])
            self.dump_state(name)
        except Killed as e:
            self.log('phase_end', name=name, killed=str(e))
            raise
        except Exception as e:
            self.log('phase_error', name=name, err=repr(e)[:300], tb=traceback.format_exc()[-1500:])
            self.release_runtime_locks()

    def run_init_offsets(self):
        import lief
        b = lief.parse(self.mod.path)
        sec = b.get_section('__init_offsets')
        offs = struct.unpack('<%dI' % (sec.size // 4), bytes(sec.content))
        for i, o in enumerate(offs):
            self.log('init_offset', idx=i, fn=self.sym(self.base + o))
            try:
                self.emu.call_address(self.base + o)
            except (EmulatorCrashed, UcError) as e:
                self.log('init_offset_err', idx=i, err=repr(e)[:200])
        return len(offs)

    def release_runtime_locks(self):
        for n in ('_runtimeLock', '_lcl_rwlock'):
            sy = self.emu.find_symbol(n)
            if sy:
                self.emu.write_u64(sy.address, 0)

    def run_main_queue(self, rounds=3):
        n = 0
        for _ in range(rounds):
            q = getattr(self, 'deferred', [])
            self.deferred = []
            if not q:
                break
            seen = set()
            for kind, blk, inv in q:
                # identical heartbeat blocks (same invoke and same captured bytes): one execution per round.
                # runtime2: the captures are part of the key, so distinct notification blocks that share an invoke
                # function (the generic observer-notify block) are all delivered.
                try:
                    cap = bytes(self.emu.uc.mem_read(blk + 32, 32)) if blk else b''
                except UcError:
                    cap = b''
                key = (kind, inv, cap)
                if kind == 'async' and key in seen:
                    continue          # identical heartbeat blocks: one execution per round
                seen.add(key)
                self.log('run_block', bkind=kind, block=self.sym(inv))
                try:
                    self.emu.call_address(inv, blk)
                except (EmulatorCrashed, UcError) as e:
                    self.log('block_err', block=self.sym(inv), err=repr(e)[:200])
                    self.release_runtime_locks()
                n += 1
        return n

    def idle(self, rounds):
        if getattr(self, 'nw', None) and self.nw.get('pending_initial'):
            self.nw['pending_initial'] = False
            try:
                self.nw_deliver(self.SC.get('vpn', False))
            except (EmulatorCrashed, UcError) as e:
                self.log('block_err', block='nw initial path', err=repr(e)[:200])
        self.gt.idle_main(rounds)
        return self.run_main_queue()

    OBS_SELS = ['jailbreakStatus:', 'systemIntegrityProtectionStatus:', 'debuggerStatus:', 'repackagingStatus:',
                'screenRecordStatusChanged:', 'screenRecordingStatus:', 'developerModeStatus:', 'emulatorDetected',
                'screenshotDetected', 'libraryInjectionPrevented', 'libraryInjectionDetected', 'hookingFrameworksDetected',
                'testCallback', 'vpnStatus:', 'callStatus:', 'VPNDetectionStatus:']

    def make_observer(self):
        """an app-side observer class that implements every status selector (no-op) and logs each callback"""
        emu = self.emu
        # the IMP is an existing empty (ret-only) function inside the host main executable, as an app observer would be
        MAIN_RET = {'laserx': 0x1000048f4, 'newstatex': 0x1000135b0, 'mobileappx': 0x100008d5c}
        if self.main and self.s in MAIN_RET:
            imp = self.main.base + MAIN_RET[self.s] - 0x100000000
            assert emu.read_u32(imp) == 0xD65F03C0
        else:
            imp = emu.create_buffer(16)
            emu.write_u32(imp, 0xD65F03C0)
        def cb(uc, a, sz, ud):
            sel = self.rstr(uc.reg_read(UC_ARM64_REG_X1))
            self.log('observer_callback', sel=sel, arg=hex(uc.reg_read(UC_ARM64_REG_X2)))
        emu.uc.hook_add(UC_HOOK_CODE, cb, begin=imp, end=imp)
        c = emu.call_symbol('_objc_allocateClassPair', self.cls('NSObject'), self.cstr('RTAppObserver'), 0)
        for sname in self.OBS_SELS:
            emu.call_symbol('_class_addMethod', c, emu.call_symbol('_sel_registerName', self.cstr(sname)), imp, self.cstr('v@:@'))
        emu.call_symbol('_objc_registerClassPair', c)
        return self.msg(self.msg(c, 'alloc'), 'init')

    def register_observer(self):
        obs = self.make_observer()
        mgr = self.msg(self.cls('PRMShieldEventManager'), 'sharedManager')
        self.log('app', what='[[PRMShieldEventManager sharedManager] addObserver:]', mgr=hex(mgr), obs=hex(obs))
        r = self.msg(mgr, 'addObserver:', obs)
        self.log('app', what='[ShieldCallbackManager setObserver:]')
        self.msg(self.cls('ShieldCallbackManager'), 'setObserver:', obs)
        return r

    # ---- Network.framework path monitor (runtime2) -----------------------------------------------------------
    # The protector resolves nw_path_monitor_* lazily (encrypted names, dlsym) through small wrappers. Network.framework
    # is not part of the iOS 14.2.1 rootfs, so the wrappers are answered here as the OS would: create returns a monitor
    # object, set_queue/set_update_handler/start succeed, the update handler receives a path object, and
    # nw_path_uses_interface_type(path, type) answers from the modelled path (clean: Wi-Fi only; vpn scenario/step:
    # Wi-Fi + an "other" interface, which is how utun/ipsec VPN tunnels are typed). Wrapper identities were verified by
    # the encrypted-name lengths (22/25/34/21/27) and the call order in the protector.
    NW_WRAPPERS = {'mobileappx': {0x72156c: 'nw_path_monitor_create', 0x7218d8: 'nw_path_monitor_set_queue',
                                  0x721670: 'nw_path_monitor_set_update_handler', 0x7217b4: 'nw_path_monitor_start',
                                  0x72170c: 'nw_path_uses_interface_type'}}
    NW_TYPES = {0: 'other', 1: 'wifi', 2: 'cellular', 3: 'wiredEthernet', 4: 'loopback'}

    def install_network_model(self):
        w = self.NW_WRAPPERS.get(self.s)
        if not w:
            return
        self.nw = {'monitor': None, 'handler': None, 'paths': {}}
        for off, name in w.items():
            self.intercept(self.base + off, (lambda n: (lambda uc_, a, s_, ud: self._nw(n)))(name))

    def nw_path(self, vpn):
        p = self.emu.create_buffer(64)
        self.nw['paths'][p] = {'wifi', 'other'} if vpn else {'wifi'}
        return p

    def _nw(self, name):
        emu = self.emu
        a = [emu.get_arg(i) for i in range(3)]
        caller = self.sym(emu.uc.reg_read(UC_ARM64_REG_LR))
        ret = 0
        if name == 'nw_path_monitor_create':
            self.nw['monitor'] = ret = emu.create_buffer(64)
        elif name == 'nw_path_monitor_set_update_handler':
            blk = emu.call_symbol('__Block_copy', a[1]) if a[1] else 0
            self.nw['handler'] = (blk, emu.read_pointer(blk + 16) if blk else 0)
        elif name == 'nw_path_monitor_start':
            # the first path update is delivered asynchronously on the monitor queue right after start
            self.deferred = getattr(self, 'deferred', [])
            if self.nw['handler']:
                self.nw['pending_initial'] = True
        elif name == 'nw_path_uses_interface_type':
            types = self.nw['paths'].get(a[0], set())
            ret = 1 if self.NW_TYPES.get(a[1]) in types else 0
        self.log('nw', fn=name, a=[hex(x) for x in a], ret=hex(ret), caller=caller,
                 **({'iface': self.NW_TYPES.get(a[1])} if name == 'nw_path_uses_interface_type' else {}))
        return ret

    def nw_deliver(self, vpn):
        if not getattr(self, 'nw', None) or not self.nw['handler']:
            self.log('nw', note='no update handler registered')
            return None
        blk, inv = self.nw['handler']
        p = self.nw_path(vpn)
        self.log('nw', note='path update delivered to the handler', vpn=vpn, path=hex(p), handler=self.sym(inv))
        return self.emu.call_address(inv, blk, p)

    def vpn_update(self):
        if getattr(self, 'nw', None) and self.nw.get('pending_initial'):
            self.nw['pending_initial'] = False
            self.nw_deliver(False)
        return self.nw_deliver(True)

    def battery(self, state):
        """-[UIDevice batteryState] answers `state` (1 unplugged, 2 charging) and UIKit posts the change notification."""
        emu = self.emu
        self.batt_state = state
        if not getattr(self, '_batt_hooked', False):
            m = emu.call_symbol('_class_getInstanceMethod', self.cls('UIDevice'), emu.call_symbol('_sel_registerName', self.cstr('batteryState')))
            imp = emu.call_symbol('_method_getImplementation', m) if m else 0
            self.log('app', what='-[UIDevice batteryState] IMP', imp=self.sym(imp) if imp else None)
            if imp:
                self._batt_hooked = True
                def bs(uc_, a, s_, ud):
                    self.log('model', what=f'-[UIDevice batteryState] -> {self.batt_state}',
                             caller=self.sym(self.promon_caller() or uc_.reg_read(UC_ARM64_REG_LR)))
                    return self.batt_state
                self.intercept(imp, bs)
        return self.post('UIDeviceBatteryStateDidChangeNotification')

    def capture_on(self):
        """screen recording/mirroring started: UIScreen.captured becomes YES and UIKit posts capturedDidChange."""
        emu = self.emu
        # the protector registered for the notification of one UIScreen object; post it for that object
        # (+[UIScreen mainScreen] itself cannot be built in this emulator: UIKit aborts)
        scr = getattr(self, 'obs_objects', {}).get('UIScreenCapturedDidChangeNotification', 0)
        if not getattr(self, '_ms_hooked', False):
            # +[UIScreen mainScreen] cannot be built by chomper's UIKit (it aborts or returns nil); model it with a bare
            # UIScreen instance (class_createInstance) so that [[UIScreen mainScreen] isCaptured] dispatches normally
            # the object is an NSObject subclass whose -isCaptured IMP is UIKit's own -[UIScreen isCaptured] (answered
            # by the model below), so the IMP origin seen by the protector is the system image as on a device
            m0 = emu.call_symbol('_class_getInstanceMethod', self.cls('UIScreen'), emu.call_symbol('_sel_registerName', self.cstr('isCaptured')))
            imp0 = emu.call_symbol('_method_getImplementation', m0) if m0 else 0
            rc = emu.call_symbol('_objc_allocateClassPair', self.cls('NSObject'), self.cstr('RTCapturedScreen'), 0)
            emu.call_symbol('_class_addMethod', rc, emu.call_symbol('_sel_registerName', self.cstr('isCaptured')), imp0, self.cstr('B@:'))
            emu.call_symbol('_objc_registerClassPair', rc)
            self._screen = self.msg(self.msg(rc, 'alloc'), 'init')
            cm = emu.call_symbol('_class_getClassMethod', self.cls('UIScreen'), emu.call_symbol('_sel_registerName', self.cstr('mainScreen')))
            cimp = emu.call_symbol('_method_getImplementation', cm) if cm else 0
            if cimp:
                self._ms_hooked = True
                def ms(uc_, a, s_, ud):
                    self.log('model', what='+[UIScreen mainScreen] -> modelled UIScreen instance', obj=hex(self._screen),
                             caller=self.sym(self.promon_caller() or uc_.reg_read(UC_ARM64_REG_LR)))
                    return self._screen
                self.intercept(cimp, ms)
        if not scr:
            # the handler reads [notification.object isCaptured]: post for the (modelled) UIScreen instance
            scr = getattr(self, '_screen', 0)
        m = emu.call_symbol('_class_getInstanceMethod', self.cls('UIScreen'), emu.call_symbol('_sel_registerName', self.cstr('isCaptured')))
        imp = emu.call_symbol('_method_getImplementation', m) if m else 0
        self.log('app', what='UIScreen mainScreen / isCaptured IMP', screen=hex(scr), imp=self.sym(imp) if imp else None)
        if imp and not getattr(self, '_cap_hooked', False):
            self._cap_hooked = True
            def cap(uc_, a, s_, ud):
                self.log('model', what='-[UIScreen isCaptured] -> YES', caller=self.sym(self.promon_caller() or uc_.reg_read(UC_ARM64_REG_LR)))
                return 1
            self.intercept(imp, cap)
        tgt = getattr(self, 'obs_targets', {}).get('UIScreenCapturedDidChangeNotification')
        if tgt and scr:
            # deliver the notification to the protector's observer only (UIKit's own observers of a UIScreen object
            # abort in this emulator): [observer <selector>:[NSNotification notificationWithName:object:]]
            n = self.msg(self.cls('NSNotification'), 'notificationWithName:object:',
                         self.nsstring('UIScreenCapturedDidChangeNotification'), scr)
            self.log('app', what='deliver notification to the protector observer', name='UIScreenCapturedDidChangeNotification',
                     object=hex(scr), observer=hex(tgt[0]), sel=self.rstr(tgt[1]))
            return self.emu.call_symbol('_objc_msgSend', tgt[0], tgt[1], n)
        c = self.msg(self.cls('NSNotificationCenter'), 'defaultCenter')
        self.log('app', what='post notification', name='UIScreenCapturedDidChangeNotification', object=hex(scr))
        return self.msg(c, 'postNotificationName:object:', self.nsstring('UIScreenCapturedDidChangeNotification'), scr)

    def post(self, name):
        c = self.msg(self.cls('NSNotificationCenter'), 'defaultCenter')
        self.log('app', what='post notification', name=name)
        return self.msg(c, 'postNotificationName:object:', self.nsstring(name), 0)

    def _init_objc(self):
        emu = self.emu
        m = self.mod
        mh = m.macho_info.image_header
        p = emu.create_buffer(8)
        emu.write_pointer(p, mh)
        emu.call_symbol('_map_images', 1, 0, p)
        emu.call_symbol('_load_images', 0, mh)

    CTX_GLOBAL = {'laserx': 0x9b0040}

    def dump_state(self, tag=''):
        """walk ShieldContext's std::map<int,u8> (libc++ __tree: left,right,parent,color | key@+32 | value@+40 per
        detstate_set) and log {id: flags}."""
        ctx = getattr(self, 'ctx_obj', None)
        if not ctx:
            return None
        emu = self.emu
        try:
            root = emu.read_pointer(ctx + 8 + 8)      # end_node.left == root
            out = {}
            stack = [root]
            while stack:
                n = stack.pop()
                if not n or len(out) > 512:
                    continue
                k = emu.read_s32(n + 32)
                v = emu.read_u8(n + 40)
                out[k] = v
                stack += [emu.read_pointer(n), emu.read_pointer(n + 8)]
            dec = {k: {'raw': v, 'done': bool(v & 4), 'ok': bool(v & 8), 'running': bool(v & 2), 'bit0': bool(v & 1),
                       'other': v & 0xF0} for k, v in sorted(out.items())}
            self.log('state_tree', tag=tag, ctx=hex(ctx), size=emu.read_u64(ctx + 24), entries=dec)
            return out
        except Exception as e:
            self.log('state_tree', tag=tag, err=repr(e)[:200])

    def finish(self):
        self.dump_state('final')
        self.log('mig_counts', counts=getattr(self, 'mig_counts', {}))
        self.log('imp_counts', counts=getattr(self, 'imp_counts', {}))
        self.log('summary', stop=self.stop_reason, threads=[{k: (hex(v) if isinstance(v, int) else v) for k, v in t.items() if k not in ('regs',)} for t in self.gt.threads],
                 files=self.files)
        self.ev.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('sample')
    ap.add_argument('--scenario', default='clean')
    a = ap.parse_args()
    import faulthandler, signal
    faulthandler.register(signal.SIGUSR1, file=sys.stderr, all_threads=True)
    h = Harness(a.sample, a.scenario)

    def where(signum, frame):
        try:
            uc = h.emu.uc
            h.log('where', pc=h.sym(uc.reg_read(UC_ARM64_REG_PC)), lr=h.sym(uc.reg_read(UC_ARM64_REG_LR)),
                  chain=h.chain(12), gthread=h.gt.cur['id'] if hasattr(h, 'gt') else None, depth=getattr(h.gt, 'depth', None))
        except Exception as e:
            print('where failed', e, file=sys.stderr)
    signal.signal(signal.SIGUSR2, where)
    h.boot()
    h.plan = os.environ.get('RT_PLAN', 'load,init,idle,observer,idle,launch,idle,fg,active,idle,resign,bg,idle,fg,active,battery,idle').split(',')
    if os.environ.get('RT_CFGMAP'):
        t_, s_ = os.environ['RT_CFGMAP'].split(':')
        h.cfgmap(int(t_, 16), int(s_, 16))
    for spec in os.environ.get('RT_REGLOG', '').split(','):
        if spec:
            ad, regs = spec.split(':')
            h.reglog(int(ad, 16), regs.split('+'))
    if os.environ.get('RT_DETRET'):
        h.detector_returns(os.environ['RT_DETRET'].split(','))
    for spec in os.environ.get('RT_REC', '').split(','):
        if spec:
            ad, reg, offs = spec.split(':')
            h.stdstr_at(int(ad, 16), reg, offs.split('+'))
    for spec in os.environ.get('RT_CSTR', '').split(','):
        if spec:
            parts = spec.split(':')
            lim = tuple(int(x, 16) for x in parts[2].split('-')) if len(parts) > 2 else None
            h.cstr_at(int(parts[0], 16), parts[1].split('+'), lim)
    for spec in os.environ.get('RT_XPCDESC', '').split(','):   # runtime3: xpc_copy_description(reg) at an address
        if spec:
            ad, reg = spec.split(':')
            def _xd(uc, a, s_, ud, reg=reg, ad=ad):
                import unicorn.arm64_const as ac
                o = uc.reg_read(getattr(ac, 'UC_ARM64_REG_' + reg.upper()))
                try:
                    d = h.emu.call_symbol('_xpc_copy_description', o)
                    h.log('xpc_desc', at=ad, obj=hex(o), desc=h.rstr(d, 2000))
                except Exception as ex:
                    h.log('xpc_desc', at=ad, obj=hex(o), err=repr(ex)[:200])
            h.emu.add_hook(h.base + int(ad, 16), _xd)
    for spec in os.environ.get('RT_MON4', '').split(','):   # runtime3: 4th monitor check object -- dump its digest records
        if spec:
            def _m4(uc, a, s_, ud, ad=spec):
                import hashlib
                o = uc.reg_read(UC_ARM64_REG_X0)
                e = h.emu
                try:
                    raw = bytes(uc.mem_read(o, 80))
                    ready = raw[72]; sub = o + 8; loaded = raw[8]
                    b, en = struct.unpack_from('<QQ', raw, 8 + 40)
                    recs = []
                    for r in range(b, en, 40):
                        ptr, dig, ln, dl, kind = struct.unpack('<QQQQB', bytes(uc.mem_read(r, 33)))
                        want = bytes(uc.mem_read(dig, dl)).hex() if dig and dl <= 64 else None
                        try:
                            data = bytes(uc.mem_read(ptr, ln)) if ptr and ln < (1 << 26) else b''
                            got = (hashlib.sha1 if dl == 20 else hashlib.sha256)(data).hexdigest() if data else None
                        except UcError:
                            got = 'unreadable'
                        recs.append({'ptr': h.sym(ptr), 'len': hex(ln), 'kind': kind, 'dlen': dl, 'expected': want,
                                     'recomputed': got, 'match': want == got})
                    h.log('mon4', at=ad, obj=hex(o), ready=ready, loaded=loaded, n=len(recs), recs=recs[:64],
                          head=raw[8:48].hex())
                except Exception as ex:
                    h.log('mon4', at=ad, obj=hex(o), err=repr(ex)[:300])
            h.emu.add_hook(h.base + int(spec, 16), _m4)
    for a_ in os.environ.get('RT_RET', '').split(','):
        if a_:
            h.watch_ret(int(a_, 16))
    for spec in os.environ.get('RT_WATCH', '').split(','):
        if spec:
            lo, n = spec.split('+')
            h.watch_mem(int(lo, 16), int(n, 16))
    for spec in os.environ.get('RT_WATCHPTR', '').split(','):
        if spec:
            g, o, n = spec.split(':')
            h.watch_ptr(int(g, 16), int(o, 16), int(n, 16))
    for spec in os.environ.get('RT_DUMP', '').split(','):
        if spec:
            fa, reg, n = spec.split(':')
            h.dump_at(int(fa, 16), reg, int(n, 16))
    for spec in os.environ.get('RT_TRACE', '').split(','):
        if spec:
            lo, hi = spec.split('-')
            h.trace_calls(int(lo, 16), int(hi, 16), spec)
    N = {'launch': 'UIApplicationDidFinishLaunchingNotification', 'fg': 'UIApplicationWillEnterForegroundNotification',
         'active': 'UIApplicationDidBecomeActiveNotification', 'resign': 'UIApplicationWillResignActiveNotification',
         'bg': 'UIApplicationDidEnterBackgroundNotification', 'battery': 'UIDeviceBatteryStateDidChangeNotification',
         'shot': 'UIApplicationUserDidTakeScreenshotNotification', 'capture': 'UIScreenCapturedDidChangeNotification'}
    try:
        for step in h.plan:
            if step == 'load':
                if not h.run_load():
                    break
            elif step == 'init':
                h.phase('__init_offsets', h.run_init_offsets)
            elif step == 'idle':
                h.phase('runloop idle', lambda: h.idle(int(os.environ.get('RT_IDLE', '40'))))
            elif step == 'attest':
                def att():
                    ch = h.emu.create_buffer(32)
                    h.emu.write_bytes(ch, bytes(range(32)))
                    d = h.msg(h.cls('NSData'), 'dataWithBytes:length:', ch, 32)
                    r = h.msg(h.cls('AppAttestation'), 'check:', d)
                    n = h.msg(r, 'length') if r else 0
                    p = h.msg(r, 'bytes') if r else 0
                    tok = bytes(h.emu.uc.mem_read(p, min(n, 4096))).hex() if n else None
                    h.log('attestation_token', length=n, token=tok)
                    return n
                h.phase('+[AppAttestation check:]', att)
            elif step == 'update':
                h.phase('+[PRMShieldConfig requestUpdate]', lambda: h.msg(h.cls('PRMShieldConfig'), 'requestUpdate'))
            elif step == 'observer':
                h.phase('app registers observer', h.register_observer)
            elif step in ('unplug', 'plug'):
                h.phase(f'battery state -> {step}', lambda st=step: h.battery(1 if st == 'unplug' else 2))
            elif step == 'capture':
                h.phase('screen capture on: -[UIScreen isCaptured] = YES + UIScreenCapturedDidChangeNotification', h.capture_on)
            elif step == 'vpn':
                h.phase('VPN path update: nw_path update handler with a utun interface', h.vpn_update)
            elif step in N:
                h.phase('notification ' + N[step], lambda n=N[step]: h.post(n))
    except Killed:
        pass
    except Exception as e:
        h.log('error', err=repr(e)[:500], tb=traceback.format_exc()[-2000:])
    h.finish()


if __name__ == '__main__':
    main()
