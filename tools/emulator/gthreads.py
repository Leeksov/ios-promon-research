"""Cooperative green threads for the chomper harness.

Every pthread the protector creates becomes a green thread with its own stack, register file, pthread_t,
mach thread port and TLS block. Threads switch only at blocking points the harness intercepts:
sleep/usleep/nanosleep, mutex contention, condition waits (timed waits time out after a scheduler round),
semaphore waits, pthread_join and the protector's raw clock_sleep_trap / semwait syscalls. A thread whose
loop yields more than its budget is frozen (state 'bounded') and never scheduled again; this is how the
otherwise endless watchdog/monitor loops are cut, and every frozen thread is reported.
"""
import struct
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *

GPR = [getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_X{i}') for i in range(29)]
REGS = GPR + [UC_ARM64_REG_FP, UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_NZCV,
              UC_ARM64_REG_FPCR, UC_ARM64_REG_FPSR, UC_ARM64_REG_TPIDRRO_EL0, UC_ARM64_REG_TPIDR_EL0] + \
       [getattr(__import__('unicorn.arm64_const', fromlist=['x']), f'UC_ARM64_REG_Q{i}') for i in range(32)]

STACK_SIZE = 0x80000
TLS_SIZE = 0x1000


class Deadlock(Exception):
    pass


class GThreads:
    def __init__(self, h, budget=8, main_budget=100000):
        self.h = h
        self.emu = h.emu
        uc = self.emu.uc
        self.budget = budget
        self.eager = True
        self.main_budget = main_budget
        self.mutex = {}      # addr -> [owner_tid, count]
        self.depth = 0
        main = {'id': 'main', 'state': 'run', 'wait': None, 'yields': 0, 'port': 3,
                'pthread': self.emu.call_symbol('_pthread_self') if False else None}
        self.threads = [main]
        self.cur = main
        self.next_port = 0x2003
        self.exit_stub = self.emu.create_buffer(16)
        self.emu.write_u32(self.exit_stub, 0xD503201F)  # nop (hooked)
        uc.hook_add(UC_HOOK_CODE, self._on_exit, begin=self.exit_stub, end=self.exit_stub)
        self.idle_stub = self.emu.create_buffer(16)
        self.emu.write_u32(self.idle_stub, 0xD65F03C0)  # ret (hooked: idles main)
        uc.hook_add(UC_HOOK_CODE, self._on_idle, begin=self.idle_stub, end=self.idle_stub)
        self.idle_left = 0
        self.nested_run = None
        self.nested_depth = 0
        self.park_stub = self.emu.create_buffer(16)
        self.emu.write_u32(self.park_stub, 0xD503201F)
        # wrap chomper's nested emulation so we never switch inside a nested emu_start
        orig = self.emu._start_emulate

        def wrapped(*a, **k):
            self.depth += 1
            try:
                return orig(*a, **k)
            finally:
                self.depth -= 1
        self.emu._start_emulate = wrapped
        self.base_depth = 1

    # ------------------------------------------------------------------------------------------------
    def hook(self, name, fn):
        s = self.emu.find_symbol(name)
        if not s:
            self.h.log('warn', msg=f'gthreads: no symbol {name}')
            return
        if s.address in self.h.hooked_addrs:
            self.h.log('warn', msg=f'gthreads: {name} aliases {self.h.hooked_addrs[s.address]} - single hook kept')
            return
        self.h.hooked_addrs[s.address] = name
        self.emu.uc.hook_add(UC_HOOK_CODE, lambda uc, a, sz, ud: fn(name), begin=s.address, end=s.address)

    def neutralise_chomper(self, names):
        import chomper.os.ios.hooks as hk
        for n in names:
            f = hk.hooks.get(n)
            if f and f.__closure__:
                for c in f.__closure__:
                    if callable(c.cell_contents):
                        c.cell_contents = (lambda *a, **k: None)

    def install(self):
        self.neutralise_chomper(['_pthread_self', '_dladdr', '__dyld_get_image_header', '__dyld_get_image_vmaddr_slide',
                                 '_dispatch_async', '_dlopen', '_dlsym'])
        for nm, fn in (('_pthread_create', self.pthread_create), ('_pthread_join', self.pthread_join),
                       ('_pthread_detach', self.ret0), ('_pthread_mutex_lock', self.mutex_lock),
                       ('_pthread_mutex_trylock', self.mutex_trylock), ('_pthread_mutex_unlock', self.mutex_unlock),
                       ('_pthread_mutex_init', self.ret0), ('_pthread_mutex_destroy', self.ret0),
                       ('_pthread_cond_wait', self.cond_wait), ('_pthread_cond_timedwait', self.cond_timedwait),
                       ('_pthread_cond_signal', self.cond_signal), ('_pthread_cond_broadcast', self.cond_broadcast),
                       ('_pthread_cond_init', self.ret0), ('_pthread_cond_destroy', self.ret0),
                       ('_usleep', self.sleep), ('_sleep', self.sleep), ('_nanosleep', self.sleep),
                       ('_sched_yield', self.sleep), ('_pthread_yield_np', self.sleep),
                       ('_dispatch_semaphore_wait', self.sem_wait),
                       ('_pthread_self', self.pthread_self), ('_pthread_mach_thread_np', self.mach_thread_np),
                       ('_mach_thread_self', self.mach_thread_self), ('_pthread_from_mach_thread_np', self.from_mach),
                       ('_pthread_equal', self.pthread_equal), ('_pthread_exit', self.pthread_exit)):
            self.hook(nm, fn)

    # ---- register files ----------------------------------------------------------------------------------
    def save(self):
        uc = self.emu.uc
        return [uc.reg_read(r) for r in REGS]

    def load(self, regs):
        uc = self.emu.uc
        for r, v in zip(REGS, regs):
            uc.reg_write(r, v)

    def ret(self, v=0):
        uc = self.emu.uc
        uc.reg_write(UC_ARM64_REG_X0, v & 0xffffffffffffffff)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def ret0(self, nm):
        self.ret(0)

    def arg(self, i):
        return self.emu.get_arg(i)

    def nested(self):
        if self.nested_run is not None and self.cur is self.nested_run:
            # a thread run on behalf of a blocked system-context waiter may park itself
            return self.depth > self.nested_depth or not self.preemptable()
        return self._nested()

    def _nested(self):
        """True when the current thread must not be parked: inside a nested emulation, or inside a system-library
        call chain (it may hold objc/CF/libdispatch locks that the other green threads need)."""
        if self.depth > self.base_depth:
            return True
        return not self.preemptable()

    # ---- scheduling -------------------------------------------------------------------------------------
    def runnable(self, t):
        if t['state'] in ('done', 'bounded', 'killed'):
            return False
        w = t['wait']
        if w is None:
            return True
        if w[0] == 'mutex':
            m = self.mutex.get(w[1])
            return m is None or m[0] is None
        if w[0] == 'cond':
            return False
        if w[0] == 'timed':
            if w[2] > 0:
                return False
            m = self.mutex.get(w[3]) if w[3] else None
            return m is None or m[0] is None
        if w[0] == 'join':
            tt = self.by_id(w[1])
            return tt is None or tt['state'] in ('done', 'bounded', 'killed')
        return True

    def by_id(self, tid):
        for t in self.threads:
            if t['id'] == tid:
                return t
        return None

    def switch(self, resume_pc=None, x0=None, why='', presaved=False, prefer=None):
        """park the current thread (resuming at resume_pc with x0) and run the next runnable one."""
        cur = self.cur
        if self.nested_run is not None and cur is self.nested_run:
            # nested run: park this thread and return to the waiter that started it
            regs = self.save()
            if resume_pc is not None:
                regs[REGS.index(UC_ARM64_REG_PC)] = resume_pc
            if x0 is not None:
                regs[0] = x0 & 0xffffffffffffffff
            if cur['state'] == 'run':
                cur['state'] = 'ready'
            cur['regs'] = regs
            self.emu.uc.reg_write(UC_ARM64_REG_PC, self.park_stub)
            return
        if not presaved:
            regs = self.save()
            if resume_pc is not None:
                regs[REGS.index(UC_ARM64_REG_PC)] = resume_pc
            if x0 is not None:
                regs[0] = x0 & 0xffffffffffffffff
            cur['regs'] = regs
        # age timed waits
        for t in self.threads:
            if t['wait'] and t['wait'][0] == 'timed':
                t['wait'][2] -= 1
        order = self.threads[self.threads.index(cur) + 1:] + self.threads[:self.threads.index(cur) + 1]
        if prefer is not None:
            order = [prefer] + order
        nxt = None
        for t in order:
            if self.runnable(t):
                nxt = t
                break
        if nxt is None:
            # runtime2: nothing else can run -> virtual time advances to the earliest timed-wait deadline
            timed = [t for t in self.threads if t['wait'] and t['wait'][0] == 'timed' and t['state'] not in ('done', 'bounded', 'killed')]
            if timed:
                tt = min(timed, key=lambda x: x['wait'][2])
                tt['wait'][2] = 0
                if self.runnable(tt):
                    nxt = tt
        if nxt is None:
            raise Deadlock(f'no runnable thread (cur={cur["id"]} wait={cur["wait"]})')
        if nxt is not cur and why not in ('spin', 'tick'):
            self.h.log('switch', frm=cur['id'], to=nxt['id'], why=why)
        self.activate(nxt)

    def activate(self, t):
        w = t['wait']
        t['wait'] = None
        if w and w[0] == 'mutex':
            self.mutex[w[1]] = [t['id'], 1]
        if w and w[0] == 'timed':
            t['regs'][0] = 60  # ETIMEDOUT
            if w[3]:
                self.mutex[w[3]] = [t['id'], 1]
        self.cur = t
        self.h.cur[-1] = t['id']
        self.load(t['regs'])
        t['state'] = 'run'

    def yield_syscall(self, why):
        """yield from inside the svc interrupt hook (PC already past the svc)."""
        if self.nested():
            return
        uc = self.emu.uc
        self.cur['yields'] += 1
        t = self.cur
        lim = self.main_budget if t['id'] == 'main' else t.get('budget', self.budget)
        if t['yields'] > lim:
            t['state'] = 'bounded'
            self.h.log('thread_bounded', tid=t['id'], yields=t['yields'], at=why,
                       caller=self.h.sym(self.h.promon_caller() or 0))
            return self.switch(why='bounded')
        self.switch(resume_pc=uc.reg_read(UC_ARM64_REG_PC), x0=0, why=why)

    def yield_(self, why, x0=0, block=None):
        if self.nested():
            self.ret(x0)
            return
        t = self.cur
        t['yields'] += 1
        lim = self.main_budget if t['id'] == 'main' else t.get('budget', self.budget)
        if block is None and t['yields'] > lim:
            t['state'] = 'bounded'
            self.h.log('thread_bounded', tid=t['id'], yields=t['yields'], at=why,
                       caller=self.h.sym(self.h.promon_caller() or 0))
            if t['id'] == 'main':
                raise Deadlock('main budget exhausted')
            return self.switch(why='bounded')
        lr = self.emu.uc.reg_read(UC_ARM64_REG_LR)
        if block:
            t['wait'] = block
        self.switch(resume_pc=lr, x0=x0, why=why)

    # ---- pthread API ------------------------------------------------------------------------------------
    def pthread_create(self, nm):
        emu, h = self.emu, self.h
        tptr, attr, start, arg = (self.arg(i) for i in range(4))
        tid = f'T{len(self.threads)}'
        stack = emu.create_buffer(STACK_SIZE)
        tls = emu.create_buffer(TLS_SIZE + 0x200) + 0x100
        cur_tls = emu.uc.reg_read(UC_ARM64_REG_TPIDRRO_EL0)
        emu.write_bytes(tls - 0x100, bytes(emu.uc.mem_read(cur_tls - 0x100, TLS_SIZE + 0x100)))
        errno = emu.create_buffer(8)
        emu.write_pointer(tls + 8, errno)
        port = self.next_port
        self.next_port += 0x100
        emu.write_u32(tls + 0x18, port)
        pt = emu.create_buffer(0x100)
        regs = self.save()
        regs = [0] * len(REGS)
        regs[0] = arg
        regs[REGS.index(UC_ARM64_REG_SP)] = (stack + STACK_SIZE - 0x100) & ~0xf
        regs[REGS.index(UC_ARM64_REG_PC)] = start
        regs[REGS.index(UC_ARM64_REG_LR)] = self.exit_stub
        regs[REGS.index(UC_ARM64_REG_TPIDRRO_EL0)] = tls
        t = {'id': tid, 'state': 'ready', 'wait': None, 'yields': 0, 'regs': regs, 'start': start, 'arg': arg,
             'port': port, 'pthread': pt, 'start_sym': h.sym(start), 'creator': self.cur['id'],
             'from': h.sym(emu.uc.reg_read(UC_ARM64_REG_LR))}
        self.threads.append(t)
        if tptr:
            emu.write_pointer(tptr, pt)
        h.log('thread_create', tid=tid, start=t['start_sym'], arg=hex(arg), chain=h.chain(6))
        if self.nested() or not self.eager:
            return self.ret(0)
        # the new thread gets the CPU first (runs until it blocks or yields), then the creator resumes
        self.switch(resume_pc=emu.uc.reg_read(UC_ARM64_REG_LR), x0=0, why='spawn', prefer=t)

    def pthread_join(self, nm):
        p = self.arg(0)
        for t in self.threads:
            if t.get('pthread') == p:
                if t['state'] in ('done', 'bounded', 'killed'):
                    return self.ret(0)
                return self.yield_('join', 0, block=['join', t['id']])
        self.ret(3)

    def pthread_exit(self, nm):
        self._finish(self.cur, 'pthread_exit')

    def _on_exit(self, uc, a, sz, ud):
        self._finish(self.cur, 'returned', uc.reg_read(UC_ARM64_REG_X0))

    def _finish(self, t, how, rv=0):
        t['state'] = 'done'
        self.h.log('thread_end', tid=t['id'], how=how, ret=hex(rv))
        self.switch(why='exit')

    def pthread_self(self, nm):
        t = self.cur
        if t['id'] == 'main':
            if t.get('pthread') is None:
                # main pthread_t from chomper
                t['pthread'] = self.emu.read_pointer(self.emu.find_symbol('__main_thread_ptr').address)
            return self.ret(t['pthread'])
        self.ret(t['pthread'])

    def mach_thread_np(self, nm):
        p = self.arg(0)
        for t in self.threads:
            if t.get('pthread') == p or (t['id'] == 'main' and t.get('pthread') is None):
                return self.ret(t['port'])
        self.ret(0)

    def mach_thread_self(self, nm):
        self.ret(self.cur['port'])

    def from_mach(self, nm):
        p = self.arg(0)
        for t in self.threads:
            if t['port'] == p:
                return self.ret(t.get('pthread') or 0)
        self.ret(0)

    def pthread_equal(self, nm):
        self.ret(1 if self.arg(0) == self.arg(1) else 0)

    # ---- mutex / cond -----------------------------------------------------------------------------------
    def mutex_lock(self, nm):
        m = self.arg(0)
        st = self.mutex.get(m)
        me = self.cur['id']
        if st is None or st[0] is None:
            self.mutex[m] = [me, 1]
            if self.nested():
                self._nested_spin_check(m)
            return self.ret(0)
        if st[0] == me or self.nested():
            st[1] += 1
            if self.nested():
                self._nested_spin_check(m)
            return self.ret(0)
        # contended: block, retry the call when the owner releases it
        self.h.log('mutex_wait', m=hex(m), owner=st[0], caller=self.h.sym(self.emu.uc.reg_read(UC_ARM64_REG_LR)))
        self.cur['wait'] = ['mutex', m]
        self.switch(resume_pc=self.emu.uc.reg_read(UC_ARM64_REG_LR), x0=0, why='mutex')

    def mutex_trylock(self, nm):
        m = self.arg(0)
        st = self.mutex.get(m)
        if st is None or st[0] is None:
            self.mutex[m] = [self.cur['id'], 1]
            return self.ret(0)
        self.ret(16)  # EBUSY

    def mutex_unlock(self, nm):
        m = self.arg(0)
        st = self.mutex.get(m)
        if st:
            st[1] -= 1
            if st[1] <= 0:
                self.mutex[m] = [None, 0]
                if not self.nested():
                    for t in self.threads:
                        if t is not self.cur and t['wait'] and t['wait'][0] == 'mutex' and t['wait'][1] == m \
                                and t['state'] not in ('done', 'bounded', 'killed'):
                            # hand the lock to the waiter right away
                            return self.switch(resume_pc=self.emu.uc.reg_read(UC_ARM64_REG_LR), x0=0,
                                               why='unlock-handoff', prefer=t)
        self.ret(0)

    def _release_all(self, m):
        if m in self.mutex:
            self.mutex[m] = [None, 0]

    def cond_wait(self, nm):
        c, m = self.arg(0), self.arg(1)
        if self.nested():
            return self.ret(0)
        self._release_all(m)
        self.yield_('cond_wait', 0, block=['cond', c, m])

    def _nested_spin_check(self, m):
        """runtime2: a creator that cannot be parked (it runs inside a system-library call chain, e.g. a
        NSNotificationCenter dispatch) and polls a start flag under a mutex (newstatex pthread wrapper 0xc9a0c: lock,
        read state, unlock, repeat) would spin forever because its new thread never gets the CPU. On a device the child
        runs concurrently; here the child is run nested once the same lock has been taken 200 times in a row."""
        key = (self.cur['id'], m)
        if getattr(self, '_spin_key', None) != key:
            self._spin_key, self._spin_n = key, 0
        self._spin_n += 1
        if self._spin_n < 200:
            return
        self._spin_n = 0
        cands = [t for t in self.threads if t is not self.cur and t.get('creator') == self.cur['id']
                 and t['state'] not in ('done', 'bounded', 'killed')]
        if cands and not getattr(self, '_spin_logged', None) == (cands[-1]['id'], cands[-1].get('spin_runs', 0)):
            self._spin_logged = (cands[-1]['id'], cands[-1].get('spin_runs', 0))
            self.h.log('spin_candidates', creator=self.cur['id'], newest=cands[-1]['id'], state=cands[-1]['state'],
                       wait=str(cands[-1]['wait']))
        for t in reversed(cands[-1:]):
            if t is not self.cur and t['state'] in ('ready', 'run') and t.get('creator') == self.cur['id'] \
                    and t.get('spin_runs', 0) < 50 and (t['wait'] is None or t['wait'][0] == 'timed'
                                                        or (t['wait'][0] == 'mutex' and t['wait'][1] == m)):
                if t['wait'] and t['wait'][0] == 'timed':
                    t['wait'][2] = 0
                t['nested_done'] = True
                t['spin_runs'] = t.get('spin_runs', 0) + 1
                self.h.log('nested_spin', creator=self.cur['id'], child=t['id'], mutex=hex(m), n=t['spin_runs'])
                held = self.mutex.get(m)
                self.mutex[m] = [None, 0]
                self.run_nested(t, 'creator spins on a mutex in system context')
                self.mutex[m] = held if held else [None, 0]
                return

    def run_nested(self, t, why):
        """run green thread t inside a nested emulation until it parks (yield/block/exit), then come back."""
        if self.nested_run is not None or not self.runnable(t):
            return False
        emu = self.emu
        waiter = self.cur
        ctx = emu.uc.context_save()
        self.nested_run = t
        self.nested_depth = self.depth + 1
        self.h.log('nested_run', tid=t['id'], waiter=waiter['id'], why=why)
        w = t['wait']
        t['wait'] = None
        if w and w[0] == 'mutex':
            self.mutex[w[1]] = [t['id'], 1]
        self.cur = t
        self.h.cur[-1] = t['id']
        t['state'] = 'run'
        try:
            regs = t['regs']
            self.load(regs)
            self.depth += 1
            try:
                emu.uc.emu_start(regs[REGS.index(UC_ARM64_REG_PC)], self.park_stub)
            finally:
                self.depth -= 1
        finally:
            self.nested_run = None
            self.cur = waiter
            self.h.cur[-1] = waiter['id']
            emu.uc.context_restore(ctx)
        return True

    def cond_timedwait(self, nm):
        c, m = self.arg(0), self.arg(1)
        if self.nested():
            # system-context waiter cannot be parked: run the threads it is waiting for nested, then re-check
            for t in list(self.threads):
                if t is not self.cur and t['state'] == 'ready' and t.get('creator') == self.cur['id'] and t['yields'] == 0 \
                        and not t.get('nested_done'):
                    t['nested_done'] = True
                    self._release_all(m)
                    self.run_nested(t, 'creator waits in system context')
                    self.mutex[m] = [self.cur['id'], 1]
                    return self.ret(0)
            return self.ret(60)
        self._release_all(m)
        rec = {}
        ts = self.arg(2)
        if ts:
            try:
                sec, nsec = struct.unpack('<qq', bytes(self.emu.uc.mem_read(ts, 16)))
                rec['abstime'] = [sec, nsec]
                vt = getattr(self.h, 'vt', None)
                if vt:
                    # requested timeout relative to the last virtual-clock value handed to the guest
                    rec['delta_ms'] = round((sec * 10**9 + nsec - vt) / 1e6, 3)
            except Exception:
                pass
        self.h.log('cond_timedwait', c=hex(c), caller=self.h.sym(self.h.promon_caller() or 0), **rec)
        self.yield_('cond_timedwait', 60, block=['timed', c, int(__import__('os').environ.get('RT_TIMED_ROUNDS', '12')), m])

    def _wake(self, c, all_):
        n = 0
        for t in self.threads:
            w = t['wait']
            if w and w[0] in ('cond', 'timed') and w[1] == c:
                m = w[2] if w[0] == 'cond' else w[3]
                t['regs'][0] = 0
                t['wait'] = ['mutex', m] if m else None
                n += 1
                if not all_:
                    break
        return n

    def cond_signal(self, nm):
        self._wake(self.arg(0), False)
        self.ret(0)

    def cond_broadcast(self, nm):
        self._wake(self.arg(0), True)
        self.ret(0)

    def sleep(self, nm):
        t = self.cur
        if nm in ('_sched_yield', '_pthread_yield_np'):
            # spin-wait: does not count as a loop iteration of the thread body
            t['spins'] = t.get('spins', 0) + 1
            if t['spins'] in (1, 10, 100, 1000) or t['spins'] % 10000 == 0:
                self.h.log('spin', fn=nm, n=t['spins'], caller=self.h.sym(self.h.promon_caller() or 0))
            if t['spins'] > 200000:
                return self.yield_(nm, 0)
            if self.nested():
                return self.ret(0)
            return self.switch(resume_pc=self.emu.uc.reg_read(UC_ARM64_REG_LR), x0=0, why='spin')
        caller = self.h.promon_caller() or self.emu.uc.reg_read(UC_ARM64_REG_LR)
        self.h.log('yield', fn=nm, arg=self.arg(0), n=t['yields'] + 1, caller=self.h.sym(caller))
        # runtime2: report_fatal's UI-takeover path polls +[UIApplication sharedApplication] every 100 ms. When that
        # loop runs on the main thread before UIApplicationMain (the +load / early-boot case) it can never end. The
        # harness records the blocked state and, in observation mode, resumes at the caller of report_fatal.
        if t.get('poll_caller') == caller:
            t['poll_n'] = t.get('poll_n', 0) + 1
        else:
            t['poll_caller'], t['poll_n'] = caller, 1
        lim = int(__import__('os').environ.get('RT_POLL_LIMIT', '40'))
        if t['id'] != 'main':
            lim = min(lim, max(2, t.get('budget', self.budget) - 2))
        if t['poll_n'] >= lim and self.h.term_frames.get(t['id']):
            self.h.log('blocked_wait', tid=t['id'], fn=nm, caller=self.h.sym(caller), polls=t['poll_n'],
                       note='report_fatal UI takeover waits for a UIApplication instance that never appears in this context')
            t['poll_n'] = 0
            if self.h.kill(f'blocked in report_fatal wait loop ({t["id"]})'):
                return
        self.yield_(nm, 0)

    def sem_wait(self, nm):
        self.yield_(nm, 0)

    def preemptable(self):
        """only preempt when every frame on the current stack belongs to the protector (or is a thread base):
        a thread that is inside a system-library call (holding objc/CF/malloc locks) is never preempted."""
        uc = self.emu.uc
        h = self.h
        bases = (self.exit_stub, self.idle_stub)
        lr0 = uc.reg_read(UC_ARM64_REG_LR)
        if lr0 not in bases and h.rel(lr0) is None:
            m = h.module_at(lr0)
            if m is not None and m.name not in ('libobjc.A.dylib', 'libdyld.dylib'):
                return False
        fp = uc.reg_read(UC_ARM64_REG_FP)
        for _ in range(64):
            if not fp:
                return True
            try:
                nfp, lr = struct.unpack('<QQ', bytes(uc.mem_read(fp, 16)))
            except Exception:
                return True
            if lr in bases:
                return True
            if h.rel(lr) is None:
                m = h.module_at(lr)
                if m is None:
                    return True       # emulation base (chomper stop address)
                if m.name in ('libobjc.A.dylib', 'libdyld.dylib'):
                    fp = nfp          # +load / dyld callback context: switching is safe (as on a real device)
                    continue
                return False
            if nfp == fp:
                return True
            fp = nfp
        return False

    def preempt(self, pc):
        """time-slice tick (called at private-import stub entry): let another runnable thread run."""
        if self.nested() or not self.preemptable():
            return False
        others = [t for t in self.threads if t is not self.cur and self.runnable(t)]
        if not others:
            return False
        self.switch(resume_pc=pc, why='tick')
        return True

    # ---- main idling ------------------------------------------------------------------------------------
    def idle_main(self, rounds):
        """let background threads run while the main thread sits in its run loop."""
        self.idle_left = rounds
        self.emu.call_address(self.idle_stub)

    def _on_idle(self, uc, a, sz, ud):
        if self.cur['id'] != 'main':
            return
        if self.idle_left <= 0:
            return
        self.idle_left -= 1
        others = [t for t in self.threads if t is not self.cur and self.runnable(t)]
        if not others:
            timed = [t for t in self.threads if t is not self.cur and t['wait'] and t['wait'][0] == 'timed'
                     and t['state'] not in ('done', 'bounded', 'killed')]
            if not timed:
                self.idle_left = 0
                return
            min(timed, key=lambda x: x['wait'][2])['wait'][2] = 0   # run loop idles until the next deadline
        self.switch(resume_pc=self.idle_stub, why='runloop')
