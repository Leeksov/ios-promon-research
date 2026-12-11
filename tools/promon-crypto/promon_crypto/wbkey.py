"""AES key extraction from Promon whitebox tables (static, no emulation).

Structure of the whitebox (found on all 7 samples, see research/crypto3/REPORT.md):
  * the lifted block function (decrypt mode) is a straight-line network of table lookups T(off) with
    XOR-affine code between them; header words T(0..364) are XORed in, 16 tables of 256 u32 at 368+1024*k;
  * grouping lookups by data dependency gives 12 levels; each level reads a 16-byte 'real' state, each
    byte twice, through two tables whose indices differ by a build constant (XOR shares of one T-box);
  * per-byte level functions: levels 1 and 12 are GF(2)-affine (input/output encodings, a dummy
    MixColumns pair), levels 2..11 are non-linear -> 10 S-box layers -> AES-128;
  * internal byte encodings are per-byte bijections, which does not matter for a DFA on the last round.

Attack: Piret-Quisquater DFA on the decryption direction. A fault (forced value) on one real state byte
at the input of the second-to-last non-linear level spreads through InvMixColumns to one column; the last
round is InvShiftRows, InvSubBytes, AddRoundKey(rk0), so for each changed plaintext byte j
    S(P_j ^ k_j) ^ S(P'_j ^ k_j) = InvMC[j % 4][i] * e.
Three faults per byte give a unique rk0 (= the AES-128 key). For 12/14 non-linear levels the same
attack is repeated one round earlier after peeling the known round (AES-192/256 supported, untested).
"""
import os, re, struct, collections
from . import aes

IMC = [[0x0e, 0x0b, 0x0d, 0x09], [0x09, 0x0e, 0x0b, 0x0d], [0x0d, 0x09, 0x0e, 0x0b], [0x0b, 0x0d, 0x09, 0x0e]]
TBL0 = 368


class WBNet:
    """Byte-level view of a lifted whitebox block function (src from configs.lift_block)."""

    def __init__(self, block, src, table, rng=os.urandom):
        self.block, self.table, self.rng = block, table, rng
        lines = re.findall(r'^    (t\d+) = (.*)$', src, re.M)
        level = {}; self.lv = []
        for v, e in lines:
            lvl = max([level[d] for d in re.findall(r'\bt\d+\b', e)], default=0)
            if re.match(r'T\(t\d+\)$', e):
                lvl += 1; self.lv.append(lvl)
            elif re.match(r'T\(\d+\)$', e):
                self.lv.append(0)
            level[v] = lvl
        self.nlev = max(self.lv)
        self.pos = collections.defaultdict(list)
        for i, l in enumerate(self.lv):
            self.pos[l].append(i)
        runs = [self.run(self.rng(16))[1] for _ in range(24)]
        self.groups = {}
        for L in range(1, self.nlev + 1):
            P = self.pos[L]; classes = []; used = set()
            for a in range(len(P)):
                if a in used:
                    continue
                cl = [(P[a], 0)]; used.add(a)
                for b in range(a + 1, len(P)):
                    if b in used:
                        continue
                    s = {self.idx(r, P[a]) ^ self.idx(r, P[b]) for r in runs}
                    if len(s) == 1:
                        cl.append((P[b], s.pop())); used.add(b)
                classes.append(cl)
            if len(classes) != 16:
                raise ValueError('level %d: %d state bytes (expected 16)' % (L, len(classes)))
            self.groups[L] = classes

    @staticmethod
    def idx(log, k):
        return ((log[k] - TBL0) % 1024) // 4

    def run(self, b16, over=None):
        over = over or {}
        log = []; t = self.table

        def T(off):
            i = len(log)
            if i in over:
                off = over[i]
            log.append(off)
            return struct.unpack_from('<I', t, off)[0]
        out = self.block(list(b16), T)
        return out.to_bytes(16, 'little'), log

    def force(self, b16, L, p, x):
        """output with level-L state byte p forced to x (all lookups of that byte consistently)."""
        _, log = self.run(b16)
        over = {}
        for k, c in self.groups[L][p]:
            base = log[k] - 4 * self.idx(log, k)
            over[k] = base + 4 * (x ^ c)
        return self.run(b16, over)[0]

    def level_function(self, L, p, b16=bytes(16)):
        """[next-level state or output] as function of state byte p at level L (int per x)."""
        res = []
        _, log = self.run(b16)
        for x in range(256):
            over = {}
            for k, c in self.groups[L][p]:
                over[k] = log[k] - 4 * self.idx(log, k) + 4 * (x ^ c)
            o, lg = self.run(b16, over)
            if L == self.nlev:
                res.append(int.from_bytes(o, 'little'))
            else:
                res.append(int.from_bytes(bytes(self.idx(lg, cl[0][0]) for cl in self.groups[L + 1]), 'little'))
        return res

    def nonlinear_levels(self):
        out = []
        for L in range(1, self.nlev + 1):
            F = self.level_function(L, 0)
            f0 = F[0]
            if not all(F[a ^ b] ^ f0 == F[a] ^ F[b] for a in range(256) for b in (1, 2, 4, 8, 16, 32, 64, 128, 0x5a, 0xc3)):
                out.append(L)
        return out


def _dfa_round(pairs):
    """pairs: list of (P, P') 16-byte outputs (already peeled). Returns 16 candidate sets."""
    cand = [set(range(256)) for _ in range(16)]
    S = aes.SBOX
    for P, Pf in pairs:
        ch = [j for j in range(16) if P[j] != Pf[j]]
        if len(ch) != 4:
            continue
        diff = {}
        for j in ch:
            d = collections.defaultdict(list)
            for k in range(256):
                d[S[P[j] ^ k] ^ S[Pf[j] ^ k]].append(k)
            diff[j] = d
        per = {j: set() for j in ch}
        for i in range(4):
            for e in range(1, 256):
                ks = [diff[j].get(aes.gmul(IMC[j % 4][i], e)) for j in ch]
                if all(ks):
                    for j, kk in zip(ch, ks):
                        per[j].update(kk)
        for j in ch:
            cand[j] &= per[j]
    return cand


def _peel(P, rks):
    s = list(P)
    for rk in rks:
        u = aes._shift([aes.SBOX[a ^ b] for a, b in zip(s, rk)])   # undo ARK, InvSB, InvSR
        s = aes._mix(u, (2, 3, 1, 1))                               # undo InvMC -> next-round domain
    return bytes(s)


def extract_key(block, src, table, faults_per_byte=3, rng=os.urandom, log=None):
    net = WBNet(block, src, table, rng)
    nl = net.nonlinear_levels()
    nr = len(nl)
    if nr not in (10, 12, 14):
        raise ValueError('%d non-linear levels' % nr)
    need = {10: 1, 12: 2, 14: 2}[nr]
    rks = []
    for j in range(need):
        Lf = nl[-2 - j]
        for attempt in range(4):
            pairs = []
            for p in range(16):
                for _ in range(faults_per_byte + attempt):
                    x = rng(16)
                    P = net.run(x)[0]
                    Pf = net.force(x, Lf, p, rng(1)[0])
                    pairs.append((_peel(P, rks), _peel(Pf, rks)))
            cand = _dfa_round(pairs)
            if all(len(c) == 1 for c in cand):
                break
        else:
            raise ValueError('DFA round %d ambiguous: %s' % (j, [len(c) for c in cand]))
        rks.append(bytes(min(c) for c in cand))
    key = rks[0] if nr == 10 else (rks[0] + rks[1][:8] if nr == 12 else rks[0] + rks[1])
    # check: whitebox == AES decrypt on random blocks
    rk = aes.expand_key(key)
    bad = sum(net.run(x)[0] != aes.decrypt_block(rk, x) for x in (rng(16) for _ in range(64)))
    return {'key': key.hex(), 'aes': 'AES-%d' % (8 * len(key)), 'rounds': nr, 'levels': net.nlev,
            'nonlinear_levels': nl, 'fault_level': nl[-2], 'random_block_mismatches': '%d/64' % bad}
