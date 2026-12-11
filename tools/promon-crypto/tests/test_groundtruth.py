"""Compare the static toolkit with EMULATION ground truth (research aid; Unicorn is used only here).

  python3 tests/test_groundtruth.py [sample ...]   -> prints a table, writes tests/results.json
Requires: unicorn, the toolkit outputs in ../out/<sample>/ (run `python3 -m promon_crypto` first).
"""
import sys, os, json, random, struct, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))            # research/crypto
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
from promon_crypto import macho, configs, strings as S, iat as I, lift
import pimg, pemu, gt_iat
from unicorn.arm64_const import UC_ARM64_REG_X0

SAMPLES = ['laserx', 'scrollx', 'magicx', 'reefx', 'soilx', 'mobileappx', 'newstatex']
INTEG = os.path.join(os.environ.get('PROMON_RESEARCH', 'research'), 'rasp-integrity/work')
DEOB = os.environ.get('PROMON_DEOB', 'samples_deob')


def t_strings(s, out):
    mine = {x['root']: x for x in json.load(open(os.path.join(out, 'strings.json')))['strings']}
    r = {}
    p = os.path.join(INTEG, 'strings_%s.json' % s)
    if os.path.exists(p):
        g = json.load(open(p)); ok = bad = miss = 0
        for w, v in g.items():
            m = mine.get(v['inner'])
            if not m:
                miss += 1; continue
            th = v['text'].encode('latin-1') if v['text'] is not None else bytes.fromhex(v['hex'])
            ok += bytes.fromhex(m['hex']).rstrip(b'\0') == th.rstrip(b'\0')
            bad += bytes.fromhex(m['hex']).rstrip(b'\0') != th.rstrip(b'\0')
        r['vs_emulated_wrappers'] = {'gt': len(g), 'match': ok, 'diff': bad, 'missing': miss, 'static_extra': len(mine) - ok - bad}
    p = os.path.join(DEOB, '%s.deob.deob.json' % s)
    if os.path.exists(p):
        g = json.load(open(p))['strings']; ok = bad = 0; notroot = 0
        for k, v in g.items():
            m = mine.get('0x' + k)
            if not m:
                notroot += 1; continue
            if S.text_of(bytes.fromhex(m['hex'])).decode('latin-1') == v['text']:
                ok += 1
            else:
                bad += 1
        r['vs_promon_deob'] = {'gt': len(g), 'match': ok, 'diff': bad, 'deob_entries_not_roots(garbage)': notroot}
    p = os.path.join(os.environ.get('PROMON_RESEARCH', 'research'), 'rasp-detectors/work/%s/strings_emu.json' % s)
    if os.path.exists(p):
        g = json.load(open(p)); texts = set()
        for x in mine.values():
            b = bytes.fromhex(x['hex']); texts.add(b.split(b'\0')[0].decode('latin-1')); texts.add(b.decode('latin-1'))
        r['vs_detectors_emu_strwrap'] = {'gt': len(g), 'covered': sum(v in texts for v in g.values())}
    # mixers: lifted vs unicorn
    im = macho.Image(s); e = pemu.Emu(pimg.Image(s))
    ex = S.Extractor(im)
    mix = sorted({int(m, 16) for x in mine.values() for m in x['mixers']})
    bad = 0; n = 0
    for m in mix:
        f = ex.mixer(m)
        for _ in range(200):
            k = random.randrange(256); k = k | 0xffffff00 if (k & 0x80 and random.random() < .5) else k
            p_ = random.randrange(4096)
            n += 1
            bad += (f(k, p_) & 0xff) != (e.call(m, (k, p_)) & 0xff)
    r['mixers'] = {'count': len(mix), 'tests': n, 'mismatch': bad}
    return r


def t_imports(s, out):
    gt = os.path.join(ROOT, 'groundtruth', 'iat_%s.json' % s)
    if not os.path.exists(gt):
        json.dump(gt_iat.run(s), open(gt, 'w'), indent=1)
    g = json.load(open(gt)); mine = json.load(open(os.path.join(out, 'imports.json')))['stubs']
    bad = 0
    for st, v in g['stubs'].items():
        m = mine[st]
        bad += not ((v['kind'] == 'internal' and m['kind'] == 'internal' and v['target'] == m['target']) or
                    (v['kind'] == 'import' and m['kind'] == 'import' and v['symbol'] == m['symbol']) or
                    (v['kind'] == 'resolved' and m['kind'] == 'by_name' and v['name'] == m['symbol']))
    return {'gt': len(g['stubs']), 'mismatch': bad, 'gt_counts': g['counts']}


def t_configs(s, out):
    r = {}
    summ = json.load(open(os.path.join(out, 'configs', 'summary.json')))
    p = os.path.join(INTEG, 'bi_%s.json' % s)
    if os.path.exists(p):
        g = json.load(open(p))['cipher']
        r['bi_key_vs_emulation'] = (summ['bi.txt']['key'] == g['key'] and summ['bi.txt']['nonce'] == g['nonce'])
    # whitebox block function + table generator vs unicorn
    im = macho.Image(s); pim = pimg.Image(s)
    cfg = summ.get('config-encrypt.txt')
    if isinstance(cfg, dict):
        tbl = open(os.path.join(out, 'configs', 'whitebox_table.bin'), 'rb').read()
        ns = {}; exec(open(os.path.join(out, 'configs', 'whitebox_block.py')).read(), ns)
        wb = configs.Whitebox(ns['block'], tbl)
        e = pemu.Emu(pim)
        TB = e.malloc(len(tbl)); IN = e.malloc(16); OUT = e.malloc(16)
        e.uc.mem_write(TB, tbl)
        bad = 0
        for _ in range(100):
            b = bytes(random.randrange(256) for _ in range(16))
            e.uc.mem_write(IN, b)
            e.call(int(cfg['block'], 16), (0, IN, OUT, TB))
            bad += e.rd(OUT, 16) != wb.dec_block(b)
        r['whitebox_block_vs_unicorn'] = {'tests': 100, 'mismatch': bad}
        # table generator under unicorn (ctor hooked)
        gen = int(cfg['generator'], 16)
        gens = [g for g in configs.find_table_generators(im) if g['generator'] == gen]
        e2 = pemu.Emu(pim); S_ = e2.slide
        sp = gt_iat.find_syscall_ptr(pim)
        e2.uc.mem_write(sp + S_, struct.pack('<Q', pemu.SYSC))
        cap = {}

        def h(emu):
            cap['d'] = emu.rd(emu.x(1), emu.x(2)); emu.ret_from(0)
        for a in [gens[0]['ctor']] + gens[0]['thunks']:
            e2.hook_addr(a, h)
        # private stubs: fill slots with the statically recovered targets so calls work
        ia = json.load(open(os.path.join(out, 'imports.json')))['stubs']
        for st, v in ia.items():
            if v['kind'] == 'internal':
                e2.uc.mem_write(int(v['slot'], 16) + S_, struct.pack('<Q', int(v['target'], 16) + S_))
            elif v['kind'] == 'import':
                e2.uc.mem_write(int(v['slot'], 16) + S_, struct.pack('<Q', e2.rd64(int(v['got'], 16) + S_)))
        try:
            e2.call(gen, [e2.malloc(0x100)] * 8, count=50_000_000)
        except Exception as ex:
            r['table_generator_unicorn_error'] = str(ex)
        r['table_generator_vs_unicorn'] = (cap.get('d') == tbl) if 'd' in cap else 'not reached'
    r['config_records'] = cfg['records'] if isinstance(cfg, dict) else cfg
    return r


def main(samples):
    res = {}
    for s in samples:
        out = os.path.join(ROOT, 'out', s)
        t = time.time()
        res[s] = {'strings': t_strings(s, out), 'imports': t_imports(s, out), 'configs': t_configs(s, out)}
        print(s, json.dumps(res[s]), '%.0fs' % (time.time() - t), flush=True)
    json.dump(res, open(os.path.join(HERE, 'results.json'), 'w'), indent=1)


if __name__ == '__main__':
    random.seed(1)
    main(sys.argv[1:] or SAMPLES)
