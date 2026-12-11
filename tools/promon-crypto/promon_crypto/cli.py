"""python3 -m promon_crypto <sample|path> [--bundle APP_OR_DIR] -o OUTDIR [--only strings,imports,configs,primitives]"""
import argparse, json, os, re, sys, time, struct, collections
from . import macho, strings, iat, exports, idagen


def _callers(ex, targets):
    t0 = ex.t0
    out = collections.defaultdict(list)
    tg = set(targets)
    for k, u in enumerate(ex.ws):
        if (u & 0xFC000000) == 0x94000000:
            t = t0 + 4 * k + ((((u & 0x3FFFFFF) ^ 0x2000000) - 0x2000000) * 4)
            if t in tg:
                out[t].append(t0 + 4 * k)
    return out


def do_strings(im, outdir, log):
    ex = strings.Extractor(im, log=log)
    res, bad = ex.extract()
    calls = _callers(ex, res.keys())
    out = []
    for root, r in sorted(res.items()):
        b = r['bytes']
        t = strings.text_of(b)
        printable = all(32 <= c < 127 or c in (9, 10, 13) for c in t)
        e = {'root': hex(root), 'node': hex(r['node']), 'length': r['len'], 'hex': b.hex(),
             'nul_terminated': len(t) < len(b), 'mixers': r['mixers'],
             'callsites': [hex(c) for c in calls.get(root, [])]}
        if printable:
            e['kind'] = 'text'
            e['text'] = t.decode('latin-1')
            core = re.sub(r'[^A-Za-z0-9]+', '_', e['text']).strip('_')[:40] or 'empty'
        else:
            e['kind'] = 'binary'
            core = 'bin%d_%s' % (len(b), b[:8].hex())
        e['symbol'] = 'pstr_%s_%x' % (core, root)
        out.append(e)
    summary = {'roots': len(res), 'text': sum(e['kind'] == 'text' for e in out),
               'binary': sum(e['kind'] == 'binary' for e in out), 'unparsed_roots': [hex(b) for b in bad],
               'mixers': {hex(m): {'paths': ex.mixer_src[m][0]} for m in ex.mixer_src}}
    json.dump({'sample': im.name, 'summary': summary, 'strings': out}, open(os.path.join(outdir, 'strings.json'), 'w'), indent=1)
    with open(os.path.join(outdir, 'mixers_lifted.py'), 'w') as f:
        for m, (np_, src) in ex.mixer_src.items():
            f.write('# ---- mixer %#x (%d paths)\n%s\n\n' % (m, np_, src.replace('def f(', 'def mixer_%x(' % m)))
    open(os.path.join(outdir, 'ida_strings.py'), 'w').write(idagen.strings_script(im.name, out))
    log('strings: %(roots)d roots, %(text)d text, %(binary)d binary, unparsed %(unparsed_roots)s' % summary)
    return out


def do_imports(im, outdir, log):
    ex = exports.load()
    r = iat.recover(im, ex)
    iat.annotate_alpha(im, r, ex)
    r['sample'] = im.name
    for st, v in r['stubs'].items():
        v['name'] = iat.stub_name(v) if v['kind'] != 'internal' else v.get('name', 'internal_' + v['target'][2:])
    from . import internal_names
    r['internal_names'] = internal_names.apply(im, r)
    json.dump(r, open(os.path.join(outdir, 'imports.json'), 'w'), indent=1)
    open(os.path.join(outdir, 'ida_imports.py'), 'w').write(idagen.iat_script(im.name, r))
    log('imports: %s' % r['counts'])
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(prog='promon_crypto')
    ap.add_argument('sample')
    ap.add_argument('--bundle', help='.app directory, extracted IPA dir, or .ipa (configs)')
    ap.add_argument('-o', '--out', required=True)
    ap.add_argument('--only', default='strings,imports,configs,primitives')
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    log = lambda *x: print('[promon_crypto]', *x, file=sys.stderr)
    t = time.time()
    im = macho.Image(a.sample)
    only = set(a.only.split(','))
    strs = None
    if 'strings' in only or 'configs' in only:
        strs = do_strings(im, a.out, log)
    if 'imports' in only:
        do_imports(im, a.out, log)
    if 'primitives' in only:
        from . import primitives
        primitives.run(im, a.out, log, strs)
    if 'configs' in only and a.bundle:
        from . import configs
        configs.run(im, a.bundle, a.out, log, strs)
    log('done in %.1fs' % (time.time() - t))
