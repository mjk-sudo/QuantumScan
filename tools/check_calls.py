"""SPEC D42: crypto_calls of reports of the programs built by corpus/calls/build.cmd, compared with their source.
usage: corpus\\calls\\build.cmd DIR; quantumscan --json-dir DIR/rep DIR/*.exe; check_calls.py DIR   (the programs are never run)"""
import bisect, glob, json, os, re, sys
d = sys.argv[1]
CHOICE = 39
want = json.load(open(os.path.join(d, 't.json')))
wrap = json.load(open(os.path.join(d, 'w.json')))
bad = 0
for m in sorted(glob.glob(os.path.join(d, '*.map'))):
    name = os.path.basename(m)[:-4]
    base, syms = 0, []
    for line in open(m):
        b = re.search(r'Preferred load address is (\w+)', line)
        if b: base = int(b[1], 16)
        s = re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16}) ', line)
        if s and int(s[2], 16) >= base: syms.append((int(s[2], 16) - base, s[1]))
    syms.sort()
    rep = [json.load(open(f, encoding='utf-8')) for f in glob.glob(os.path.join(d, 'rep', f'*{name}*.json'))]
    assert len(rep) == 1, (name, len(rep))
    cc = rep[0]['canonical']['crypto_calls']
    got = {}
    for c in cc['listed']:
        fn = syms[bisect.bisect_right(syms, (c['rva'], '~')) - 1][1].lstrip('_')
        got.setdefault(fn, []).append((c['api'], c.get('algorithm'), c.get('key_bits')))
    ok = missed = wrong = 0
    for fn, (api, vals) in wrap.items():
        g, w = got.pop(fn, []), [(api, *v) for v in vals]
        if sorted(g, key=str) == sorted(w, key=str): ok += 1
        elif all(x in w or x == (api, None, None) for x in g): missed += 1; print(f'  {name} {fn}: want {w} got {g}')
        else: wrong += 1; print(f'  WRONG {name} {fn}: want {w} got {g}')
    for i, (api, alg, bits) in enumerate(want):
        g, w = got.pop(f'f{i:03d}', []), (api, alg, bits)
        if alg in ('other', 'skip'):
            # not listed when recognised; "undetermined" is a miss, a named algorithm is an error
            if not g: ok += 1
            elif g == [(api, None, None)]: missed += 1; print(f'  {name} f{i:03d}: want {w} got {g}')
            else: wrong += 1; print(f'  WRONG {name} f{i:03d}: want {w} got {g}')
        elif g == [w]: ok += 1
        elif i == CHOICE and sorted(g, key=str) == [(api, 'ECDSA', 256), (api, 'RSA', None)]: ok += 1 # p&1 ? RSA : ECDSA_P256, as two paths
        elif all(x[0] == api and x[1] in (None, alg) and x[2] in (None, bits) for x in g): missed += 1; print(f'  {name} f{i:03d}: want {w} got {g}')
        else: wrong += 1; print(f'  WRONG {name} f{i:03d}: want {w} got {g}')
    wrong += len(got)
    if got: print('  WRONG: calls outside the test functions', got)
    print(f'{name}: {ok} of {len(want) + len(wrap)} as in the source, {missed} missed, {wrong} wrong; counts {[cc[k] for k in ("calls", "public_key", "key_size_only", "other_algorithm", "undetermined")]}')
    bad += wrong
sys.exit(bad != 0)
