"""SPEC D87: reports of the programs of corpus/calls/build_random.cmd against the values that their source allows.
usage: check_calls_random.py EXE DB DIR...   (the programs are never run). Exit 1 if a report names anything else."""
import bisect, collections, glob, json, os, re, shutil, subprocess, sys
exe, db = map(os.path.abspath, sys.argv[1:3]); bad = 0; tot = collections.Counter()
for d in sys.argv[3:]:
    d = os.path.abspath(d); want = json.load(open(os.path.join(d, 'r.json'))); rep = os.path.join(d, 'rep'); shutil.rmtree(rep, ignore_errors=True)
    subprocess.run([exe, '--db', db, '--json-dir', rep] + glob.glob(os.path.join(d, '*.exe')), capture_output=True)
    for f in glob.glob(os.path.join(rep, '**', '*.json'), recursive=True):
        r = json.load(open(f, encoding='utf-8')); p = r['run_metadata']['input_path']; base, syms = 0, []
        for line in open(p[:-4] + '.map'):
            b = re.search(r'Preferred load address is (\w+)', line)
            if b: base = int(b[1], 16)
            s = re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16}) ', line)
            if s and int(s[2], 16) >= base: syms.append((int(s[2], 16) - base, s[1].lstrip('_')))
        syms.sort(); got = collections.defaultdict(set); c = collections.Counter(); cc = r['canonical']['crypto_calls']; assert not cc['truncated']
        for x in cc['listed']:
            fn = syms[bisect.bisect_right(syms, (x['rva'], '~')) - 1][1]
            if re.fullmatch(r'f\d{3}', fn): got[int(fn[1:])].add((x.get('algorithm'), x.get('key_bits')))
        for i, (api, w) in enumerate(want):
            w = {tuple(x) for x in w}; g = got.get(i, set()) - {(None, None)}
            k = 'WRONG' if g - w else 'all' if g == w else 'some' if g else 'none'; c[k] += 1
            if k == 'WRONG': bad += 1; print('WRONG', p, f'f{i:03d}', api, 'can be', sorted(w, key=str), 'reported', sorted(g, key=str))
        print(os.path.basename(os.path.dirname(p)), os.path.basename(p), dict(c)); tot += c
print(dict(tot)); sys.exit(bad > 0)
