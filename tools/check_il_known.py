"""corpus/dotnet/*.cs against QuantumScan's reports (SPEC D46, D47). usage: python -I tools/check_il_known.py T.cs REPORT.json..."""
import json, re, sys
want = {}
for name in re.findall(r'static void (\w+)\(', open(sys.argv[1], encoding='utf-8').read()):
    m = re.fullmatch(r'(None|[A-Z][A-Z0-9_]*?)(?:_(\d+))?_\d+', name)
    if m: want[name] = [] if m[1] == 'None' else [(m[1], int(m[2]))]
bad = 0
for f in sys.argv[2:]:
    mc, got = json.load(open(f, encoding='utf-8'))['canonical']['managed_code'], {}
    for c in mc['listed']: got.setdefault(c['method'].split('::')[1], []).append((c['algorithm'], c.get('key_bits', 0)))
    wrong = [(n, w, got.get(n, [])) for n, w in want.items() if got.get(n, []) != w] + [(n, 'nothing', g) for n, g in got.items() if n not in want]
    bad += len(wrong)
    print(f"{f.split('/')[-1]}: {len(want) - len(wrong)} of {len(want)} as in the source, {mc['undecodable']} bodies not decoded")
    for w in wrong: print('  WRONG', *w)
sys.exit(1 if bad or not want else 0)
