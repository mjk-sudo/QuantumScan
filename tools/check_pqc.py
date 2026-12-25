"""Independent check of pqc_assessment (SPEC D30): recompute roles, curve parameters,
IR 8547 listing and dates from each report's canonical part with its own tables, and compare.
Usage: python -I tools/check_pqc.py REPORT_DIR..."""
import json, sys, glob, os
BP = {f'brainpoolP{b}{k}': s for b, s in ((256, 128), (320, 128), (384, 192), (512, 256)) for k in ('r1', 't1')} # SPEC D48
P = {'P-192': 80, 'SM2': 128, 'Curve448': 224, 'edwards448': 224, 'P-224': 112, 'secp256k1': 128, **BP, 'P-256': 128, 'P-384': 192, 'P-521': 256, 'Curve25519': 128, 'edwards25519': 128}
RULE_PARAM = {**{r: 'P-256' for r in (105, 108, 212, 312)}, **{r: 'P-384' for r in (106, 109, 213, 313)},
              **{r: 'P-521' for r in (107, 110, 214, 314)}, **{r: 'Curve25519' for r in (240, 400, 401, 402, 403, 404, 405, 410, 411)},
              241: 'edwards25519', 420: 'edwards25519', 2120: 'Curve25519'}
# SPEC D62: rule 2000 + 10 * curve + number; brainpool r1 and t1 share p and n, so those two name no curve
for i, c in enumerate(['P-224', 'P-256', 'P-384', 'P-521', 'secp256k1', *(f'brainpoolP{b}r1' for b in (256, 320, 384, 512)), 'Curve25519']):
    for k in range(10):
        if not (5 <= i <= 8 and k < 2): RULE_PARAM[2000 + 10 * i + k] = c
RULE_PARAM.update({215: 'P-224', 216: 'P-192', 217: 'secp256k1', 218: 'SM2', 219: 'SM2', 242: 'Curve448', 243: 'edwards448', 421: 'edwards448', 2151: 'edwards448', 2152: 'edwards448', 2153: 'edwards448'}) # SPEC D72
RULE_PARAM.update({250 + i: f'brainpoolP{b}{k}' for i, (b, k) in enumerate((b, k) for b in (256, 320, 384, 512) for k in ('r1', 't1'))})
RULE_PARAM.update({k: 'SM2' for k in range(2130, 2140)} | {k: 'P-192' for k in range(2140, 2150)})
SIG = {219, 243, 421, 2151, 2152, 2153, 111, 202, 203, 302, 303, 105, 106, 107, 220, 221, 222, 320, 321, 322, 241, 420, 1010, *range(2110, 2116)}
KE = {242, 201, 301, 108, 109, 110, 211, 311, 230, 330, 240, 410, 411, 2120}
ALG = {'RSA': ('SK', 1), 'FFDH': ('K', 1), 'DSA': ('S', 0), 'ECDSA': ('S', 1), 'ECDH': ('K', 1),
       'EC_UNSPECIFIED': ('SK', 1), 'X25519': ('K', 0), 'ED25519': ('S', 1), 'CURVE25519_UNSPECIFIED': ('SK', 0), 'X448': ('K', 0), 'ED448': ('S', 1)}
ORDER = ['P-256', 'P-384', 'P-521', 'Curve25519', 'edwards25519', 'Curve448', 'edwards448', 'secp256k1', *BP, 'P-224', 'P-192', 'SM2']
def roles(s): return [x for c, x in (('S', 'digital signature'), ('K', 'key establishment')) if c in s]
bad = n = 0
for d in sys.argv[1:]:
    for f in sorted(glob.glob(os.path.join(d, '*.json'))):
        r = json.load(open(f, encoding='utf-8'))
        if 'canonical' not in r: continue
        c = r['canonical']; ev = {e['id']: e for e in c['evidence']}; pa = r.get('pqc_assessment')
        if pa is None: print('NO ASSESSMENT', f); bad += 1; continue
        got = {x['finding']: x for x in pa['findings']}
        for fd in c['findings']:
            n += 1; a = got.get(fd['id']); al = ALG.get(fd['algorithm'])
            if al is None:
                if 'note' not in a: print('unknown alg without note', f, fd['id']); bad += 1
                continue
            rules = [ev[i]['rule']['id'] for i in fd['evidence'] if i in ev]
            evr = ('S' if any(x in SIG for x in rules) else '') + ('K' if any(x in KE for x in rules) else '')
            evr = ''.join(ch for ch in evr if ch in al[0])
            cnt = {}
            for x in rules:
                if x in RULE_PARAM: cnt[RULE_PARAM[x]] = cnt.get(RULE_PARAM[x], 0) + 1
            for i in fd['evidence']:
                x = ev.get(i, {}).get('key_curve')
                if x: cnt[x] = cnt.get(x, 0) + 1
            want_p = [(k, P[k], cnt[k]) for k in ORDER if k in cnt]
            k = fd['param']
            CURVE = {('ED25519', 255): 'edwards25519', ('X25519', 255): 'Curve25519', ('ED448', 448): 'edwards448', ('X448', 448): 'Curve448'}
            if k and fd['algorithm'] in ('EC_UNSPECIFIED', 'ECDSA', 'ECDH'):
                if {ev[i]['key_bits'] for i in fd['evidence']} != {k} or not all('key_curve' in ev[i] for i in fd['evidence']): print('KEY CURVE', f, fd['id']); bad += 1
            elif (fd['algorithm'], k) in CURVE: # SPEC D43
                want_p.append((CURVE[fd['algorithm'], k], P[CURVE[fd['algorithm'], k]], len(fd['evidence'])))
                if {ev[i]['key_bits'] for i in fd['evidence']} != {k}: print('KEY BITS', f, fd['id']); bad += 1
            elif k: # SPEC D36, SP 800-57 Pt1 r5 Table 2
                rows = {1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256}
                low = [v for r, v in rows.items() if r <= k]
                want_p.append(({'FFDH': 'DH'}.get(fd['algorithm'], fd['algorithm']) + f'-{k}', low[-1] if low else 80, len(fd['evidence'])))
                rel = None if k in rows else 'at least' if low else 'at most'
                if a['parameters'][-1].get('strength_relation') != rel: print('RELATION', f, fd['id']); bad += 1
                if {ev[i]['key_bits'] for i in fd['evidence']} != {k}: print('KEY BITS', f, fd['id']); bad += 1
            have_p = [(p['name'], p['classical_security_bits'], p['evidence_items']) for p in a['parameters']]
            nist = a['nist_ir_8547']
            low_key = (fd['algorithm'] in ('RSA', 'DSA', 'FFDH') and 0 < k < 2048) or (len(want_p) == 1 and want_p[0][1] < 112) # below 112 bits: SP 800-57 Pt1 r5 Table 4, not in IR 8547 Tables 2/4
            want_years = (2030, 2035) if al[1] and not low_key else (None, None)
            errs = []
            if a['roles'] != roles(al[0]): errs.append('roles')
            if a['roles_evidenced'] != roles(evr): errs.append('roles_evidenced')
            if have_p != want_p: errs.append(f'params {have_p} != {want_p}')
            if ('already_disallowed' in a) != low_key or nist['listed'] != (bool(al[1]) and not low_key) or (nist['deprecated_after'], nist['disallowed_after']) != want_years: errs.append('nist')
            if ('K' in al[0]) != any(s.startswith('ML-KEM') for s in a['replace_with']): errs.append('ML-KEM')
            if ('S' in al[0]) != any(s.startswith('ML-DSA') for s in a['replace_with']): errs.append('ML-DSA')
            if errs: bad += 1; print('MISMATCH', os.path.basename(f), fd['id'], fd['algorithm'], errs)
print(f'{n} findings checked, {bad} mismatches')
sys.exit(1 if bad else 0)
