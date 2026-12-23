"""Compare QuantumScan's .NET call list (SPEC D46) with Microsoft's readers.

usage: python -I tools/check_il.py REPORT_DIR DB.tsv ORACLE.txt...      (oracles: tools/il_oracle.ps1)
Per file: the number of readable bodies, the number of calls to public-key members, and every listed call
(address, member, algorithm, calling method, key size). The key size rule is written again here, from the two
instructions before the call that the oracle prints; a size that only the oracle's text shows is counted, not an error,
because the oracle does not look at branches. Files are only read. Exit 1 on any difference."""
import collections, glob, json, os, re, sys
S = 'System.Security.Cryptography.'
BC = 'Org.BouncyCastle.'
PAIR = {'RSA': 'RSA', 'RSASSA-PSS': 'RSA', 'DSA': 'DSA', 'DH': 'FFDH', 'DIFFIEHELLMAN': 'FFDH', 'EC': 'EC_UNSPECIFIED', 'ECDH': 'ECDH', 'ECDHC': 'ECDH',
        'ECDSA': 'ECDSA', 'ED25519': 'ED25519', 'X25519': 'X25519'}
alg = {p[5]: p[2] for p in (l.rstrip('\n').split('\t') for l in open(sys.argv[2], encoding='utf-8')) if len(p) > 5 and p[1] == 'clrtype'}
NAMES = {'RSA': 'RSA', 'DSA': 'DSA', 'ECDsa': 'ECDSA', 'ECDsaCng': 'ECDSA', 'ECDH': 'ECDH', 'ECDiffieHellman': 'ECDH', 'ECDiffieHellmanCng': 'ECDH'}
CNG = {'RSA': ('RSA', 0), 'RSA_SIGN': ('RSA', 0), 'DH': ('FFDH', 0), 'DSA': ('DSA', 0), 'ECDSA': ('ECDSA', 0), 'ECDH': ('ECDH', 0),
       **{f'{a}_P{b}': (a, b) for a in ('ECDSA', 'ECDH') for b in (256, 384, 521)}}


def expect(t, member, p1, p2):
    """(algorithm, size) or None"""
    def const(x):
        m = re.fullmatch(r'ldc\.i4(?:\.s)? (-?\d+)', x)
        return int(m[1]) if m and 128 <= int(m[1]) <= 65535 else 0
    text = p1[6:] if p1.startswith('ldstr ') else ''
    if t.startswith(BC):
        up = text.upper()
        if t == BC + 'Security.GeneratorUtilities' and member == 'GetKeyPairGenerator': return (PAIR[up], 0) if up in PAIR else None
        if t == BC + 'Security.AgreementUtilities' and member in ('GetBasicAgreement', 'GetRawAgreement'):
            return (PAIR[up], 0) if up in ('DH', 'DIFFIEHELLMAN', 'ECDH', 'ECDHC', 'X25519') else None
        if t == BC + 'Security.CipherUtilities' and member == 'GetCipher': return ('RSA', 0) if up.split('/')[0] == 'RSA' else None
        if t == BC + 'Security.SignerUtilities' and member == 'GetSigner':
            m = re.fullmatch(r'(?:RAW|NONEWITH|[\w()-]+WITH|[\w-]+/)?(RSA|DSA|ECDSA|ED25519)(?:CTX|PH|ENCRYPTION|ANDMGF1|/PSS|SSA-PSS|PSS|WITH[\w-]+)?', up)
            return (m[1], 0) if m else None
        if t not in alg: return None
        if member == '.ctor' and t.endswith('.RsaKeyGenerationParameters'): return alg[t], const(p2)
        return alg[t], const(p2) if member == 'Init' and p1 == 'newobj ' + BC + 'Crypto.KeyGenerationParameters' else 0
    if t in alg:
        n = 0
        if member in ('.ctor', 'Create', 'set_KeySize'): n = const(p1) or (const(p2) if member == '.ctor' else 0)
        return alg[t], n
    if t == S + 'CngAlgorithm':
        if member == '.ctor': return CNG.get(text)
        m = re.fullmatch(r'get_(Rsa|ECDsa|ECDiffieHellman)(?:P(\d+))?', member)
        return ({'Rsa': 'RSA', 'ECDsa': 'ECDSA', 'ECDiffieHellman': 'ECDH'}[m[1]], int(m[2] or 0)) if m else None
    if t == S + 'ECCurve/NamedCurves':
        m = re.match(r'get_(?:nistP|brainpoolP)(\d+)', member)
        return ('EC_UNSPECIFIED', int(m[1])) if m else None
    if (t, member) in ((S + 'AsymmetricAlgorithm', 'Create'), (S + 'CryptoConfig', 'CreateFromName')):
        a = NAMES.get(re.sub('^' + re.escape(S), '', text or (p2[6:] if p2.startswith('ldstr ') else '')))
        return (a, 0) if a else None
    return None


reports = {}
for f in glob.glob(os.path.join(sys.argv[1], '**', '*.json'), recursive=True):
    r = json.load(open(f, encoding='utf-8'))
    reports[r['run_metadata']['input_path'].lower()] = r['canonical']
files, cur, n, bad = [], None, collections.Counter(), 0
for o in sys.argv[3:]:
    for line in open(o, encoding='utf-8-sig'):
        p = line.rstrip('\r\n').split('\t')
        if p[0] in 'FNE': cur = (p, []); files.append(cur)
        elif p[0] == 'C': cur[1].append(p)
for p, calls in files:
    r = reports.get(p[1].lower())
    if r is None: n['no report'] += 1; continue
    mc = r.get('managed_code')
    if p[0] != 'F':
        n['no metadata' if p[0] == 'N' else 'refused by the reference'] += 1
        if p[0] == 'N' and mc: bad += 1; print('DIFF', p[1], 'no metadata by the reference')
        continue
    if r['result'] == 'UNSUPPORTED': n['not supported (' + str(r.get('result_reason')) + ')'] += 1; continue
    n['files'] += 1
    if not mc: bad += 1; print('DIFF', p[1], 'no managed_code'); continue
    want = {}
    for c in calls:
        e = expect(c[2], c[3], *(c + ['', ''])[5:7])
        if e: want[int(c[1]), c[4]] = (re.split(r'[./]', c[2])[-1] + '::' + c[3], *e, c[4])
    n['bodies'] += int(p[2]); n['calls'] += len(want); n['bad bodies'] += int(p[3])
    err = []
    if (mc['bodies'], mc['undecodable']) != (int(p[2]), int(p[3])): err.append(('bodies', mc['bodies'], mc['undecodable'], 'want', p[2], p[3]))
    if not mc['truncated'] and mc['calls'] != len(want): err.append(('calls', mc['calls'], 'want', len(want)))
    for c in mc['listed']:
        w = want.get((c['rva'], c.get('method'))) or next((v for k, v in want.items() if k[0] == c['rva'] and 'method' not in c), None)
        if not w or (c['calls'], c['algorithm']) != w[:2]: err.append((c, 'want', w)); continue
        n['listed'] += 1
        if c.get('key_bits', 0) == w[2]: n['with size'] += w[2] != 0
        elif 'key_bits' not in c: n['size only in the reference text'] += 1; print('  size not claimed:', os.path.basename(p[1]), c, w)
        else: err.append((c, 'want', w))
    if err: bad += 1; print('DIFF', p[1], *err[:3])
print('check_il:', dict(n), 'files that differ:', bad)
sys.exit(1 if bad or not n['files'] else 0)
