"""SPEC D42: every listed call that names an algorithm or a size, checked again from dumpbin's disassembly.
usage: check_calls_real.py REPORT_DIR DUMPBIN [max calls]
Independent of the scanner: the argument is traced backwards in the disassembly TEXT (the scanner decodes and
goes forwards), then the string or number is read from the file with a separate section lookup."""
import glob, json, os, random, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
R = {}
for n, l, w, b in [('rax','eax','ax','al'),('rcx','ecx','cx','cl'),('rdx','edx','dx','dl'),('rbx','ebx','bx','bl'),('rsi','esi','si','sil'),('rdi','edi','di','dil'),('rbp','ebp','bp','bpl')]:
    for x in (n, l, w, b): R[x] = n
for i in range(8, 16):
    for s in ('', 'd', 'w', 'b'): R[f'r{i}{s}'] = f'r{i}'
ALG = {'RSA':'RSA','RSA_SIGN':'RSA','DH':'FFDH','DSA':'DSA','ECDSA':'ECDSA','ECDH':'ECDH','ECDSA_P256':'ECDSA','ECDSA_P384':'ECDSA','ECDSA_P521':'ECDSA','ECDH_P256':'ECDH','ECDH_P384':'ECDH','ECDH_P521':'ECDH',
       'RSAPUBLICBLOB':'RSA','RSAPRIVATEBLOB':'RSA','RSAFULLPRIVATEBLOB':'RSA','CAPIPUBLICBLOB':'RSA','CAPIPRIVATEBLOB':'RSA','DHPUBLICBLOB':'FFDH','DHPRIVATEBLOB':'FFDH','DSAPUBLICBLOB':'DSA','DSAPRIVATEBLOB':'DSA',
       'ECCPUBLICBLOB':'EC_UNSPECIFIED','ECCPRIVATEBLOB':'EC_UNSPECIFIED','ECCFULLPUBLICBLOB':'EC_UNSPECIFIED','ECCFULLPRIVATEBLOB':'EC_UNSPECIFIED','CAPIDHPUBLICBLOB':'FFDH','CAPIDHPRIVATEBLOB':'FFDH',
       'CAPIDSAPUBLICBLOB':'DSA','CAPIDSAPRIVATEBLOB':'DSA','V2CAPIDSAPUBLICBLOB':'DSA','V2CAPIDSAPRIVATEBLOB':'DSA'}
IDARG = {'BCryptOpenAlgorithmProvider': 1, 'NCryptCreatePersistedKey': 2, 'NCryptImportKey': 2, 'BCryptImportKeyPair': 2, 'CryptGenKey': 1, 'BCryptGenerateKeyPair': 0}
SIZEARG = {'BCryptGenerateKeyPair': 2, 'CryptGenKey': 2, 'NCryptSetProperty': 2, 'BCryptSetProperty': 2}
CAPI = {0x2400:'RSA',0xa400:'RSA',0x2200:'DSA',0xaa01:'FFDH',0xaa02:'FFDH',0xaa05:'ECDH',0xae06:'ECDH',0x2203:'ECDSA'}
HANDLE = {0xe1:'RSA',0xf1:'ECDSA',0x281:'FFDH',0x291:'ECDH',0x2a1:'ECDH',0x2b1:'ECDH',0x2c1:'ECDH',0x2d1:'DSA',0x2e1:'ECDSA',0x2f1:'ECDSA',0x301:'ECDSA',0x311:'RSA'}

def pe(b):
    p = struct.unpack_from('<I', b, 60)[0]; n, o = struct.unpack_from('<H', b, p + 6)[0], struct.unpack_from('<H', b, p + 20)[0]
    m = struct.unpack_from('<H', b, p + 24)[0]
    base = struct.unpack_from('<Q', b, p + 48)[0] if m == 0x20b else struct.unpack_from('<I', b, p + 52)[0]
    return m == 0x20b, base, [struct.unpack_from('<IIII', b, p + 24 + o + 40 * i + 8) for i in range(n)]
def off(secs, rva):
    for vs, va, rs, ro in secs:
        if va <= rva < va + rs: return ro + rva - va
def num(t): return int(t.rstrip('h'), 16)
def wide(b, secs, base, va):
    o = off(secs, va - base); s = ''
    while o and b[o:o + 2] != b'\0\0' and len(s) < 40: s += b[o:o + 2].decode('utf-16le', 'replace'); o += 2
    return s

def trace64(ins, reg):  # value of reg before ins[-1]: number or text of the operand
    for op, a in reversed(ins[:-1]):
        p = a.split(',', 1)
        if op in ('call',) and reg in ('rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'): return None
        if op in ('cmp', 'test', 'nop', 'push') or op[0] == 'j' or R.get(p[0]) != reg: continue
        if op == 'xor' and p[0] == p[1]: return 0
        if op == 'lea' and re.fullmatch(r'\[[0-9A-F]+h\]', p[1]): return num(p[1][1:-1])
        if op == 'lea': return p[1]
        if op == 'mov' and re.fullmatch(r'[0-9A-F]+h?', p[1]): return num(p[1])
        if op == 'mov' and p[1] in R: i = ins.index((op, a)); return trace64(ins[:len(ins) - 1 - ins[::-1].index((op, a)) + 1], R[p[1]])
        return ('?', op, a)
def pushes(ins, k):     # k-th argument of a 32-bit call: the k-th push from the end
    seen = 0
    for i in range(len(ins) - 2, -1, -1):
        op, a = ins[i]
        if op == 'call': return None
        if op == 'push':
            if seen == k:
                if re.fullmatch(r'(offset )?[0-9A-F]+h?', a): return num(a.replace('offset ', ''))
                return trace64(ins[:i + 1], R.get(a)) if a in R else ('?', op, a)
            seen += 1

def one(job):
    path, c, dumpbin = job
    b = open(path, 'rb').read(); is64, base, secs = pe(b); at = base + c['rva']
    ins = []
    for back in range(160, 100, -1): # a start that decodes into the call
        t = subprocess.run([dumpbin, '-nologo', '-disasm:nobytes', f'-range:0x{at - back:X},0x{at + 8:X}', path], capture_output=True, text=True).stdout
        rows = re.findall(r'^\s+([0-9A-F]{8,16}): (\w+)\s*(.*?)\s*$', t, re.M)
        i = next((i for i, r in enumerate(rows) if int(r[0], 16) == at), -1); rows = rows[:i + 1]
        if rows and rows[-1][1] in ('call', 'jmp'):
            ins = [(o, re.sub(r'\b(qword|dword|word|byte) ptr ', '', a)) for _, o, a in rows]; break
    if not ins: return 'no disassembly', path, c, ''
    arg = lambda k: trace64(ins, ['rcx', 'rdx', 'r8', 'r9'][k]) if is64 else pushes(ins, k)
    seen = []
    if 'algorithm' in c:
        v = arg(IDARG[c['api']])
        if c['api'] == 'BCryptImportKeyPair' and arg(0) in HANDLE: v = arg(0)
        got = CAPI.get(v) if c['api'] == 'CryptGenKey' else HANDLE.get(v) if isinstance(v, int) and v < 0x1000 else ALG.get(wide(b, secs, base, v)) if isinstance(v, int) else None
        seen.append((got == c['algorithm'], 'algorithm', v if not isinstance(v, int) else hex(v), got))
    if 'key_bits' in c and c['api'] in SIZEARG:
        v = arg(SIZEARG[c['api']])
        if 'SetProperty' in c['api']:
            if isinstance(v, int): got = struct.unpack_from('<I', b, off(secs, v - base))[0]
            else:
                slot = v[2] if isinstance(v, tuple) else v; got = None
                for o, a in reversed(ins):
                    m = re.fullmatch(r'(\[[^\]]+\]),([0-9A-F]+h?)', a)
                    if o == 'mov' and m and m[1] == slot: got = num(m[2]); break
        else: got = v >> 16 if c['api'] == 'CryptGenKey' and isinstance(v, int) else v
        seen.append((got == c['key_bits'], 'key_bits', v if not isinstance(v, int) else hex(v), got))
    return ('agree' if all(s[0] for s in seen) else 'CHECK'), path, c, seen

def main():
    d, dumpbin = sys.argv[1], sys.argv[2]; top = int(sys.argv[3]) if len(sys.argv) > 3 else 400
    tot, jobs = {}, []
    for f in glob.glob(os.path.join(d, '**', '*.json'), recursive=True):
        r = json.load(open(f, encoding='utf-8')); c = r['canonical'].get('crypto_calls')
        if not c or 'unpacked' in r['canonical']: continue
        for k, v in c.items():
            if isinstance(v, int): tot[k] = tot.get(k, 0) + v
        jobs += [(r['run_metadata']['input_path'], x, dumpbin) for x in c['listed'] if ('algorithm' in x or 'key_bits' in x) and not x.get('followed')] # followed: check_calls_paths.py
    print(tot, 'calls with a claim:', len(jobs), flush=True)
    random.Random(42).shuffle(jobs); n = {}
    with ThreadPoolExecutor(6) as ex:
        for s, p, c, why in ex.map(one, jobs[:top]):
            n[s] = n.get(s, 0) + 1
            if s != 'agree': print(s, os.path.basename(p), 'SysWOW64' if 'SysWOW64' in p else '', hex(c['rva']), c, why)
    print(n)
main()
