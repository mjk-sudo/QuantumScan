"""SPEC D45: every listed call whose value was "followed" through jumps or from a calling function, checked again.
usage: check_calls_paths.py REPORT_DIR DUMPBIN [max megabytes per file]
Independent of the scanner: goes backwards, instruction by instruction, through dumpbin's disassembly TEXT of the
whole file, over jumps, fall-through and direct callers, and collects the constants that reach the argument.
A claim agrees if its algorithm is among them. Memory is assumed to survive calls here, unlike in the scanner.
SPEC D81: goes on into called functions for their results, and from a key handle to the BCryptOpenAlgorithmProvider
calls that write the variable it was read from (import slots are read from the file here).
SPEC D87: a conditional move goes on both ways; OR, AND, ADD, SUB, SHL with a number are applied to what is found before
them; SBB r,r is 0 or -1. Sizes ("key_bits" without an algorithm) are traced to the variable that the call points to."""
import bisect, collections, glob, json, os, re, struct, subprocess, sys
from concurrent.futures import ProcessPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, 'check_calls_real.py'), encoding='utf-8').read().split('def trace64')[0]
exec(src)  # tables (names, constants) and file reading; nothing of the tracing
HEX = r'[0-9A-F]+h?'
def mem(a):  # '[reg+disp]' -> (reg, disp)
    m = re.fullmatch(r'(?:[re]s:|ss:)?\[(\w+)(?:([+-])([0-9A-F]+h?))?\]', a)
    return (R.get(m[1], 'rsp' if m[1] in ('rsp', 'esp') else None), (num(m[3]) if m[3] else 0) * (-1 if m[2] == '-' else 1)) if m else None
def reg(a): return 'rsp' if a in ('rsp', 'esp') else R.get(a)
VOL64 = {'rax', 'rcx', 'rdx', 'r8', 'r9', 'r10', 'r11'}; VOL32 = {'rax', 'rcx', 'rdx'}
def step(loc, op, a, w, is64):  # loc after the instruction -> loc before it, ('=', constant), or None
    p = [x.strip() for x in a.split(',')]; dst = p[0] if p else ''
    s = p[1] if len(p) > 1 else ''
    if loc[0] == 'm' and loc[1] == 'rsp':
        if op == 'push':
            if loc[2] == 0:
                if re.fullmatch(HEX, dst): return '=', num(dst)
                if reg(dst): return ('r', reg(dst))
                m = mem(dst); return ('m', *m) if m and m[0] else None
            return ('m', 'rsp', loc[2] - w)
        if op == 'pop': loc = ('m', 'rsp', loc[2] + w)
        elif op in ('sub', 'add') and reg(dst) == 'rsp' and re.fullmatch(HEX, s): return ('m', 'rsp', loc[2] + num(s) * (-1 if op == 'sub' else 1))
        elif op == 'mov' and reg(dst) == 'rsp': return ('m', reg(s), loc[2]) if reg(s) else None
        elif op == 'lea' and reg(dst) == 'rsp': m = mem(s); return ('m', m[0], m[1] + loc[2]) if m and m[0] else None
        elif op == 'call' and not is64: return ('m', 'rsp', loc[2])
    base = loc[1]
    if op == 'call': return None if base in (VOL64 if is64 else VOL32) else loc
    if op == 'mov' and loc[0] == 'm' and mem(dst) == (loc[1], loc[2]):
        if re.fullmatch(HEX, s): return '=', num(s)
        return ('r', reg(s)) if reg(s) else None
    if op in ('cmp', 'test', 'push', 'nop') or op[0] == 'j' or reg(dst) != base: return loc
    off = loc[2] if loc[0] == 'm' else 0
    if op == 'mov' and reg(s): return ('m', reg(s), off) if loc[0] == 'm' else ('r', reg(s))
    if loc[0] == 'm':
        m = mem(s) if op == 'lea' else None
        if m and m[0]: return ('m', m[0], m[1] + off)
        if op in ('sub', 'add') and re.fullmatch(HEX, s): return ('m', base, off + num(s) * (-1 if op == 'sub' else 1))
        return None
    if op in ('xor', 'sub') and dst == s: return '=', 0
    if op == 'mov' and re.fullmatch(HEX, s): return '=', num(s)
    if op == 'lea' and re.fullmatch(r'\[' + HEX + r'\]', s): return '=', num(s[1:-1])
    if op == 'mov': m = mem(s); return ('m', *m) if m and m[0] else ('g', s) if re.fullmatch(r'(ds:)?\[' + HEX + r'\]', s) else None
    return None
def either(l, op, a):  # l is written here in a way that has several answers: (constants, places before it, (op, number)) or None
    p = [x.strip() for x in a.split(',')]
    if l[0] != 'r' or len(p) < 2 or reg(p[0]) != l[1]: return None
    if op.startswith('cmov'):
        m = mem(p[1]); return [], [l] + ([('r', reg(p[1]))] if reg(p[1]) else [('m', *m)] if m and m[0] else []), None
    if op == 'sbb' and p[0] == p[1]: return [0, 0xFFFFFFFF], [], None
    if op in ('or', 'and', 'add', 'sub', 'shl') and re.fullmatch(HEX, p[1]) and not reg(p[1]):
        k = num(p[1]); return ([0, k] if op == 'and' and k & (k - 1) == 0 else []), [l], (op, k)
def apply(v, ops):
    for op, k in ops: v = {'or': v | k, 'and': v & k, 'add': v + k, 'sub': v - k, 'shl': v << (k & 63)}[op]
    return v & 0xFFFFFFFF if ops else v
def open_slots(b, is64, base, secs):  # addresses of the import slots of BCryptOpenAlgorithmProvider
    p = struct.unpack_from('<I', b, 60)[0]; d = struct.unpack_from('<I', b, p + 24 + (120 if is64 else 104))[0]; w = 8 if is64 else 4; got = set()
    for table, size, ni, ai in ((d, 20, 0, 16), (struct.unpack_from('<I', b, p + 24 + (216 if is64 else 200))[0], 32, 16, 12)):
        while table and off(secs, table) is not None:
            f = struct.unpack_from('<8I' if size == 32 else '<5I', b, off(secs, table)); names, iat = f[ni // 4], f[ai // 4]
            if not iat: break
            o = off(secs, names or iat); k = 0
            while o:
                t = struct.unpack_from('<Q' if is64 else '<I', b, o + k * w)[0]
                if not t: break
                if not t >> (8 * w - 1):
                    q = off(secs, t & 0x7FFFFFFF)
                    if q and b[q + 2:q + 30] == b'BCryptOpenAlgorithmProvider\0': got.add(base + iat + k * w)
                k += 1
            table += size
    return got
def module(job):
    path, calls, dumpbin = job; b = open(path, 'rb').read(); is64, base, secs = pe(b); w = 8 if is64 else 4
    t = subprocess.run([dumpbin, '-nologo', '-disasm:nobytes', path], capture_output=True, text=True, errors='replace').stdout
    A, I, P = [], [], collections.defaultdict(list)
    for m in re.finditer(r'^  ([0-9A-F]{8,16}): (\w+)[ ]*(.*?)[ ]*$', t, re.M):
        a, op, x = int(m[1], 16), m[2], re.sub(r'\b(qword|dword|word|byte) ptr ', '', m[3])
        if op in ('rep', 'repne', 'lock', 'bnd', 'notrack'): op, _, x = x.partition(' '); x = x.strip()
        if (op[0] == 'j' or op == 'call') and re.fullmatch(r'[0-9A-F]{8,16}', x): P[int(x, 16)].append((len(A), op == 'call'))
        A.append(a); I.append((op, x))
    slots = open_slots(b, is64, base, secs)
    def target(a): return int(a, 16) if re.fullmatch(r'[0-9A-F]{8,16}', a) else None
    def at(v): i = bisect.bisect_left(A, v); return i if i < len(A) and A[i] == v else None
    def slot(a): m = re.fullmatch(r'(?:ds:)?\[(' + HEX + r')\]', a); return num(m[1]) if m else None
    thunk = {A[i] for i, (op, a) in enumerate(I) if op == 'jmp' and slot(a) in slots}
    opens = {i for i, (op, a) in enumerate(I) if op == 'call' and (slot(a) in slots or target(a) in thunk)}
    def var(i):  # what the first argument of the opening call i points to: ('m', reg, off) or ('g', address)
        r = 'rcx' if is64 else None
        for j in range(i - 1, max(i - 40, -1), -1):
            op, a = I[j]; p = [x.strip() for x in a.split(',')]
            if r is None:
                if op == 'push':
                    if re.fullmatch('(offset )?' + HEX, p[0]) and not reg(p[0]): return 'g', num(p[0].replace('offset ', ''))
                    r = reg(p[0])
                    if not r: return None
                continue
            if op in ('cmp', 'test', 'push') or op[0] == 'j' or reg(p[0]) != r: continue
            if op == 'lea' and mem(p[1]) and mem(p[1])[0]: return ('m', *mem(p[1]))
            if op == 'lea' and slot(p[1]) is not None: return 'g', slot(p[1])
            if op == 'mov' and re.fullmatch(HEX, p[1]) and not reg(p[1]): return 'g', num(p[1])
            if op == 'mov' and reg(p[1]): r = reg(p[1]); continue
            return None
    V = {i: var(i) for i in opens}
    def rets(v):
        todo, seen, r = [at(v)], set(), []
        while todo and len(seen) < 20000:
            j = todo.pop()
            if j is None or j in seen or j >= len(I): continue
            seen.add(j); op, a = I[j]
            if op == 'ret': r.append(j); continue
            if op[0] == 'j' and target(a) is not None: todo.append(at(target(a)))
            if op not in ('jmp', 'int'): todo.append(j + 1)
        return r
    def size_behind(c, i):  # NCryptSetProperty(.., &variable, 4, ..): the numbers that any instruction of the function stores in the variable
        if 'SetProperty' not in c['api']: return path, c, 'size: other function'
        loc = None; r = 'r8' if is64 else None; k = 0
        for j in range(i - 1, max(i - 60, -1), -1):
            op, a = I[j]; p = [x.strip() for x in a.split(',')]
            if r is None:
                if op == 'push': k += 1; r = reg(p[0]) if k == 3 else None
                if k == 3 and not r: break
                continue
            if op == 'lea' and reg(p[0]) == r: loc = p[1]; break
        if not loc: return path, c, 'size: not traced'
        got = {num(a.split(',')[1]) for op, a in I[max(i - 1500, 0):i] if op == 'mov' and a.startswith(loc + ',') and re.fullmatch(HEX, a.split(',')[1])}
        return path, c, 'agree' if c['key_bits'] in got else 'NOT CONFIRMED', sorted(got)
    ARG1 = ('r', 'rdx') if is64 else ('m', 'rsp', 4)
    out = []
    for c in calls:
        i = bisect.bisect_left(A, base + c['rva']); vals, seen = set(), set()
        if i == len(A) or A[i] != base + c['rva']: out.append((path, c, 'not in the text')); continue
        if 'algorithm' not in c: out.append(size_behind(c, i)); continue
        tail = I[i][0] == 'jmp'; args = [IDARG[c['api']]] + ([0] if c['api'] == 'BCryptImportKeyPair' else []); names = set()
        for k in args:
            loc = ('r', ['rcx', 'rdx', 'r8', 'r9'][k]) if is64 else ('m', 'rsp', 4 * (k + tail)); work = [(i, loc, ())]
            while work and len(seen) < 60000:
                j, l, f = work.pop()
                if (j, l, f) in seen: continue
                seen.add((j, l, f)); prev = list(P.get(A[j], ()))
                if j and I[j - 1][0] not in ('jmp', 'ret', 'int'): prev.append((j - 1, None))
                for q, call in prev:
                    n = l
                    if call is None and I[q][0] == 'call' and l == ('r', 'rax') and target(I[q][1]) is not None:
                        work += [(x, l, f) for x in rets(target(I[q][1]))]; continue
                    if call is None and q in opens and k == 0 and l == V[q]: work.append((q, ARG1, ())); names.add(1); continue
                    e = either(l, *I[q]) if call is None else None
                    if e:
                        vals |= {apply(x, f) for x in e[0]}; work += [(q, x, ((e[2],) if e[2] else ()) + f) for x in e[1]]; continue
                    if call is None: n = step(l, *I[q], w, is64)
                    elif call and l[0] == 'm' and l[1] == 'rsp': n = ('m', 'rsp', l[2] - w)
                    if n is None: continue
                    if n[0] == '=': vals.add(apply(n[1], f))
                    elif n[0] == 'g':
                        g = slot(n[1]); hit = [x for x in opens if k == 0 and V[x] == ('g', g)]
                        work += [(x, ARG1, ()) for x in hit]
                        o = off(secs, num(n[1].split('[')[1][:-1]) - base); vals.add(struct.unpack_from('<Q' if is64 else '<I', b, o)[0]) if o else None
                    else: work.append((q, n, f))
        got = set()
        for v in vals:
            if c['api'] == 'CryptGenKey': got.add(CAPI.get(v))
            elif v in HANDLE: got.add(HANDLE[v])
            else: got.add(ALG.get(wide(b, secs, base, v)))
        out.append((path, c, 'agree' if c.get('algorithm') in got else 'NOT CONFIRMED', sorted(map(str, got)), len(seen)))
    return out
def main():
    top = float(sys.argv[3]) if len(sys.argv) > 3 else 1e9; jobs = {}
    for f in glob.glob(os.path.join(sys.argv[1], '**', '*.json'), recursive=True):
        r = json.load(open(f, encoding='utf-8')); cc = r.get('canonical', {}).get('crypto_calls')
        if cc and 'unpacked' not in r['canonical']:
            l = [x for x in cc['listed'] if x.get('followed') and ('algorithm' in x or 'key_bits' in x)]
            if l: jobs[r['run_metadata']['input_path']] = l
    big = [p for p in jobs if os.path.getsize(p) > top * 1e6]
    work = sorted(((p, l, sys.argv[2]) for p, l in jobs.items() if p not in big), key=lambda x: -os.path.getsize(x[0])); n = collections.Counter()
    with ProcessPoolExecutor(5) as ex:
        for res in ex.map(module, work):
            for r in res:
                n[r[2]] += 1
                if r[2] != 'agree': print(r[2], r[0][-45:], hex(r[1]['rva']), r[1]['api'], r[1].get('algorithm'), *r[3:])
    print(f'{len(work)} files, {dict(n)}; left out as too big: {len(big)} files, {sum(len(jobs[p]) for p in big)} calls')
    sys.exit(any(k != 'agree' for k in n))
if __name__ == '__main__': main()
