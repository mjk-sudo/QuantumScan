"""SPEC D87: random functions that keep an algorithm name (or a key size) in locals, structs and arrays, while other
functions change them through pointers. What each call can be given is computed here from the source; a scanner must
never name anything else. usage: gen_random.py COUNT SEED   (writes r.c and r.json; the programs are only built, never run)"""
import json, random, sys
N, rng = int(sys.argv[1]), random.Random(int(sys.argv[2]))
NAMES = {'RSA': ('RSA', None), 'DSA': ('DSA', None), 'DH': ('FFDH', None), 'ECDSA_P256': ('ECDSA', 256), 'ECDSA_P384': ('ECDSA', 384), 'ECDH_P256': ('ECDH', 256), 'ECDH_P521': ('ECDH', 521)}
SIZES = [1024, 1536, 2048, 3072, 4096]
HEAD = '''#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <string.h>
typedef LPCWSTR S; typedef struct { S a, b; DWORD n; S c; } T;
volatile ULONG_PTR g_sink; S *volatile g_s; DWORD *volatile g_n;
#define NI __declspec(noinline)
NI void noop(void) { g_sink++; }
NI ULONG_PTR ask(ULONG_PTR x) { g_sink += x; return g_sink; }
NI void set(S *p, S v) { *p = v; g_sink++; }
NI void setn(DWORD *p, DWORD v) { *p = v; g_sink++; }
NI void set_b(T *t, S v) { t->b = v; g_sink++; }
NI void set_all(T *t, S v, DWORD n) { t->a = t->b = t->c = v; t->n = n; g_sink++; }
NI void set_at(S *p, ULONG_PTR i, S v) { p[i] = v; g_sink++; }
NI void keep(S *p) { g_s = p; }
NI void keepn(DWORD *p) { g_n = p; }
NI void late(S v) { *g_s = v; g_sink++; }
NI void laten(DWORD v) { *g_n = v; g_sink++; }
NI int f_open(S a) { BCRYPT_ALG_HANDLE h = 0; int r = BCryptOpenAlgorithmProvider(&h, a, 0, 0); g_sink += (ULONG_PTR)h; return r; }
'''
def func(i):
    size = rng.random() < .3
    V = ['x', 'y', 't.a', 't.b', 't.c', 'q[0]', 'q[1]', 'q[2]'] if not size else ['x', 'y', 't.n', 'q[0]', 'q[1]', 'q[2]']
    lit = (lambda: rng.choice(SIZES)) if size else (lambda: rng.choice(list(NAMES)))
    C = lambda v: str(v) if size else f'L"{v}"'
    use = rng.sample(V, rng.randint(1, 3)); st = {}; body = []; kept = [None]
    for v in V: st[v] = lit()
    ty = 'DWORD' if size else 'S'
    init = [f'{ty} x = {C(st["x"])}, y = {C(st["y"])}, q[3] = {{ {C(st["q[0]"])}, {C(st["q[1]"])}, {C(st["q[2]"])} }}; T t; memset(&t, 0, sizeof t);']
    init += [f'{v} = {C(st[v])};' for v in V if v.startswith('t.')]
    states = {(tuple(sorted(st.items())), None)}
    def each(fn):  # fn: (dict, kept) -> (dict, kept)
        out = set()
        for f in fn if isinstance(fn, list) else [fn]:  # a list: the program chooses one
            for s, k in states: d, k2 = f(dict(s), k); out.add((tuple(sorted(d.items())), k2))
        return out
    n = 'n' if size else ''
    def stmt():
        k = rng.randrange(14); v, w, c = rng.choice(use), rng.choice(V), lit()
        if k <= 1: return f'{v} = {C(c)};', lambda d, p: ({**d, v: c}, p)
        if k == 2: return f'{v} = {w};', lambda d, p: ({**d, v: d[w]}, p)
        if k <= 5: return rng.choice(['noop();', f'p = ask(p);']), lambda d, p: (d, p)
        if k == 6: return f'set{n}(&{v}, {C(c)});', lambda d, p: ({**d, v: c}, p)
        if k == 7 and not size: return f'set_b(&t, {C(c)});', lambda d, p: ({**d, 't.b': c}, p)
        if k == 8 and size: return f'set_all(&t, L"RSA", {c});', lambda d, p: ({**d, 't.n': c}, p)
        if k == 8: return f'set_all(&t, {C(c)}, 5);', lambda d, p: ({**d, 't.a': c, 't.b': c, 't.c': c}, p)
        if k == 9 and not size: j = rng.randrange(3); return f'set_at(q, {j}, {C(c)});', lambda d, p: ({**d, f'q[{j}]': c}, p)
        if k >= 12: return f'q[ask(p) % 3] = {C(c)};', [(lambda d, p, j=j: ({**d, f'q[{j}]': c}, p)) for j in range(3)]
        if k == 10: return f'keep{n}(&{v});', lambda d, p: (d, v)
        return f'if (g_{"n" if size else "s"}) late{n}({C(c)});', None
    for _ in range(rng.randint(2, 7)):
        s, f = stmt()
        if f is None:  # writes where the kept pointer goes: only when this function kept one on every way
            if any(k is None for _, k in states): continue
            c = s[s.index('late') + 4 + len(n) + 1:-2]; c = int(c) if size else c[2:-1]
            f = lambda d, p: ({**d, p: c}, p); s = s[s.index('late'):]
        r = rng.random()
        if r < .3: s = f'if (ask(p) & {1 << rng.randrange(6)}) {{ {s} }}'; states = states | each(f)
        elif r < .4:  # a loop, zero or more times
            s = f'while (ask(p) & {1 << rng.randrange(6)}) {{ {s} }}'
            while True:
                more = states | each(f)
                if more == states: break
                states = more
        elif r < .5:  # the kept pointer is of this call only
            g, h = stmt()
            if h: s = f'if (ask(p) & 2) {{ {s} }} else {{ {g} }}'; states = each(f) | each(h)
            else: states = each(f)
        else: states = each(f)
        body.append(s)
    v = rng.choice(use)
    if rng.random() < .25:
        w = rng.choice(V); arg = f'(p & 1 ? {v} : {w})'; vals = {dict(s)[x] for s, _ in states for x in (v, w)}
    else: arg = v; vals = {dict(s)[v] for s, _ in states}
    if size:
        if rng.random() < .5 and arg == v: call, api = f'NCryptSetProperty(p, NCRYPT_LENGTH_PROPERTY, (PBYTE)&{v}, 4, 0)', 'NCryptSetProperty'
        else: call, api = f'BCryptGenerateKeyPair((BCRYPT_ALG_HANDLE)p, &h, {arg}, 0)', 'BCryptGenerateKeyPair'
        want = [[None, x] for x in sorted(vals)]
    else: call, api, want = f'BCryptOpenAlgorithmProvider(&h, {arg}, 0, 0)', 'BCryptOpenAlgorithmProvider', [NAMES[x] for x in sorted(vals)]
    return f'NI int f{i:03d}(ULONG_PTR p) {{ BCRYPT_ALG_HANDLE h = 0; int r; {" ".join(init + body)} r = {call}; g_sink += (ULONG_PTR)h; return r; }}\n', [api, want]
F = [func(i) for i in range(N)]
open('r.c', 'w').write(HEAD + ''.join(f for f, _ in F) + 'int main(void) { int r = 0; ULONG_PTR p = g_sink;\n' + ''.join(f'  r += f{i:03d}(p);\n' for i in range(N)) + '  return r; }\n')
json.dump([w for _, w in F], open('r.json', 'w'))
