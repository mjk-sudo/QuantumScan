"""Numbers of standard curves and groups for the signature DB (SPEC D62): read, verify, audit.

  curve_numbers.py --source DOWNLOADS   print the DB lines (TSV); every number is read from the standard's text
  curve_numbers.py --check DB           exit 0 only if the numbers in DB fit together (needs no download):
                                        G on the curve, n * G = infinity, p and n prime, the Montgomery forms

Sources: SP 800-186 (P-224, P-256, P-384, P-521), SEC 2 v2 (secp256k1), RFC 5639 (brainpool), RFC 8032 (edwards25519),
RFC 3526 and RFC 7919 (DH groups: their common leading bytes), RFC 8017 Sec. 9.2 note 1 (DigestInfo), RFC 7748;
SPEC D72: RFC 8998 (curveSM2), SEC 2 v2 (P-192), RFC 8032 (edwards448)."""
import re, sys
CURVES = ["P-224", "P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1"]
LATER = {"curveSM2": 2130, "P-192": 2140}                         # the first number of their rules
FIELDS = ["p", "n", "b", "Gx", "Gy", "b*R mod p", "Gx*R mod p", "Gy*R mod p"]
P25519 = 2**255 - 19
def prime(n):
    if any(n % q == 0 for q in (2, 3, 5, 7, 11, 13)): return False
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True
def add(P, Q, a, p):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    m = (3 * P[0] ** 2 + a) * pow(2 * P[1], -1, p) if P == Q else (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p)
    x = (m * m - P[0] - Q[0]) % p
    return x, (m * (P[0] - x) - P[1]) % p
def mul(k, P, a, p):
    R = None
    while k:
        if k & 1: R = add(R, P, a, p)
        P = add(P, P, a, p); k >>= 1
    return R
def R(p): return 2 ** (64 * ((p.bit_length() + 63) // 64))
def verify(name, p, n, b, x, y):
    # y^2 = x^3 + ax + b gives a; it must be the curve's documented kind (-3, or 0 for secp256k1), brainpool: any
    a = (y * y - x**3 - b) * pow(x, -1, p) % p
    assert prime(p) and prime(n), name
    assert a == (0 if name == "secp256k1" else p - 3) or name.startswith("brainpool"), name
    assert mul(n, (x, y), a, p) is None, name
    assert abs(n - p - 1) <= 2 * int(p**0.5 * 1.001), name + ": Hasse bound"
def ed25519():
    d = -121665 * pow(121666, -1, P25519) % P25519
    y = 4 * pow(5, -1, P25519) % P25519
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, P25519) % P25519
    s = pow(2, (P25519 - 1) // 4, P25519); x = pow(x2, (P25519 + 3) // 8, P25519)
    if (x * x - x2) % P25519: x = x * s % P25519
    if x & 1: x = P25519 - x
    assert (x * x - x2) % P25519 == 0
    return {2091: 2**252 + 27742317777372353535851937790883648493, 2092: d, 2093: x, 2094: 2 * d % P25519, 2095: s}
def ed448(L=None, x=None, y=None):
    """The base point and its order (RFC 8032 Sec. 5.2) prove each other: B is on x^2 + y^2 = 1 + d x^2 y^2, d = -39081, and L * B = (0, 1)."""
    p, d = 2**448 - 2**224 - 1, -39081
    def plus(P, Q):
        (a, b), (c, e) = P, Q; t = d * a * c * b * e
        return (a * e + b * c) * pow(1 + t, -1, p) % p, (b * e - a * c) * pow(1 - t, -1, p) % p
    assert (x * x + y * y - 1 - d * x * x * y * y) % p == 0 and prime(L) and x and L.bit_length() == 446
    S, P, k = (0, 1), (x, y), L
    while k:
        if k & 1: S = plus(S, P)
        P = plus(P, P); k >>= 1
    assert S == (0, 1)
    return {2151: L, 2152: x, 2153: y}
def read(dl):
    T = lambda f: open(f"{dl}/{f}", encoding="utf-8", errors="replace").read()
    out = {}
    h = lambda s: int(re.sub(r"\s+", "", s), 16)
    sp = T("nist-sp800-186/t.txt")
    for c in CURVES[:4]:
        i = [m.start() for m in re.finditer(r"3\.2\.1\.\d\.\s+" + c, sp)]
        for s in i:                                     # the section that holds the numbers
            t = sp[s:s + 5000]; v = {}
            for k in ("p", "n", "b", "Gx", "Gy"):
                m = re.search(r"(?m)^\s*" + k + r"\s*[:=][^(]*\(=\s*0x([0-9a-f\s]+)\)", t)
                if m: v[k] = h(m[1])
            if len(v) == 5: out[c] = [v[k] for k in ("p", "n", "b", "Gx", "Gy")]; break
    s2 = T("sec2-v2/sec2-v2.txt"); t = s2[s2.rindex("Recommended Parameters secp256k1"):][:2200]
    w = lambda rx, k: int(re.sub(r"\s", "", re.search(rx + r"([0-9A-F\s]+)", t)[1])[:k], 16)  # k digits
    g = w(r"uncompressed form is:\s*G\s*=\s*04", 128)
    out["secp256k1"] = [w("p = ", 64), w(r"\bn\s*=\s*", 64), 7, g >> 256, g % 2**256]
    bp = re.sub(r"\n+[^\n]*\[Page \d+\]\n\f?[^\n]*\n+", "\n", T("rfc5639/rfc5639.txt"))
    for c in CURVES[5:]:
        t = bp[bp.index("Curve-ID: " + c):][:2600]
        f = lambda k: h(re.search(r"(?m)^\s+" + k + r"\s*=\s*((?:\s*[0-9A-F]{8,}\s*\n)+)", t)[1])
        out[c] = [f("p"), f("q"), f("B"), f("x"), f("y")]
    t = T("rfc8998/rfc8998.txt"); t = t[t.index("curveSM2:  A prime field"):]
    out["curveSM2"] = [h(re.search(r"(?m)^ +" + k + r" +=((?:\s+[0-9A-F]{8})+)$", t)[1]) for k in ("p", "n", "b", "Gx", "Gy")]
    t = s2[s2.rindex("Recommended Parameters secp192r1"):][:2200]
    g = w(r"uncompressed form is:\s*G\s*=\s*04", 96)
    out["P-192"] = [w("p = ", 48), w(r"\bn\s*=\s*", 48), w(r"\bb = ", 48), g >> 192, g % 2**192]
    t = re.sub(r"\n+[^\n]*\[Page \d+\]\n\f?[^\n]*\n+", "\n", T("rfc8032/rfc8032.txt")); t = t[t.index("p of edwards448 in [RFC7748]"):]
    t = re.sub(r"\s", "", "".join(m[1] for m in re.finditer(r"(?m)^ *\|[^|\n]*\| ([^|\n]*?) *\|$", t[:2500])))  # the second column, joined
    b = re.search(r"\(X\(P\),Y\(P\)\)ofedwards448in\[RFC7748\]\(i\.e\.,\((\d+),(\d+)\)\)", t)
    num448 = (2**446 - int(re.search(r"orderofedwards448in\[RFC7748\]\(i\.e\.,2\^446-(\d+)\)", t)[1]), int(b[1]), int(b[2]))
    out["ed448"] = num448
    return out, T
SRC = {**{c: "NIST SP 800-186 Sec. 3.2.1" for c in CURVES[:4]}, "secp256k1": "SEC 2 v2 Sec. 2.4.1", **{c: "RFC 5639 Sec. 3" for c in CURVES[5:]}}
def runs(v):  # only 32-bit words 0, 1, FFFFFFFE, FFFFFFFF below the top one: also found in tables that are not crypto
    return all((v >> i & 0xFFFFFFFF) in (0, 1, 2**32 - 2, 2**32 - 1) for i in range(0, v.bit_length() - 31, 32))
def rows(num):
    for i, c in enumerate(CURVES):
        p, n, b, x, y = num[c]; verify(c, p, n, b, x, y)
        for k, v in enumerate([p, n, b, x, y] + [q * R(p) % p for q in (b, x, y)]):
            if c == "secp256k1" and k in (2, 5): continue            # b = 7 says nothing
            if runs(v): continue                                    # P-224, P-256, P-384, P-521: p looks like a bitmap
            yield 2000 + 10 * i + k, "EC_UNSPECIFIED", v, f"{SRC[c]}: {c} {FIELDS[k]}" + (f", R = 2^{R(p).bit_length() - 1}" if k > 4 else "")
    for c, at in LATER.items():
        p, n, b, x, y = num[c]; verify(c, p, n, b, x, y)
        for k, v in enumerate([p, n, b, x, y] + [q * R(p) % p for q in (b, x, y)]):
            if not runs(v): yield at + k, "EC_UNSPECIFIED", v, f"{'RFC 8998 Sec. 3.2.1' if at == 2130 else 'SEC 2 v2 Sec. 2.2.2'}: {c} {FIELDS[k]}" + (f", R = 2^{R(p).bit_length() - 1}" if k > 4 else "")
    for k, v in ed448(*num["ed448"]).items():
        yield k, "ED448", v, "RFC 8032 Sec. 5.2: edwards448 " + {2151: "L", 2152: "base point x", 2153: "base point y"}[k]
    for k, v in ed25519().items():
        yield k, "CURVE25519_UNSPECIFIED", v, "RFC 8032 Sec. 5.1: edwards25519 " + {2091: "L", 2092: "d", 2093: "base point x", 2094: "2d", 2095: "sqrt(-1)"}[k]
def main():
    if sys.argv[1] == "--source":
        num, T = read(sys.argv[2])
        for i, a, v, s in rows(num): print(f"{i}\tnum\t{a}\tMODERATE\twhole\t{v:X}".replace("\t" + f"{v:X}", "\t" + f"{v:0{(v.bit_length() + 7) // 8 * 2}X}") + f"\t{s}")
        for i, f, n in ((2100, "rfc3526/rfc3526.txt", "RFC 3526 Sec. 2-7"), (2101, "rfc7919/rfc7919.txt", "RFC 7919 App. A")):
            g = [re.sub(r"\s", "", x) for x in re.findall(r"(?m)^ +(FFFFFFFF FFFFFFFF [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{8} [0-9A-F]{8})", T(f))]
            assert len(g) > 4 and len(set(g)) == 1
            print(f"{i}\tnum\tFFDH\tMODERATE\t-\t{g[0]}\t{n}: leading 24 bytes common to all {len(g)} groups")
        t = T("rfc8017/rfc8017.txt"); t = t[t.index("9.2"):]
        for i, n in enumerate(("SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "MD5")):
            m = re.search(re.escape(n) + r":\s+\(0x\)((?:[0-9a-f]{2}\s+)+)\|\|", t)
            print(f"{2110 + i}\thex\tRSA\tWEAK\t-\t{re.sub(chr(92) + 's', '', m[1]).upper()}\tRFC 8017 Sec. 9.2 note 1: DigestInfo of {n}, the prefix of an RSASSA-PKCS1-v1_5 signature block")
        x = b"".join(v.to_bytes(8, "little") for v in (121665 & 0xFFFF, 121665 >> 16, 0, 0))
        print(f"2120\thex\tX25519\tWEAK\t-\t{x.hex().upper()}\tRFC 7748 Sec. 5: a24 = 121665 as 16-bit limbs in 64-bit words")
        return 0
    db = {}
    for l in open(sys.argv[2], encoding="utf-8"):
        f = l.rstrip("\r\n").split("\t")
        if len(f) == 7 and f[1] == "num": db[int(f[0])] = int(f[5], 16)
    num = {}
    for i, c in enumerate(CURVES):
        g = lambda k: db.get(2000 + 10 * i + k)
        num[c] = [g(0) or {"P-224": 2**224 - 2**96 + 1, "P-256": 2**256 - 2**224 + 2**192 + 2**96 - 1,
                           "P-384": 2**384 - 2**128 - 2**96 + 2**32 - 1, "P-521": 2**521 - 1}[c],  # not in the DB: runs()
                  g(1), g(2) or 7, g(3), g(4)]
    for c, at in LATER.items():
        g = lambda k: db.get(at + k)
        num[c] = [g(0) or {"curveSM2": 2**256 - 2**224 - 2**96 + 2**64 - 1, "P-192": 2**192 - 2**64 - 1}[c], g(1), g(2), g(3), g(4)]
    num["ed448"] = (db.get(2151), db.get(2152), db.get(2153))
    want = {i: v for i, _, v, _ in rows(num)}
    have = {k: v for k, v in db.items() if k not in (2100, 2101)}
    assert want == have, sorted(set(want) ^ set(have))
    assert {2100, 2101} <= set(db)
    print(f"curve_numbers: {len(have)} numbers of {len(CURVES) + len(LATER) + 2} curves verified")
    return 0
if __name__ == "__main__": sys.exit(main())
