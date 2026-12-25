"""SPEC D48: curve constants of src/core/rsakey.c, taken from the text of SEC 2 v2 (secp256k1) and RFC 5639 (Brainpool).
usage: ec_curves.py SEC2_TEXT RFC5639_TEXT [rsakey.c [SP800_186_TEXT [RFC8998_TEXT OPENSSL_OBJECTS_TXT]]]
Prints the C rows. Each curve is checked: the published base point lies on it and a wrong constant would not pass.
With rsakey.c: every row must be in that file, else exit 1."""
import re, sys
sec2, rfc = (open(p, encoding="utf-8", errors="replace").read() for p in sys.argv[1:3])
def hexes(s): return int(re.sub(r"\s", "", s), 16)
rows = []
def add(name, bits, oid, p, a, b, x, y):
    assert p.bit_length() == bits and p % 4 == 3 and (4 * a**3 + 27 * b * b) % p and a < p and b < p
    assert (y * y - x**3 - a * x - b) % p == 0, name
    def w(v): return ", ".join(f"0x{v >> 32 * i & 0xFFFFFFFF:08X}u" for i in range(max(1, (v.bit_length() + 31) // 32)))
    rows.append(f'    {{{bits}, {bits // 8}, {len(oid)}, {{{", ".join(f"0x{c:02X}" for c in oid)}}}, "{name}",\n     {{{w(p)}}},\n     {{{w(a)}}},\n     {{{w(b)}}}}},')
i = sec2.rindex("2.4.1 Recommended Parameters secp256k1"); t = sec2[i:sec2.index("2.4.2 Recommended", i)]
H = r"((?:[0-9A-F]{8}\s+)+)"
g = re.search(r"uncompressed form is:\s+G=\s+04\s+((?:[0-9A-F]+\s+)+)", t)[1]; g = re.sub(r"\s", "", g)
assert re.search(r"secp256k1 OBJECT IDENTIFIER ::= \{ ellipticCurve 10 \}", sec2) and len(g) == 128
add("secp256k1", 256, b"\x2B\x81\x04\x00\x0A", hexes(re.search(r"p = " + H, t)[1]), hexes(re.search(r"\ba = " + H, t)[1]),
    hexes(re.search(r"\bb = " + H, t)[1]), int(g[:64], 16), int(g[64:], 16))
rfc = re.sub(r"\n\n+[^\n]*\[Page \d+\]\n\f?\n?RFC 5639[^\n]*\n", "\n", rfc)                 # page breaks
def field(s, n):
    m = re.search(r"^ +" + n + r" =\s+([0-9A-F]+(?:\s+[0-9A-F]{8,})*)\s", s, re.M); return hexes(m[1])
for size in (256, 320, 384, 512):
    sect = {k: rfc[rfc.index(f"Curve-ID: brainpoolP{size}{k}"):] for k in "r1 t1".split()}
    p = field(sect["r1"], "p")
    for k in ("r1", "t1"):
        s, n = sect[k], f"brainpoolP{size}{k}"
        arc = int(re.search(n + r" OBJECT IDENTIFIER ::= \{versionOne (\d+)\}", rfc)[1])      # 1.3.36.3.3.2.8.1.1.arc
        add(n, size, bytes([0x2B, 0x24, 3, 3, 2, 8, 1, 1, arc]), p, field(s, "A"), field(s, "B"), field(s, "x"), field(s, "y"))
if len(sys.argv) > 4:                                                                          # SPEC D51: P-224 from the text of SP 800-186
    t = open(sys.argv[4], encoding="utf-8", errors="replace").read(); i = t.rindex("3.2.1.2.         P-224"); t = t[i:t.index("3.2.1.3", i)]
    p, b, x, y = (hexes(re.search("^" + n + r":.*?\(=0x([0-9a-f \n]+)\)", t, re.S | re.M)[1]) for n in ("p", "b", "Gx", "Gy"))
    assert p == 2**224 - 2**96 + 1 and (y * y - x**3 + 3 * x - b) % p == 0
    w = lambda v: ", ".join(f"0x{v >> 32 * i & 0xFFFFFFFF:08X}u" for i in range(7))
    rows.append(f'    {{224, 28, 5, {{0x2B, 0x81, 0x04, 0x00, 0x21}}, "P-224",\n     {{{w(p)}}}, {{0}},\n     {{{w(b)}}}, 1}},')
if len(sys.argv) > 6:                                                                          # SPEC D72: P-192 (SEC 2 v2) and SM2 (RFC 8998)
    def minus3(name, oid, p, b, x, y):
        assert p % 4 == 3 and (y * y - x**3 + 3 * x - b) % p == 0, name
        w = lambda v: ", ".join(f"0x{v >> 32 * i & 0xFFFFFFFF:08X}u" for i in range(p.bit_length() // 32))
        rows.append(f'    {{{p.bit_length()}, {p.bit_length() // 8}, {len(oid)}, {{{", ".join(f"0x{c:02X}" for c in oid)}}}, "{name}",\n     {{{w(p)}}}, {{0}},\n     {{{w(b)}}}, 1}},')
    i = sec2.rindex("2.2.2 Recommended Parameters secp192r1"); t = sec2[i:i + 2200]
    g = re.sub(r"\s", "", re.search(r"uncompressed form is:\s+G=\s+04\s+((?:[0-9A-F]+\s+)+)", t)[1]); assert len(g) == 96
    assert re.search(r"secp192r1 OBJECT IDENTIFIER ::= \{ ansi-X9-62 curves\(3\) prime\(1\) 1 \}", sec2)
    p = hexes(re.search(r"p = " + H, t)[1]); assert hexes(re.search(r"\ba = " + H, t)[1]) == p - 3 and p == 2**192 - 2**64 - 1
    minus3("P-192", b"\x2A\x86\x48\xCE\x3D\x03\x01\x01", p, hexes(re.search(r"\bb = " + H, t)[1]), int(g[:48], 16), int(g[48:], 16))
    t = open(sys.argv[5], encoding="utf-8", errors="replace").read(); t = t[t.index("curveSM2:  A prime field"):]
    v = {k: hexes(re.search(r"(?m)^ +" + k + r" +=((?:\s+[0-9A-F]{8})+)$", t)[1]) for k in ("p", "a", "b", "Gx", "Gy")}
    o = open(sys.argv[6], encoding="utf-8").read()                                                 # member-body 156 / 10197 / 1 / 301
    assert v["a"] == v["p"] - 3 and re.search(r"(?m)^ISO-CN 10197\s+: oscca", o) and re.search(r"(?m)^oscca 1\s+: sm-scheme", o) and re.search(r"(?m)^sm-scheme 301\s+: SM2\s", o)
    arc = lambda n: bytes([n]) if n < 128 else bytes([n >> 7 | 128, n & 127]); minus3("SM2", b"\x2A" + b"".join(map(arc, (156, 10197, 1, 301))), v["p"], v["b"], v["Gx"], v["Gy"])
if len(sys.argv) > 3:
    src = open(sys.argv[3], encoding="utf-8").read().replace("\r\n", "\n")
    miss = [r.split('"')[1] for r in rows if r not in src]
    print(f"ec_curves: {len(rows)} curves, {len(miss)} differ from the source", *miss); sys.exit(bool(miss))
print("\n".join(rows))
