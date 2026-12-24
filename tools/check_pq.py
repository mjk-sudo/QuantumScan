"""Independent check of post_quantum (SPEC D44): counts and first offsets recomputed from the raw file.
usage: check_pq.py REPORT_DIR FIPS203.txt FIPS204.txt   (text of the standards; the tables are read from them, not computed)"""
import collections, glob, json, os, re, struct, sys
from concurrent.futures import ProcessPoolExecutor
def table(path, start, first, n):
    t = open(path, encoding="utf-8", errors="replace").read(); i = t.rindex(start)
    v = [int(x) for x in re.findall(r"\d+", t[t.index(first, i):t.index(first, i) + 1200])]
    return v[:n]
def patterns(f3, f4):
    k = table(f3, "The following 128 numbers", "1729", 16); d = table(f4, "zetas[0..255]", "4808194", 16); out = []
    for alg, v, q, r, f in (("ML-KEM", k, 3329, 2**16, "h"), ("ML-DSA", d, 8380417, 2**32, "i")):
        for w in (v, [x * r % q for x in v]):
            for c in (w, [x - q if x > q // 2 else x for x in w]): out.append((alg, struct.pack("<16" + f, *c)))
    return out
OIDS = {bytes([0x60, 0x86, 0x48, 1, 0x65, 3, 4, a, n]): s for a, n, s in
        [(4, i + 1, f"ML-KEM-{x}") for i, x in enumerate((512, 768, 1024))] + [(3, 17 + i, f"ML-DSA-{x}") for i, x in enumerate((44, 65, 87))] +
        [(3, 20 + i, "SLH-DSA-" + x) for i, x in enumerate(f"{h}-{b}{s}" for h in ("SHA2", "SHAKE") for b in (128, 192, 256) for s in "sf")]}
def names(wide):
    z = rb"\x00" if wide else b""
    def lit(s): return b"".join(re.escape(bytes([c])) + z for c in s.encode())
    def alt(*a): return b"(?:" + b"|".join(lit(x) for x in a) + b")"
    def cls(c): return b"[" + c + b"]" + z
    cur = b"|".join(b"(?<=" + lit(c + s) + b")" for c in ("X25519", "x25519", "P256", "P384", "p256", "p384", "256r1", "384r1", "256R1", "384R1") for s in ("", "_", "-"))
    nd = b"(?!" + cls(b"0-9") + b")"
    kem = alt("ML-KEM", "MLKEM") + b"(?:" + cls(rb"\-_:") + b")?"
    for n in ("512", "768", "1024"):
        post = b"(?:" + alt("x25519", "nistp") + b")"
        hy = b"(?:(?:" + cur + b")(?:" + kem + b"|" + lit("mlkem") + b"(?:" + cls(rb"\-_:") + b")?)" + lit(n) + nd + b"|(?:" + kem + b"|" + lit("mlkem") + b"(?:" + cls(rb"\-_:") + b")?)" + lit(n) + b"(?=" + post + b"))"
        yield ("ML-KEM", "HYBRID_NAME", "ML-KEM-" + n), hy
        yield ("ML-KEM", "NAME", "ML-KEM-" + n), kem + lit(n) + nd
    for n in ("44", "65", "87"): yield ("ML-DSA", "NAME", "ML-DSA-" + n), alt("ML-DSA", "MLDSA") + b"(?:" + cls(rb"\-_:") + b")?" + lit(n) + nd
    yield ("SLH-DSA", "NAME", None), lit("SLH-DSA") + b"(?!" + cls(b"A-Za-z") + b")"
    for a, sets in (("KEM", ("512", "768", "1024")), ("DSA", ("44", "65", "87"))):
        no = b"(?!(?:" + cls(rb"\-_:") + b")?" + alt(*sets) + nd + b")"
        yield ("ML-" + a, "NAME", None), b"(?:" + lit("ML-" + a) + no + b"(?!" + cls(b"A-Za-z0-9") + b")|" + lit("ML" + a) + b"(?=" + alt("PUBLIC", "PRIVATE") + b"))"
PAT = None
def sec_dir(b):
    p = struct.unpack_from("<I", b, 60)[0]; o = p + 24 + (144 if struct.unpack_from("<H", b, p + 24)[0] == 0x20B else 128)
    return struct.unpack_from("<II", b, o)
def one(rp):
    r = json.load(open(rp, encoding="utf-8")); c = r.get("canonical", {})
    if "post_quantum" not in c or "unpacked" in c: return None
    b = open(r["run_metadata"]["input_path"], "rb").read(); at, n = sec_dir(b)
    if len(b) != c["input"]["size"]: return None
    got = collections.defaultdict(list)
    for alg, t in patterns(*sys.argv[2:4]): got[alg, "NTT_TABLE", None] += [m.start() for m in re.finditer(b"(?=" + re.escape(t) + b")", b)]
    for t, s in OIDS.items(): got["-".join(s.split("-")[:2]), "OID", s] += [m.start() for m in re.finditer(re.escape(t), b)]
    for w in (0, 1):
        z = b"\0" if w else b""
        if not any(z.join(bytes([c]) for c in s) in b for s in (b"MLKEM", b"ML-KEM", b"mlkem", b"MLDSA", b"ML-DSA", b"SLH-DSA")): continue
        hyb = set()
        for k, p in names(w):
            hits = [m.start() for m in re.finditer(p, b)] 
            if k[1] == "HYBRID_NAME": hyb |= set(hits)
            else: hits = [h for h in hits if h not in hyb]
            got[k] += hits
    got = {k: [h for h in v if not (n and at <= h < at + n)] for k, v in got.items()}
    want = {k: (len(v), min(v)) for k, v in got.items() if v}
    have = {(i["algorithm"], i["evidence"], i.get("parameter_set")): (i["count"], i["first_file_offset"]) for i in c["post_quantum"]["items"] if i["evidence"] != "KEY"}  # keys: check_key_forms.py, check_certs.py
    if any(i["evidence"] == "KEY" for i in c["post_quantum"]["items"]): want_any = True
    else: want_any = bool(want)
    st = {(1, 1): "BOTH", (1, 0): "VULNERABLE_ONLY", (0, 1): "POST_QUANTUM_ONLY", (0, 0): "NO_EVIDENCE"}[bool(c["findings"]), want_any]
    return os.path.basename(r["run_metadata"]["input_path"]), want == have and st == c["post_quantum"]["status"], {k: (want.get(k), have.get(k)) for k in set(want) | set(have) if want.get(k) != have.get(k)}, c["post_quantum"]["status"], sorted({k[:2] for k in have})
def main():
    fs = glob.glob(os.path.join(sys.argv[1], "**", "*.json"), recursive=True); n = bad = 0; st = collections.Counter(); ex = []
    with ProcessPoolExecutor(6) as pool:
        for x in pool.map(one, fs, chunksize=8):
            if not x: continue
            n += 1; st[x[3]] += 1
            if x[4]: ex.append((x[0], x[4]))
            if not x[1]: bad += 1; print("DIFF", x[0], x[2])
    print(f"check_pq: {n} files, {bad} differ, {dict(st)}, with post-quantum evidence: {len(ex)}")
    for e in ex[:60]: print("  ", e[0], ", ".join(a + " " + k for a, k in e[1]))
    sys.exit(bool(bad or not n))
if __name__ == "__main__": main()
