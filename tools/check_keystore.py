"""SPEC D64: key stores against keytool, tar and gzip archives against Python's tarfile and gzip.
usage: check_keystore.py QUANTUMSCAN DB KEYTOOL [STORE_WITHOUT_PASSWORD_OR_changeit ...]   (throw-away keys in a temporary folder)"""
import collections, glob, gzip, io, json, os, re, subprocess, sys, tarfile, tempfile
exe, db, kt = map(os.path.abspath, sys.argv[1:4]); stores = [os.path.abspath(x) for x in sys.argv[4:]]
bad = n = 0
def check(what, ok, info=""):
    global bad, n
    n += 1
    if not ok: bad += 1; print("BAD", what, info)
def scan(d, *f, extra=()):
    os.makedirs(d, exist_ok=True)
    for x in glob.glob(d + "/*.json"): os.remove(x)
    subprocess.run([exe, "--db", db, *extra, "--json-dir", d, *f], capture_output=True)
    out = {}
    for x in sorted(glob.glob(d + "/*.json")):
        r = json.load(open(x, encoding="utf-8")); out[r["run_metadata"]["input_path"]] = r["canonical"]
    return out
def text(c): return next((x.get("label", "") for x in c["coverage"] if "key store:" in x.get("label", "")), "") or json.dumps(c["coverage"])
def certs(c): return collections.Counter(f"{e.get('key_algorithm')}-{e.get('key_bits')}" for e in c["evidence"] if e.get("key_form") == "X509_CERTIFICATE")
def kinds(store, pw):
    """what keytool sees: entries and certificate keys"""
    t = subprocess.run([kt, "-J-Duser.language=en", "-list", "-v", "-keystore", store, *(["-storetype", "JCEKS"] if store.endswith(".jceks") else []), *(["-storepass", pw] if pw else [])], input="\n", capture_output=True, text=True, errors="replace").stdout
    k = collections.Counter(re.findall(r"Entry type: (\w+)", t))
    c = collections.Counter()
    for bits, alg in re.findall(r"Subject Public Key Algorithm: (?:(\d+)-bit )?([\w.]+)", t): c[{"EC": "EC_UNSPECIFIED"}.get(alg, alg) + "-" + bits] += 1
    return k, c
with tempfile.TemporaryDirectory() as d:
    P = "testpass1"
    def kg(store, typ, alias, *a): 
        r = subprocess.run([kt, a[0], "-alias", alias, "-storetype", typ, "-keystore", f"{d}/{store}", "-storepass", P, "-keypass", P, *a[1:]], capture_output=True, text=True)
        if r.returncode: sys.exit(r.stdout + r.stderr)
    for typ, ext in (("JKS", "jks"), ("JCEKS", "jceks"), ("PKCS12", "p12")):
        for i, (alg, bits) in enumerate((("RSA", 2048), ("EC", 256), ("DSA", 2048), ("RSA", 3072))):
            kg("four." + ext, typ, f"k{i}", "-genkeypair", "-keyalg", alg, "-keysize", str(bits), "-dname", "CN=t", "-validity", "4000")
    kg("secret.jceks", "JCEKS", "s", "-genseckey", "-keyalg", "AES", "-keysize", "256")
    r = scan(d + "/r", *(f"{d}/{x}" for x in ("four.jks", "four.jceks", "four.p12", "secret.jceks")))
    for ext in ("jks", "jceks"):
        k, c = kinds(f"{d}/four.{ext}", P); g = r[f"{d}/four.{ext}"]
        check(ext, certs(g) == c and k["PrivateKeyEntry"] == 4 and f"4 certificate(s), 4 encrypted" in text(g) and "not read" not in text(g), (certs(g), c, text(g)))
        check(ext + " private keys", sum(e.get("key_form") == "PKCS8_ENCRYPTED" for e in g["evidence"]) == 4)
    g = r[f"{d}/four.p12"]
    check("p12", sum(e.get("key_form") == "PKCS8_ENCRYPTED" for e in g["evidence"]) == 4 and "4 encrypted and 0 open" in text(g) and "part(s) not read" in text(g), text(g))
    check("secret", "1 secret key(s)" in text(r[f"{d}/secret.jceks"]), text(r[f"{d}/secret.jceks"]))
    data = open(f"{d}/four.jks", "rb").read()
    for cut in (13, 40, 700, len(data) // 2, len(data) - 21, len(data) - 1):
        p = f"{d}/cut.jks"; open(p, "wb").write(data[:cut]); g = scan(d + "/r", p)[p]
        check(f"cut at {cut}", g.get("result") != "FAILED" and "complete" not in text(g), text(g))
    # archives
    long = "deep/" * 30 + "x" * 90 + ".jks"
    for fmt, tag in ((tarfile.USTAR_FORMAT, "ustar"), (tarfile.GNU_FORMAT, "gnu"), (tarfile.PAX_FORMAT, "pax")):
        b = io.BytesIO(); t = tarfile.open(fileobj=b, mode="w", format=fmt); names = []
        for nm, x in (("a/s.jks", data), ("readme.txt", b"hello"), (long if tag != "ustar" else "p" * 90 + "/" + "q" * 60 + ".jks", data), ("k\u00e9y.jks", data), ("bin/copy.exe", open(exe, "rb").read())):
            ti = tarfile.TarInfo(nm); ti.size = len(x); t.addfile(ti, io.BytesIO(x)); names += [nm] * (x != b"hello")
        ti = tarfile.TarInfo("link.exe"); ti.type = tarfile.SYMTYPE; ti.linkname = "bin/copy.exe"; t.addfile(ti)
        t.close(); raw = b.getvalue()
        for ext, x in ((".tar", raw), (".tar.gz", gzip.compress(raw)), (".tgz", gzip.compress(raw))):
            p = f"{d}/{tag}{ext}"; open(p, "wb").write(x); g = scan(d + "/r", p); got = [q for q in g if q.count("!\\") == (1 if ext == ".tar" else 2)]
            check(tag + ext, len(got) == 4 and all(any(q.replace("\\", "/").endswith("!/" + m) or len(m) > 200 and q.replace("\\", "/").endswith(m[-150:]) for q in got) for m in names), got)
            check(tag + ext + " findings", all(certs(g[q]) == certs(r[f"{d}/four.jks"]) for q in got if q.endswith(".jks")))
    x = open(exe, "rb").read(); p = f"{d}/two.tgz"; open(p, "wb").write(gzip.compress(x[:9000]) + gzip.compress(x[9000:])); g = scan(d + "/r", p)
    check("a program in two gzip members is not passed over", any("damaged" in json.dumps(q).lower() or "could not be read" in json.dumps(q) or q["findings"] for q in g.values()), g)
    for s in stores:
        for pw in (None, "changeit"):
            k, c = kinds(s, pw)
            if k: break
        g = scan(d + "/r", s)[s]
        diff = (c - certs(g)) + (certs(g) - c)
        check(s, sum(k.values()) > 0 and not diff, (dict(k), "differences:", dict(diff), text(g)))
        print(os.path.basename(os.path.dirname(s)), dict(k), "scanner:", sum(certs(g).values()), "|", text(g)[:120])
print(f"check_keystore: {n} checks, {bad} bad"); sys.exit(bad != 0)
