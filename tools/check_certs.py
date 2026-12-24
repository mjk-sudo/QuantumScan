"""Independent check of certificate dates and signature algorithms (SPEC D56), and of files that hold only keys.

  python -I tools/check_certs.py QUANTUMSCAN DB OUT_DIR OPENSSL FILE...

Every certificate the scanner reports is cut out of the file and read again by OpenSSL; every PEM certificate
block in the file must be reported, unless OpenSSL says its key is of a kind the scanner does not read."""
import base64, collections, concurrent.futures as cf, glob, hashlib, json, os, re, subprocess, sys, tempfile
exe, db, out, ossl, *files = sys.argv[1:]
exe, db = os.path.abspath(exe), os.path.abspath(db)
os.makedirs(out, exist_ok=True)
subprocess.run([exe, "--db", db, "--jobs", "4", "--json-dir", out, *files], capture_output=True)
cnt, bad, cache = collections.Counter(), [], {}
tmp = tempfile.TemporaryDirectory()
def ask(der):
    h = hashlib.sha256(der).hexdigest()
    if h not in cache:
        f = os.path.join(tmp.name, h)
        open(f, "wb").write(der)
        r = subprocess.run([ossl, "x509", "-inform", "DER", "-in", f, "-noout", "-text", "-startdate", "-enddate", "-dateopt", "iso_8601"], capture_output=True)
        t = r.stdout.decode("utf-8", "replace")
        g = lambda p: (re.search(p, t) or [0, "?"])[1].strip()
        cache[h] = (g(r"notBefore=(.*)").replace(" ", "T"), g(r"notAfter=(.*)").replace(" ", "T"), g(r"Signature Algorithm: (.*)"), g(r"Public Key Algorithm: (.*)")) if r.returncode == 0 else None
    return cache[h]
SIG = {"rsassaPss": "RSASSA-PSS", "ED25519": "Ed25519", "ED448": "Ed448"}
def cut(b, e):
    o = e["location"]["file_offset"]; raw = b[o:o + e["length"]]
    return base64.b64decode(b"".join(raw.split(b"-----")[2].split())) if e["key_encoding"] == "PEM" else raw
reports = glob.glob(os.path.join(out, "*.json"))
with cf.ThreadPoolExecutor(8) as ex:  # OpenSSL first, several at a time
    for p in reports:
        r = json.load(open(p, encoding="utf-8")); c = r["canonical"]
        if not c["input"] or c.get("unpacked"): continue
        b = open(r["run_metadata"]["input_path"], "rb").read()
        list(ex.map(ask, {cut(b, e) for e in c["evidence"] if e.get("key_form") == "X509_CERTIFICATE"}))
for p in reports:
    r = json.load(open(p, encoding="utf-8")); c = r["canonical"]
    if not c["input"] or c.get("unpacked"): continue
    b = open(r["run_metadata"]["input_path"], "rb").read(); got = set()
    for e in c["evidence"]:
        if e.get("key_form") != "X509_CERTIFICATE": continue
        o = e["location"]["file_offset"]
        got.add(o); t = ask(cut(b, e)); cnt["certificates"] += 1
        want = t and (t[0], t[1], SIG.get(t[2], t[2]))
        have = (e.get("cert_not_before"), e.get("cert_not_after"), e.get("cert_signature"))
        if want != have: bad.append((p, o, have, want))
    for m in re.finditer(rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END", b):
        if m.start() in got: continue
        try: t = ask(base64.b64decode(b"".join(m[1].split())))
        except Exception: t = None
        cnt["not reported: " + (t[3] if t else "OpenSSL cannot read it either")] += 1
        if t and t[3] in ("rsaEncryption", "ED25519"): bad.append((p, m.start(), "missed", t))
print(dict(cnt), "different certificates:", len(cache)); print("errors:", len(bad)); [print("  ", x) for x in bad[:10]]
sys.exit(bool(bad) or not cnt["certificates"])
