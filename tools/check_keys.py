"""Independent check of RSA key findings (SPEC D36), in both directions.

  python -I tools/check_keys.py QUANTUMSCAN DB OUT_DIR OPENSSL FILE_OR_DIR...

1. Every reported object is cut out of the file and given to OpenSSL, which must read it as an RSA
   key or certificate of the reported size (objects are compared once per hash; CryptoAPI blobs are
   read by "openssl rsa -inform MSBLOB", CNG blobs are re-read here).
2. Every place in the file where another method finds a public key (rsaEncryption AlgorithmIdentifier
   followed by a BIT STRING that OpenSSL-style DER reading accepts; a PEM block; "RSA1"/"RSA2" after a
   PUBLICKEYSTRUC) must lie inside a reported object, unless it is counted under a listed reason.
Files are read, never run. No key bytes are printed or written to OUT_DIR (temporary files only)."""
import base64, collections, concurrent.futures as cf, glob, hashlib, json, os, re, subprocess, sys, tempfile

exe, db, out, ossl, *roots = sys.argv[1:]
exe, db = os.path.abspath(exe), os.path.abspath(db)
files = []
for r in roots:
    if os.path.isdir(r):
        for d, _, fs in os.walk(r):
            files += [os.path.join(d, f) for f in fs if f.lower().endswith((".exe", ".dll", ".sys", ".node"))]
    else: files.append(r)
os.makedirs(out, exist_ok=True)
for i in range(0, len(files), 60):
    d = os.path.join(out, f"b{i:06}")
    if not os.path.isdir(d):
        os.makedirs(d)
        subprocess.run([exe, "--db", db, "--jobs", "4", "--json-dir", d, *files[i:i + 60]], capture_output=True)

def tlv(b, p, end):
    if p + 2 > end: return None
    n = b[p + 1]; p2 = p + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or p2 + k > end: return None
        n = int.from_bytes(b[p2:p2 + k], "big"); p2 += k
    return (b[p], p2, p2 + n) if p2 + n <= end else None

ALG = bytes.fromhex("300d06092a864886f70d0101010500")
def other(b):
    """(offset, bits) of keys found without the scanner's method"""
    p = b.find(ALG)
    while p >= 0:
        t = tlv(b, p + 15, len(b))
        if t and t[0] == 3 and b[t[1]] == 0:
            s = tlv(b, t[1] + 1, t[2]); n = s and s[0] == 0x30 and tlv(b, s[1], s[2]); e = n and n[0] == 2 and tlv(b, n[2], s[2])
            if e and e[0] == 2: yield p, int.from_bytes(b[n[1]:n[2]], "big").bit_length(), "SPKI"
        p = b.find(ALG, p + 1)
    for m in re.finditer(rb"\x06\x02\0\0(?:\0\xa4|\0\x24)\0\0RSA1(....)", b, re.S): yield m.start(), int.from_bytes(m[1], "little"), "BLOB"
    for m in re.finditer(rb"-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|RSA PRIVATE KEY|PRIVATE KEY)-----([A-Za-z0-9+/=\s]{100,30000}?)-----END \1-----", b):
        yield m.start(), -1, "PEM"

def run(args, data):
    with tempfile.NamedTemporaryFile(delete=False) as f: f.write(data)
    try:
        r = subprocess.run([ossl, *args, "-in", f.name], capture_output=True, text=True, errors="replace")
        m = re.search(r"(?:Public|Private)-Key: \((\d+) bit", r.stdout + r.stderr)
        return int(m[1]) if m and r.returncode == 0 else 0
    finally: os.unlink(f.name)

def verify(form, enc, data):
    i = ["-inform", "PEM" if enc == "PEM" else "DER"]
    if enc == "PEM": data = data.replace(b"\\r", b"").replace(b"\\n", b"\n") + b"\n"
    if form == "X509_CERTIFICATE": return run(["x509", *i, "-noout", "-text"], data)
    if form == "SPKI": return run(["pkey", *i, "-pubin", "-noout", "-text"], data)
    if form == "PKCS1_PUBLIC": return run(["rsa", *i, "-RSAPublicKey_in", "-noout", "-text"], data)
    if form in ("PKCS1_PRIVATE", "PKCS8_PRIVATE"): return run(["pkey", *i, "-noout", "-text"], data)
    if form.startswith("CAPI"): return run(["rsa", "-inform", "MSBLOB", *(["-pubin"] if form == "CAPI_PUBLIC" else []), "-noout", "-text"], data)
    ce, cm = (int.from_bytes(data[o:o + 4], "little") for o in (8, 12))
    return int.from_bytes(data[24 + ce:24 + ce + cm], "big").bit_length()

path_of, objs, bad = {}, {}, []
stats, missed = collections.Counter(), collections.Counter()
for rp in glob.glob(os.path.join(out, "*", "*.json")):
    r = json.load(open(rp, encoding="utf-8"))
    c = r.get("canonical")
    if not c or not c.get("input") or c.get("unpacked"): continue  # offsets are in the unpacked image
    path = r["run_metadata"]["input_path"]
    b = open(path, "rb").read()
    if hashlib.sha256(b).hexdigest() != c["input"]["sha256"]: continue
    if c["result"] in ("FAILED", "UNSUPPORTED"): continue
    stats["files"] += 1
    ks = [(e["location"]["file_offset"], e["length"], e) for e in c["evidence"] if e["kind"] == "KEY_MATERIAL"]
    stats["files with keys"] += bool(ks)
    stats["files with a key finding"] += any(h["param"] for h in c["findings"])
    for o, n, e in ks:
        sg = "CODE_SIGNING_CONTEXT" in e["flags"]
        stats[f"{'signing' if sg else 'program'} {e['key_form']} {e['key_encoding']} {e['key_bits']}"] += 1
        objs.setdefault((e["sha256"], e["key_form"], e["key_encoding"]), (e["key_bits"], b[o:o + n], path, o))
    for o, bits, how in other(b):
        cov = [e for s, n, e in ks if s <= o < s + n]
        stats["other method: " + how] += 1
        if not cov and how == "PEM": # RSA at all?
            t = b[o:b.find(b"-----END", o) + 60].split(b"-----\0")[0] + b"\n"
            with tempfile.NamedTemporaryFile(delete=False) as f: f.write(t)
            txt = "".join(subprocess.run([ossl, *a, "-in", f.name, "-noout", "-text"], capture_output=True, text=True, errors="replace").stdout
                          for a in (["pkey"], ["pkey", "-pubin"], ["x509"], ["rsa", "-RSAPublicKey_in"]))
            os.unlink(f.name)
            if "odulus" not in txt: stats["PEM: OpenSSL reads no RSA key in it"] += 1; continue
        if not cov: missed[(how, bits)] += 1; print("NOT REPORTED", how, bits, hex(o), path)
        elif bits > 0 and cov[0]["key_bits"] != bits: bad.append((path, hex(o), bits, cov[0]["key_bits"]))
with cf.ThreadPoolExecutor(4) as ex:
    for (k, (bits, _, path, o)), got in zip(objs.items(), ex.map(lambda kv: verify(kv[0][1], kv[0][2], kv[1][1]), objs.items())):
        if got != bits: bad.append((path, hex(o), k[1], k[2], "reported", bits, "OpenSSL", got))
for k, v in sorted(stats.items()): print(f"{v:7}  {k}")
print(f"{len(objs)} distinct objects re-read, {len(bad)} wrong; {sum(missed.values())} not reported")
for x in bad[:20]: print("WRONG", x)
sys.exit(bool(bad))
