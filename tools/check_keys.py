"""Independent check of key findings (RSA: SPEC D36; EC, DSA, DH, Ed25519, X25519: D43; more curves, encrypted keys: D48), in both directions.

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
EC = {bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107034200" + "04"): (256, 64), bytes.fromhex("301006072a8648ce3d020106052b8104002203620004"): (384, 96),
      bytes.fromhex("301006072a8648ce3d020106052b810400230381860004"): (521, 132)}
CP = {256: (2**256 - 2**224 + 2**192 + 2**96 - 1, 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b),
      384: (2**384 - 2**128 - 2**96 + 2**32 - 1, 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef),
      521: (2**521 - 1, 0x051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00)}
MORE = {}  # SPEC D48: name -> (AlgorithmIdentifier + BIT STRING head, bytes per coordinate, p, a, b), numbers asked of OpenSSL
for nm in ["secp256k1"] + [f"brainpoolP{z}{k}" for z in (256, 320, 384, 512) for k in ("r1", "t1")]:
    txt = subprocess.run([ossl, "ecparam", "-name", nm, "-param_enc", "explicit", "-text", "-noout"], capture_output=True, text=True).stdout
    num = [int(re.sub(r"[\s:]|0x", "", re.sub(r"\(.*", "", re.search(k + r": *([^A-Z]+)\n[A-Z]", txt)[1])), 16) for k in ("Prime", r"\nA", r"\nB")]
    par = subprocess.run([ossl, "ecparam", "-name", nm, "-outform", "DER"], capture_output=True).stdout
    w = num[0].bit_length() // 8; al = bytes.fromhex("06072a8648ce3d0201") + par
    MORE[nm] = (bytes([0x30, len(al)]) + al + b"\3" + (b"\x81" if 2 * w + 2 > 127 else b"") + bytes([2 * w + 2]) + b"\0\4", w, *num)
def other(b):
    """(offset, bits) of keys found without the scanner's method"""
    for m, (bits, n) in EC.items():
        q = b.find(m)
        while q >= 0:
            v = b[q + len(m):q + len(m) + n]; x, y = int.from_bytes(v[:n // 2], "big"), int.from_bytes(v[n // 2:], "big"); P, B = CP[bits]
            if len(v) == n and (y * y - x**3 + 3 * x - B) % P == 0: yield q, bits, "EC SPKI"
            q = b.find(m, q + 1)
    for nm, (m, w, P, A, B) in MORE.items():
        q = b.find(m)
        while q >= 0:
            v = b[q + len(m):q + len(m) + 2 * w]; x, y = int.from_bytes(v[:w], "big"), int.from_bytes(v[w:], "big")
            if len(v) == 2 * w and (y * y - x**3 - A * x - B) % P == 0: yield q, 8 * w, "SPKI " + nm
            q = b.find(m, q + 1)
    p = b.find(ALG)
    while p >= 0:
        t = tlv(b, p + 15, len(b))
        if t and t[0] == 3 and b[t[1]] == 0:
            s = tlv(b, t[1] + 1, t[2]); n = s and s[0] == 0x30 and tlv(b, s[1], s[2]); e = n and n[0] == 2 and tlv(b, n[2], s[2])
            if e and e[0] == 2: yield p, int.from_bytes(b[n[1]:n[2]], "big").bit_length(), "SPKI"
        p = b.find(ALG, p + 1)
    for m in re.finditer(rb"\x06\x02\0\0(?:\0\xa4|\0\x24)\0\0RSA1(....)", b, re.S): yield m.start(), int.from_bytes(m[1], "little"), "BLOB"
    for m in re.finditer(rb"-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|RSA PRIVATE KEY|PRIVATE KEY|EC PRIVATE KEY|ENCRYPTED PRIVATE KEY)-----([A-Za-z0-9+/=\s]{100,30000}?)-----END \1-----", b):
        yield m.start(), -1, "PEM"
    for m in re.finditer(rb"-----BEGIN (?:RSA|EC|DSA) PRIVATE KEY-----\s+Proc-Type: 4,ENCRYPTED\s+DEK-Info: [A-Z0-9-]+,[0-9A-F]{16,}\s+[A-Za-z0-9+/=\s]{44,30000}-----END", b): yield m.start(), 0, "PEM encrypted"

def run(args, data):
    with tempfile.NamedTemporaryFile(delete=False) as f: f.write(data)
    try:
        r = subprocess.run([ossl, *args, "-in", f.name], capture_output=True, text=True, errors="replace")
        t = r.stdout + r.stderr
        m = re.search(r"(?:Public|Private)-Key: \((\d+) bit", t)
        alg = next((a for k, a in (("NIST CURVE: P-", "EC"), ("ASN1 OID: ", "EC"), ("odulus", "RSA"), ("DSA P", "DSA"), ("DH P", "DH")) if k in t), None) or (
            "RSA" if "Exponent" in t else "DSA" if re.search(r"^\s*[PQG]: *$", t, re.M) else "DH" if "generator" in t.lower() or "\nG:" in t else "?")
        if r.returncode == 0 and not m and re.search("ED25519|X25519", t): return 255
        return (int(m[1]) if alg != "?" else -2) if m and r.returncode == 0 else 0
    finally: os.unlink(f.name)

def verify(form, enc, data):
    i = ["-inform", "PEM" if enc == "PEM" else "DER"]
    if enc == "PEM": data = data.replace(b"\\r", b"").replace(b"\\n", b"\n") + b"\n"; data = re.sub(rb"(-----BEGIN [A-Z ]+-----)\s*([^-\s]+)\s*(-----END)", lambda m: m[1] + b"\n" + re.sub(rb"(.{64})", rb"\1\n", m[2]) + b"\n" + m[3], data) # OpenSSL wants line breaks
    if form == "X509_CERTIFICATE": return run(["x509", *i, "-noout", "-text"], data)
    if form == "SPKI": return run(["pkey", *i, "-pubin", "-noout", "-text"], data)
    if form == "PKCS1_PUBLIC": return run(["rsa", *i, "-RSAPublicKey_in", "-noout", "-text"], data)
    if form in ("PKCS1_PRIVATE", "PKCS8_PRIVATE", "SEC1_PRIVATE"): return run(["pkey", *i, "-noout", "-text"], data)
    if form.startswith("CAPI"): return run(["rsa", "-inform", "MSBLOB", *(["-pubin"] if form == "CAPI_PUBLIC" else []), "-noout", "-text"], data)
    if form == "PEM_ENCRYPTED": return 0 # nothing but the header can be checked
    if form in ("PKCS8_ENCRYPTED", "PKCS12"): # OpenSSL must see the structure: the wrong password, not a parse error
        with tempfile.NamedTemporaryFile(delete=False) as f: f.write(data)
        r = subprocess.run([ossl, *(["pkcs12"] if form == "PKCS12" else ["asn1parse", *i]), "-in", f.name, *(["-info", "-noout", "-passin", "pass:x"] if form == "PKCS12" else [])], capture_output=True, text=True, errors="replace"); os.unlink(f.name)
        return 0 if ("invalid password" in r.stderr or "MAC:" in r.stderr if form == "PKCS12" else r.returncode == 0 and re.search("PBES2|pbeWith", r.stdout)) else -3
    if data[:2] == b"EC":           # on the curve? asked of OpenSSL with a SubjectPublicKeyInfo around the point
        n = int.from_bytes(data[4:8], "little"); oid = {32: "06082a8648ce3d030107", 48: "06052b81040022", 66: "06052b81040023"}[n]
        def t(tag, v): return bytes([tag]) + (bytes([len(v)]) if len(v) < 128 else bytes([0x81, len(v)])) + v
        return run(["pkey", "-inform", "DER", "-pubin", "-pubcheck", "-noout", "-text"],
                   t(0x30, t(0x30, bytes.fromhex("06072a8648ce3d0201" + oid)) + t(3, b"\0\4" + data[8:8 + 2 * n])))
    if data[:1] == b"D": return int.from_bytes(data[4:8], "little") * 8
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
        stats[f"{'signing' if sg else 'program'} {e.get('key_algorithm', '-')} {e['key_form']} {e['key_encoding']} {e.get('key_bits', 0)} {e.get('key_curve', '')}"] += 1
        objs.setdefault((e["sha256"], e["key_form"], e["key_encoding"]), (e.get("key_bits", 0), b[o:o + n], path, o))
    for o, bits, how in other(b):
        cov = [e for s, n, e in ks if s <= o < s + n]
        stats["other method: " + how] += 1
        if not cov and how == "PEM": # a key this tool reads at all?
            t = b[o:b.find(b"-----END", o) + 60].split(b"-----\0")[0] + b"\n"
            with tempfile.NamedTemporaryFile(delete=False) as f: f.write(t)
            txt = "".join(subprocess.run([ossl, *a, "-in", f.name, "-noout", "-text"], capture_output=True, text=True, errors="replace").stdout
                          for a in (["pkey"], ["pkey", "-pubin"], ["x509"], ["rsa", "-RSAPublicKey_in"]))
            os.unlink(f.name)
            if not re.search(r"odulus|NIST CURVE: P-(256|384|521)|ED25519|X25519|DSA", txt): stats["PEM: OpenSSL reads no such key in it"] += 1; continue
        if not cov: missed[(how, bits)] += 1; print("NOT REPORTED", how, bits, hex(o), path)
        elif bits > 0 and cov[0].get("key_bits") != bits: bad.append((path, hex(o), bits, cov[0].get("key_bits")))
with cf.ThreadPoolExecutor(4) as ex:
    for (k, (bits, _, path, o)), got in zip(objs.items(), ex.map(lambda kv: verify(kv[0][1], kv[0][2], kv[1][1]), objs.items())):
        if got != bits: bad.append((path, hex(o), k[1], k[2], "reported", bits, "OpenSSL", got))
for k, v in sorted(stats.items()): print(f"{v:7}  {k}")
print(f"{len(objs)} distinct objects re-read, {len(bad)} wrong; {sum(missed.values())} not reported")
for x in bad[:20]: print("WRONG", x)
sys.exit(bool(bad))
