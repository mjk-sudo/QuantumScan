"""SPEC D43, D48, D61: OpenSSL makes one key of every kind in every form; the scanner must report exactly those.
usage: check_key_forms.py QUANTUMSCAN DB   (needs openssl on PATH; the throw-away keys live in a temporary folder)
Each case is a copy of a small program with the object appended. Also: objects that must NOT be reported."""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
exe, db = map(os.path.abspath, sys.argv[1:3])
here = os.path.dirname(os.path.abspath(__file__))
base = os.path.join(os.path.dirname(exe), "qs-pedump.exe")
def o(*a, data=None):
    r = subprocess.run(["openssl", *a], input=data, capture_output=True)
    if r.returncode: raise SystemExit(" ".join(a) + r.stderr.decode(errors="replace"))
    return r.stdout
EC = [("P-192", 192), ("SM2", 256), ("P-224", 224), ("P-256", 256), ("P-384", 384), ("P-521", 521), ("secp256k1", 256)] + [(f"brainpoolP{b}{k}", b) for b in (256, 320, 384, 512) for k in ("r1", "t1")]
SIGNED = {}                                     # case name -> algorithm that signed a certificate for a post-quantum key
SET = {}                                        # case name -> post-quantum parameter set
CURVE = {}                                      # case name -> curve every key of it must carry
with tempfile.TemporaryDirectory() as d:
    cases = {}                                  # name -> (bytes, expected set of (algorithm, bits, form, encoding))
    def forms(tag, alg, bits, pem, raw=True):
        p = os.path.join(d, tag + ".pem"); open(p, "wb").write(pem)
        priv = o("pkcs8", "-topk8", "-nocrypt", "-in", p); pub = o("pkey", "-in", p, "-pubout")
        for n, form, txt in (("pub", "SPKI", pub), ("priv", "PKCS8_PRIVATE", priv)):
            cases[f"{tag}_{n}_pem"] = (txt, {(alg, bits, form, "PEM")})
            cases[f"{tag}_{n}_der"] = (o("pkey", "-pubin", "-outform", "DER", data=txt) if n == "pub" else o("pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in", p), {(alg, bits, form, "DER")} if raw else set())
        return p, pub, priv
    def curve(cb):
        c, bits = cb
        p, pub, priv = forms("ec" + c, "EC_UNSPECIFIED", bits, o("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + c))
        for enc in ("PEM", "DER"):
            cases[f"ec{c}_sec1_{enc}"] = (o("ec", "-in", p, "-outform", enc), {("EC_UNSPECIFIED", bits, "SEC1_PRIVATE", enc)})
            cases[f"ec{c}_cert_{enc}"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-days", "9", "-outform", enc), {("EC_UNSPECIFIED", bits, "X509_CERTIFICATE", enc)})
            cases[f"ec{c}_nopub_{enc}"] = (o("ec", "-in", p, "-no_public", "-outform", enc), {("EC_UNSPECIFIED", bits, "SEC1_PRIVATE", enc)} if enc == "PEM" else set())
            cases[f"ec{c}_compressed_{enc}"] = (o("ec", "-in", p, "-pubout", "-conv_form", "compressed", "-outform", enc), {("EC_UNSPECIFIED", bits, "SPKI", enc)} if enc == "PEM" else set())
        x = bytearray(o("pkey", "-pubin", "-outform", "DER", data=pub)); x[-1] ^= 1
        cases[f"ec{c}_offcurve"] = (bytes(x), set())
        cases[f"ec{c}_template"] = (bytes(x[:-2 * ((bits + 7) // 8)]) + bytes(200), set())
        for enc in ("PEM", "DER"):
            cases[f"ec{c}_encrypted_{enc}"] = (o("pkcs8", "-topk8", "-in", p, "-passout", "pass:test", "-outform", enc), {(None, None, "PKCS8_ENCRYPTED", enc)})
        cases[f"ec{c}_oldpem"] = (o("ec", "-in", p, "-aes256", "-passout", "pass:test"), {("EC_UNSPECIFIED", None, "PEM_ENCRYPTED", "PEM")})
        q, *_ = forms(f"ec{c}_explicit", "EC_UNSPECIFIED", bits, o("ec", "-in", p, "-param_enc", "explicit"))  # SPEC D72: the curve's numbers instead of its name
        for enc in ("PEM", "DER"):
            cases[f"ec{c}_explicit_sec1_{enc}"] = (o("ec", "-in", q, "-param_enc", "explicit", "-outform", enc), {("EC_UNSPECIFIED", bits, "SEC1_PRIVATE", enc)})
        x = bytearray(o("pkey", "-pubin", "-outform", "DER", data=o("ec", "-in", q, "-pubout", "-param_enc", "explicit"))); at = x.index(b"\x04" + bytes([(bits + 7) // 8]))
        x[at + 6] ^= 1; cases[f"ec{c}_explicit_other"] = (bytes(x), set())                      # another a: a curve without a name
        for n in list(cases):
            if n.startswith(f"ec{c}_"): CURVE[n] = c
    pool = ThreadPoolExecutor(8); list(pool.map(curve, EC))
    p, *_ = forms("ed25519", "ED25519", 255, o("genpkey", "-algorithm", "ED25519"), raw=False)
    cases["ed25519_cert"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t"), {("ED25519", 255, "X509_CERTIFICATE", "PEM")})
    forms("x25519", "X25519", 255, o("genpkey", "-algorithm", "X25519"), raw=False)
    p, *_ = forms("ed448", "ED448", 448, o("genpkey", "-algorithm", "ED448"), raw=False)
    for enc in ("PEM", "DER"): cases[f"ed448_cert_{enc}"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-outform", enc), {("ED448", 448, "X509_CERTIFICATE", enc)})
    forms("x448", "X448", 448, o("genpkey", "-algorithm", "X448"), raw=False)
    for n, a in (("pss", []), ("pss_sha256", ["-pkeyopt", "rsa_pss_keygen_md:sha256", "-pkeyopt", "rsa_pss_keygen_mgf1_md:sha256", "-pkeyopt", "rsa_pss_keygen_saltlen:32"])):
        p, *_ = forms(n, "RSA", 2048, o("genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048", *a))
        for enc in ("PEM", "DER"): cases[f"{n}_cert_{enc}"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-outform", enc), {("RSA", 2048, "X509_CERTIFICATE", enc)})
    for bits, q in ((1024, 160), (2048, 256)):
        par = os.path.join(d, "par"); open(par, "wb").write(o("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", f"dsa_paramgen_bits:{bits}", "-pkeyopt", f"dsa_paramgen_q_bits:{q}"))
        p, *_ = forms(f"dsa{bits}", "DSA", bits, o("genpkey", "-paramfile", par))
        for enc in ("PEM", "DER"): cases[f"dsa{bits}_old_{enc}"] = (o("pkey", "-in", p, "-traditional", "-outform", enc), {("DSA", bits, "DSA_PRIVATE", enc)})
        x = bytearray(cases[f"dsa{bits}_old_DER"][0]); x[-(q // 8):] = b"\xff" * (q // 8); cases[f"dsa{bits}_old_bad"] = (bytes(x), set())  # x above q
        cases[f"dsa{bits}_cert"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-outform", "DER"), {("DSA", bits, "X509_CERTIFICATE", "DER")})
    forms("dh2048", "FFDH", 2048, o("genpkey", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048"))
    forms("dhx2048", "FFDH", 2048, o("genpkey", "-algorithm", "DHX", "-pkeyopt", "dh_rfc5114:2"))
    forms("rsa2048", "RSA", 2048, o("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"))
    r = os.path.join(d, "rsa2048.pem"); cert = o("req", "-x509", "-key", r, "-subj", "/CN=t"); cr = os.path.join(d, "rc.pem"); open(cr, "wb").write(cert)
    for n, a in {"pbes2": ["-v2", "aes-256-cbc"], "scrypt": ["-scrypt"], "des3": ["-v2", "des3"], "sha1_3des": ["-v1", "PBE-SHA1-3DES"], "sha1_2des": ["-v1", "PBE-SHA1-2DES"]}.items():
        for enc in ("PEM", "DER"):
            cases[f"enc_{n}_{enc}"] = (o("pkcs8", "-topk8", "-in", r, "-passout", "pass:test", "-outform", enc, *a), {(None, None, "PKCS8_ENCRYPTED", enc)})
    for ci in ("-aes128", "-aes256", "-des3"): cases["oldpem" + ci] = (o("rsa", "-in", r, "-traditional", ci, "-passout", "pass:test"), {("RSA", None, "PEM_ENCRYPTED", "PEM")})
    cases["oldpem_dsa"] = (o("dsa", "-in", os.path.join(d, "dsa2048.pem"), "-aes256", "-passout", "pass:test"), {("DSA", None, "PEM_ENCRYPTED", "PEM")})
    for n, a in {"": [], "_nomac": ["-nomac"], "_nocerts": ["-nocerts"]}.items():
        cases["pfx" + n] = (o("pkcs12", "-export", "-inkey", r, "-in", cr, "-passout", "pass:test", *a), {(None, None, "PKCS12", "DER"), (None, None, "PKCS8_ENCRYPTED", "DER")})  # D64: the key bag inside is not hidden
        if n == "_nomac":  # openssl leaves the certificate open then, so it is read
            cases["pfx" + n][1].add(("RSA", 2048, "X509_CERTIFICATE", "DER"))
    p7 = o("crl2pkcs7", "-nocrl", "-certfile", cr, "-outform", "DER")                           # certificates in CMS: the certificate, no key store
    cases["p7b"] = (p7, {("RSA", 2048, "X509_CERTIFICATE", "DER")})
    x = bytearray(cases["enc_pbes2_DER"][0]); x[x.index(bytes.fromhex("2a864886f70d01050d")) + 8] = 12  # PBKDF2 is no encryption scheme
    cases["enc_bad_oid"] = (bytes(x), set())
    x = cases["oldpem-aes256"][0]
    cases["oldpem_no_iv"] = (x.replace(x[x.index(b"CBC,") + 4:x.index(b"\n", x.index(b"CBC,"))], b""), set())
    cases["oldpem_no_dek"] = (b"\n".join(l for l in x.split(b"\n") if not l.startswith(b"DEK")), set())
    # SPEC D61. raw=False: outside PEM such a key is not told apart from a template, except ML-KEM, whose numbers are checked
    kem = [f"ML-KEM-{n}" for n in (512, 768, 1024)]; dsa = [f"ML-DSA-{n}" for n in (44, 65, 87)]
    slh = [f"SLH-DSA-{h}-{n}{v}" for h in ("SHA2", "SHAKE") for n in (128, 192, 256) for v in "sf"]
    def make(s): return s, o("genpkey", "-algorithm", s)
    def self_signed(s): return s, {enc: o("req", "-x509", "-key", os.path.join(d, s + ".pem"), "-subj", "/CN=t", "-days", "9", "-outform", enc) for enc in ("PEM", "DER")}
    with ThreadPoolExecutor(6) as ex: made = list(ex.map(make, kem + dsa + slh))
    def post_quantum(sp):
        s, pem = sp
        fam = s[:7] if s.startswith("SLH") else s[:6]
        p, pub, priv = forms(s, fam, None, pem, raw=fam == "ML-KEM")
        for fmt in ("seed-only", "priv-only", "seed-priv") if fam != "SLH-DSA" else ():
            for enc in ("PEM", "DER"):
                x = o("pkcs8", "-topk8", "-nocrypt", "-in", p, "-outform", enc, "-provparam", f"{fam.lower()}.output_formats={fmt}")
                ok = enc == "PEM" or (fam == "ML-KEM" and fmt != "seed-only")
                cases[f"{s}_{fmt}_{enc}"] = (x, {(fam, None, "PKCS8_PRIVATE", enc)} if ok else set())
        x = bytearray(o("pkey", "-pubin", "-outform", "DER", data=pub)); at = len(x) - {"ML-KEM-512": 800, "ML-KEM-768": 1184, "ML-KEM-1024": 1568}.get(s, 9)
        x[at:at + 2] = b"\xff\xff"                                                               # ML-KEM: a number above q
        cases[f"{s}_template"] = (bytes(x), set())
        cases[f"{s}_empty"] = (bytes(x[:at]) + bytes(len(x) - at), set())
        # a certificate for this key from a classical authority
        for ca, alg in (("rsa2048.pem", "RSA"), ("ecP-256.pem", "ECDSA"), ("ed25519.pem", "ED25519"))[: 3 if s in ("ML-KEM-768", "ML-DSA-65") else 1]:
            pf = os.path.join(d, s + "_pub.pem"); open(pf, "wb").write(pub)
            for enc in ("PEM", "DER"):
                n = f"{s}_by_{alg}_{enc}"
                cases[n] = (o("x509", "-new", "-force_pubkey", pf, "-subj", "/CN=leaf", "-key", os.path.join(d, ca), "-days", "9", "-outform", enc), {(fam, None, "X509_CERTIFICATE", enc)}); SIGNED[n] = alg
    list(pool.map(post_quantum, made))
    with ThreadPoolExecutor(6) as ex:
        for s, c2 in ex.map(self_signed, dsa + slh):
            for enc, x in c2.items(): cases[f"{s}_cert_{enc}"] = (x, {(s[:7] if s.startswith("SLH") else s[:6], None, "X509_CERTIFICATE", enc)})
    for n in cases:
        for s in kem + dsa + slh:
            if n.startswith(s + "_"): SET[n] = s
    ca = os.path.join(d, "ML-DSA-65.pem"); pf = os.path.join(d, "rp.pem"); open(pf, "wb").write(o("pkey", "-in", r, "-pubout"))
    cases["rsa_by_mldsa"] = (o("x509", "-new", "-force_pubkey", pf, "-subj", "/CN=leaf", "-key", ca, "-days", "9"), {("RSA", 2048, "X509_CERTIFICATE", "PEM")})
    c = "secp192k1"                                                                              # a curve the scanner does not know
    forms(c, "-", 0, o("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + c))
    for n in ("pub_pem", "pub_der", "priv_pem", "priv_der"): cases[f"{c}_{n}"] = (cases[f"{c}_{n}"][0], set())
    ssh = shutil.which("ssh-keygen")  # SPEC D51
    if ssh:
        for t, b, alg, bits, cv in (("rsa", 2048, "RSA", 2048, 0), ("rsa", 3072, "RSA", 3072, 0), ("ecdsa", 256, "ECDSA", 256, "P-256"), ("ecdsa", 384, "ECDSA", 384, "P-384"), ("ecdsa", 521, "ECDSA", 521, "P-521"), ("ed25519", 0, "ED25519", 255, 0)):
            for pw, ci, form in (("", None, "OPENSSH_PRIVATE"), ("test1", "aes256-ctr", "OPENSSH_ENCRYPTED"), ("test1", "aes256-gcm@openssh.com", "OPENSSH_ENCRYPTED"), ("test1", "chacha20-poly1305@openssh.com", "OPENSSH_ENCRYPTED")):
                n = f"ssh_{t}{b}_{(ci or 'plain').split('@')[0]}"; p = os.path.join(d, n)
                subprocess.run([ssh, "-q", "-t", t, *(["-b", str(b)] if b else []), "-N", pw, "-C", "a comment", "-f", p, *(["-Z", ci] if ci else [])], check=True, capture_output=True)
                cases[n] = (open(p, "rb").read(), {(alg, bits, form, "PEM")})
                if cv: CURVE[n] = cv
        x = cases["ssh_ed255190_plain"][0].split(b"\n"); x[2] = x[2][:9] + bytes([x[2][9] ^ 1 if chr(x[2][9] ^ 1).isalnum() else x[2][9] ^ 3]) + x[2][10:]
        cases["ssh_damaged"] = (b"\n".join(x), set())                                           # the public key appears twice and must agree
    fd, bad = os.path.join(d, "scan"), 0; os.mkdir(fd)
    for n, (b, _) in cases.items():
        f = os.path.join(fd, n + ".exe"); shutil.copy(base, f); open(f, "ab").write(b"\0" * 16 + b + b"\0" * 80)
    outs = {i: os.path.join(d, "rep_" + i) for i in ("masm", "c")}
    def side_by_side(cmds):                     # both variants at once: the slow part under ASan
        ps = {i: subprocess.Popen(c, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace") for i, c in cmds.items()}
        with ThreadPoolExecutor() as ex: txt = dict(zip(ps, ex.map(lambda p: p.communicate()[0], ps.values())))
        return {i: (ps[i].returncode, txt[i]) for i in ps}
    for out in outs.values(): os.mkdir(out)
    side_by_side({i: [exe, "--db", db, "--impl", i, "--jobs", "12", "--json-dir", out, "--recurse", fd] for i, out in outs.items()})
    schema = side_by_side({i: [sys.executable, "-I", os.path.join(here, "validate_reports.py"), os.path.join(here, "..", "schemas", "report.schema.json"), out] for i, out in outs.items()})
    for impl, out in outs.items():
        seen = 0
        for f in os.listdir(out):
            r = json.load(open(os.path.join(out, f), encoding="utf-8")); n = os.path.basename(r["run_metadata"]["input_path"])[:-4]; seen += 1
            ks = [e for e in r["canonical"]["evidence"] if e["kind"] == "KEY_MATERIAL"]
            got = {(e.get("key_algorithm"), e.get("key_bits"), e["key_form"], e["key_encoding"]) for e in ks}
            cv = {e.get("key_curve") for e in ks if e.get("key_bits")}; pq = {p["name"] for a in r["pqc_assessment"]["findings"] for p in a["parameters"]}
            if n in CURVE and cv and (cv != {CURVE[n]} or pq != cv): bad += 1; print("CURVE", impl, n, cv, pq)
            fnd = {(x["algorithm"], x["param"]) for x in r["canonical"]["findings"] if x["param"]}
            sets = {e.get("key_parameter_set") for e in ks} - {None}; sig = {(x["algorithm"], x["asset_class"]) for x in r["canonical"]["findings"] if not x["param"] and x["rule"]["id"] == 1011}
            keys = {i["parameter_set"] for i in r["canonical"]["post_quantum"]["items"] if i["evidence"] == "KEY"}
            if sets != ({SET[n]} if n in SET and cases[n][1] else set()) or keys != sets or sig != ({(SIGNED[n], "CERTIFICATE")} if n in SIGNED else set()): bad += 1; print("PQ", impl, n, sets, keys, sig)
            if sets and n not in SIGNED and any(x["asset_class"] in ("CERTIFICATE", "KEY_MATERIAL") for x in r["canonical"]["findings"]): bad += 1; print("PQ FINDING", impl, n)
            if got != cases[n][1] or fnd != {g[:2] for g in got if g[1]}: bad += 1; print("WRONG", impl, n, got, "expected", cases[n][1], fnd)
        if schema[impl][0]: bad += 1; print("SCHEMA", schema[impl][1][-900:])
        if seen != len(cases): bad += 1; print("reports:", seen)
    print(f"check_key_forms: {len(cases)} objects, {sum(bool(c[1]) for c in cases.values())} to report, {bad} wrong")
    sys.exit(bool(bad))
