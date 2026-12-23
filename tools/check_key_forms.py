"""SPEC D43: OpenSSL makes one key of every kind in every form; the scanner must report exactly those.
usage: check_key_forms.py QUANTUMSCAN DB   (needs openssl on PATH; the throw-away keys live in a temporary folder)
Each case is a copy of a small program with the object appended. Also: objects that must NOT be reported."""
import json, os, shutil, subprocess, sys, tempfile
exe, db = map(os.path.abspath, sys.argv[1:3])
here = os.path.dirname(os.path.abspath(__file__))
base = os.path.join(os.path.dirname(exe), "qs-pedump.exe")
def o(*a, data=None):
    r = subprocess.run(["openssl", *a], input=data, capture_output=True)
    if r.returncode: raise SystemExit(" ".join(a) + r.stderr.decode(errors="replace"))
    return r.stdout
EC = [("P-256", 256), ("P-384", 384), ("P-521", 521)]
with tempfile.TemporaryDirectory() as d:
    cases = {}                                  # name -> (bytes, expected set of (algorithm, bits, form, encoding))
    def forms(tag, alg, bits, pem, raw=True):
        p = os.path.join(d, tag + ".pem"); open(p, "wb").write(pem)
        priv = o("pkcs8", "-topk8", "-nocrypt", "-in", p); pub = o("pkey", "-in", p, "-pubout")
        for n, form, txt in (("pub", "SPKI", pub), ("priv", "PKCS8_PRIVATE", priv)):
            cases[f"{tag}_{n}_pem"] = (txt, {(alg, bits, form, "PEM")})
            cases[f"{tag}_{n}_der"] = (o("pkey", "-pubin", "-outform", "DER", data=txt) if n == "pub" else o("pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in", p), {(alg, bits, form, "DER")} if raw else set())
        return p, pub, priv
    for c, bits in EC:
        p, pub, priv = forms("ec" + c, "EC_UNSPECIFIED", bits, o("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + c))
        for enc in ("PEM", "DER"):
            cases[f"ec{c}_sec1_{enc}"] = (o("ec", "-in", p, "-outform", enc), {("EC_UNSPECIFIED", bits, "SEC1_PRIVATE", enc)})
            cases[f"ec{c}_cert_{enc}"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-days", "9", "-outform", enc), {("EC_UNSPECIFIED", bits, "X509_CERTIFICATE", enc)})
            cases[f"ec{c}_nopub_{enc}"] = (o("ec", "-in", p, "-no_public", "-outform", enc), {("EC_UNSPECIFIED", bits, "SEC1_PRIVATE", enc)} if enc == "PEM" else set())
            cases[f"ec{c}_compressed_{enc}"] = (o("ec", "-in", p, "-pubout", "-conv_form", "compressed", "-outform", enc), {("EC_UNSPECIFIED", bits, "SPKI", enc)} if enc == "PEM" else set())
        x = bytearray(o("pkey", "-pubin", "-outform", "DER", data=pub)); x[-1] ^= 1
        cases[f"ec{c}_offcurve"] = (bytes(x), set())
        cases[f"ec{c}_template"] = (bytes(x[:-2 * ((bits + 7) // 8)]) + bytes(200), set())
        cases[f"ec{c}_encrypted"] = (o("pkcs8", "-topk8", "-in", p, "-passout", "pass:test"), set())
    p, *_ = forms("ed25519", "ED25519", 255, o("genpkey", "-algorithm", "ED25519"), raw=False)
    cases["ed25519_cert"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t"), {("ED25519", 255, "X509_CERTIFICATE", "PEM")})
    forms("x25519", "X25519", 255, o("genpkey", "-algorithm", "X25519"), raw=False)
    for bits, q in ((1024, 160), (2048, 256)):
        par = os.path.join(d, "par"); open(par, "wb").write(o("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", f"dsa_paramgen_bits:{bits}", "-pkeyopt", f"dsa_paramgen_q_bits:{q}"))
        p, *_ = forms(f"dsa{bits}", "DSA", bits, o("genpkey", "-paramfile", par))
        cases[f"dsa{bits}_cert"] = (o("req", "-x509", "-key", p, "-subj", "/CN=t", "-outform", "DER"), {("DSA", bits, "X509_CERTIFICATE", "DER")})
    forms("dh2048", "FFDH", 2048, o("genpkey", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048"))
    forms("dhx2048", "FFDH", 2048, o("genpkey", "-algorithm", "DHX", "-pkeyopt", "dh_rfc5114:2"))
    forms("rsa2048", "RSA", 2048, o("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"))
    for c in ("secp256k1", "brainpoolP256r1"):
        forms(c, "-", 0, o("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + c))
        for n in ("pub_pem", "pub_der", "priv_pem", "priv_der"): cases[f"{c}_{n}"] = (cases[f"{c}_{n}"][0], set())
    files, bad = [], 0
    for n, (b, _) in cases.items():
        f = os.path.join(d, n + ".exe"); shutil.copy(base, f); open(f, "ab").write(b"\0" * 16 + b + b"\0" * 80); files.append(f)
    out = os.path.join(d, "rep"); os.mkdir(out)
    for impl in ("masm", "c"):
        for f in os.listdir(out): os.remove(os.path.join(out, f))
        subprocess.run([exe, "--db", db, "--impl", impl, "--jobs", "4", "--json-dir", out, *files], capture_output=True)
        seen = 0
        for f in os.listdir(out):
            r = json.load(open(os.path.join(out, f), encoding="utf-8")); n = os.path.basename(r["run_metadata"]["input_path"])[:-4]; seen += 1
            got = {(e["key_algorithm"], e["key_bits"], e["key_form"], e["key_encoding"]) for e in r["canonical"]["evidence"] if e["kind"] == "KEY_MATERIAL"}
            fnd = {(x["algorithm"], x["param"]) for x in r["canonical"]["findings"] if x["param"]}
            if got != cases[n][1] or fnd != {g[:2] for g in got}: bad += 1; print("WRONG", impl, n, got, "expected", cases[n][1], fnd)
        v = subprocess.run([sys.executable, "-I", os.path.join(here, "validate_reports.py"), os.path.join(here, "..", "schemas", "report.schema.json"), out], capture_output=True, text=True)
        if v.returncode: bad += 1; print("SCHEMA", v.stdout[-600:], v.stderr[-300:])
        if seen != len(cases): bad += 1; print("reports:", seen)
    print(f"check_key_forms: {len(cases)} objects, {sum(bool(c[1]) for c in cases.values())} to report, {bad} wrong")
    sys.exit(bool(bad))
