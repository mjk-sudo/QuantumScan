"""SPEC D71: key files as people have them - SSH, OpenPGP, requests, PKCS#7, PuTTY, JSON web keys, WireGuard.
usage: check_key_files.py QUANTUMSCAN DB [DOWNLOADS]
openssl, ssh-keygen and gpg make throw-away keys in a temporary folder; what the scanner reports for each file must be exactly
what these programs say is in it. DOWNLOADS: also the sample keys printed in RFC 9580, draft-ietf-openpgp-pqc and PuTTY's tests."""
import base64, collections, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
exe, db = map(os.path.abspath, sys.argv[1:3])
down = sys.argv[3] if len(sys.argv) > 3 else None
here = os.path.dirname(os.path.abspath(__file__))
def run(*a, data=None, ok=(0,)):
    r = subprocess.run(a, input=data, capture_output=True)
    if r.returncode not in ok: raise SystemExit(" ".join(map(str, a)) + "\n" + r.stderr.decode(errors="replace"))
    return r.stdout
def o(*a, data=None): return run("openssl", *a, data=data)
C = collections.Counter
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
cases = {}  # name -> (bytes, Counter of (algorithm, bits or set, form, encoding), COMPLETE?, sha256 values or None)
def case(name, data, *keys, complete=True, hashes=None): cases[name] = (data, C(keys), complete, hashes)

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
    P = lambda n: os.path.join(d, n)
    gen = {"rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "rsa3": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"],
           "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
           "p521": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "k256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"],
           "ed": ["-algorithm", "ED25519"], "x": ["-algorithm", "X25519"], "mldsa": ["-algorithm", "ML-DSA-65"],
           "pss": ["-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:2048"], "sm2": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:SM2"], "p192": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-192"],
           "ed448": ["-algorithm", "ED448"], "x448": ["-algorithm", "X448"]}  # SPEC D72
    alg = {"rsa": ("RSA", 2048), "rsa3": ("RSA", 3072), "p256": ("EC_UNSPECIFIED", 256), "p384": ("EC_UNSPECIFIED", 384), "p521": ("EC_UNSPECIFIED", 521),
           "k256": ("EC_UNSPECIFIED", 256), "ed": ("ED25519", 255), "x": ("X25519", 255), "mldsa": ("ML-DSA", "ML-DSA-65"),
           "pss": ("RSA", 2048), "sm2": ("EC_UNSPECIFIED", 256), "p192": ("EC_UNSPECIFIED", 192), "ed448": ("ED448", 448), "x448": ("X448", 448)}
    with ThreadPoolExecutor(8) as ex:
        for n, k in zip(gen, ex.map(lambda n: o("genpkey", *gen[n]), gen)): open(P(n), "wb").write(k)
        # requests and certificates
        sign = [n for n in gen if n[0] != "x"]
        for (n, e), r in zip([(n, e) for n in sign for e in ("PEM", "DER")], ex.map(lambda t: o("req", "-new", "-key", P(t[0]), "-subj", "/CN=t", "-outform", t[1]), [(n, e) for n in sign for e in ("PEM", "DER")])):
            case(f"req_{n}_{e}.csr", r, (*alg[n], "PKCS10_REQUEST", e))
        certs = dict(zip(sign, ex.map(lambda n: o("req", "-x509", "-key", P(n), "-subj", "/CN=" + n, "-days", "30"), sign)))
    for n, c in certs.items(): open(P(n + ".crt"), "wb").write(c)
    # PKCS #7 bundles
    all_c = [x for n in sign for x in ("-certfile", P(n + ".crt"))]
    for e in ("PEM", "DER"): case(f"bundle_{e}.p7b", o("crl2pkcs7", "-nocrl", *all_c, "-outform", e), *[(*alg[n], "X509_CERTIFICATE", e) for n in sign])
    case("bundle_empty.p7b", o("crl2pkcs7", "-nocrl"))
    case("cms_label.pem", o("crl2pkcs7", "-nocrl", "-certfile", P("rsa.crt")).replace(b"PKCS7", b"CMS"), ("RSA", 2048, "X509_CERTIFICATE", "PEM"))
    msg = P("msg"); open(msg, "wb").write(b"hello\n")
    case("signed.p7s", o("cms", "-sign", "-binary", "-in", msg, "-signer", P("rsa.crt"), "-inkey", P("rsa"), "-outform", "DER"), ("RSA", 2048, "X509_CERTIFICATE", "DER"))
    case("signed_with_content.p7m", o("cms", "-sign", "-binary", "-nodetach", "-in", msg, "-signer", P("rsa.crt"), "-inkey", P("rsa"), "-outform", "DER"), ("RSA", 2048, "X509_CERTIFICATE", "DER"), complete=False)
    # parameters and lists: public-key files without a key
    case("dh.pem", o("genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048"), ("FFDH", 2048, "DH_PARAMETERS", "PEM"))
    case("dhx.pem", o("genpkey", "-genparam", "-algorithm", "DHX", "-pkeyopt", "dh_rfc5114:2"), ("FFDH", 2048, "DH_PARAMETERS", "PEM"))
    for g in ("ffdhe2048", "modp_3072"): case(f"dh_{g}.der", o("dhparam", "-outform", "DER", data=o("genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:" + g)), ("FFDH", int(g[-4:]), "DH_PARAMETERS", "DER"))
    case("dsaparam.pem", o("genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:1024")); case("dsaparam.der", o("dsaparam", "-outform", "DER", data=cases["dsaparam.pem"][0]), complete=None)
    case("mixed_label.pem", o("pkey", "-in", P("p256")).replace(b" PRIVATE", b" EC PRIVATE"), ("EC_UNSPECIFIED", 256, "PKCS8_PRIVATE", "PEM")); case("mixed_label2.pem", o("rsa", "-in", P("rsa"), "-RSAPublicKey_out").replace(b"RSA PUBLIC", b"PUBLIC"), ("RSA", 2048, "PKCS1_PUBLIC", "PEM"))
    case("ecparam.pem", o("ecparam", "-name", "prime256v1"))
    case("ecparam_key.pem", o("ecparam", "-name", "prime256v1") + o("ec", "-in", P("p256")), ("EC_UNSPECIFIED", 256, "SEC1_PRIVATE", "PEM"))
    open(P("ca.cnf"), "w").write("[ca]\ndefault_ca=x\n[x]\ndatabase=" + P("db").replace("\\", "/") + "\ndefault_md=sha256\ndefault_crl_days=9\n"); open(P("db"), "w").close()
    crl = o("ca", "-config", P("ca.cnf"), "-gencrl", "-keyfile", P("rsa"), "-cert", P("rsa.crt")); case("list.crl", crl); case("list_der.crl", o("crl", "-outform", "DER", data=crl)); case("attribute.pem", crl.replace(b"X509 CRL", b"ATTRIBUTE CERTIFICATE")); case("list_and_cert.pem", crl + certs["rsa"], ("RSA", 2048, "X509_CERTIFICATE", "PEM"))
    case("old_label.pem", certs["rsa"].replace(b"CERTIFICATE", b"X509 CERTIFICATE"), ("RSA", 2048, "X509_CERTIFICATE", "PEM"))
    case("text_and_cert.pem", "Müller & Söhne, Prüfstelle\n".encode() + certs["rsa"], ("RSA", 2048, "X509_CERTIFICATE", "PEM"))

    # SSH
    kinds = {("rsa", 2048): ("RSA", 2048), ("rsa", 4096): ("RSA", 4096), ("ecdsa", 256): ("ECDSA", 256), ("ecdsa", 384): ("ECDSA", 384), ("ecdsa", 521): ("ECDSA", 521), ("ed25519", 0): ("ED25519", 255)}
    def keygen(t):
        p = P(f"ssh_{t[0]}{t[1]}"); run("ssh-keygen", "-q", "-t", t[0], *(["-b", str(t[1])] if t[1] else []), "-N", "", "-C", "me@host", "-f", p); return p
    with ThreadPoolExecutor(6) as ex: paths = dict(zip(kinds, ex.map(keygen, kinds)))
    blob = lambda b: base64.b64decode(b.split()[1])
    pub = {k: open(p + ".pub", "rb").read() for k, p in paths.items()}
    for k, p in paths.items():
        a = kinds[k]; n = os.path.basename(p)
        case(n + ".pub", pub[k], (*a, "SSH_PUBLIC", "TEXT"), hashes={hashlib.sha256(blob(pub[k])).hexdigest()})
        case(n + "_4716.pub", run("ssh-keygen", "-e", "-m", "RFC4716", "-f", p + ".pub"), (*a, "SSH_PUBLIC", "TEXT"), hashes={hashlib.sha256(blob(pub[k])).hexdigest()})
        ca = paths["ed25519", 0]
        shutil.copy(p + ".pub", p + "c.pub"); run("ssh-keygen", "-q", "-s", ca, "-I", "id", "-n", "me", "-V", "+1w", p + "c.pub")
        case(n + "-cert.pub", open(p + "c-cert.pub", "rb").read(), (*a, "SSH_CERTIFICATE", "TEXT"))
        case(n + "_crlf.pub", pub[k].replace(b"\n", b"\r\n"), (*a, "SSH_PUBLIC", "TEXT"))
        if k[0] != "ed25519": case(n + "_pkcs8.pub", run("ssh-keygen", "-e", "-m", "PKCS8", "-f", p + ".pub"), ("EC_UNSPECIFIED" if a[0] == "ECDSA" else a[0], a[1], "SPKI", "PEM"))
    lines = [b'command="/bin/x \\"q\\"",no-pty ' + pub[k] for k in kinds]
    case("authorized_keys", b"# people\n\n" + b"".join(lines), *[(*a, "SSH_PUBLIC", "TEXT") for a in kinds.values()])
    known = P("known_hosts"); open(known, "wb").write(b"".join(b"host%d.example,10.0.0.%d " % (i, i) + b" ".join(pub[k].split()[:2]) + b"\n" for i, k in enumerate(kinds)))
    run("ssh-keygen", "-H", "-f", known); case("known_hosts", open(known, "rb").read() + b"@cert-authority *.example " + pub["ed25519", 0], *[(*a, "SSH_PUBLIC", "TEXT") for a in kinds.values()] * 2, ("ED25519", 255, "SSH_PUBLIC", "TEXT"))
    s = lambda b: struct.pack(">I", len(b)) + b
    ed, ec = blob(pub["ed25519", 0]), blob(pub["ecdsa", 256])
    sk = [(b"sk-ssh-ed25519@openssh.com", s(b"sk-ssh-ed25519@openssh.com") + s(ed[-32:]) + s(b"ssh:"), ("ED25519", 255)),
          (b"sk-ecdsa-sha2-nistp256@openssh.com", s(b"sk-ecdsa-sha2-nistp256@openssh.com") + s(b"nistp256") + s(ec[-65:]) + s(b"ssh:"), ("ECDSA", 256))]
    for i, (t, b, a) in enumerate(sk): case(f"sk{i}.pub", t + b" " + base64.b64encode(b) + b" token\n", (*a, "SSH_PUBLIC", "TEXT"))
    run("ssh-keygen", "-q", "-Y", "sign", "-n", "file", "-f", paths["ed25519", 0], msg); case("message.sig", open(msg + ".sig", "rb").read())
    x = bytearray(pub["ed25519", 0]); x[30:32] = b"!!"; case("damaged_line.pub", bytes(x), complete=None)

    # OpenPGP
    home = P("gh"); os.mkdir(home); unix = "/" + home[0].lower() + home[2:].replace("\\", "/")  # the gpg of Git for Windows
    G = ["gpg", "--batch", "--quiet", "--homedir", unix, "--pinentry-mode", "loopback", "--trust-model", "always",
         "--compliance", "gnupg"]  # newer versions refuse Ed448 and Curve448 keys without it
    prim = {"rsa2048": ("RSA", 2048), "rsa3072": ("RSA", 3072), "dsa2048": ("DSA", 2048), "nistp256": ("ECDSA", 256), "nistp384": ("ECDSA", 384), "nistp521": ("ECDSA", 521), "ed25519": ("ED25519", 255),
            "brainpoolP256r1": ("ECDSA", 256), "secp256k1": ("ECDSA", 256), "ed448": ("ED448", 448)}
    sub = {"rsa2048": ("RSA", 2048), "nistp256": ("ECDH", 256), "nistp521": ("ECDH", 521), "cv25519": ("X25519", 255), "brainpoolP384r1": ("ECDH", 384), "elg2048": ("FFDH", 2048), "cv448": ("X448", 448)}
    for i, k in enumerate(prim): run(*G, "--passphrase", "", "--quick-gen-key", f"{k} <u{i}@x>", k, "sign", "never")
    fpr = re.findall(r"fpr:+([0-9A-F]+):", run(*G, "--with-colons", "--list-keys").decode())
    for k in sub: run(*G, "--passphrase", "", "--quick-add-key", fpr[-1 if k == "cv448" else 0], k, "encr", "never")
    run(*G, "--passphrase", "pw", "--quick-gen-key", "locked <l@x>", "ed25519", "sign", "never")
    lock = re.findall(r"fpr:+([0-9A-F]+):", run(*G, "--with-colons", "--list-keys", "l@x").decode())[0]
    names = {1: "RSA", 16: "FFDH", 17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "ED25519"}
    def listed(which, form, enc):  # what gpg says is in the export
        out = C(); other = 0
        for f in (l.split(":") for l in run(*G, "--with-colons", "--list-keys", *which).decode().splitlines() if l[:3] in ("pub", "sub")):
            a, bits = int(f[3]), int(f[2])
            if a not in names: other += 1; continue
            out[{"cv25519": "X25519", "cv448": "X448", "ed448": "ED448"}.get(f[16], names[a]), 255 if f[16] in ("cv25519", "ed25519") else bits, form, enc] += 1
        return out, other
    def export(t):
        i, which, arm, sec = t
        want, other = listed(which, "OPENPGP_PRIVATE" if sec else "OPENPGP_PUBLIC", "TEXT" if arm else "BLOB")
        data = run(*G, *(["--passphrase", ""] if sec else []), *(["--armor", *(["--emit-version", "--comment", "a: b"] if i % 2 else [])] if arm else []), "--export-secret-keys" if sec else "--export", *which)
        return f"pgp{i}_{'sec' if sec else 'pub'}{'.asc' if arm else '.gpg'}", (data, want, not other, None)
    with ThreadPoolExecutor(6) as ex: cases.update(ex.map(export, [(i, w, arm, sec) for i, w in enumerate([[f] for f in fpr] + [[]]) for arm in (0, 1) for sec in (0, 1) if w or not sec]))
    for arm in (0, 1):
        case("pgp_locked" + (".asc" if arm else ".gpg"), run(*G, "--passphrase", "pw", *(["--armor"] if arm else []), "--export-secret-keys", lock), ("ED25519", 255, "OPENPGP_ENCRYPTED", "TEXT" if arm else "BLOB"))
    want, other = listed([], "OPENPGP_PUBLIC", "BLOB"); cases["pubring.kbx"] = (open(os.path.join(home, "pubring.kbx"), "rb").read(), want, not other, None)
    for i, f in enumerate(sorted(os.listdir(os.path.join(home, "private-keys-v1.d")))):
        b = open(os.path.join(home, "private-keys-v1.d", f), "rb").read(); t = re.search(rb"Key: \((protected-)?private-key \((rsa|dsa|ecc|elg)(?:\s*\(curve \"?([^)\"]+))?", b)
        bits = lambda q: int(re.sub(rb"\s", b"", re.search(rb"\(" + q + rb" #([0-9A-F\s]+)#", b)[1]), 16).bit_length()
        cv = {b"Ed25519": ("ED25519", 255), b"Curve25519": ("X25519", 255), b"NIST P-256": ("EC_UNSPECIFIED", 256), b"NIST P-384": ("EC_UNSPECIFIED", 384), b"NIST P-521": ("EC_UNSPECIFIED", 521),
              b"brainpoolP256r1": ("EC_UNSPECIFIED", 256), b"brainpoolP384r1": ("EC_UNSPECIFIED", 384), b"secp256k1": ("EC_UNSPECIFIED", 256), b"Ed448": ("ED448", 448), b"X448": ("X448", 448)}
        a = ("FFDH", bits(b"p")) if t[2] == b"elg" else ("RSA", bits(b"n")) if t[2] == b"rsa" else ("DSA", bits(b"p")) if t[2] == b"dsa" else cv[t[3]]
        case(f"gpg{i}_{t[2].decode()}.key", b, *([(*a, "OPENPGP_ENCRYPTED" if t[1] else "OPENPGP_PRIVATE", "TEXT")] if a else []), complete=bool(a))
    case("detached.sig.asc", run(*G, "--passphrase", "", "--armor", "-u", fpr[1], "--detach-sign", "-o", "-", msg))
    case("clear.asc", run(*G, "--passphrase", "", "-u", fpr[1], "--clearsign", "-o", "-", msg))
    case("message.gpg", run(*G, "-r", "u0@x", "--encrypt", "-o", "-", msg)); case("message.asc", run(*G, "-r", "u0@x", "--armor", "--encrypt", "-o", "-", msg))
    subprocess.run(["gpgconf", "--homedir", unix, "--kill", "all"], capture_output=True)

    # JSON web keys: the numbers come from openssl, the thumbprints from RFC 7638
    def num(n, what):
        t = o("pkey", "-in", P(n), "-noout", "-text").decode().replace("\r", ""); m = re.search(what + r":\s*\n((?:\s+[0-9a-f:]+\n)+)", t)
        b = bytes.fromhex(re.sub(r"[\s:]", "", m[1])); return b.lstrip(b"\0") if what == "modulus" else b
    jw = {"rsa": {"kty": "RSA", "e": "AQAB", "n": b64u(num("rsa", "modulus"))}}
    for n, c, l in (("p256", "P-256", 32), ("p384", "P-384", 48), ("p521", "P-521", 66), ("k256", "secp256k1", 32)): q = num(n, "pub"); jw[n] = {"kty": "EC", "crv": c, "x": b64u(q[1:1 + l]), "y": b64u(q[1 + l:])}
    for n, c in (("ed", "Ed25519"), ("x", "X25519"), ("ed448", "Ed448"), ("x448", "X448")): jw[n] = {"kty": "OKP", "crv": c, "x": b64u(num(n, "pub"))}
    jw["mldsa"] = {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64u(num("mldsa", "pub"))}
    need = {"RSA": ("e", "kty", "n"), "EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x"), "AKP": ("alg", "kty", "pub")}
    thumb = lambda j: hashlib.sha256(json.dumps({k: j[k] for k in need[j["kty"]]}, separators=(",", ":")).encode()).hexdigest()
    for n, j in jw.items():
        case(n + ".jwk", json.dumps(j).encode(), (*alg[n], "JWK_PUBLIC", "TEXT"), hashes={thumb(j)})
        case(n + "_priv.jwk", json.dumps({**j, "priv" if n == "mldsa" else "d": "AAAA", "use": "sig"}, indent=2).encode(), (*alg[n], "JWK_PRIVATE", "TEXT"), hashes={thumb(j)})
    case("jwks.json", json.dumps({"näme": 1.5e-3, "x": [1, {"y": None}], "keys": [{**j, "kid": "schlüssel \" \\"} for j in jw.values()] + [{"kty": "oct", "k": "AAAA"}]}, ensure_ascii=False).encode(), *[(*alg[n], "JWK_PUBLIC", "TEXT") for n in jw])
    case("other.jwk", json.dumps({"kty": "OKP", "crv": "X999", "x": "AAAA"}).encode(), complete=None)
    case("short.jwk", json.dumps({**jw["p256"], "x": jw["p256"]["x"][:-2]}).encode(), complete=None)

    # WireGuard
    k = [base64.b64encode(bytes([i]) * 32).decode() for i in range(1, 6)]
    case("wg0.conf", f"[Interface]\r\nPrivateKey = {k[0]}\r\nListenPort=51820\r\n# note\r\n[Peer]\r\npublickey={k[1]}\r\nPresharedKey = {k[2]}\r\nAllowedIPs = 10.0.0.0/8\r\n[Peer]\r\nPublicKey = {k[3]}".encode(),
         ("X25519", 255, "WIREGUARD_PRIVATE", "TEXT"), ("X25519", 255, "WIREGUARD_PUBLIC", "TEXT"), ("X25519", 255, "WIREGUARD_PUBLIC", "TEXT"), hashes={hashlib.sha256(base64.b64decode(k[i])).hexdigest() for i in (0, 1, 3)})
    case("openvpn.ovpn", b"client\n<ca>\n" + certs["rsa"] + b"</ca>\n<cert>\n" + certs["ed"] + b"</cert>\n<key>\n" + open(P("ed"), "rb").read() + b"</key>\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n00ff\n-----END OpenVPN Static key V1-----\n</tls-auth>\n",
         ("RSA", 2048, "X509_CERTIFICATE", "PEM"), ("ED25519", 255, "X509_CERTIFICATE", "PEM"), ("ED25519", 255, "PKCS8_PRIVATE", "PEM"))

    if down:
        def armor(path):
            t = re.sub(r"\n+[^\n]*\[Page \d+\]\n\f?\n?[^\n]*\n+", "\n", open(path, encoding="utf-8").read().replace("\r", ""))
            return [re.sub(r"(?m)^ +", "", m[0]).encode() + b"\n" for m in re.finditer(r"(?ms)^ *-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----.*?-----END PGP \1 KEY BLOCK-----", t)]
        E, X = ("ED25519", 255), ("X25519", 255); K, D = ("ML-KEM", "ML-KEM-768"), ("ML-DSA", "ML-DSA-65")
        want = {"rfc9580/rfc9580.txt": [("OPENPGP_PUBLIC", E), ("OPENPGP_PUBLIC", E, X), ("OPENPGP_PRIVATE", E, X), ("OPENPGP_ENCRYPTED", E, X)],
                "draft-openpgp-pqc/draft-17.txt": [(f, *a) for a in ((E, K), (E, K), (D, K), (("ML-DSA", "ML-DSA-87"), ("ML-KEM", "ML-KEM-1024")), (("SLH-DSA", "SLH-DSA-SHAKE-128s"), K), (("SLH-DSA", "SLH-DSA-SHAKE-128f"), K), (("SLH-DSA", "SLH-DSA-SHAKE-256s"), ("ML-KEM", "ML-KEM-1024"))) for f in ("OPENPGP_PRIVATE", "OPENPGP_PUBLIC")]}
        for f, w in want.items():
            got = armor(os.path.join(down, f)); print(f, len(got), "blocks")
            for i, b in enumerate(got): case(f"{os.path.basename(f)[:-4]}_{i}.asc", b, *([(*a, w[i][0], "TEXT") for a in w[i][1:]] if i < len(w) else []))
        t = open(os.path.join(down, "nm2-putty/src/test/cryptsuite.py")).read()
        for i, m in enumerate(re.findall(r"PuTTY-User-Key-File-[23]: ssh-ed25519\n.*?Private-MAC: [0-9a-f]+\n", t, re.S)):
            enc = "aes256" in m; b = base64.b64decode("".join(m.split("Public-Lines: 2\n")[1].split("\n")[:2])); case(f"putty{i}.ppk", m.encode(), (*E, "PUTTY_ENCRYPTED" if enc else "PUTTY_PRIVATE", "TEXT"), hashes={hashlib.sha256(b).hexdigest()})

    fd, bad = P("scan"), 0; os.mkdir(fd)
    for n, c in cases.items(): open(os.path.join(fd, n), "wb").write(c[0])
    lst = P("list"); open(lst, "w").write("\n".join(os.path.join(fd, n) for n in cases))
    def scan(impl):
        out = P("rep_" + impl); os.mkdir(out)
        subprocess.run([exe, "--db", db, "--impl", impl, "--json-dir", out, "--files-from", lst], capture_output=True)
        return impl, out, subprocess.run([sys.executable, "-I", os.path.join(here, "validate_reports.py"), os.path.join(here, "..", "schemas", "report.schema.json"), out], capture_output=True, text=True)
    with ThreadPoolExecutor(2) as ex: scans = list(ex.map(scan, ("masm", "c")))
    for impl, out, r in scans:
        if r.returncode: bad += 1; print("SCHEMA", r.stdout[-900:], r.stderr[-300:])
        seen = set()
        for f in os.listdir(out):
            r = json.load(open(os.path.join(out, f), encoding="utf-8")); n = os.path.basename(r["run_metadata"]["input_path"]); seen.add(n); data, want, complete, hashes = cases[n]
            ks = [e for e in r["canonical"]["evidence"] if e["kind"] == "KEY_MATERIAL"]
            got = C((e.get("key_algorithm") or (e.get("key_parameter_set") or "?").rsplit("-", 1 if "SLH" not in e.get("key_parameter_set", "") else 2)[0], e.get("key_bits") or e.get("key_parameter_set"), e["key_form"], e["key_encoding"]) for e in ks)
            text = json.dumps(r["canonical"]["coverage"])
            state = None if '"UNSUPPORTED"' in text else '"PARTIAL"' not in text
            if got != want: bad += 1; print("WRONG", impl, n, "\n  only reported:", dict(got - want), "\n  missing:", dict(want - got))
            if hashes and {e["sha256"] for e in ks} != hashes: bad += 1; print("HASH", impl, n)
            if complete is not None and state != complete: bad += 1; print("STATE", impl, n, state, "expected", complete, [c.get("label") for c in r["canonical"]["coverage"] if c.get("label")])
            for e in ks:
                if not 0 <= e["location"]["file_offset"] < len(data) or e["location"]["file_offset"] + e["length"] > len(data): bad += 1; print("PLACE", n, e)
        if len(seen) != len(cases): bad += 1; print("no report:", set(cases) - seen)
    print(f"check_key_files: {len(cases)} files, {sum(sum(c[1].values()) for c in cases.values())} keys, {bad} wrong")
    sys.exit(bool(bad))
