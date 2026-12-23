"""Derive (or check) the DB's Go function names (SPEC D54) from the Go sources.
usage: python -I tools/go_names.py generate|check DOWNLOADS_DIR [db/m1_db.tsv]
DOWNLOADS_DIR/go-src/src/go/src/crypto (go1.27.5) and DOWNLOADS_DIR/go-x-crypto/src (golang.org/x/crypto v0.62.0).
A name counts only if the source declares that function."""
import glob, os, re, sys

STD = {
    "rsa": ("RSA", r"(Sign|Verify)(PKCS1v15|PSS)|(En|De)crypt(PKCS1v15|OAEP)|DecryptPKCS1v15SessionKey|Generate(MultiPrime)?Key|\(\*?PrivateKey\)\.(Sign|Decrypt)"),
    "ecdsa": ("ECDSA", r"(Sign|Verify)(ASN1)?|GenerateKey|\(\*?PrivateKey\)\.Sign"),
    "ed25519": ("ED25519", r"Sign|Verify(WithOptions)?|GenerateKey|PrivateKey\.Sign"),
    "dsa": ("DSA", r"Sign|Verify|Generate(Key|Parameters)"),
}
ECDH = [("ECDH", r"\(\*nistCurve\)\.(ecdh|GenerateKey)"), ("X25519", r"\(\*x25519Curve\)\.(ecdh|GenerateKey)|x25519Scalar(Base)?Mult")]
X = [("kex.go", "golang.org/x/crypto/ssh", "FFDH", r"\(\*dhGroup\)\.(Client|Server|diffieHellman)"),
     ("curve25519.go", "golang.org/x/crypto/curve25519", "X25519", r"[Xx]25519|Scalar(Base)?Mult")]


def funcs(files):
    for f in files:
        for r, n in re.findall(r"^func (?:\(\w* ?(\*?\w+)(?:\[\w+\])?\) )?(\w+)[\[(]", open(f, encoding="utf-8").read(), re.M):
            yield (f"({r})." if r.startswith("*") else f"{r}." if r else "") + n


def collect(root):
    out, base = {}, os.path.join(root, "go-src/src/go/src/crypto")
    jobs = [(os.path.join(base, p), "crypto/" + p, a, rx) for p, (a, rx) in STD.items()] + [(os.path.join(base, "ecdh"), "crypto/ecdh", a, rx) for a, rx in ECDH]
    for d, pkg, alg, rx in jobs:
        fs = [f for f in glob.glob(d + "/*.go") if not f.endswith("_test.go")]
        got = {n for n in funcs(fs) if re.fullmatch(rx, n)}
        if not got: sys.exit(f"nothing for {pkg}")
        for n in got: out[f"{pkg}.{n}"] = (alg, f"declared in go1.27.5 src/{pkg}")
    for f, pkg, alg, rx in X:
        got = {n for n in funcs([os.path.join(root, "go-x-crypto/src", f)]) if re.fullmatch(rx, n)}
        if not got: sys.exit(f"nothing for {f}")
        for n in got: out[f"{pkg}.{n}"] = (alg, f"declared in golang.org/x/crypto v0.62.0 {pkg[20:]}/{f}")
    return out


def main():
    want = collect(sys.argv[2])
    if sys.argv[1] == "generate":
        for i, n in enumerate(sorted(want)): print("\t".join([str(1100 + i), "symbol", want[n][0], "MODERATE", "-", n, want[n][1]]))
        return
    have = {p[5]: p[2] for p in (l.rstrip("\r\n").split("\t") for l in open(sys.argv[3], encoding="utf-8")) if len(p) > 5 and p[1] == "symbol" and "/" in p[5]}
    bad = [n for n in set(have) | set(want) if have.get(n) != (want[n][0] if n in want else None)]
    print(f"go_names: {len(have)} names in the DB, {len(bad)} differ from the sources", *bad[:10])
    sys.exit(1 if bad or not have else 0)


main()
