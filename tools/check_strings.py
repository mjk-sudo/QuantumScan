"""SPEC D53: names that corpus/strings/t.c builds at run time, compared with its source.
usage: check_strings.py QUANTUMSCAN DB FOLDER_BUILT_BY_corpus/strings/build.cmd
Also checked: the file itself holds none of the names as text (else the test would show nothing)."""
import glob, json, os, re, subprocess, sys, tempfile
exe, db, d = map(os.path.abspath, sys.argv[1:4])
WANT = {"f1": "ECDH_P256", "f2": "ECDSA_P384", "f3": "RSAPRIVATEBLOB", "f4": "DSAPUBLICBLOB", "f5": "EVP_PKEY_CTX_set_rsa_keygen_bits"}
NEVER = {"HELLO_WORLD", "ECDH_P521", "DHPUBLICBLOB"}
fs, bad, hit = sorted(glob.glob(os.path.join(d, "*.exe"))), 0, 0
with tempfile.TemporaryDirectory() as t:
    subprocess.run([exe, "--db", db, "--json-dir", t, *fs], capture_output=True)
    rep = {json.load(open(p, encoding="utf-8"))["run_metadata"]["input_path"].replace("\\", "/").split("/")[-1]: json.load(open(p, encoding="utf-8"))["canonical"] for p in glob.glob(t + "/*.json")}
for f in fs:
    n = os.path.basename(f); b = open(f, "rb").read()
    for w in {*WANT.values(), *NEVER}:
        if w.encode() in b or w.encode("utf-16le") in b: bad += 1; print("IN THE FILE", n, w)
    c = rep.get(n)
    if not c: bad += 1; print("NO REPORT", n); continue
    got = {re.search(r'"(.*?)"', e["text"])[1] if '"' in e["text"] else e["text"] for e in c["evidence"] if e["kind"] == "BUILT_STRING"}
    ok = {w for w in WANT.values() if any(w in g for g in got)}
    extra = {g for g in got if not any(w in g for w in WANT.values())}
    hit += len(ok)
    if extra: bad += 1; print("EXTRA", n, extra)
    print(f"{n:12} {len(ok)} of {len(WANT)}", "missing " + " ".join(sorted(set(WANT.values()) - ok)) if len(ok) < len(WANT) else "", next((x["detail"] for x in c["coverage"] if x["stage"] == "STRINGS" and "detail" in x), ""))
print(f"check_strings: {len(fs)} programs, {hit} of {len(fs) * len(WANT)} hidden names found, {bad} wrong")
sys.exit(bool(bad))
