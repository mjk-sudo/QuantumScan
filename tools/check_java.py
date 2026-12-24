"""SPEC D59: crypto calls that QuantumScan finds in Java archives, compared with javap (the JDK's own disassembler).
  python -I tools/check_java.py EXE DB OUT_DIR JDK_BIN corpus/java/Calls.java   the test program, whose answers are in its comments
  python -I tools/check_java.py EXE DB OUT_DIR JDK_BIN x.jar ...                real archives
For a jar, javap's listing is read by separate code: a watched call whose constant stands directly in front of it (with a second
argument that is one load) must be a row with the right count; a row that this code does not derive is reported as "only ours"
and must have its constant in the named class. Classes are read, never loaded or run."""
import collections, concurrent.futures as cf, glob, json, os, re, shutil, subprocess, sys, tempfile, zipfile
exe, db, out, jdk, files = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
os.makedirs(out, exist_ok=True)
if os.listdir(out): sys.exit("OUT_DIR is not empty")

def scan(paths):
    subprocess.run([exe, "--db", db, "--json-dir", out] + paths, capture_output=True, timeout=600)
    r = {}
    for f in glob.glob(os.path.join(out, "*.json")):
        j = json.load(open(f, encoding="utf-8"))
        r[j["run_metadata"]["input_path"]] = j["canonical"]
    return r

if files[0].endswith(".java"):
    with tempfile.TemporaryDirectory() as t:
        p = subprocess.run([os.path.join(jdk, "javac"), "-g:none", "-d", t, os.path.abspath(files[0])], capture_output=True, text=True)
        if p.returncode: sys.exit(p.stderr)
        jar = os.path.join(t, "calls.jar")
        with zipfile.ZipFile(jar, "w", 8) as z:
            for f in glob.glob(os.path.join(t, "*.class")): z.write(f, os.path.basename(f))
        c = scan([jar])[jar]
    want, unknown = collections.Counter(), 0
    for l in open(files[0], encoding="utf-8"):
        m = re.search(r";\s+// (.*)$", l)
        if not m or m[1] == "-": continue
        if m[1] == "?": unknown += 1; continue
        for x in m[1].split(" | "): want[x.strip()] += 1
    j = c["java_code"]
    got = collections.Counter({" ".join([r["calls"], r["algorithm"]] + ([str(r["key_bits"])] if "key_bits" in r else [])): r["count"] for r in j["listed"]})
    for k in (want - got): print("missing:", k)
    for k in (got - want): print("extra:", k)
    if j["algorithm_not_constant"] != unknown: print("not constant: want", unknown, "got", j["algorithm_not_constant"])
    ok = got == want and j["algorithm_not_constant"] == unknown and j["undecodable"] == 0
    print("check_java: %d of %d expected calls, %d classes" % (sum((want & got).values()), sum(want.values()), j["classes"]))
    sys.exit(0 if ok else 1)

FACT = r"(?:java/security/(KeyPairGenerator|KeyFactory|Signature|AlgorithmParameters|AlgorithmParameterGenerator)|javax/crypto/(KeyAgreement|Cipher|KEM))\.getInstance:\(Ljava/lang/String;(\)|Ljava/lang/String;\)|Ljava/security/Provider;\))"
ONE = re.compile(r"\s(aload(_\d)?|getstatic|aconst_null|ldc(_w)?)\b")
def alg(sv, n):  # written apart from java.c, from the standard names
    n = n.lower()
    if sv == "Cipher": n = n.split("/")[0]; return {"rsa": "RSA", "ecies": "EC_UNSPECIFIED"}.get(n)
    if sv == "KEM": return "EC_UNSPECIFIED" if n == "dhkem" else None
    ec = {"xdh", "eddsa", "x448", "ed448"}
    if sv == "Signature":
        if "with" in n:
            t = n.rsplit("with", 1)[1].replace("inp1363format", ""); t = re.sub(r"and.*", "", t)
            return {"rsa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA"}.get(t)
        return {"rsassa-pss": "RSA", "dsa": "DSA", "ed25519": "ED25519", "x25519": "X25519"}.get(n, "EC_UNSPECIFIED" if n in ec else None)
    if sv == "KeyAgreement":
        return {"ecdh": "ECDH", "ecmqv": "EC_UNSPECIFIED", "dh": "FFDH", "diffiehellman": "FFDH", "x25519": "X25519", "ed25519": "ED25519"}.get(n, "EC_UNSPECIFIED" if n in ec else None)
    return {"rsa": "RSA", "rsassa-pss": "RSA", "dsa": "DSA", "ec": "EC_UNSPECIFIED", "dh": "FFDH", "diffiehellman": "FFDH", "x25519": "X25519", "ed25519": "ED25519"}.get(
        n, "EC_UNSPECIFIED" if n in ec else None)

def javap(paths):
    return subprocess.run([os.path.join(jdk, "javap"), "-c", "-p"] + paths, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout

bad = tot = onlyours = nclass = 0
res = scan([os.path.abspath(f) for f in files])
for f in files:
    c = res[os.path.abspath(f)]; j = c.get("java_code")
    with tempfile.TemporaryDirectory() as t, zipfile.ZipFile(f) as z:
        names = [i for i in z.infolist() if i.filename.endswith(".class") and i.file_size and not i.flag_bits & 1]
        n = 0; ps = []; consts = {}
        for i in names:
            b = z.read(i)
            if b[:4] != b"\xCA\xFE\xBA\xBE": continue
            n += 1
            if b"getInstance" in b or b"bouncycastle/crypto/" in b:
                p = os.path.join(t, "%d.class" % len(ps)); open(p, "wb").write(b); ps.append(p); consts.setdefault(re.sub(r'^META-INF/versions/\d+/', '', i.filename)[:-6], []).append(b)
        with cf.ThreadPoolExecutor(4) as ex: text = "".join(ex.map(javap, [ps[k:k + 150] for k in range(0, len(ps), 150)]))
    want = collections.Counter(); lines = [l for l in text.splitlines() if re.match(r"\s+\d+: ", l)]
    for k, l in enumerate(lines):
        m = re.search(r"invokestatic .*Method " + FACT, l)
        if m:
            i = k - 1
            if m[3] != ")":
                if not ONE.search(lines[i]): continue
                i -= 1
            s = re.search(r"\sldc(?:_w)?\s.*// String (.*)$", lines[i])
            a = s and alg(m[1] or m[2], s[1])
            if a and re.fullmatch(r"[!#-\[\]-~]{1,64}", s[1]): want[('%s.getInstance("%s")' % (m[1] or m[2], s[1]), a)] += 1
    if n and (not j or j["classes"] != n or j["undecodable"]): print("classes:", f, n, j and (j["classes"], j["undecodable"])); bad += 1
    if not j: continue
    got = {(r["calls"], r["algorithm"]): r for r in j["listed"] if ".getInstance(" in r["calls"]}
    nclass += n
    for k, v in want.items():
        tot += v
        g = got.get(k)
        if not g and j["truncated"]: continue
        if not g or g["count"] < v: print("missed:", os.path.basename(f), k, v, g and g["count"]); bad += 1
    for r in j["listed"]:
        k = (r["calls"], r["algorithm"]); extra = r["count"] - want.get(k, 0)
        if ".getInstance(" in r["calls"] and extra > 0: onlyours += extra
        m = re.search(r'"(.*)"', r["calls"]); b = [x for k2, v2 in consts.items() for x in v2 if k2 == r["first_in"].rsplit(".", 1)[0]]
        if r["calls"][0] == '"': continue
        if m and not any(m[1].encode() in x for x in b): print("constant not in class:", os.path.basename(f), r); bad += 1
    print("%-45s %6d classes, %4d calls, %3d rows, %3d not constant  %s" % (os.path.basename(f)[:45], n, j["calls"], len(j["listed"]), j["algorithm_not_constant"], sorted({r["algorithm"] for r in j["listed"]})))
print("check_java: %d archives, %d classes; %d calls derived from javap, %d only ours (value through a variable or a longer argument), %d problems" % (len(files), nclass, tot, onlyours, bad))
sys.exit(1 if bad else 0)
