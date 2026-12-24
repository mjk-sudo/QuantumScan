"""SPEC D60: files that QuantumScan reads inside cabinets and installers, compared with 7-Zip.
  python -I tools/check_cab.py EXE DB EMPTY_OUT_DIR SEVENZIP FILE...      (.cab, .msi, .msp, .msm; at most a few hundred MB together)
7-Zip unpacks each file into a temporary folder, and the cabinets it finds there once more; nothing is run. Every unpacked file that is a
program, ELF file or PEM text must have a report with the same SHA-256, and every report such a file."""
import collections, concurrent.futures as cf, glob, hashlib, json, os, shutil, subprocess, sys, tempfile
exe, db, out, z7, files = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], [os.path.abspath(f) for f in sys.argv[5:]]
os.makedirs(out, exist_ok=True)
if os.listdir(out): sys.exit("OUT_DIR is not empty")
KEY = (".der", ".cer", ".crt", ".pem", ".key", ".pfx", ".p12", ".p7b")

def wanted(b, n):
    return b[:2] == b"MZ" or b[:4] == b"\x7fELF" or b[:11] == b"-----BEGIN " or (n.lower().endswith(KEY) and b and b[:4] != b"PK\3\4")

def oracle(f):
    got, bad = collections.Counter(), []
    with tempfile.TemporaryDirectory() as t:
        todo = [(f, 0)]
        while todo:
            a, depth = todo.pop()
            d = tempfile.mkdtemp(dir=t)
            with open(a, "rb") as h: cfb = h.read(4) == b"\xD0\xCF\x11\xE0"
            # without -tCompound 7-Zip goes straight to the only cabinet inside and leaves the other streams out
            r = subprocess.run([z7, "x"] + ["-tCompound"] * cfb + [ "-y", "-aou", "-bd", "-p-", "-o" + d, a], stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
            if r.returncode: bad.append((os.path.basename(a), r.returncode))
            for p, _, ns in os.walk("\\\\?\\" + d):
                for n in ns:
                    try: b = open(os.path.join(p, n), "rb").read()
                    except OSError as e: bad.append((n, "blocked: %s" % e.__class__.__name__)); continue
                    if b[:8] == b"MSCF\0\0\0\0" and depth < 3: todo.append((os.path.join(p, n), depth + 1))
                    elif wanted(b, n): got[hashlib.sha256(b).hexdigest()] += 1
    return f, got, bad

p = subprocess.Popen([exe, "--db", db, "--json-dir", out] + files, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
with cf.ThreadPoolExecutor(3) as ex: O = list(ex.map(oracle, files))
p.wait(timeout=1200)
ours, arc, zipped = collections.defaultdict(collections.Counter), {}, collections.Counter()
for f in glob.glob(os.path.join(out, "*.json")):
    j = json.load(open(f, encoding="utf-8")); c = j["canonical"]; path = j["run_metadata"]["input_path"]; root = path.split("!\\")[0]
    if c.get("file_format") == "ARCHIVE" or path == root:
        if path == root: arc[root] = (c["result"], [v.get("label", "") for v in c["coverage"] if v["stage"] == "HEADERS"][:1])
        continue
    if any(s.lower().endswith((".zip", ".jar", ".nupkg", ".msix", ".vsix", ".whl")) for s in path.split("!\\")[1:-1]): zipped[root] += 1; continue
    ours[root][c["input"]["sha256"] if c.get("input") else "failed " + path] += 1
diff = tot = 0
if any(not os.path.isfile(f) for f in files): sys.exit("a file does not exist")
for f, g, bad in O:
    if f not in arc: print("no report:", f); diff += 1
    a = ours[f]; miss, extra = g - a, a - g; tot += sum(g.values())
    if miss or extra or bad:
        diff += sum(miss.values()) + sum(extra.values())
        print("%-44s 7z %5d ours %5d missed %d extra %d  %s %s" % (os.path.basename(f)[:44], sum(g.values()), sum(a.values()), sum(miss.values()), sum(extra.values()), bad[:2], arc.get(f)))
print("check_cab: %d files, %d members expected, %d differences, %d members of ZIP files inside not compared" % (len(files), tot, diff, sum(zipped.values())))
sys.exit(1 if diff else 0)
