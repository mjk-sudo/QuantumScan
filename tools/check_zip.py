"""Compares what QuantumScan reads inside ZIP archives with Python's zipfile (SPEC D58).
  python -I tools/check_zip.py EXE DB OUT_DIR ARCHIVE...
For every archive: the members scanned, and the SHA-256 of each one's bytes, must be exactly those zipfile gives
(programs, ELF files, PEM text, key and certificate names, archives inside archives, at most 4 deep). Files are only read."""
import collections, glob, hashlib, io, json, os, re, subprocess, sys, zipfile
exe, db, out, files = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3], [os.path.abspath(f) for f in sys.argv[4:]]
KEY = (".der", ".cer", ".crt", ".pem", ".key", ".pfx", ".p12", ".p7b")
if not os.path.isdir(out): os.makedirs(out)
if os.listdir(out): sys.exit("OUT_DIR is not empty")

def shown(i):
    n = i.orig_filename if i.flag_bits & 0x800 else i.orig_filename.encode("cp437")
    if isinstance(n, bytes):
        try: n = n.decode("utf-8")
        except UnicodeDecodeError: n = n.decode("cp437")
    return re.sub(r'[\x00-\x1f<>:"|?*]', "_", n.replace("/", "\\"))

def want(data, prefix, depth, res):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i in z.infolist():
            if i.is_dir() or i.flag_bits & 1 or i.compress_type not in (0, 8) or i.file_size == 0 or i.file_size > 512 << 20: continue
            with z.open(i) as h: head = h.read(11)
            arc = head[:4] == b"PK\3\4"
            if not (arc or head[:2] == b"MZ" or head[:4] == b"\x7fELF" or head == b"-----BEGIN " or i.filename.lower().endswith(KEY)): continue
            if arc and depth == 4: continue
            d = z.read(i); p = prefix + "!\\" + shown(i)
            res.append((p, hashlib.sha256(d).hexdigest()))
            if arc: want(d, p, depth + 1, res)

r = subprocess.run([exe, "--db", db, "--json-dir", out] + files, capture_output=True, timeout=900)
got = collections.Counter(); own = 0; bad = []
for f in glob.glob(os.path.join(out, "*.json")):
    j = json.load(open(f, encoding="utf-8")); p = j["run_metadata"]["input_path"]; c = j["canonical"]
    if "!\\" not in p: own += c.get("file_format") == "ARCHIVE"; continue
    if c["result"] == "FAILED": bad.append(("failed", p, c["result_reason"])); continue
    got[(p, c["input"]["sha256"])] += 1
exp = []
for f in files: want(open(f, "rb").read(), os.path.abspath(f), 1, exp)
exp = collections.Counter(exp)
bad += [("missed", *k) for k in exp - got] + [("extra", *k) for k in got - exp]
for b in bad[:20]: print(*b)
print("check_zip: %d archives, %d reports of archives, %d members expected, %d read, %d differences" % (len(files), own, sum(exp.values()), sum(got.values()), len(bad)))
sys.exit(1 if bad or own != len(files) else 0)
