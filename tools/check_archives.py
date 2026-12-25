"""Compares how QuantumScan reads archives with 7-Zip and Python's own readers.
usage: check_archives.py QUANTUMSCAN_EXE DB 7Z_EXE [REAL_ARCHIVE_OR_FOLDER ...]
Archives are made in a temporary folder with every method, filter and solid setting; every program and key in them must be scanned,
under the right name and with the right SHA-256, and nothing else. Real archives are listed by 7-Zip (nested ones level by level)."""
import bz2, gzip, hashlib, io, json, lzma, os, random, re, shutil, struct, subprocess, sys, tarfile, tempfile, time, zipfile
from concurrent.futures import ThreadPoolExecutor

try:
    from compression import zstd
except ImportError:
    zstd = None

QS, DB, SZ = sys.argv[1:4]
KEYS = (".der", ".cer", ".crt", ".pem", ".key", ".pfx", ".p12", ".p7b", ".jks", ".jceks")
W = os.path.join(os.environ["SystemRoot"], "System32")


def program(name, b):
    return b[:2] == b"MZ" or b[:4] == b"\x7fELF" or b[:11] == b"-----BEGIN " or (name.lower().endswith(KEYS) and len(b) > 0) or \
        (b[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce") and len(b) >= 12 and b[4:7] == b"\0\0\0")


def opened(b):  # by QuantumScan as an archive of its own
    return b[:4] in (b"PK\3\4", b"7z\xbc\xaf", b"\xed\xab\xee\xdb", b"\xfd7zX", b"\x28\xb5\x2f\xfd") or b[:8] == b"MSCF\0\0\0\0" or b[:3] in (b"\x1f\x8b\x08", b"BZh") or \
        b[257:262] == b"ustar" or b[:21] == b"!<arch>\ndebian-binary" or b[:6] == b"070701"


def scan(path, out):
    os.makedirs(out)
    r = subprocess.run([QS, "--db", DB, "--json-dir", out, path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=280)
    got = {}
    for f in os.listdir(out):
        j = json.load(open(os.path.join(out, f), encoding="utf-8"))
        p = j["run_metadata"]["input_path"]
        if "!\\" in p:
            inner = any("reported separately" in (c.get("label") or "") for c in j["canonical"]["coverage"][:1])
            got[p.split("!\\", 1)[1].replace("\\", "/")] = (j["canonical"]["input"].get("sha256"), "ARCHIVE" if inner else "FILE")
        else:
            got[""] = (j["canonical"]["result"], json.dumps(j["canonical"]["coverage"]))
    return got, r.returncode


def tree():
    """what the made archives hold"""
    r = random.Random(3)
    d = {f"bin/{n}": open(os.path.join(W, n), "rb").read() for n in ("bcrypt.dll", "ntdll.dll", "notepad.exe", "ncrypt.dll")}
    d["bin/bcrypt.dll"] = d["bin/bcrypt.dll"][:200000]
    d["keys/a.pem"] = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    d["keys/b.key"] = r.randbytes(500)
    d["doc/readme.txt"] = b"text " * 5000
    d["doc/empty.txt"] = b""
    d["doc/random.bin"] = r.randbytes(70000)
    d["n\u00e4me \u4e2d.dll"] = b"MZ" + r.randbytes(90)
    return d


def made(tmp, d):
    src = os.path.join(tmp, "src")
    for n, b in d.items():
        p = os.path.join(src, n)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(b)
    out = []

    def sz(name, *sw, kind="7z"):
        p = os.path.join(tmp, name + "." + kind)
        out.append((p, subprocess.Popen([SZ, "a", "-t" + kind, "-bso0", "-bse0", "-bsp0", *sw, p, "."], cwd=src)))

    for i, sw in enumerate((["-mx=0"], ["-mx=1"], ["-mx=5"], ["-mx=9"], ["-ms=off"], ["-m0=LZMA"], ["-m0=LZMA:lc=0:lp=2:pb=0"], ["-m0=LZMA2:d=64k"], ["-m0=BZip2"], ["-m0=Deflate"],
                            ["-mf=BCJ"], ["-mf=BCJ2"], ["-mf=off"], ["-mf=ARM64"], ["-mf=ARM"], ["-mf=ARMT"], ["-mf=PPC"], ["-mf=SPARC"], ["-mf=Delta:4"], ["-mhc=off"], ["-ms=1m", "-mmt=4"],
                            ["-m0=BCJ2", "-m1=LZMA:d=1m", "-m2=LZMA:d=64k", "-m3=LZMA:d=64k", "-mb0:1", "-mb0s1:2", "-mb0s2:3"], ["-m0=Copy", "-mf=BCJ"], ["-m0=Delta:2", "-m1=BCJ", "-m2=LZMA2"])):
        sz(f"s{i}{sw[-1].replace('=', '').replace(':', '_').replace('-', '')}", *sw)
    for m in ("Deflate", "BZip2", "LZMA", "Copy", "ZSTD", "XZ"):
        sz("z" + m, f"-mm={m}", kind="zip")
    files = []
    for p, q in out:
        if q.wait() == 0:
            files.append((p, d))
        else:
            print("7-Zip cannot make", os.path.basename(p))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for n, b in d.items():
            i = tarfile.TarInfo(n)
            i.size = len(b)
            t.addfile(i, io.BytesIO(b))
    raw = raw.getvalue()
    pack = {"tar.xz": lzma.compress(raw), "tar.bz2": bz2.compress(raw), "tar.gz": gzip.compress(raw, 1), "tgz": gzip.compress(raw[:300000]) + gzip.compress(raw[300000:]),
            "tar.lzma": lzma.compress(raw, format=lzma.FORMAT_ALONE)}
    if zstd:
        pack["tar.zst"] = zstd.compress(raw)
    in_tar = {"t.tar/" + n: b for n, b in d.items()}
    for ext, b in pack.items():
        p = os.path.join(tmp, "t." + ext)
        open(p, "wb").write(b)
        files.append((p, in_tar))
    # Debian, RPM (lead, two headers, cpio), and a zip that holds streams without a telling name
    def ar(members):
        o = b"!<arch>\n"
        for n, b in members:
            o += n.ljust(16).encode() + b"0           0     0     100644  " + str(len(b)).ljust(10).encode() + b"`\n" + b + b"\n" * (len(b) & 1)
        return o
    p = os.path.join(tmp, "x.deb")
    open(p, "wb").write(ar([("debian-binary", b"2.0\n"), ("control.tar.xz", lzma.compress(bytes(1024))), ("data.tar.xz/", pack["tar.xz"])]))
    files.append((p, {"data.tar.xz/data.tar/" + n: b for n, b in d.items()}))
    cp = b""
    for i, (n, b) in enumerate([*d.items(), ("TRAILER!!!", b"")]):
        nm = n.encode() + b"\0"
        h = b"070701" + b"".join(b"%08X" % v for v in (i, 0o100644 if i < len(d) else 0, 0, 0, 1, 0, len(b), 0, 0, 0, 0, len(nm), 0)) + nm
        cp += h + bytes(-len(h) % 4) + b + bytes(-len(b) % 4)
    head = lambda n, m: b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", n, m) + bytes(16 * n + m)
    for ext, b in (("xz", lzma.compress(cp)), ("gz", gzip.compress(cp)), ("bz2", bz2.compress(cp))) + ((("zst", zstd.compress(cp)),) if zstd else ()):
        p = os.path.join(tmp, f"x-{ext}.rpm")
        open(p, "wb").write(b"\xed\xab\xee\xdb\3\0" + bytes(90) + head(2, 13) + bytes(3) + head(5, 101) + b)
        files.append((p, {"payload.cpio/payload.cpio/" + n: q for n, q in d.items()}))
    dll = d["bin/bcrypt.dll"]
    inner = {"module.ko.xz": lzma.compress(b"\x7fELF" + dll), "page.1.gz": gzip.compress(b"text"), "lib.bz2": bz2.compress(dll), "key.pem.gz": gzip.compress(d["keys/a.pem"]), "x.lzma": lzma.compress(dll, format=lzma.FORMAT_ALONE), "b.key.xz": lzma.compress(d["keys/b.key"])}
    p = os.path.join(tmp, "streams.zip")
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in inner.items():
            z.writestr(n, b)
    files.append((p, {"module.ko.xz/module.ko": b"\x7fELF" + dll, "lib.bz2/lib": dll, "key.pem.gz/key.pem": d["keys/a.pem"], "x.lzma/x": dll, "b.key.xz/b.key": d["keys/b.key"]}))
    return files


def compare(tmp, i, path, d):
    got, rc = scan(path, os.path.join(tmp, f"o{i}"))
    top = got.pop("", None)
    want = {n: hashlib.sha256(b).hexdigest() for n, b in d.items() if program(n, b)}
    flat = {n.replace("!/", "/"): v for n, v in got.items() if v[1] != "ARCHIVE"}
    bad = []
    for n, h in want.items():
        if n not in flat:
            bad.append(f"missing {n}")
        elif flat[n][0] != h:
            bad.append(f"other content {n}")
    bad += [f"extra {n}" for n in flat if n not in want]
    return os.path.basename(path), len(want), bad, top and top[0], rc


def listing(path):
    """names and sizes by 7-Zip"""
    o = subprocess.run([SZ, "l", "-slt", "-ba", "-sccUTF-8", path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=250).stdout
    r = []
    for part in o.split("\n\n"):
        k = dict(l.split(" = ", 1) for l in part.splitlines() if " = " in l)
        if "Path" in k and not k.get("Attributes", "").startswith("D") and k.get("Folder", "-") != "+":
            r.append(k["Path"].replace("\\", "/"))
    return r


def unpacked(path, where):
    """what 7-Zip unpacks, nested archives too: {name: bytes}"""
    os.makedirs(where)
    subprocess.run([SZ, "x", "-y", "-bso0", "-bse0", "-bsp0", "-o" + where, path], timeout=280)
    d = {}
    for root, _, fs in os.walk(where):
        for n in fs:
            p = os.path.join(root, n)
            if os.path.islink(p):
                continue
            b = open(p, "rb").read()
            d[os.path.relpath(p, where).replace("\\", "/")] = b
    return d


def real(tmp, i, path):
    """programs and keys by content: the names of streams differ between the tools"""
    want, level, k = {}, [path], 0
    while level and k < 40:
        nxt = []
        for p in level:
            k += 1
            for n, b in unpacked(p, os.path.join(tmp, f"r{i}_{k}")).items():
                if program(n, b):
                    want.setdefault(hashlib.sha256(b).hexdigest(), n)
                elif opened(b) and k < 40:
                    q = os.path.join(tmp, f"r{i}_{k}", n)
                    nxt.append(q)
        level = nxt
    got, rc = scan(path, os.path.join(tmp, f"q{i}"))
    top = got.pop("", None)
    have = {v[0]: n for n, v in got.items() if v[1] != "ARCHIVE"}
    bad = [f"missing {n}" for h, n in want.items() if h not in have] + [f"extra {n}" for h, n in have.items() if h not in want]
    return os.path.basename(path), len(want), bad, top and top[0], rc


def main():
    t0 = time.time()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        jobs = [] if "--real-only" in sys.argv else [(compare, i, p, d) for i, (p, d) in enumerate(made(tmp, tree()))]
        paths = []
        for a in (x for x in sys.argv[4:] if x[:2] != "--"):
            paths += [os.path.join(a, n) for n in sorted(os.listdir(a))] if os.path.isdir(a) else [a]
        with ThreadPoolExecutor(6) as ex:
            f = [ex.submit(fn, tmp, i, p, d) for fn, i, p, d in jobs] + [ex.submit(real, tmp, i, p) for i, p in enumerate(paths) if os.path.isfile(p)]
            res = [x.result() for x in f]
    wrong = 0
    for name, n, bad, result, rc in res:
        if bad or n == 0 or rc not in (0, 1, 2, 3):
            wrong += bool(bad) or rc not in (0, 1, 2, 3)
            print(f"{name}: {n} expected, {len(bad)} wrong, result {result}, exit {rc}", *bad[:4], sep="\n    ")
    print(f"{len(res)} archives, {sum(r[1] for r in res)} programs and keys, {wrong} archives wrong, {time.time() - t0:.0f} s")
    sys.exit(wrong != 0)


main()
