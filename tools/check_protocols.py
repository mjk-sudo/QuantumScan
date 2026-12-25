"""Checks the "protocols" part of the reports (SPEC D76) against other readers: dumpbin for imports and exports of Windows
programs, readelf for Linux programs, and Python's own search for texts, cipher suites and key exchange methods.
usage: python -I tools/check_protocols.py QUANTUMSCAN DB DUMPBIN READELF DOWNLOADS WORK FILE_OR_FOLDER...
The files are only read. Programs that were unpacked in memory, archives and .NET types are left out here (.NET: --clr of check_clr)."""
import csv, json, os, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

QS, DB, DUMPBIN, READELF, DOWN, WORK = sys.argv[1:7]
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(HERE + "/src/core/protocol.c", encoding="utf-8").read()
ids = re.search(r"enum \{ (I_SCHANNEL.*?)\};", src, re.S)[1].replace("= 0", "").replace("\n", " ").split(",")
ids = [x.strip() for x in ids]
items = re.findall(r'\{"([^"]+)", (NULL|"[^"]+"), (NULL|"[^"]+"), (?:SYS|LIB|RUN|NULL), [01]\}', src.split("ITEMS[] = {")[1].split("};")[0])
assert len(ids) == len(items)
names = {}  # function name -> item
for i, n in re.findall(r'\{(I_\w+), "([^"]+)"\}', src.split("NAMES[] = {")[1].split("};")[0]):
    names[n] = ids.index(i)
number = lambda i: ids.index(i)
rows = lambda p: list(csv.reader(open(DOWN + "/" + p, encoding="utf-8", newline="")))[1:]
suite_no = {}
for r in rows("iana-tls/tls-parameters-4.csv"):
    if re.fullmatch(r"0x..,0x..", r[0]) and r[1].startswith("TLS_") and not r[1].endswith("SCSV") and r[1] != "TLS_NULL_WITH_NULL_NULL":
        suite_no[r[1]] = int(r[0][2:4] + r[0][7:9], 16)
by_no = {v: k for k, v in suite_no.items()}
heads = "".join(open(DOWN + "/openssl-tls1h/" + h, encoding="latin1").read() for h in ("openssl-3.0.0.tls1.h", "ssl3.h"))
ck = {m[0]: int(m[1], 16) & 0xFFFF for m in re.findall(r"define (?:TLS1|SSL3)_CK_(\w+)\s+0x(\w+)", heads)}
ossl = {}
for k, v in re.findall(r"define (?:TLS1|SSL3)_TXT_(\w+)\s*\\?\s*\"([^\"]+)\"", heads):
    if k in ck and not v.startswith("TLS_") and ck[k] not in ossl.values():
        ossl[v] = ck[k]
kex = [r[0] for r in rows("iana-ssh/ssh-parameters-16.csv") if re.fullmatch(r"[a-z0-9-]+[0-9]", r[0])]


def texts(d):
    """the runs of printable characters, ASCII and UTF-16, each with what stands around it"""
    for m in re.finditer(rb"[\x20-\x7e]{6,}", d):
        yield m[0].decode()
    for m in re.finditer(rb"(?:[\x20-\x7e]\0){6,}", d):
        yield m[0][::2].decode()


long_kex = re.compile("(?<!-)(?=(" + "|".join(sorted((re.escape(k) for k in kex if len(k) >= 16), key=len, reverse=True)) + ")(?![0-9-]))")
short_kex = re.compile("(?<![A-Za-z0-9_-])(" + "|".join(re.escape(k) for k in kex if len(k) < 16) + ")(?![A-Za-z0-9_-])")
iana = re.compile("(?=(" + "|".join(sorted(suite_no, key=len, reverse=True)) + "))")
token = re.compile("(?<![A-Za-z0-9_-])(" + "|".join(sorted((re.escape(k) for k in ossl), key=len, reverse=True)) + ")(?![A-Za-z0-9_-])")


def certificates(d):
    """the part of a PE file with its signature"""
    if d[:2] != b"MZ" or len(d) < 0x40: return 0, 0
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe + 4] != b"PE\0\0": return 0, 0
    opt = pe + 24
    at = opt + (112 if struct.unpack_from("<H", d, opt)[0] == 0x20B else 96) + 32
    lo, n = struct.unpack_from("<II", d, at)
    return lo, min(lo + n, len(d))


def functions(path, d):
    calls, own = set(), set()
    if d[:2] == b"MZ":
        out = subprocess.run([DUMPBIN, "/nologo", "/imports", "/exports", path], capture_output=True, text=True, errors="replace").stdout
        imports = False
        for line in out.splitlines():
            if "Section contains the following" in line: imports = "imports" in line
            t = line.split()
            if imports:
                if len(t) >= 2 and t[-1] in names: calls.add(t[-1])
            elif len(t) >= 4 and t[0].isdigit() and "(forwarded" not in line and t[3] in names and re.fullmatch("[0-9A-F]{8}", t[2]): own.add(t[3])
    elif d[:4] == b"\x7fELF":
        out = subprocess.run([READELF, "-W", "-s", path], capture_output=True, text=True, errors="replace").stdout
        for line in out.splitlines():
            t = line.split()
            if len(t) >= 8 and t[0].rstrip(":").isdigit() and t[3] in ("FUNC", "NOTYPE", "IFUNC"):
                n = t[7].split("@")[0]
                if n in names and (t[6] == "UND" or t[3] != "NOTYPE"): (calls if t[6] == "UND" else own).add(n)
    return calls, own


def expected(path):
    d = open(path, "rb").read()
    lo, hi = certificates(d)
    calls, own = functions(path, d)
    if hi > lo: d = d[:lo] + b"\1" * (hi - lo) + d[hi:]
    if re.search(rb"\0crypto/tls\.[(A-Za-z]", d) and b"Go build" in d: own.add("crypto/tls")
    if re.search(rb"\0golang\.org/x/crypto/ssh\.[(A-Za-z]", d) and b"Go build" in d: own.add("golang.org/x/crypto/ssh")
    has = lambda t: t in d or t.decode("latin1").encode("utf-16le") in d
    k = {m[1] for t in texts(d) for m in long_kex.finditer(t)} | {m[1] for t in texts(d) for m in short_kex.finditer(t)}
    s = set()
    for t in texts(d):
        if "TLS_" in t:
            for m in iana.finditer(t):
                if not re.match("[a-z0-9_]", t[m.start() + len(m[1]):]): s.add(suite_no[m[1]])
        if "-" in t: s |= {ossl[m[1]] for m in token.finditer(t)}
    code = {number("I_TLS12"): all(map(has, (b"client finished", b"server finished", b"master secret", b"key expansion"))), number("I_TLS13"): has(b"hs traffic") and has(b"ap traffic"),
            number("I_SRTP"): has(b"EXTRACTOR-dtls_srtp"), number("I_SSH"): has(b"SSH-2.0-") and (has(b"ssh-userauth") or has(b"ssh-connection")) or has(b"ssh-userauth") and has(b"ssh-connection") and bool(k),
            number("I_IKE"): has(b"Key Pad for IKEv2"), number("I_QUIC"): bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a") in d or has(b"quic key") and has(b"quic iv") and has(b"quic hp"),
            number("I_WIREGUARD"): has(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")}
    text = {n for n in names if b"\0" + n.encode() + b"\0" in b"\0" + d}
    schannel = b"Microsoft Unified Security Protocol Provider".decode().encode("utf-16le") in d or b"Microsoft Unified Security Protocol Provider" in d
    out = []
    for i, (p, v, t) in enumerate(items):
        if i in code:
            if code[i]: out.append((p, v.strip('"'), "CODE", ()))
            continue
        if ids[i] == "I_SCHANNEL" and not schannel: continue
        for basis, have in (("CONTAINS", own), ("CALLS", calls), ("NAME", text)):
            hit = tuple(sorted(n for n in have if names[n] == i))
            if hit:
                out.append((p, t.strip('"'), basis, hit))
                break
    return out, sorted(s), sorted(k)


def main():
    files = []
    for a in sys.argv[7:]:
        if os.path.isdir(a): files += [os.path.join(a, x) for x in os.listdir(a) if x.lower().endswith((".exe", ".dll", ".so", ".sys", ".node", ".pyd"))]
        else: files.append(a)
    files = [f for f in files if os.path.isfile(f)]
    os.makedirs(WORK, exist_ok=True)
    lst, out = WORK + "/files.txt", WORK + "/r"
    open(lst, "w", encoding="utf-8").write("\n".join(files))
    p = subprocess.run([QS, "--db", DB, "--no-archives", "--files-from", lst, "--json-dir", out], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    if p.returncode > 3: sys.exit("quantumscan: %d %s" % (p.returncode, p.stderr[-300:]))
    jobs = []
    for n in os.listdir(out):
        r = json.load(open(os.path.join(out, n), encoding="utf-8"))
        c, path = r["canonical"], r["run_metadata"]["input_path"]
        if "protocols" in c and "unpacked" not in c and "!" not in path: jobs.append((path, c["protocols"], any(e["kind"].startswith("CLR") for e in c["evidence"])))
    bad = seen = with_one = 0
    kinds = {}

    def one(j):
        try: return j, expected(j[0])
        except OSError as e: return j, None
    with ThreadPoolExecutor(26) as ex:
        for (path, got, clr), want in ex.map(one, jobs):
            if want is None: continue
            seen += 1
            skip = (".NET", "SSH.NET", "Java", "JSch")
            g = [(x["protocol"], x.get("through") or x.get("version", "NULL"), x["basis"], tuple(sorted(x.get("names", ())))) for x in got["items"] if not x.get("through", "").startswith(skip)]
            w = [x for x in want[0] if not x[1].startswith(skip)]
            gs, ws = sorted(suite_no[x] for x in got["tls_cipher_suites"]), want[1]
            if g != w or gs != ws or sorted(got["ssh_key_exchange"]) != want[2]:
                bad += 1
                if bad <= 12: print("DIFFERENT", path, "\n   report ", [x for x in g if x not in w], [by_no[x] for x in gs if x not in ws][:6], [x for x in got["ssh_key_exchange"] if x not in want[2]],
                                    "\n   checker", [x for x in w if x not in g], [by_no[x] for x in ws if x not in gs][:6], [x for x in want[2] if x not in got["ssh_key_exchange"]])
            with_one += bool(g or gs or want[2])
            for x in g: kinds[x[0], x[1], x[2]] = kinds.get((x[0], x[1], x[2]), 0) + 1
    print(seen, "files,", with_one, "with a protocol, cipher suite or method,", bad, "different")
    for k, v in sorted(kinds.items(), key=lambda x: -x[1]): print("  %5d  %s" % (v, " / ".join(k)))
    return bad != 0


sys.exit(main())
