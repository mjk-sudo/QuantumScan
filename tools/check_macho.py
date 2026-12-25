"""Independent check of macOS programs (SPEC D77): own reader of the headers, written against Apple's structures, not our C code.

  python -I tools/check_macho.py QUANTUMSCAN DB db/m1_db.tsv OUT_DIR FILE_OR_FOLDER...
Per thin file or part of a universal file: the DB names in the symbol table must be the names reported, and the watched value 121666 in
x86-64 code must be found by the scanner only where the file holds those bytes in an executable section."""
import glob, json, os, shutil, struct, subprocess, sys
exe, db, tsv, out, *paths = sys.argv[1:]
names = {c[5] for c in (l.rstrip("\n").split("\t") for l in open(tsv, encoding="utf-8")) if len(c) > 5 and c[1] == "symbol"}
files = [f for p in paths for f in ([p] if os.path.isfile(p) else [x for x in glob.glob(p + "/**/*", recursive=True) if os.path.isfile(x)])]
def immediates(code, cpu):
    """121666 = 0x1DB42: four bytes in x86-64 code; on ARM64 a MOVZ of 0xDB42 (or a MOVN/MOVZ of the high half, then MOVK)"""
    if cpu != 0x100000C: return code.count(struct.pack("<I", 121666))
    words = struct.unpack(f"<{len(code) // 4}I", code[:len(code) & ~3])
    return sum((w & 0x5FFFFFE0) == 0x52800000 | 0xDB42 << 5 or (w & 0x7FFFFFE0) == 0x72800000 | 0xDB42 << 5 for w in words)


def thin(d):
    w = {0xFEEDFACF: 1, 0xFEEDFACE: 0}.get(struct.unpack_from("<I", d)[0]) if len(d) > 32 else None
    if w is None: return None
    n, o, secs, syms = struct.unpack_from("<I", d, 16)[0], 32 if w else 28, [], []
    for _ in range(n):
        cmd, ln = struct.unpack_from("<II", d, o)
        if cmd in (1, 25):
            ns = struct.unpack_from("<I", d, o + (64 if w else 48))[0]
            for i in range(ns):
                s = o + (72 if w else 56) + i * (80 if w else 68)
                a, z, f = struct.unpack_from("<QQI" if w else "<III", d, s + 32)
                secs.append((a, z, f, struct.unpack_from("<I", d, s + (64 if w else 56))[0]))
        if cmd == 2:
            so, k, st, sl = struct.unpack_from("<4I", d, o + 8)
            for i in range(k):
                nm, t, sect, _d, v = struct.unpack_from("<IBBHQ" if w else "<IBBHI", d, so + i * (16 if w else 12))
                if t & 0xE0: continue
                s = d[st + nm:d.index(b"\0", st + nm)].decode("latin-1")
                s = s[1:] if s.startswith("_") else s
                if t & 0x0E == 0xE and secs[sect - 1][3] & 0x80000400: syms.append((s, False))
                elif t & 0x0F == 1 and v == 0: syms.append((s, True))
        o += ln
    code = b"".join(d[f:f + z] for a, z, f, fl in secs if fl & 0x80000400)
    return {(s, u) for s, u in syms if s in names}, len(syms), immediates(code, struct.unpack_from("<I", d, 4)[0]), struct.unpack_from("<I", d, 4)[0]
want = {}
for f in files:
    d = open(f, "rb").read()
    if d[:4] == b"\xca\xfe\xba\xbe" and d[4:7] == b"\0\0\0" and d[7] < 20:
        for i in range(d[7]):
            cpu, _s, off, size, _a = struct.unpack_from(">5I", d, 8 + 20 * i)
            want[f, {7: "i386", 0x1000007: "x86_64", 0x100000C: "arm64"}[cpu]] = thin(d[off:off + size])
    elif (t := thin(d)): want[f, None] = t
if os.path.isdir(out): shutil.rmtree(out)
os.makedirs(out)
open(out + ".txt", "w", encoding="utf-8").write("\n".join(sorted({f for f, _ in want})))
subprocess.run([exe, "--db", db, "--files-from", out + ".txt", "--json-dir", out], capture_output=True)
have = {}
for p in glob.glob(out + "/**/*.json", recursive=True):
    r = json.load(open(p, encoding="utf-8")); a, _, b = r["run_metadata"]["input_path"].partition("!\\")
    have[a, b or None] = r["canonical"]
bad = n = tot = 0
for k, (w, total, imm, cpu) in want.items():
    c = have.get(k); tot += total
    if not c or c.get("file_format") != "MACHO" or c["macho_cpu"] != cpu: print("not read:", k); bad += 1; continue
    h = {(e["text"], e["kind"] == "IMPORT") for e in c["evidence"] if e["kind"] in ("IMPORT", "EXPORT", "SYMBOL")}
    w = {(s, u) for s, u in w if not (u and (s, False) in w)}
    i = sum("121666" in e.get("text", "") for e in c["evidence"])
    n += len(h)
    if h != w or i > imm or (imm and not i): print("differs:", k, sorted(h ^ w)[:6], i, imm); bad += 1
print(len(want), "programs or parts;", tot, "functions and wanted names;", n, "DB names reported;", bad, "different")
sys.exit(bool(bad))
