"""Checks what QuantumScan finds inside installers and other programs that carry files (SPEC D75) with independent means.

  python -I tools/check_installers.py CARRIERCHECK_EXE 7Z_EXE WORK_DIR FILE...

- NSIS installers, and archives that 7-Zip finds in the file: every member (by SHA-256) against what 7-Zip extracts.
- Inno Setup: every member that is read has matched the SHA-1 or SHA-256 that the installer itself stores; members that
  could not be read are counted.
The programs are never run. WORK_DIR is created, filled and emptied again."""
import collections, concurrent.futures, hashlib, os, re, shutil, subprocess, sys, tempfile


def ours(tool, path):
    r = subprocess.run([tool, "hash", path], capture_output=True)
    out = r.stdout.decode("utf-8", "replace").splitlines()
    head = [l.split("\t") for l in out if l[:2] == "F\t"]
    return (head[0] if head else None), [l.split("\t") for l in out if l[:2] == "M\t"], r.returncode


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def extract(z7, path, kind, d):
    subprocess.run([z7, "x", "-y", "-aou", "-bb0", "-bd", "-sccUTF-8"] + ([f"-t{kind}"] if kind else []) + [f"-o{d}", path], capture_output=True)
    v = []
    for r, _, fs in os.walk(d):
        for n in fs:
            p = os.path.join(r, n)
            if os.path.getsize(p):
                v.append((sha(p), os.path.relpath(p, d)))
    return v


def tail(name):
    """the last part without the number that 7-Zip adds to a name that is there already, and without variables"""
    n = re.split(r"[\\/]", name)[-1]
    return re.sub(r"_\d+(\.[^.]*)?$", r"\1", re.sub(r"\$[A-Z_]+[0-9]*", "", n)).lower()


def check(tool, z7, work, path):
    head, mem, rc = ours(tool, path)
    if head is None:
        return path, "NOTHING", 0, 1, [f"no answer, exit {rc}"]
    what, bad = head[2], []
    if what.startswith("Inno"):
        no = [m for m in mem if m[4] == "-" and m[3] != "0"]
        named = sum(not re.fullmatch(r"file\d+", m[5]) for m in mem)
        return path, f"{what}: {len(mem)} members, {len(mem) - len(no)} match the hash stored for them, {named} with names", len(mem), len(no), [f"unread: {m[5]} {m[3]}" for m in no[:5]]
    d = tempfile.mkdtemp(dir=work)
    try:
        if what.startswith("NSIS"):
            theirs = extract(z7, path, "nsis", d)
            theirs = [t for t in theirs if t[1] not in ("[NSIS].nsi", "[LICENSE].txt") and not re.match(r"\[LICENSE\]", t[1])]
            a = collections.Counter(m[4] for m in mem if m[3] != "0")
            b = collections.Counter(t[0] for t in theirs)
            names = collections.defaultdict(set)
            for h, n in theirs:
                names[h].add(tail(n))
            wrong = [m for m in mem if m[4] in names and tail(m[5]) not in names[m[4]]]
            miss = [n for h, n in theirs if h not in a]
            extra = [m[5] for m in mem if m[3] != "0" and m[4] not in b]
            bad = [f"missing {n}" for n in miss] + [f"not in 7-Zip {n}" for n in extra] + [f"other name {m[5]} / {sorted(names[m[4]])[:3]}" for m in wrong]
            return path, f"{what}: {len(mem)} members, 7-Zip {len(theirs)}", len(mem), len(miss) + len(extra) + len(wrong), bad[:8]
        # carved archives and programs: 7-Zip must be able to test the archives as they are
        with open(path, "rb") as f:
            for m in mem:
                off = int(re.search(r"at_0x([0-9A-F]+)", m[5])[1], 16)
                f.seek(off)
                data = f.read(int(m[3]))
                if hashlib.sha256(data).hexdigest() != m[4]:
                    bad.append(f"bytes differ {m[5]}")
                ext = m[5].rsplit(".", 1)[-1]
                if ext in ("exe", "dll"):
                    continue
                p = os.path.join(d, m[5])
                open(p, "wb").write(data)
                r = subprocess.run([z7, "t", "-bd", {"cab": "-tcab", "7z": "-t7z", "zip": "-tzip", "msi": "-tcompound"}[ext], p], capture_output=True)
                if r.returncode:
                    bad.append(f"7-Zip says damaged: {m[5]} {r.stderr.decode(errors='replace')[:200]}")
        return path, f"{what or 'archives or programs inside'}: {len(mem)}", len(mem), len(bad), bad[:8]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    tool, z7, work, files = os.path.abspath(sys.argv[1]), sys.argv[2], os.path.abspath(sys.argv[3]), sys.argv[4:]
    os.makedirs(work, exist_ok=True)
    total = wrong = 0
    with concurrent.futures.ThreadPoolExecutor(6) as p:
        for path, text, n, bad, why in p.map(lambda f: check(tool, z7, work, f), files):
            total, wrong = total + n, wrong + bad
            print(("ok    " if not bad else "WRONG ") + os.path.basename(path)[:60], "|", text, "|", bad, "wrong", *("\n        " + w for w in why))
    print(f"{len(files)} programs, {total} members, {wrong} wrong or unread")
    return wrong != 0


if __name__ == "__main__":
    sys.exit(main())
