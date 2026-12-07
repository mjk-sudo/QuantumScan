"""Cross-check qs-pedump --tables against `dumpbin /imports /exports` (Microsoft's own tool).

Usage: python -I xcheck_tables_dumpbin.py --pedump PATH --dumpbin PATH FILE...
Both tools only read FILE as data. Stdlib only. Exit 0 if every compared file agrees.

Compared, in order:
  imports and delay imports: module names, and per module every entry as (hint, name) or ordinal;
  exports: the set of (ordinal, name or None, RVA or forwarder string).
Not compared: anything dumpbin derives (VAs) and our status/anomaly fields, which dumpbin lacks.
"""
import argparse
import re
import subprocess
import sys

IMP_NAME = re.compile(r"^\s+(?:[0-9A-F]{16}\s+)?([0-9A-F]+) (\S.*?)\s*$")
IMP_ORD = re.compile(r"^\s+(?:[0-9A-F]{16}\s+)?Ordinal\s+(\d+)\s*$")
EXP = re.compile(r"^\s+(\d+)\s+(?:([0-9A-F]+)\s+)?(?:([0-9A-F]{8})\s+)?(\S.*?)\s*$")
FWD = re.compile(r"^(.*) \(forwarded to (.*)\)$")


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=300)
    return p.returncode, p.stdout


def parse_dumpbin(text):
    imports, delay, exports = [], [], set()
    part, cur, in_entries = None, None, False
    exp_rows = False
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("Section contains the following imports"):
            part, cur = "imp", None; continue
        if s.startswith("Section contains the following delay load imports"):
            part, cur = "delay", None; continue
        if s.startswith("Section contains the following exports"):
            part, exp_rows = "exp", False; continue
        if s == "Summary":
            break
        if part in ("imp", "delay"):
            if raw.startswith("    ") and not raw.startswith("     ") and s:
                cur = (s, [])
                (imports if part == "imp" else delay).append(cur)
                in_entries = False
                continue
            if cur is None or not s:
                if cur is not None and not s:
                    in_entries = True
                continue
            if not in_entries:
                continue
            m = IMP_ORD.match(raw)
            if m:
                cur[1].append(("ord", int(m.group(1))))
                continue
            m = IMP_NAME.match(raw)
            if m:
                cur[1].append((int(m.group(1), 16), m.group(2)))
        elif part == "exp":
            if s.startswith("ordinal hint RVA"):
                exp_rows = True
                continue
            if not exp_rows or not s:
                continue
            # Fixed columns (seen in dumpbin 14.44 output): ordinal [0:11], hint [12:16], RVA [17:25],
            # name from 26. Unnamed rows have no hint; forwarder rows have no RVA. Names may look like hex,
            # so columns, not token shapes, decide what each field is.
            if len(raw) < 27 or not raw[:11].strip().isdigit():
                continue
            ordinal, rva, rest = int(raw[:11]), raw[17:25].strip(), raw[26:].rstrip()
            fm = FWD.match(rest)
            name, target = rest, ("rva:%X" % int(rva, 16)) if rva else "rva:?"
            if fm:
                name, target = fm.group(1), "fwd:" + fm.group(2)
            if name == "[NONAME]":
                name = None
            exports.add((ordinal, name, target))
    return imports, delay, exports


def unesc(s):
    if s == "-":
        return None
    assert s.startswith('"') and s.endswith('"'), s
    return re.sub(r"\\x([0-9A-F]{2})", lambda m: chr(int(m.group(1), 16)), s[1:-1])


QSTR = r'("(?:[^"\\]|\\x[0-9A-F]{2})*"|-)'
Q_MOD = re.compile(r"^mod (IMPORT|DELAY) \d+ .* name=" + QSTR + " name_reason=")
Q_IMP_N = re.compile(r"^  imp \d+ name=" + QSTR + r" hint=0x([0-9A-F]+) ")
Q_IMP_O = re.compile(r"^  imp \d+ ord=(\d+) ")
Q_EXP = re.compile(r"^exp ord=(\d+) idx=\d+ rva=0x([0-9A-F]+) kind=(\w+) name=" + QSTR + " fwd=" + QSTR + " ")


def parse_ours(text):
    imports, delay, exports = [], [], set()
    cur = None
    for line in text.splitlines():
        m = Q_MOD.match(line)
        if m:
            cur = (unesc(m.group(2)) or "", [])
            (imports if m.group(1) == "IMPORT" else delay).append(cur)
            continue
        m = Q_IMP_O.match(line)
        if m:
            cur[1].append(("ord", int(m.group(1))))
            continue
        m = Q_IMP_N.match(line)
        if m:
            cur[1].append((int(m.group(2), 16), unesc(m.group(1))))
            continue
        m = Q_EXP.match(line)
        if m:
            ordinal, rva, kind, name, fwd = int(m.group(1)), int(m.group(2), 16), m.group(3), unesc(m.group(4)), unesc(m.group(5))
            if kind == "ZERO":
                continue
            exports.add((ordinal, name, "fwd:" + fwd if kind == "FORWARDER" else "rva:%X" % rva))
    return imports, delay, exports


def diff_mods(what, ours, theirs, errs):
    if [m[0].lower() for m in ours] != [m[0].lower() for m in theirs]:
        errs.append(f"{what} modules: qs={[m[0] for m in ours]} dumpbin={[m[0] for m in theirs]}")
        return 0
    n = 0
    for (name, a), (_, b) in zip(ours, theirs):
        n += len(a)
        if a != b:
            first = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
            errs.append(f"{what} {name}: {len(a)} vs {len(b)} entries; first difference at #{first}: "
                        f"qs={a[first] if first < len(a) else None} dumpbin={b[first] if first < len(b) else None}")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pedump", required=True)
    ap.add_argument("--dumpbin", required=True)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    bad = no_oracle = 0
    tot = [0, 0, 0]  # import entries, delay entries, exports - counted over files that agree
    for f in a.files:
        rc1, ours = run([a.pedump, "--tables", f])
        rc2, theirs = run([a.dumpbin, "/nologo", "/imports", "/exports", f])
        if rc1 != 0:
            print(f"MISMATCH  qs-pedump exit {rc1}  {f}")
            bad += 1
            continue
        if rc2 != 0:
            print(f"NO-ORACLE dumpbin exit {rc2}  {f}")
            no_oracle += 1
            continue
        qi, qd, qe = parse_ours(ours)
        di, dd, de = parse_dumpbin(theirs)
        errs = []
        ni = diff_mods("import", qi, di, errs)
        nd = diff_mods("delay", qd, dd, errs)
        if qe != de:
            only_q, only_d = sorted(qe - de, key=str)[:3], sorted(de - qe, key=str)[:3]
            errs.append(f"exports: {len(qe)} vs {len(de)}; only qs: {only_q}; only dumpbin: {only_d}")
        tag = "MISMATCH" if errs else "agree"
        print(f"{tag:9} imports={len(qi)}/{ni} delay={len(qd)}/{nd} exports={len(qe):<5} {f}")
        for e in errs:
            print(f"          - {e}")
        bad += bool(errs)
        if not errs:
            tot[0] += ni; tot[1] += nd; tot[2] += len(qe)
    compared = len(a.files) - no_oracle
    print(f"xcheck_tables_dumpbin: {compared - bad}/{compared} compared files agree; {no_oracle} not compared; "
          f"agreeing files hold {tot[0]} imports, {tot[1]} delay imports, {tot[2]} exports")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
