"""Cross-check qs-pedump --pdata against `dumpbin /unwindinfo` (Microsoft's own tool).

Usage: python -I xcheck_unwind_dumpbin.py --pedump PATH --dumpbin PATH FILE...
Both tools only read FILE as data. Stdlib only. Exit 0 if every compared file agrees.
All totals printed are computed here from the two outputs; nothing is typed in by hand.

Compared, per RUNTIME_FUNCTION in table order:
  (Begin, End, UnwindInfo RVA);
  if we read the UNWIND_INFO header: version, flags, prologue size, count of codes;
  for entries whose tail we read (version 1, and version 2 decoded per SPEC D8): the chained
  parent triple and the handler RVA.
Not compared: unwind-code decoding (dumpbin prints decoded ops; we only count slots), and our
status/anomaly fields, which dumpbin lacks. Version 2 agreeing with dumpbin is expected by
construction (its layout was derived from dumpbin): it is a consistency check, not proof.
"""
import argparse
import re
import subprocess
import sys

D_ROW = re.compile(r"^  ([0-9A-F]{8}) ([0-9A-F]{8}) ([0-9A-F]{8}) ([0-9A-F]{8})\s*$")
D_FIELD = re.compile(r"^    (Unwind version|Unwind flags|Size of prologue|Count of codes|Chained|Handler): (.*?)\s*$")
FLAG_BITS = {"EHANDLER": 1, "UHANDLER": 2, "CHAININFO": 4}
Q_RF = re.compile(r"^rf 0x([0-9A-F]+) 0x([0-9A-F]+) 0x([0-9A-F]+) status=\S+ reason=\S+ uw=(\S+) uw_reason=(\S+) "
                  r"ver=(\S+) uwflags=(\S+) prolog=(\S+) codes=(\S+) flags=\S+ handler=(\S+) parent=(\S+) ")


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=600)
    return p.returncode, p.stdout


def parse_dumpbin(text):
    rows, cur = [], None
    for raw in text.splitlines():
        m = D_ROW.match(raw)
        if m:
            cur = {"triple": tuple(int(m.group(i), 16) for i in (2, 3, 4))}
            rows.append(cur)
            continue
        m = D_FIELD.match(raw)
        if m and cur is not None:
            k, v = m.group(1), m.group(2)
            if k == "Unwind version":
                cur["ver"] = int(v)
            elif k == "Unwind flags":
                bits = 0
                for tok in v.split():
                    if tok == "None":
                        continue
                    if tok not in FLAG_BITS:
                        raise ValueError("unknown dumpbin flag token %r" % tok)
                    bits |= FLAG_BITS[tok]
                cur["flags"] = bits
            elif k == "Size of prologue":
                cur["prolog"] = int(v, 16)
            elif k == "Count of codes":
                cur["codes"] = int(v)
            elif k == "Chained":
                cur["parent"] = tuple(int(x, 16) for x in v.split())
            elif k == "Handler":
                cur["handler"] = int(v, 16)
    return rows


def parse_ours(text):
    rows = []
    for line in text.splitlines():
        m = Q_RF.match(line)
        if not m:
            continue
        r = {"triple": tuple(int(m.group(i), 16) for i in (1, 2, 3)), "uw": m.group(4), "uw_reason": m.group(5)}
        if m.group(6) != "-":
            r["ver"], r["flags"] = int(m.group(6)), int(m.group(7), 16)
            r["prolog"], r["codes"] = int(m.group(8), 16), int(m.group(9))
        if m.group(10) != "-":
            r["handler"] = int(m.group(10), 16)
        if m.group(11) != "-":
            r["parent"] = tuple(int(x, 16) for x in m.group(11).split(","))
        rows.append(r)
    return rows


def compare(ours, theirs, errs, tot):
    if len(ours) != len(theirs):
        errs.append(f"entry count qs={len(ours)} dumpbin={len(theirs)}")
    for i, (q, d) in enumerate(zip(ours, theirs)):
        if q["triple"] != d["triple"]:
            errs.append(f"#{i} triple qs={q['triple']} dumpbin={d['triple']}")
            continue
        tot["entries"] += 1
        if "ver" in q:
            for k in ("ver", "flags", "prolog", "codes"):
                if q[k] != d.get(k):
                    errs.append(f"#{i} {k} qs={q[k]} dumpbin={d.get(k)}")
            tot["headers"] += 1
        else:
            tot["no_header"] += 1
        if q.get("ver") in (1, 2) and (q["uw"] == "ANALYZED" or "parent" in q):
            # we read this v1 entry's tail (a chain that failed further up still has its parent):
            # dumpbin's Chained/Handler lines must match exactly
            for k in ("parent", "handler"):
                if q.get(k) != d.get(k):
                    errs.append(f"#{i} {k} qs={q.get(k)} dumpbin={d.get(k)}")
            tot["tails"] += 1
            tot["chained"] += "parent" in q
            tot["handler"] += "handler" in q
        else:
            tot["not_analyzed"] += 1
        if len(errs) > 8:
            errs.append("... (stopping this file)")
            return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pedump", required=True)
    ap.add_argument("--dumpbin", required=True)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    bad = no_oracle = 0
    keys = ("entries", "headers", "no_header", "tails", "chained", "handler", "not_analyzed")
    grand = dict.fromkeys(keys, 0)
    for f in a.files:
        rc1, ours = run([a.pedump, "--pdata", f])
        rc2, theirs = run([a.dumpbin, "/nologo", "/unwindinfo", f])
        if rc1 != 0:
            print(f"MISMATCH  qs-pedump exit {rc1}  {f}")
            bad += 1
            continue
        if rc2 != 0:
            print(f"NO-ORACLE dumpbin exit {rc2}  {f}")
            no_oracle += 1
            continue
        q, d = parse_ours(ours), parse_dumpbin(theirs)
        errs, tot = [], dict.fromkeys(keys, 0)
        compare(q, d, errs, tot)
        tag = "MISMATCH" if errs else "agree"
        print(f"{tag:9} entries={tot['entries']:<6} headers={tot['headers']:<6} tails={tot['tails']:<6} "
              f"chained={tot['chained']:<5} handler={tot['handler']:<5} not_analyzed={tot['not_analyzed']:<5} {f}")
        for e in errs:
            print(f"          - {e}")
        bad += bool(errs)
        if not errs:
            for k in keys:
                grand[k] += tot[k]
    compared = len(a.files) - no_oracle
    print(f"xcheck_unwind_dumpbin: {compared - bad}/{compared} compared files agree; {no_oracle} not compared; "
          f"agreeing files hold {grand['entries']} entries ({grand['headers']} headers compared, "
          f"{grand['no_header']} without a header), {grand['tails']} tails compared "
          f"({grand['chained']} chained, {grand['handler']} with handler), "
          f"{grand['not_analyzed']} not analyzed by us (header fields still compared)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
