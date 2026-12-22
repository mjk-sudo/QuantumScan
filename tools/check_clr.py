"""Compare QuantumScan's .NET TypeRef reader (SPEC D33) with Microsoft's System.Reflection.Metadata.

usage: python -I tools/check_clr.py QS_PEDUMP ORACLE.txt
  ORACLE.txt is written by tools/clr_oracle.ps1 (needs Visual Studio's copy of that library):
    F<TAB>path<TAB>rows, then one T<TAB>Namespace.Name line per TypeRef row, in row order;
    N<TAB>path: no metadata;  E<TAB>path<TAB>exception: the library refused the file.
Every row must match, in order. Exit 1 on any difference. The files are only read.
"""
import concurrent.futures
import os
import subprocess
import sys


def main():
    exe, files, cur = os.path.abspath(sys.argv[1]), [], None
    for line in open(sys.argv[2], encoding="utf-8-sig"):
        p = line.rstrip("\r\n").split("\t")
        if p[0] in "FNE" and len(p) > 1:
            cur = (p[0], p[1], [])
            files.append(cur)
        elif p[0] == "T":
            cur[2].append(p[1])

    def one(t):
        out = subprocess.run([exe, "--clr", t[1]], capture_output=True).stdout.decode("utf-8", "replace").replace("\r", "")
        lines = out.split("\n")
        rows = [x[2:] if x.startswith("T\t") else x for x in lines[1:] if x]
        st = lines[0].split("status=")[-1].split(" ")[0]
        if t[0] == "F":
            return (st == "ANALYZED" and rows == t[2]), t, st, len(rows)
        return (t[0] == "E" or st == "ABSENT" or st == "clr=not-parsed"), t, st, len(rows)

    bad = nrows = managed = 0
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for ok, t, st, n in ex.map(one, files):
            managed += t[0] == "F"
            nrows += n
            if not ok:
                bad += 1
                print(f"DIFF {t[1]}: oracle {t[0]} {len(t[2])} rows, ours {st} {n} rows")
    refused = sum(t[0] == "E" for t in files)
    print(f"check_clr: {len(files)} files, {managed} with metadata, {nrows} TypeRef rows compared, {bad} differ, "
          f"{refused} refused by the reference reader")
    sys.exit(1 if bad or not managed else 0)


if __name__ == "__main__":
    main()
