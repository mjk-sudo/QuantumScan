"""Cross-check qs-pedump --security against two independent Microsoft sources.

Usage: python -I xcheck_security.py --pedump PATH --dumpbin PATH FILE...
Stdlib only; every tool here reads FILE as data. Exit 0 if every file agrees.
Totals are computed by this script.

Checks per file:
  1. `dumpbin /headers` "Certificates Directory" (file offset, size) == our offset/size.
  2. PowerShell Get-AuthenticodeSignature SignatureType: "Authenticode" means Windows found an
     EMBEDDED signature, "Catalog" means it was signed via a catalog (no certificate table
     needed). Embedded => we must report >= 1 WIN_CERT_TYPE_PKCS_SIGNED_DATA (type 2) entry.
     Catalog/None => no claim either way (a file may also carry a table Windows ignores).
     We never claim anything about signature VALIDITY: Status is not compared.
  3. Our own structure: status ANALYZED, entries tile [offset, offset + size) with 8-byte
     alignment (checked from the printed off/len values, not from parser internals).
"""
import argparse
import re
import subprocess
import sys

D_CERT = re.compile(r"^\s+([0-9A-F]+) \[\s*([0-9A-F]+)\] RVA \[size\] of Certificates Directory\s*$")
Q_HEAD = re.compile(r"^security status=(\S+) reason=(\S+) flags=(\S+) offset=0x([0-9A-F]+) size=0x([0-9A-F]+) entries=(\d+)")
Q_CERT = re.compile(r"^cert off=0x([0-9A-F]+) len=0x([0-9A-F]+) rev=0x([0-9A-F]+) type=0x([0-9A-F]+) ")


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=300)
    return p.returncode, p.stdout


def sig_type(f):
    lit = "'" + f.replace("'", "''") + "'"  # PowerShell single-quoted literal: no expansion
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
           f"(Get-AuthenticodeSignature -LiteralPath {lit}).SignatureType"]
    rc, out = run(cmd)
    return out.strip() if rc == 0 else "ERROR"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pedump", required=True)
    ap.add_argument("--dumpbin", required=True)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    bad = 0
    n_tables = n_entries = n_embedded = n_catalog = n_none = 0
    for f in a.files:
        errs = []
        rc1, ours = run([a.pedump, "--security", f])
        rc2, theirs = run([a.dumpbin, "/nologo", "/headers", f])
        if rc1 != 0 or rc2 != 0:
            print(f"MISMATCH  exit qs={rc1} dumpbin={rc2}  {f}")
            bad += 1
            continue
        dm = [D_CERT.match(l) for l in theirs.splitlines()]
        dm = [m for m in dm if m]
        d_off, d_size = (int(dm[0].group(1), 16), int(dm[0].group(2), 16)) if dm else (None, None)
        lines = ours.splitlines()
        qh = Q_HEAD.match(lines[0]) if lines else None
        if not qh:
            print(f"MISMATCH  unparsable qs output  {f}")
            bad += 1
            continue
        status, q_off, q_size = qh.group(1), int(qh.group(4), 16), int(qh.group(5), 16)
        certs = [(int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16))
                 for m in (Q_CERT.match(l) for l in lines[1:]) if m]
        if d_off is None:
            errs.append("no Certificates Directory line in dumpbin output")
        elif (d_off, d_size) != (q_off, q_size):
            errs.append(f"directory qs=({q_off:#x},{q_size:#x}) dumpbin=({d_off:#x},{d_size:#x})")
        st = sig_type(f)
        if st == "Authenticode":
            n_embedded += 1
            if not any(c[3] == 2 for c in certs):
                errs.append("Windows sees an embedded signature; we report no PKCS_SIGNED_DATA entry")
        elif st == "Catalog":
            n_catalog += 1
        elif st == "None":
            n_none += 1
        else:
            errs.append(f"Get-AuthenticodeSignature: {st!r}")
        if q_off:
            n_tables += 1
            n_entries += len(certs)
            if status != "ANALYZED":
                errs.append(f"status {status} on a real file")
            pos = q_off
            for off, ln, _, _ in certs:
                if off != pos:
                    errs.append(f"entry at {off:#x}, expected {pos:#x}")
                    break
                pos = off + ((ln + 7) & ~7)
            if certs and pos != q_off + q_size:
                errs.append(f"entries end at {pos:#x}, table ends at {q_off + q_size:#x}")
        tag = "MISMATCH" if errs else "agree"
        print(f"{tag:9} dir=({q_off:#x},{q_size:#x}) entries={len(certs)} windows={st:<12} {f}")
        for e in errs:
            print(f"          - {e}")
        bad += bool(errs)
    print(f"xcheck_security: {len(a.files) - bad}/{len(a.files)} files agree; {n_tables} with a certificate table "
          f"({n_entries} entries); Windows: {n_embedded} embedded, {n_catalog} catalog, {n_none} none")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
