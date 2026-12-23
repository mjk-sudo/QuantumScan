"""Accuracy on installed third-party software, against truth the scanner's rules did not supply.

usage: python -I tools/accuracy_survey.py QUANTUMSCAN DB OUT_DIR ROOT [ROOT...]
Files are only read. Truth comes from this script's own PE reader:
  offers  a named export with an algorithm prefix (RSA_, DSA_, DH_, ECDSA_, ECDH_, X25519, ED25519_ ...)
  asks    a named import with such a prefix
  clean   no algorithm, TLS, certificate or crypto keyword, and no RSA / EC OID prefix, anywhere outside
          the code signature, as ASCII or UTF-16. Any finding there is a false alarm.
Files in none of the three groups have no truth here and are not counted. Every .exe, .dll, .pyd and
.node under the roots is taken once per content hash. Prints recall per algorithm and the false alarms;
OUT_DIR gets the reports and survey.json. Exit 1 if any expectation fails.
"""
import collections
import concurrent.futures
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

PREFIX = [("RSA", r"RSA_|EVP_PKEY_\w*_rsa_|PEM_\w*RSA|[di]2[di]_RSA|mbedtls_rsa_|wc_\w*Rsa"),
          ("DSA", r"DSA_|EVP_PKEY_\w*_dsa_|PEM_\w*_DSA|[di]2[di]_DSA"),
          ("ECDSA", r"ECDSA_|mbedtls_ecdsa_|wc_ecc_sign"), ("ECDH", r"ECDH_|EVP_PKEY_\w*_ecdh_|mbedtls_ecdh_|wc_ecc_shared"),
          ("FFDH", r"DH_|EVP_PKEY_\w*_dh_|PEM_\w*DHparams|mbedtls_dhm_"), ("X25519", r"X25519|crypto_scalarmult_curve25519|wc_curve25519"),
          ("ED25519", r"ED25519_|crypto_sign_ed25519|wc_ed25519")]
PREFIX = [(a, re.compile(p)) for a, p in PREFIX]
KEYWORD = re.compile(rb"rsa|dsa|ecdh|ecc|25519|diffie|x509|x\.509|crypt|openssl|ssl|tls|certificate|elliptic|secp|nistp|pkcs"
                     rb"|public ?key|\x2a\x86\x48\x86\xf7\x0d|\x2a\x86\x48\xce", re.I)


def pe_names(d):
    """(export names, import names) of a PE32 / PE32+ x86 or x64 file, or None"""
    pe = struct.unpack_from("<I", d, 60)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        return None
    machine, nsec = struct.unpack_from("<HH", d, pe + 4)
    if machine not in (0x14C, 0x8664):
        return None
    opt = pe + 24
    p64 = struct.unpack_from("<H", d, opt)[0] == 0x20B
    dirs = opt + (112 if p64 else 96)
    table = opt + struct.unpack_from("<H", d, pe + 20)[0]
    secs = [struct.unpack_from("<IIII", d, table + 40 * i + 8) for i in range(nsec)]

    def off(rva):
        for _, va, rs, rp in secs:
            if va <= rva < va + rs:
                return rp + rva - va
        raise ValueError(rva)

    def text(rva):
        o = off(rva)
        return d[o:d.index(b"\0", o)].decode("latin-1")

    exports, imports = [], []
    try:
        rva = struct.unpack_from("<I", d, dirs)[0]
        if rva:
            e = off(rva)
            n, names = struct.unpack_from("<I", d, e + 24)[0], off(struct.unpack_from("<I", d, e + 32)[0])
            exports = [text(struct.unpack_from("<I", d, names + 4 * i)[0]) for i in range(min(n, 60000))]
    except (ValueError, struct.error):
        pass
    try:
        rva = struct.unpack_from("<I", d, dirs + 8)[0]
        q, w = off(rva) if rva else None, 8 if p64 else 4
        while q:
            ilt, _, _, name, iat = struct.unpack_from("<IIIII", d, q)
            q += 20
            if not name:
                break
            t = off(ilt or iat)
            while True:
                v = int.from_bytes(d[t:t + w], "little")
                t += w
                if not v:
                    break
                if not v >> (w * 8 - 1):
                    imports.append(text(v + 2))
    except (ValueError, struct.error):
        pass
    return exports, imports


def unsigned_part(d):
    """the file without its Authenticode table (always RSA or EC) and without "publicKeyToken" manifest words"""
    opt = struct.unpack_from("<I", d, 60)[0] + 24
    dirs = opt + (112 if struct.unpack_from("<H", d, opt)[0] == 0x20B else 96)
    at, size = struct.unpack_from("<II", d, dirs + 32)
    if at and at + size <= len(d):
        d = d[:at] + d[at + size:]
    return re.sub(rb"(?i)p\0?u\0?b\0?l\0?i\0?c\0?k\0?e\0?y\0?t\0?o\0?k\0?e\0?n", b"", d)


def survey(path):
    try:
        with open(path, "rb") as f:
            d = f.read()
        names = pe_names(d) if d[:2] == b"MZ" else None
    except (OSError, struct.error):
        return None
    if names is None:
        return None
    offers, asks = (sorted({a for a, rx in PREFIX for n in ns if rx.match(n)}) for ns in names)
    body = unsigned_part(d)
    clean = not KEYWORD.search(body) and not KEYWORD.search(body.replace(b"\0", b""))
    return {"path": path, "sha256": hashlib.sha256(d).hexdigest(), "offers": offers, "asks": asks, "clean": clean}


def main():
    exe, db, out, roots = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
    files = [os.path.join(b, f) for r in roots for b, _, fs in os.walk(r) for f in fs
             if f.lower().endswith((".exe", ".dll", ".pyd", ".node"))]
    seen = {}
    with concurrent.futures.ProcessPoolExecutor(4) as pool:
        for r in pool.map(survey, files, chunksize=8):
            if r:
                seen.setdefault(r["sha256"], r)
    known = [r for r in seen.values() if r["offers"] or r["asks"] or r["clean"]]
    reports = os.path.join(out, "reports")
    os.makedirs(reports, exist_ok=False)
    for i in range(0, len(known), 80):
        part = os.path.join(reports, str(i))
        os.mkdir(part)
        subprocess.run([os.path.abspath(exe), "--db", db, "--jobs", "4", "--json-dir", part] + [r["path"] for r in known[i:i + 80]],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for f in os.listdir(part):
            with open(os.path.join(part, f), encoding="utf-8") as h:
                c = json.load(h).get("canonical")
            if c and c.get("input"):
                best = {}  # an algorithm can have several findings (names, code, keys): the strongest counts
                for h in c["findings"]:
                    if best.get(h["algorithm"]) != "SUPPORTED":
                        best[h["algorithm"]] = h["outcome"]
                seen[c["input"]["sha256"]]["found"] = best
    hit, total, wrong, clean = collections.Counter(), collections.Counter(), [], 0
    for r in known:
        if "found" not in r:
            wrong.append((r["path"], "no report"))
            continue
        for how in ("offers", "asks"):
            for a in r[how]:
                total[how, a] += 1
                if r["found"].get(a) == "SUPPORTED":
                    hit[how, a] += 1
                else:
                    wrong.append((r["path"], f"{how} {a}, reported {r['found'].get(a)}"))
        if r["clean"]:
            clean += 1
            if r["found"]:
                wrong.append((r["path"], f"clean, reported {r['found']}"))
    with open(os.path.join(out, "survey.json"), "w", encoding="utf-8") as f:
        json.dump(known, f, indent=1)
    print(f"accuracy_survey: {len(seen)} distinct files, {len(known)} with truth")
    for k in sorted(total):
        print(f"  {k[0]:6} {k[1]:8} {hit[k]}/{total[k]} SUPPORTED")
    print(f"  clean files {clean}, false alarms {sum('clean' in w[1] for w in wrong)}")
    for p, why in wrong[:40]:
        print(f"  WRONG {p}: {why}")
    sys.exit(1 if wrong or not known else 0)


if __name__ == "__main__":
    main()
