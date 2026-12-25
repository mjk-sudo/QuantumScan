"""Writes (or checks) src/core/protocol_tables.h: TLS cipher suites and SSH key exchange methods (SPEC D76).
usage: python -I tools/protocol_tables.py [--check] DOWNLOADS_DIR src/core/protocol_tables.h
Names and numbers come from IANA's registries (iana-tls/tls-parameters-4.csv, iana-ssh/ssh-parameters-16.csv), OpenSSL's own names
for the suites from its headers (openssl-tls1h/). Nothing is typed from memory."""
import csv, re, sys

args = [a for a in sys.argv[1:] if a != "--check"]
D, OUT = args[0].rstrip("/\\") + "/", args[1]


def rows(p):
    with open(D + p, encoding="utf-8", newline="") as f:
        return list(csv.reader(f))[1:]


def kx(n):
    """how the key is agreed, from the name (RFC 5246 A.5, RFC 8446 B.4)"""
    if "_WITH_" not in n:
        return "SEPARATE" if re.match(r"TLS_(AES|CHACHA20|SM4|AEGIS|ASCON|SHA)", n) else "GOST" if "BELT" in n or "BASH" in n else "NONE"
    k = n[4:].split("_WITH_")[0]
    if k.startswith(("ECDHE", "ECDH_anon", "ECCPWD")): return "ECDHE"
    if k.startswith(("DHE", "DH_anon", "PSK_DHE")): return "DHE"
    if k.startswith(("DH_", "ECDH_")): return "STATIC_DH"
    if k.startswith("RSA"): return "RSA"
    if k.startswith("SRP"): return "SRP"
    if k.startswith(("PSK", "KRB5")): return "SHARED_KEY"
    return "GOST" if k.startswith("GOST") else "NONE"


text = ""
for h in ("openssl-3.0.0.tls1.h", "ssl3.h"):
    with open(D + "openssl-tls1h/" + h, encoding="latin1") as f:
        text += f.read()
number = {m[1]: int(m[2], 16) & 0xFFFF for m in re.finditer(r"define (?:TLS1|SSL3)_CK_(\w+)\s+0x([0-9A-Fa-f]+)", text)}
other = {}
for m in re.finditer(r"define (?:TLS1|SSL3)_TXT_(\w+)\s*\\?\s*\"([^\"]+)\"", text):
    if m[1] in number and not m[2].startswith("TLS_"):
        other.setdefault(number[m[1]], m[2])
suites = []
for r in rows("iana-tls/tls-parameters-4.csv"):
    if re.fullmatch(r"0x[0-9A-F]{2},0x[0-9A-F]{2}", r[0]) and re.fullmatch(r"TLS_[A-Za-z0-9_]+", r[1]) and not r[1].endswith("SCSV") and r[1] != "TLS_NULL_WITH_NULL_NULL":
        c = int(r[0][2:4] + r[0][7:9], 16)
        suites.append((c, r[1], other.get(c)))
suites.sort()
ssh = sorted(r[0] for r in rows("iana-ssh/ssh-parameters-16.csv") if re.fullmatch(r"[a-z0-9-]+[0-9]", r[0]))
out = "/* Written by tools/protocol_tables.py from IANA's registries and OpenSSL's headers (docs/sources.md S95). Do not edit. */\n"
out += "enum { KX_NONE = 0, KX_ECDHE, KX_DHE, KX_STATIC_DH, KX_RSA, KX_SRP, KX_SHARED_KEY, KX_GOST, KX_SEPARATE };\n"
out += "static const struct { uint16_t code; uint8_t kx; const char *name, *openssl; } SUITES[] = {\n"
for c, n, o in suites:
    out += "    {0x%04X, KX_%s, \"%s\", %s},\n" % (c, kx(n), n, '"%s"' % o if o else "0")
out += "};\nstatic const struct { uint8_t post_quantum; const char *name; } SSH_KEX[] = {\n"
for n in ssh:
    out += "    {%d, \"%s\"},\n" % ("mlkem" in n or "sntrup" in n, n)
out += "};\n"
if "--check" in sys.argv:
    same = open(OUT, encoding="ascii", newline="").read().replace("\r\n", "\n") == out
    print(len(suites), "cipher suites,", sum(o is not None for _, _, o in suites), "with OpenSSL's name,", len(ssh), "SSH methods:", "as in the sources" if same else "DIFFERENT")
    sys.exit(not same)
with open(OUT, "w", encoding="ascii", newline="\n") as f:
    f.write(out)
print(len(suites), "cipher suites,", sum(o is not None for _, _, o in suites), "with OpenSSL's name,", len(ssh), "SSH methods")
