"""Writes tests/unit/archive_data.h: small archives of every format for test_archives.c.
usage: gen_archive_data.py 7Z_EXE OUT_H   (needs Python 3.14 for Zstandard)"""
import bz2, gzip, io, lzma, os, random, struct, subprocess, sys, tarfile, tempfile
from compression import zstd

SZ, OUT = sys.argv[1:3]
r = random.Random(7)
# x86-like bytes: calls and jumps, so that the filters have something to do
code = bytearray(b"MZ")
while len(code) < 3000:
    code += r.choice([b"\xe8" + struct.pack("<i", r.randrange(-3000, 3000)), b"\xe9" + struct.pack("<i", r.randrange(-900, 900)), b"\x0f\x84" + struct.pack("<i", r.randrange(900)),
                      b"\x48\x8b\x05" + struct.pack("<i", r.randrange(4096)), b"\x55\x48\x89\xe5", b"\x90\xc3"])
FILES = [("a.exe", bytes(code)), ("sub/b.pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n" * 9), ("note.txt", b"some text, " * 30)]
S = []


def add(name, data, archive_format, members):
    S.append((name, data, archive_format, members))


raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
    for n, b in FILES:
        i = tarfile.TarInfo(n)
        i.size = len(b)
        t.addfile(i, io.BytesIO(b))
raw = raw.getvalue()
cp = b""
for i, (n, b) in enumerate([*FILES, ("TRAILER!!!", b"")]):
    nm = n.encode() + b"\0"
    h = b"070701" + b"".join(b"%08X" % v for v in (i, 0o100644 if i < 3 else 0, 0, 0, 1, 0, len(b), 0, 0, 0, 0, len(nm), 0)) + nm
    cp += h + bytes(-len(h) % 4) + b + bytes(-len(b) % 4)
one = lambda b: [("content", b)]
P = zstd.CompressionParameter
add("gz", gzip.compress(raw, mtime=0), "GZ", one(raw))
add("gz2", gzip.compress(raw[:4000], mtime=0) + gzip.compress(raw[4000:], mtime=0), "GZ", one(raw))
for c in ("CRC32", "CRC64", "SHA256"):
    add("xz_" + c.lower(), lzma.compress(raw, check=getattr(lzma, "CHECK_" + c)), "XZ", one(raw))
add("xz_x86", lzma.compress(raw, filters=[{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_DELTA, "dist": 3}, {"id": lzma.FILTER_LZMA2, "preset": 6}]), "XZ", one(raw))
add("zst", zstd.compress(raw, options={P.checksum_flag: 1, P.compression_level: 19}), "ZSTD", one(raw))
add("zst2", zstd.compress(raw[:5000], options={P.checksum_flag: 1, P.compression_level: 1}) + b"\x50\x2a\x4d\x18\3\0\0\0abc" + zstd.compress(raw[5000:], options={P.checksum_flag: 1}), "ZSTD", one(raw))
add("bz2", bz2.compress(raw), "BZIP2", one(raw))
add("lzma", lzma.compress(raw, format=lzma.FORMAT_ALONE), "LZMA", one(raw))


def ar(members):
    o = b"!<arch>\n"
    for n, b in members:
        o += n.ljust(16).encode() + b"0           0     0     100644  " + str(len(b)).ljust(10).encode() + b"`\n" + b + b"\n" * (len(b) & 1)
    return o


deb = [("debian-binary", b"2.0\n"), ("control.tar.gz", gzip.compress(bytes(1024), mtime=0)), ("data.tar.xz", lzma.compress(raw))]
add("deb", ar(deb), "DEB", deb)


def listed(p):
    order = subprocess.run([SZ, "l", "-ba", "-slt", p], capture_output=True, text=True, check=True).stdout
    return [(n, dict(FILES)[n]) for n in (l[7:].replace("\\", "/") for l in order.splitlines() if l.startswith("Path = "))]


head = lambda n, m: b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", n, m) + bytes(16 * n + m)
pay = zstd.compress(cp, options={P.checksum_flag: 1})
add("rpm", b"\xed\xab\xee\xdb\3\0" + bytes(90) + head(2, 13) + bytes(3) + head(5, 101) + pay, "RPM", [("payload.cpio", pay)])
add("cpio", cp, "CPIO", FILES)
with tempfile.TemporaryDirectory() as tmp:
    src = os.path.join(tmp, "s")
    for n, b in FILES:
        p = os.path.join(src, n)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(b)
        os.utime(p, (1e9, 1e9))
    for name, sw in (("7z_lzma2", []), ("7z_bcj2", ["-mf=BCJ2"]), ("7z_plain", ["-mhc=off", "-ms=off", "-m0=LZMA"]), ("7z_deflate", ["-m0=Deflate"]), ("7z_bzip2", ["-m0=BZip2"]),
                     ("7z_copy", ["-mx=0"]), ("7z_arm64", ["-mf=ARM64"]), ("7z_delta", ["-m0=Delta:2", "-m1=LZMA2"])):
        p = os.path.join(tmp, name + ".7z")
        subprocess.run([SZ, "a", "-t7z", "-mtm=off", "-bso0", "-bsp0", *sw, p, *[n for n, _ in FILES]], cwd=src, check=True)
        add(name, open(p, "rb").read(), "7Z", listed(p))
    p = os.path.join(tmp, "locked.7z")
    subprocess.run([SZ, "a", "-t7z", "-pxyz", "-bso0", "-bsp0", p, "a.exe"], cwd=src, check=True)
    add("7z_locked", open(p, "rb").read(), "7Z", [])
    for m in ("BZip2", "LZMA", "XZ"):
        p = os.path.join(tmp, m + ".zip")
        subprocess.run([SZ, "a", "-tzip", f"-mm={m}", "-mtm=off", "-bso0", "-bsp0", p, *[n for n, _ in FILES]], cwd=src, check=True)
        add("zip_" + m.lower(), open(p, "rb").read(), "ZIP", listed(p))

L = ["/* Written by tools/gen_archive_data.py with 7-Zip and Python's own compressors. Do not edit. */", "#include <stdint.h>", '#include "qs/zip.h"']
blobs = {}


def blob(b):
    if b not in blobs:
        blobs[b] = f"B{len(blobs)}"
        L.append(f"static const uint8_t {blobs[b]}[] = {{" + ",".join(str(x) for x in b) + "};")
    return blobs[b]


rows = []
for name, data, f, members in S:
    m = ", ".join(f'{{"{n}", {blob(b)}, {len(b)}}}' for n, b in members)
    rows.append(f'    {{"{name}", {blob(data)}, {len(data)}, QS_AF_{f}, {len(members)}, {{{m or "{0}"}}}}},')
L += ["static const struct { const char *name; const uint8_t *p; uint32_t n; int format, members; struct { const char *name; const uint8_t *p; uint32_t n; } m[3]; } ARCHIVES[] = {", *rows, "};", ""]
open(OUT, "w", newline="\n").write("\n".join(L))
print(len(S), "archives,", sum(len(x[1]) for x in S), "bytes")
