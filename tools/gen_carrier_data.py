"""Writes tests/unit/carrier_data.h: small programs that carry files, for test_carrier.c (SPEC D75).
usage: gen_carrier_data.py 7Z_EXE OUT_H
The formats follow the sources named in docs/sources.md S91-S94. Every NSIS file is also given to 7-Zip, which must unpack
the same files from it; Inno Setup's have no second reader here (tools/check_installers.py checks real ones by their hashes)."""
import bz2, gzip, hashlib, io, lzma, os, random, struct, subprocess, sys, tarfile, tempfile, zipfile, zlib

SZ, OUT = sys.argv[1:3]
rnd = random.Random(11)
u32, i64 = (lambda v: struct.pack("<I", v & 0xFFFFFFFF)), (lambda v: struct.pack("<q", v))
crc = lambda b: zlib.crc32(b) & 0xFFFFFFFF


def code(n):
    c = bytearray()
    while len(c) < n:
        c += rnd.choice([b"\xe8" + struct.pack("<i", rnd.randrange(-900, 900)), b"\xe9" + struct.pack("<i", rnd.randrange(-300, 300)), b"\x55\x48\x89\xe5", b"\x90\xc3"])
    return bytes(c[:n])


def pe(text, res=b"", dll=False):
    """PE32+ with .text at 0x200 and, when there are resources, .rsrc behind it"""
    text += bytes(-len(text) % 512)
    rs = res + bytes(-len(res) % 512)
    n = 2 if res else 1
    h = b"MZ" + bytes(58) + u32(64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, n, 0, 0, 0, 240, 0x22 | (0x2000 if dll else 0))
    h += struct.pack("<HBBIIIII", 0x20B, 14, 0, len(text), len(rs), 0, 0x1000, 0x1000) + struct.pack("<QII", 0x140000000, 0x1000, 0x200) + struct.pack("<HHHHHHI", 6, 0, 0, 0, 6, 0, 0)
    h += struct.pack("<IIIHH", 0x3000, 0x200, 0, 3, 0x160) + struct.pack("<QQQQII", 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    h += b"".join(struct.pack("<II", 0x2000, len(res)) if i == 2 and res else bytes(8) for i in range(16))
    h += b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(text), 0x1000, len(text), 0x200, 0, 0, 0, 0, 0x60000020)
    if res:
        h += b".rsrc\0\0\0" + struct.pack("<IIIIIIHHI", len(res), 0x2000, len(rs), 0x200 + len(text), 0, 0, 0, 0, 0x40000040)
    return h + bytes(512 - len(h)) + text + rs


TOOL, LIB = pe(code(900)), pe(code(700), dll=True)
PEM = b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"
NOTE = b"some words, " * 30
FILES = [("tool.exe", TOOL), ("sub\\lib.dll", LIB), ("site.pem", PEM), ("note.txt", NOTE)]
KIND = {"exe": 2, "dll": 2, "pem": 2, "txt": 0}  # qs_zip_kind: OTHER 0, FOLDER 1, FILE 2, ARCHIVE 3, UNREADABLE by name
S = []


def add(name, what, data, members, **more):
    S.append((name, what, data, members, more))


# ---------------------------------------------------------------- NSIS
def alone(b):
    c = lzma.compress(b, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20}])
    return c[:5] + c[13:]  # no size


def x86(b):
    raw = [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "preset": 6}]
    return lzma.decompress(lzma.compress(b, format=lzma.FORMAT_RAW, filters=raw), format=lzma.FORMAT_RAW, filters=raw[1:])


def bz_nsis(b):
    """no header, marks of one byte, neither checksums nor the "randomised" bit"""
    s = "".join(f"{x:08b}" for x in bz2.compress(b, 9)[4:])
    magic, end = f"{0x314159265359:048b}", f"{0x177245385090:048b}"
    e = s.rindex(end)
    assert s.startswith(magic) and s.count(magic) == 1 and s[80] == "0"
    o = f"{0x31:08b}" + s[81:e] + f"{0x17:08b}"
    o += "0" * (-len(o) % 8)
    return int(o, 2).to_bytes(len(o) // 8, "big")


def deflate(b, stored=False):
    if stored:  # NSIS 2 writes the size without its complement, NSIS 3 with it, and does not look at it
        return b"\1" + struct.pack("<H", len(b)) + (struct.pack("<H", len(b) ^ 0xFFFF) if stored == 3 else b"") + b
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


def nsis(files, comp, solid, flag=None, text="u", wide=False, crc_there=True, un=None, unflags=0):
    """what stands behind the program; comp None: stored"""
    pack = {None: lambda b: b, "lzma": lambda b: (b"" if flag is None else bytes([flag])) + alone(x86(b) if flag else b), "deflate": deflate, "stored": lambda b: deflate(b, 2), "stored3": lambda b: deflate(b, 3), "bzip2": bz_nsis}[comp]
    # strings: number 0 is empty
    enc = (lambda t: t.encode("utf-16-le")) if text == "u" else (lambda t: t.encode("latin1"))
    var = {"u": "\3\u8095", "3": "\3\x95\x80", "2": "\xfd\x95\x80"}[text]  # $INSTDIR, variable 21
    strings, at = bytearray(enc("\0")), {}

    def st(t):
        if t not in at:
            at[t] = len(strings) // (2 if text == "u" else 1)
            strings.extend(enc(t + "\0"))
        return at[t]

    entries, blocks, pos = [], b"", 0

    def put(b):
        nonlocal blocks, pos
        here = pos
        p = b if solid or comp is None else pack(b)
        blocks += u32(len(p) | (0 if solid or comp is None else 0x80000000)) + p
        pos += 4 + len(p)
        return here

    for n, b in files:
        d, _, base = n.rpartition("\\")
        entries.append((11, st(var + ("\\" + d if d else "")), 1, 0, 0, 0, 0))
        entries.append((20, 0, st(base), put(b), 0, 0, 0))
    if un:  # icons (size, place, bytes), then the data that follows the program in the uninstaller
        a = put(un[0])
        put(un[1])
        entries.append((62, st("un.exe"), a, len(un[0]), 0, 0, 0))
    es = b"".join(struct.pack("<7I", *e) for e in entries)
    w = 12 if wide else 8
    base = 4 + 8 * w + 40
    off = [0, 0, base, base + len(es), base + len(es) + len(strings), 0, 0, 0]
    num = [0, 0, len(entries), 0, 0, 0, 0, 0]
    head = u32(0) + b"".join((struct.pack("<QI", o, k) if wide else struct.pack("<II", o, k)) for o, k in zip(off, num)) + bytes(40) + es + strings + bytes(64)
    if solid:
        body = pack(u32(len(head)) + head + blocks)
    else:
        p = pack(head)
        body = u32(len(p) | (0 if comp is None else 0x80000000)) + p + blocks
    n = 28 + len(body) + 4 * crc_there
    return u32((0 if crc_there else 4) | unflags) + u32(0xDEADBEEF) + b"NullsoftInst" + u32(len(head)) + u32(n) + body + (b"\x11\x22\x33\x44" if crc_there else b"")


STUB = pe(code(600))
for name, kw in {"nsis_lzma_solid": dict(comp="lzma", solid=True), "nsis_lzma_solid_x86": dict(comp="lzma", solid=True, flag=1), "nsis_lzma_solid_flag0": dict(comp="lzma", solid=True, flag=0),
                 "nsis_lzma": dict(comp="lzma", solid=False), "nsis_lzma_x86": dict(comp="lzma", solid=False, flag=1), "nsis_deflate_solid": dict(comp="deflate", solid=True), "nsis_deflate": dict(comp="deflate", solid=False),
                 "nsis_deflate_stored": dict(comp="stored", solid=False), "nsis_deflate_stored3": dict(comp="stored3", solid=False), "nsis_bzip2_solid": dict(comp="bzip2", solid=True), "nsis_bzip2": dict(comp="bzip2", solid=False), "nsis_stored": dict(comp=None, solid=False),
                 "nsis_ansi3": dict(comp="deflate", solid=True, text="3"), "nsis_ansi2": dict(comp="deflate", solid=True, text="2"), "nsis_wide_nocrc": dict(comp="lzma", solid=True, wide=True, crc_there=False)}.items():
    add(name, "NSIS installer", STUB + nsis(FILES, **kw), FILES)
icons = u32(16) + u32(0x210) + b"ANOTHER ICON 16b" + u32(4) + u32(0x300) + b"icon" + u32(0)
second = nsis([FILES[1]], "lzma", True, unflags=1) + bytes(600)
patched = bytearray(STUB)
patched[0x210:0x220] = b"ANOTHER ICON 16b"
patched[0x300:0x304] = b"icon"
for solid in (True, False):
    for comp in ("lzma", "deflate") + ((None,) if not solid else ()):
        add(f"nsis_uninstaller_{comp}_{solid}", "NSIS installer", STUB + nsis(FILES[:1], comp, solid, un=(icons, second)), FILES[:1] + [("un.exe", bytes(patched) + second)], carries=[1])
add("nsis_un", "NSIS uninstaller", STUB + second, [("sub\\lib.dll", LIB)])


# ---------------------------------------------------------------- Inno Setup
def calls(b):
    """TransformCallInstructions, encoding, in pieces of 64 KB"""
    o = bytearray(b)
    for at in range(0, len(o), 65536):
        size, i = min(65536, len(o) - at), 0
        while size >= 5 and i < size - 4:
            c = o[at + i]
            i += 1
            if c not in (0xE8, 0xE9):
                continue
            q = at + i
            if o[q + 3] in (0, 0xFF):
                rel = int.from_bytes(o[q:q + 3], "little")
                if rel & 0x800000:
                    o[q + 3] ^= 0xFF
                o[q:q + 3] = ((rel + (at + i + 4 & 0xFFFFFF)) & 0xFFFFFF).to_bytes(3, "little")
            i += 4
    return bytes(o)


def block(b, packed=True, wide=False):
    c = alone(b) if packed else b
    parts = b"".join(u32(crc(c[i:i + 4096])) + c[i:i + 4096] for i in range(0, len(c), 4096))
    h = (i64(len(parts)) if wide else u32(len(parts))) + bytes([packed])
    return u32(crc(h)) + h + parts


def inno(ver, rec, comp, files, unicode=True, solid=True, filt=(), elsewhere=(), locked=(), table=1, mode=0, tail=b""):
    start, digest, flags = {74: (4, 20, 2), 75: (4, 20, 2), 87: (4, 32, 2), 85: (4, 32, 1), 89: (8, 32, 1)}[rec]
    pack = {"none": lambda b: b, "zlib": lambda b: zlib.compress(b, 9), "bzip2": lambda b: bz2.compress(b), "lzma": alone,
            "lzma2": lambda b: b"\x16" + lzma.compress(b, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])}[comp]
    ver_n = tuple(int(x) for x in ver.split("."))
    data, recs, groups = b"", b"", [list(range(len(files)))] if solid else [[i] for i in range(len(files))]
    place = {}
    for g in groups:
        plain = b""
        subs = []
        for i in g:
            subs.append((i, len(plain)))
            plain += calls(files[i][1]) if i in filt else files[i][1]
        c = pack(plain)
        for i, s in subs:
            place[i] = (len(data), s, len(c))
        data += b"zlb\x1a" + c
    for i, (n, b) in enumerate(files):
        a, s, k = place[i]
        f = (1 if i in filt else 0), (1 if i in locked else 0), comp != "none"
        g = f[0] << 4 | f[1] << 6 | f[2] << 7 if flags == 2 else f[0] << 2 | f[1] << 3 | f[2] << 4
        sl = 1 if i in elsewhere else 0
        x = u32(sl) + u32(sl) + (u32(a) if start == 4 else i64(a)) + i64(s) + i64(len(b)) + i64(k) + (hashlib.sha1(b) if digest == 20 else hashlib.sha256(b)).digest() + bytes(16)
        x += struct.pack("<H", g) + (b"\0" if rec in (75, 87) else b"") if flags == 2 else bytes([g])
        assert len(x) == rec
        recs += x
    st = lambda t: (lambda e: u32(len(e)) + e)(t.encode("utf-16-le") if unicode else t.encode("latin1"))
    many, opt = (15, 5) if ver_n >= (6, 5) else (10, 4)
    ent = b""
    for i, (n, b) in enumerate(files):
        ent += st("") + st("{app}\\" + n) + b"".join(st("") for _ in range(many - 2)) + (st("") + bytes(33) if many == 15 else b"") + bytes(20) + u32(i) + u32(0) + i64(0) + b"\xff\xff" + bytes(opt) + b"\0"
    head = st("Example 1.0") + st("Example") + b"\1\2\3" * 9 + ent + b"\5\6\7\5" * 5
    ident = f"Inno Setup Setup Data ({ver})" + (" (u)" if unicode and ver_n < (6, 3) else "")
    d0 = ident.encode().ljust(64, b"\0")
    if ver_n >= (6, 5):
        e = bytes([mode]) + bytes(48)
        d0 += u32(crc(e)) + e
    wide = ver_n >= (6, 7)
    d0 += bytes(x ^ (0x5A if mode == 2 else 0) for x in block(head, wide=wide) + block(recs, packed=rec != 85, wide=wide))

    def tab(o0, o1):
        t = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"
        t += u32(1) + u32(0) * 4 + u32(o0) + u32(o1) if table == 1 else u32(2) + i64(0) * 2 + u32(0) * 2 + i64(o0) + i64(o1) + u32(0)
        return t + u32(crc(t))
    body = b"a resource before it" + tab(0, 0)
    end = len(pe(b"\x90" * 100, body))
    o0, o1 = end + 16, end + 16 + len(d0)
    return pe(b"\x90" * 100, b"a resource before it" + tab(o0, 0 if set(elsewhere) == set(range(len(files))) else o1)) + bytes(16) + d0 + data + tail


BIG = [("big.exe", TOOL + code(70000)), *FILES]  # over 64 KB: the filter starts again
for name, a, kw in [("inno_551_zlib", ("5.5.9", 74, "zlib", FILES), {}), ("inno_551_ansi_bzip2", ("5.5.9", 74, "bzip2", FILES), dict(unicode=False)), ("inno_611_lzma2_calls", ("6.1.0", 74, "lzma2", BIG), dict(filt=(0, 1))),
                    ("inno_631_lzma", ("6.3.3", 75, "lzma", FILES), dict(filt=(0, 1))), ("inno_640_stored", ("6.4.0.1", 87, "none", FILES), dict(solid=False)), ("inno_643_lzma_single", ("6.4.3", 85, "lzma", FILES), dict(solid=False, filt=(0,))),
                    ("inno_654_lzma2", ("6.5.4", 89, "lzma2", FILES), dict(table=2)), ("inno_670_lzma2", ("6.7.0", 89, "lzma2", FILES), dict(table=2, filt=(0,)))]:
    add(name, f"Inno Setup {a[0]} installer", inno(*a, **kw, tail=bytes(1024)), a[3], carries=[0] if a[3] is BIG else [])
add("inno_locked", "Inno Setup 6.4.0.1 installer", inno("6.4.0.1", 87, "lzma2", FILES, solid=False, locked=(1,), tail=bytes(1024)), FILES, unread=[1], encrypted=1)
add("inno_slices", "Inno Setup 6.1.0 installer", inno("6.1.0", 74, "lzma2", FILES, elsewhere=(0, 1, 2, 3), tail=bytes(1024)), FILES, unread=[0, 1, 2, 3])
add("inno_full_lock", "Inno Setup 6.7.0 installer", inno("6.7.0", 89, "lzma2", FILES, mode=2, table=2, tail=bytes(1024)), None)


# ---------------------------------------------------------------- .NET single files, PyInstaller, Node.js
def bundle(major, packed):
    mark = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
    end = len(pe(code(64) + bytes(8) + mark))
    data, entries = b"", b""
    text = lambda t: bytes([len(t)]) + t.encode() if len(t) < 128 else bytes([len(t) & 127 | 128, len(t) >> 7]) + t.encode()
    for i, (n, b) in enumerate(FILES + [("d" * 150 + "/x.txt", b"")]):
        c = deflate(b) if packed and i % 2 == 0 and b else None
        data += bytes(-len(data) % 16)
        entries += i64(end + len(data)) + i64(len(b)) + (i64(len(c) if c else 0) if major >= 6 else b"") + b"\1" + text(n)
        data += c or b
    m = u32(major) + u32(0) + u32(len(FILES) + 1) + text("abcdefgh1234") + (i64(0) * 4 + i64(1) if major >= 2 else b"") + entries
    return pe(code(64) + i64(end + len(data)) + mark) + data + m


for major, packed in ((1, False), (2, False), (6, True)):
    add(f"dotnet_{major}", ".NET single-file application", bundle(major, packed), FILES + [("d" * 150 + "/x.txt", b"")], none=[4])


def pyinst():
    data, toc = b"", b""
    for n, b, pack, kind in [(FILES[0][0], TOOL, 1, b"b"), (FILES[1][0], LIB, 0, b"b"), ("base_library.zip", ZIP, 1, b"x"), ("site.pem", PEM, 0, b"x"), ("PYZ.pyz", b"PYZ\0" + bytes(40), 0, b"z"), ("main", b"code", 1, b"s")]:
        c = zlib.compress(b) if pack else b
        e = struct.pack(">IIIIBc", 0, len(data), len(c), len(b), pack, kind) + n.encode() + b"\0"
        e += bytes(-len(e) % 16)
        toc += struct.pack(">I", len(e)) + e[4:]
        data += c
    n = len(data) + len(toc) + 88
    return data + toc + b"MEI\014\013\012\013\016" + struct.pack(">IIII64s", n, len(data), len(toc), 311, b"python311.dll")


def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, x in files:
            z.writestr(zipfile.ZipInfo(n.replace("\\", "/")), x, zipfile.ZIP_DEFLATED)
    return b.getvalue()


ZIP = zipped(FILES)
add("pyinstaller", "PyInstaller application", STUB + pyinst() + bytes(20), [FILES[0], FILES[1], ("base_library.zip", ZIP), ("site.pem", PEM), ("PYZ.pyz", None), ("main", None)], unread=[4], none=[5], bytecode=1)

def pyinst_elf(w):
    """Linux: the archive is a section named pydata"""
    b, names = pyinst(), b"\0pydata\0.shstrtab\0"
    e, p, h = (64, 56, 64) if w == 8 else (52, 32, 40)
    at = e + p + 16
    sh = at + len(b) + len(names)
    seg = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, at, at, 4096) if w == 8 else struct.pack("<8I", 1, 0, 0x400000, 0x400000, at, at, 5, 4096)
    sec = lambda n, t, o, l: struct.pack("<IIQQQQIIQQ", n, t, 0, 0, o, l, 0, 0, 1, 0) if w == 8 else struct.pack("<10I", n, t, 0, 0, o, l, 0, 0, 1, 0)
    head = b"\x7fELF" + bytes([w // 4, 1, 1]) + bytes(9) + struct.pack("<HHI" + ("QQQ" if w == 8 else "III") + "IHHHHHH", 2, 62 if w == 8 else 3, 1, 0x400000 + e + p, e, sh, 0, e, p, 1, h, 3, 2)
    return head + seg + bytes(16) + b + names + bytes(h) + sec(1, 1, at, len(b)) + sec(8, 3, at + len(b), len(names))


for w in (8, 4):
    add(f"pyinstaller_elf{w * 8}", "PyInstaller application", pyinst_elf(w), [FILES[0], FILES[1], ("base_library.zip", ZIP), ("site.pem", PEM), ("PYZ.pyz", None), ("main", None)], unread=[4], none=[5], bytecode=1)
add("node_pkg", "Node.js application (pkg), its JavaScript is not read", pe(b"  var PAYLOAD_POSITION = '1536   ' | 0;") + bytes(rnd.randrange(256) for _ in range(1500)), [], unreadable=1)

# ---------------------------------------------------------------- whatever lies in the file as it is
z = zipped([("a/tool.exe", TOOL)])
e = z.rindex(b"PK\5\6")
n, size, off = struct.unpack_from("<HII", z, e + 10)
z64 = z[:e] + b"PK\6\6" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, n, n, size, off) + b"PK\6\7" + struct.pack("<IQI", 0, e, 1) + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
d = tempfile.mkdtemp()
for n, b in FILES:
    os.makedirs(os.path.dirname(os.path.join(d, n)), exist_ok=True)
    open(os.path.join(d, n), "wb").write(b)
seven = os.path.join(d, "x.7z")
subprocess.run([SZ, "a", "-mx1", "-mtm-", seven, "tool.exe", "site.pem"], cwd=d, check=True, capture_output=True)
SEVEN = open(seven, "rb").read()
with open(os.path.join(d, "x.ddf"), "w") as f:
    f.write(".Set CabinetNameTemplate=x.cab\n.Set DiskDirectoryTemplate=.\n.Set Cabinet=on\n.Set Compress=on\ntool.exe\nsite.pem\n")
subprocess.run(["makecab", "/F", "x.ddf"], cwd=d, check=True, capture_output=True)
CAB = open(os.path.join(d, "x.cab"), "rb").read()
themes = zipped([("theme.xml", NOTE)])


def carved(parts):
    """(bytes, extension or None) -> the bytes together and the members, for a program of 1024 + ... bytes"""
    o, m = b"", []
    for b, ext in parts:
        if ext:
            m.append([len(o), ext, b])
        o += b
    return o, m


o, m = carved([(b"MSCF or PK\3\4 or 7z\xbc\xaf in a text, MZ too. " * 9, None), (ZIP, "zip"), (b"\0" * 7, None), (z64, "zip"), (TOOL, "exe"), (SEVEN, "7z"), (LIB, "dll"), (CAB, "cab"), (themes, "zip")])
add("carved_behind", "", STUB + o, [(f"at_0x{len(STUB) + a:X}.{x}", b) for a, x, b in m], none=[len(m) - 1], archive=[i for i, x in enumerate(m) if x[1] in ("zip", "7z", "cab")])
o, m = carved([(bytes(70000), None), (b"..", None), (CAB, "cab"), (LIB, "dll"), (b"end", None)])
p = pe(code(600), o)
add("carved_resource", "", p, [(f"at_0x{0x600 + a:X}.{x}", b) for a, x, b in m], archive=[0])
t = io.BytesIO()
with tarfile.open(fileobj=t, mode="w", format=tarfile.USTAR_FORMAT) as tf:
    for n, b in FILES:
        i = tarfile.TarInfo(n.replace("\\", "/"))
        i.size = len(b)
        tf.addfile(i, io.BytesIO(b))
TAR = t.getvalue()
GZ = gzip.compress(TAR, mtime=0)
add("tar_behind", "", STUB + TAR, [(f"at_0x{len(STUB):X}.tar", TAR)], archive=[0])
sh = b"#!/bin/sh\n" + b"".join(b"echo 'line %d of an installer'\n" % i for i in range(60)) + b"exit 0\n"
add("script_gz", "Self-extracting shell script", sh + GZ, [("payload.gz", GZ)], archive=[0], script=1)
add("script_zip", "Self-extracting shell script", b"#!/usr/bin/env python3\n" + ZIP, [("payload.zip", ZIP)], archive=[0], script=1)
elf = b"\x7fELF\2\1\1" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 64, 0, 0) + struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 900, 900, 4096) + code(780)
add("elf_behind", "", elf + GZ, [(f"at_0x{len(elf):X}.gz", GZ)], archive=[0])
add("script_elf", "Self-extracting shell script", sh + elf + TAR, [("program", elf + TAR)], script=1, carries=[0])

# managed resources, from Microsoft's own compiler
open(os.path.join(d, "costura.lib.dll.compressed"), "wb").write(deflate(LIB))
open(os.path.join(d, "pad.bin"), "wb").write(bytes(rnd.randrange(256) for _ in range(101 * 1024)) if False else bytes(104 * 1024 + 5))
open(os.path.join(d, "a.cs"), "w").write("class A { static void Main() { } }")
r = subprocess.run([r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo", "/out:net.exe", "/resource:costura.lib.dll.compressed", "/resource:note.txt", "/resource:pad.bin", "/resource:tool.exe", "a.cs"], cwd=d, capture_output=True)
net = open(os.path.join(d, "net.exe"), "rb").read()
a, b = net.index(deflate(LIB)), net.index(TOOL)
add("managed", "", net, [(f"resource_0x{a:X}.dll", LIB), (f"resource_0x{b:X}.exe", TOOL)])

if len(sys.argv) > 3:  # keep the files, to look at them with other tools
    for s in S:
        open(os.path.join(sys.argv[3], s[0] + ".bin"), "wb").write(s[2])

# ---------------------------------------------------------------- 7-Zip must agree about NSIS
bad = 0
for name, what, data, members, more in S:
    if not name.startswith("nsis") or "stored" in name and "deflate" in name:  # 7-Zip does not read a block that DEFLATE only stores
        continue
    p, q = os.path.join(d, "n.exe"), os.path.join(d, "out")
    open(p, "wb").write(data)
    subprocess.run([SZ, "x", "-y", "-aou", "-tnsis", "-o" + q, p], capture_output=True)
    got = {}
    for dr, ds, fs in os.walk(q, topdown=False):
        for f in fs:
            f = os.path.join(dr, f)
            rel = os.path.relpath(f, q).replace("$INSTDIR\\", "")
            if rel != "[NSIS].nsi":
                got[rel] = open(f, "rb").read()
            os.remove(f)
        os.rmdir(dr)
    if got != dict(members):
        bad += 1
        print(name, "7-Zip sees something else:", {k: len(v) for k, v in got.items()}, {k: len(v) for k, v in members})
print(sum(s[0].startswith("nsis") and "deflate_stored" not in s[0] for s in S), "NSIS files given to 7-Zip,", bad, "differ")

with open(OUT, "w", newline="\n") as f:
    f.write("/* Written by tools/gen_carrier_data.py. Do not edit. The files are stored as raw DEFLATE streams. */\n#include <stdint.h>\n")
    f.write("typedef struct carried { const char *name; uint32_t kind, size, crc; uint8_t carries; } carried; /* kind: qs_zip_kind */\n")
    for i, (name, what, data, members, more) in enumerate(S):
        c = deflate(data)
        f.write(f"static const uint8_t Z{i}[] = {{{','.join(map(str, c))}}};\n")
        rows = []
        for k, (n, b) in enumerate(members or []):
            ext = n.rsplit(".", 1)[-1]
            kind = 6 if k in more.get("unread", ()) else 0 if k in more.get("none", ()) else 3 if k in more.get("archive", ()) or ext == "zip" else KIND.get(ext, 2)
            shown = n.replace("\\", "\\\\")
            rows.append(f'{{"{shown}",{kind},{len(b or b"")},{crc(b or b"")}u,{int(k in more.get("carries", ()))}}}')
        f.write(f"static const carried M{i}[] = {{{','.join(rows) or '{0}'}}};\n")
    f.write("static const struct { const char *name, *what; const uint8_t *z; uint32_t zn, n; const carried *m; int members, encrypted, bytecode, script, unreadable; } CARRIERS[] = {\n")
    for i, (name, what, data, members, more) in enumerate(S):
        unread = more.get("unreadable", len(more.get("unread", ())))
        f.write(f'    {{"{name}","{what}",Z{i},sizeof Z{i},{len(data)},M{i},{-1 if members is None else len(members)},{more.get("encrypted", 0)},{more.get("bytecode", 0)},{more.get("script", 0)},{unread}}},\n')
    f.write("};\n")
print(len(S), "files,", sum(len(s[2]) for s in S), "bytes,", os.path.getsize(OUT), "bytes of header")
sys.exit(bad != 0)
