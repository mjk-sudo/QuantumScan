"""Generate hand-crafted PE test files and their expected parser results (M1_PLAN T3).

Pure standard library; never executes anything. Usage:  python -I make_test_pe.py OUT_DIR

Every layout offset used here is in docs/sources.md section 1 (PE Format + SDK compiler check).
Expected results are written BY HAND per case: they are not computed from the parser's
logic, so a parser bug can't hide behind an identical bug here.

Manifest lines (whitespace separated, '#' comments):
  case <name> <OUTCOME> <REASON> <ANOMALIES|-> <overlay_offset_hex|->
  map  <name> <rva_hex> <file_off_hex|-> <RC> <FLAGS|->
  omap <name> <file_off_hex> <rva_hex|-> <section|-> <RC> <FLAGS|->
  tables <name>     (T4: <name>.tables holds the expected qs_pe_tables_dump output)
  pdata <name>      (T5: <name>.pdata, expected qs_pe_pdata_dump output)
  security <name>   (T5: <name>.security, expected qs_pe_security_dump output)
  pack <name> <imports> <sigs> <OUTCOME> <INDICATORS|-> <tls_callbacks> <entropy0_milli>   (T7)
FLAGS: FILE RVA HDR SEC ZERO OVL GAP AMB joined by '|'.
"""
import hashlib
import math
import os
import struct
import sys

TEXT = 0x60000020  # CNT_CODE | MEM_EXECUTE | MEM_READ (sources.md section 1)
DATA = 0xC0000040  # CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
RDATA = 0x40000040  # CNT_INITIALIZED_DATA | MEM_READ


class Buf:
    def __init__(self):
        self.b = bytearray()

    def put(self, off, data):
        end = off + len(data)
        if end > len(self.b):
            self.b.extend(b"\0" * (end - len(self.b)))
        self.b[off:end] = data


def sec(name, va, vsize, raw_ptr, raw_size, chars=TEXT, fill=None):
    return dict(name=name, va=va, vsize=vsize, raw_ptr=raw_ptr, raw_size=raw_size, chars=chars, fill=fill)


def build(sections=(), machine=0x8664, magic=0x20B, e_lfanew=0x80, opt_size=None, num_rva=16,
          size_of_headers=0x400, dirs=None, overlay=b"", nsec=None, sig=b"PE\0\0",
          sect_align=0x1000, file_align=0x200, pad_headers=True):
    pe32 = machine == 0x14C and magic == 0x10B  # IMAGE_OPTIONAL_HEADER32 layout (SPEC D32)
    if opt_size is None:
        opt_size = 224 if pe32 else 240
    f = Buf()
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    f.put(0, dos)
    f.put(e_lfanew, sig)
    coff = e_lfanew + 4
    n = len(sections) if nsec is None else nsec
    # Machine, NumberOfSections, TimeDateStamp, PointerToSymbolTable, NumberOfSymbols,
    # SizeOfOptionalHeader, Characteristics (0x0022 = EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE)
    f.put(coff, struct.pack("<HHIIIHH", machine, n, 0, 0, 0, opt_size, 0x0022))
    opt = coff + 20
    o = bytearray(240)
    struct.pack_into("<H", o, 0, magic)
    struct.pack_into("<I", o, 16, sections[0]["va"] if sections else 0)  # AddressOfEntryPoint
    if pe32:
        struct.pack_into("<I", o, 28, 0x400000)  # ImageBase
    else:
        struct.pack_into("<Q", o, 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", o, 32, sect_align)
    struct.pack_into("<I", o, 36, file_align)
    img = max([s["va"] + max(s["vsize"], s["raw_size"]) for s in sections] + [size_of_headers])
    struct.pack_into("<I", o, 56, min(img, 0xFFFFFFFF))  # SizeOfImage (not validated)
    struct.pack_into("<I", o, 60, size_of_headers)
    struct.pack_into("<I", o, 92 if pe32 else 108, num_rva)
    for i, (va, size) in (dirs or {}).items():
        struct.pack_into("<II", o, (96 if pe32 else 112) + 8 * i, va, size)
    f.put(opt, bytes(o[:opt_size]))
    tab = opt + opt_size
    for i, s in enumerate(sections):
        f.put(tab + 40 * i, struct.pack("<8sIIIIIIHHI", s["name"].encode(), s["vsize"], s["va"],
                                        s["raw_size"], s["raw_ptr"], 0, 0, 0, 0, s["chars"]))
    if pad_headers and len(f.b) < size_of_headers:
        f.put(size_of_headers - 1, b"\0")
    for i, s in enumerate(sections):
        if s["raw_size"] and s["raw_size"] < 0x10000000:
            data = s["fill"] if s["fill"] is not None else bytes(((j * 7 + i) & 0xFF) for j in range(s["raw_size"]))
            f.put(s["raw_ptr"], data[: s["raw_size"]])
    if overlay:
        f.put(len(f.b), overlay)
    return f.b


def patch(b, off, fmt, *vals):
    b = bytearray(b)
    struct.pack_into(fmt, b, off, *vals)
    return b


def load_config(size, chpe, total=328):
    lc = bytearray(total)
    struct.pack_into("<I", lc, 0, size)
    struct.pack_into("<Q", lc, 200, chpe)
    return bytes(lc)


def clr_pe():
    """A minimal .NET image (SPEC D33; ECMA-335 II.24.2, II.25.3.3): CLI header at 0x1000 (file 0x400),
    metadata at 0x1050 (file 0x450) with #~ at +64 and #Strings at +132; 4 TypeRef rows (see test_pe_clr.c)."""
    heap, idx = bytearray(b"\0"), {}
    for t in ("m.exe", "System.Security.Cryptography", "RSA", "ECDiffieHellmanCng", "System", "String"):
        idx[t] = len(heap)
        heap += t.encode() + b"\0"
    heap += b"\0" * (-len(heap) % 4)
    ssc = idx["System.Security.Cryptography"]
    tables = struct.pack("<IBBBBQQII", 0, 2, 0, 0, 1, 3, 0, 1, 4)  # Valid = Module | TypeRef; 1 and 4 rows
    tables += struct.pack("<HHHHH", 0, idx["m.exe"], 1, 0, 0)
    for name, ns in ((idx["RSA"], ssc), (idx["ECDiffieHellmanCng"], ssc), (idx["String"], idx["System"]), (0xFFF0, 0)):
        tables += struct.pack("<HHH", 0, name, ns)
    tables += b"\0" * (-len(tables) % 4)
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, 12) + b"v4.0.30319\0\0" + struct.pack("<HH", 0, 2)
    root += struct.pack("<II", 64, len(tables)) + b"#~\0\0" + struct.pack("<II", 64 + len(tables), len(heap)) + b"#Strings\0\0\0\0"
    assert len(root) == 64 and len(tables) == 68
    md = root + tables + bytes(heap)
    text = bytearray(0x200)
    struct.pack_into("<IHHIII", text, 0, 72, 2, 5, 0x1050, len(md), 1)
    text[0x50:0x50 + len(md)] = md
    return build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, bytes(text))], machine=0x14C, magic=0x10B,
                 dirs={14: (0x1000, 72)})


def clr_defs_pe():
    """A .NET image that defines types itself (SPEC D47): see test_analyze.c clr_defs()."""
    types = [("My", "App", ["2802000006" "2A"]), ("Pre.Org.Test.Crypto", "RsaEngine", ["2A"]), ("Org.Test.Crypto", "Dh", ["2803000006" "2A"]),
             ("Org.Test.Crypto", "Empty", [None]), ("System.Test", "Sys", ["2A"]), ("XOrg.Test.Crypto", "Near", ["2A"]), ("Org.Test.Crypto", "Dh", ["2A"])]
    heap, idx = bytearray(b"\0"), {}
    for t in ["m.exe", "String", "System", "Run"] + [s for a, b, _ in types for s in (a, b)]:
        if t not in idx:
            idx[t] = len(heap)
            heap += t.encode() + b"\0"
    heap += b"\0" * (-len(heap) % 4)
    text, at, defs, methods = bytearray(0x400), 0x60, b"", b""
    for a, b, bodies in types:
        defs += struct.pack("<IHHHHH", 0, idx[b], idx[a], 0, 1, len(methods) // 14 + 1)
        for il in bodies:
            rva = 0
            if il:
                code = bytes.fromhex(il)
                text[at] = len(code) << 2 | 2
                text[at + 1:at + 1 + len(code)] = code
                rva = 0x1000 + at
                at += 1 + len(code)
            methods += struct.pack("<IHHHHH", rva, 0, 0, idx["Run"], 0, 1)
    tables = struct.pack("<IBBBBQQIIII", 0, 2, 0, 0, 1, 1 | 2 | 4 | 1 << 6, 0, 1, 1, len(types), len(methods) // 14)
    tables += struct.pack("<HHHHH", 0, idx["m.exe"], 1, 0, 0) + struct.pack("<HHH", 0, idx["String"], idx["System"]) + defs + methods
    tables += b"\0" * (-len(tables) % 4)
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, 12) + b"v4.0.30319\0\0" + struct.pack("<HH", 0, 2)
    root += struct.pack("<II", 64, len(tables)) + b"#~\0\0" + struct.pack("<II", 64 + len(tables), len(heap)) + b"#Strings\0\0\0\0"
    md = root + tables + bytes(heap)
    struct.pack_into("<IHHIII", text, 0, 72, 2, 5, 0x10A0, len(md), 1)
    assert at <= 0xA0 and 0xA0 + len(md) <= 0x400
    text[0xA0:0xA0 + len(md)] = md
    return build([sec(".text", 0x1000, 0x400, 0x400, 0x400, TEXT, bytes(text))], machine=0x14C, magic=0x10B, dirs={14: (0x1000, 72)})


def key_locked_pe():
    """SPEC D48: base points as public keys (SEC 2 v2 2.4.1, RFC 5639 3.4) and encrypted objects whose "ciphertext" is filler"""
    def tlv(t, *c):
        c = b"".join(c); n = len(c)
        return bytes([t]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n])) + c
    def spki(oid, g): return tlv(0x30, tlv(0x30, bytes.fromhex("06072a8648ce3d0201"), tlv(6, bytes.fromhex(oid))), tlv(3, b"\0\4" + bytes.fromhex(g)))
    k1 = spki("2b8104000a", "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")
    bp = spki("2b2403030208010107", "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997")
    pk = bytes.fromhex("2a864886f70d01")
    enc = tlv(0x30, tlv(0x30, tlv(6, pk + b"\5\3"), tlv(0x30, tlv(4, b"saltsalt"), tlv(2, b"\5"))), tlv(4, b"\x5A" * 64))
    pfx = tlv(0x30, tlv(2, b"\3"), tlv(0x30, tlv(6, pk + b"\7\1"), tlv(0xA0, tlv(4, tlv(0x30, b"\5\0" * 40)))))
    pem = (b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-CBC,0011223344556677\n\n" + b"d3d3" * 16
           + b"\n-----END RSA PRIVATE KEY-----\n")
    return build([sec(".text", 0x1000, 0x200, 0x200, 0x200)]) + b"\0\0".join([b"", k1, bp, enc, pfx, pem, b""])

def key_pe():
    """RSA key objects in the overlay of a small image (SPEC D36; RFC 8017 A.1, RFC 5280 4.1, bcrypt.h,
    StrongName.h). The moduli are made-up odd numbers: no real key. Layout: see test_analyze.c keys()."""
    import base64
    def tlv(t, *c):
        c = b"".join(c)
        n = len(c)
        return bytes([t]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big")) + c
    def num(bits, seed):
        r = b"".join(hashlib.sha256(bytes([seed, i])).digest() for i in range(bits // 256 + 1))[:bits // 8]
        return bytes([r[0] | 0x80]) + r[1:-1] + bytes([r[-1] | 1])
    def pub(bits, seed): return tlv(0x30, tlv(2, b"\0" + num(bits, seed)), tlv(2, b"\1\0\1"))
    alg = tlv(0x30, bytes.fromhex("06092a864886f70d010101"), b"\5\0")
    def cert(bits, seed):
        spki = tlv(0x30, alg, tlv(3, b"\0" + pub(bits, seed)))
        nm = tlv(0x30, tlv(0x31, tlv(0x30, bytes.fromhex("0603550403"), tlv(0x0C, b"test"))))
        val = tlv(0x30, tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z"))
        sa = tlv(0x30, bytes.fromhex("06092a864886f70d01010b"), b"\5\0")
        return tlv(0x30, tlv(0x30, tlv(0xA0, tlv(2, b"\2")), tlv(2, b"\1"), sa, nm, val, nm, spki), sa, tlv(3, b"\0" + num(bits, 99)))
    priv = tlv(0x30, tlv(2, b"\0"), tlv(2, b"\0" + num(2048, 5)), tlv(2, b"\1\0\1"), tlv(2, b"\0" + num(1024, 6)),
               *[tlv(2, b"\0" + num(512, 7 + i)) for i in range(5)])
    cng = b"RSA1" + struct.pack("<5I", 2048, 3, 256, 0, 0) + b"\1\0\1" + num(2048, 20)
    blob = bytes.fromhex("0602000000240000") + b"RSA1" + struct.pack("<2I", 1024, 65537) + num(1024, 21)[::-1]
    strong = struct.pack("<3I", 0x2400, 0x8004, len(blob)) + blob
    b64 = base64.encodebytes(tlv(0x30, alg, tlv(3, b"\0" + pub(4096, 22))))
    pem = b"-----BEGIN PUBLIC KEY-----\n" + b64 + b"-----END PUBLIC KEY-----"
    b = build([sec(".text", 0x1000, 0x200, 0x200, 0x200)])
    return b + b"\0\0".join([b"", cert(2048, 1), cert(2048, 2), cng, priv, strong, pem, b""])


def lc32_pe(size, chpe):  # 32-bit load config: CHPEMetadataPointer at 124
    rd = bytearray(0x200)
    struct.pack_into("<I", rd, 0, size)
    struct.pack_into("<I", rd, 124, chpe)
    return build([sec(".text", 0x1000, 0x180, 0x400, 0x200), sec(".rdata", 0x2000, 0x200, 0x600, 0x200, RDATA, bytes(rd))],
                 machine=0x14C, magic=0x10B, dirs={10: (0x2000, 0xC0)})


def lc_pe(size, chpe, lc_at=0, dir_rva=None, dir_size=328, rdata_raw=0x200):
    # Load config placed at .rdata + lc_at; bytes past the section end are cut off.
    rd = bytearray(rdata_raw)
    lc = load_config(size, chpe)
    end = min(len(rd), lc_at + len(lc))
    rd[lc_at:end] = lc[: end - lc_at]
    return build([sec(".text", 0x1000, 0x180, 0x400, 0x200),
                  sec(".rdata", 0x2000, rdata_raw, 0x600, rdata_raw, RDATA, bytes(rd))],
                 dirs={10: (0x2000 + lc_at if dir_rva is None else dir_rva, dir_size)})


# --- T4 tables (docs/sources.md section 2) ------------------------------------------------
# Every table case has .text at 0x1000 (executable, raw 0x400) and .rdata at R = 0x2000
# (raw 0x600, 0x1000 bytes). Offsets below are relative to R. Expected dump lines are
# written by hand (format: src/pe/pe_dump.c).
R = 0x2000
ORD = 0x8000000000000000


class RD:
    def __init__(self, size=0x1000):
        self.b = bytearray(size)

    def u16(self, off, v): struct.pack_into("<H", self.b, off, v)
    def u32(self, off, v): struct.pack_into("<I", self.b, off, v)
    def u64(self, off, v): struct.pack_into("<Q", self.b, off, v)

    def s(self, off, text):  # no NUL written: the buffer is zero unless the string ends at the end
        d = text.encode("latin-1")
        self.b[off:off + len(d)] = d

    def hn(self, off, hint, name):
        self.u16(off, hint)
        self.s(off + 2, name)

    def imp(self, off, ilt, name, iat, ts=0):
        struct.pack_into("<IIIII", self.b, off, ilt, ts, 0, name, iat)

    def thunks(self, off, vals):
        for i, v in enumerate(vals):
            self.u64(off + 8 * i, v)

    def thunks32(self, off, vals):
        for i, v in enumerate(vals):
            self.u32(off + 4 * i, v)

    def delay(self, off, attr, name, modh, iat, int_, ts=0):
        struct.pack_into("<IIIIIIII", self.b, off, attr, name, modh, iat, int_, 0, 0, ts)


def tpe(rd, dirs, vsize=None, overlay=b"", **kw):
    return build([sec(".text", 0x1000, 0x200, 0x400, 0x200),
                  sec(".rdata", R, vsize or len(rd.b), 0x600, len(rd.b), RDATA, bytes(rd.b))], dirs=dirs,
                 overlay=overlay, **kw)


ABSENT = {
    "imports": ["imports status=ABSENT reason=NONE flags=- modules=0"],
    "delay": ["delay status=ABSENT reason=NONE flags=- modules=0"],
    "bound": ["bound status=ABSENT reason=NONE flags=- entries=0"],
    "exports": ["exports status=ABSENT reason=NONE flags=- name=- name_reason=NONE base=0 functions=0 names=0 entries=0"],
}


def expect(**parts):
    out = []
    for key in ("imports", "delay", "bound", "exports"):
        out += parts.get(key, ABSENT[key])
    return out


def table_cases():
    """Returns [(name, bytes, expected_lines)]."""
    cs = []

    # imp_basic: two modules (one an API-set contract name), name + ordinal imports
    rd = RD()
    rd.imp(0x00, R + 0x100, R + 0x300, R + 0x200)
    rd.imp(0x14, R + 0x140, R + 0x320, R + 0x240)
    rd.thunks(0x100, [R + 0x400, ORD | 7, R + 0x420, 0]); rd.thunks(0x200, [R + 0x400, ORD | 7, R + 0x420, 0])
    rd.thunks(0x140, [R + 0x440, 0]); rd.thunks(0x240, [R + 0x440, 0])
    rd.s(0x300, "KERNEL32.dll"); rd.s(0x320, "api-ms-win-core-synch-l1-2-0.dll")
    rd.hn(0x400, 0x12, "CreateFileW"); rd.hn(0x420, 0, "ExitProcess"); rd.hn(0x440, 5, "Sleep")
    cs.append(("tbl_imp_basic", tpe(rd, {1: (R, 0x3C)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=2",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=- name="KERNEL32.dll" name_reason=NONE entries=3',
        '  imp 0 name="CreateFileW" hint=0x12 slot=0x2200 reason=NONE flags=-',
        "  imp 1 ord=7 slot=0x2208 reason=NONE flags=BY_ORDINAL",
        '  imp 2 name="ExitProcess" hint=0x0 slot=0x2210 reason=NONE flags=-',
        'mod IMPORT 1 status=ANALYZED reason=NONE flags=API_SET name="api-ms-win-core-synch-l1-2-0.dll" name_reason=NONE entries=1',
        '  imp 0 name="Sleep" hint=0x5 slot=0x2240 reason=NONE flags=-',
    ])))

    # imp32: a 32-bit image: 4-byte thunks, ordinal flag in bit 31, slots 4 bytes apart; delay-load too
    rd = RD()
    rd.imp(0x00, R + 0x100, R + 0x300, R + 0x200)
    rd.thunks32(0x100, [R + 0x400, 0x80000007, 0x80010009, R + 0x420, 0])
    rd.s(0x300, "KERNEL32.dll"); rd.hn(0x400, 0x12, "CreateFileW"); rd.hn(0x420, 0, "ExitProcess")
    rd.delay(0x80, 1, R + 0x340, 0, R + 0x280, R + 0x180)
    rd.thunks32(0x180, [R + 0x440, 0]); rd.s(0x340, "bcrypt.dll"); rd.hn(0x440, 5, "BCryptSignHash")
    cs.append(("tbl_imp32", tpe(rd, {1: (R, 0x28), 13: (R + 0x80, 0x40)}, machine=0x14C, magic=0x10B), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=1",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=- name="KERNEL32.dll" name_reason=NONE entries=4',
        '  imp 0 name="CreateFileW" hint=0x12 slot=0x2200 reason=NONE flags=-',
        "  imp 1 ord=7 slot=0x2204 reason=NONE flags=BY_ORDINAL",
        "  imp 2 ord=9 slot=0x2208 reason=NONE flags=BY_ORDINAL|ORDINAL_RESERVED",
        '  imp 3 name="ExitProcess" hint=0x0 slot=0x220C reason=NONE flags=-',
    ], delay=[
        "delay status=ANALYZED reason=NONE flags=- modules=1",
        'mod DELAY 0 status=ANALYZED reason=NONE flags=- name="bcrypt.dll" name_reason=NONE entries=1',
        '  imp 0 name="BCryptSignHash" hint=0x5 slot=0x2280 reason=NONE flags=-',
    ])))

    # imp_variants: no ILT; bound IAT without ILT; no thunks; bad names and thunks; unmapped ILT.
    # Directory Size covers only the first descriptor.
    rd = RD()
    rd.imp(0x00, 0, R + 0x300, R + 0x200)
    rd.imp(0x14, 0, R + 0x310, R + 0x220, ts=0xFFFFFFFF)
    rd.imp(0x28, 0, R + 0x320, 0)
    rd.imp(0x3C, R + 0x100, 0x9000, R + 0x240)
    rd.imp(0x50, 0x9000, R + 0x330, 0)
    rd.thunks(0x200, [R + 0x400, 0])
    rd.thunks(0x100, [0x9000, 0x0000000100000400, 0x8000000000010007, 0])
    rd.s(0x300, "NOILT.dll"); rd.s(0x310, "BOUND.dll"); rd.s(0x320, "NONE.dll"); rd.s(0x330, "BADILT.dll")
    rd.hn(0x400, 1, "FromIat")
    cs.append(("tbl_imp_variants", tpe(rd, {1: (R, 0x14)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=PAST_DIR_SIZE modules=5",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=ILT_ABSENT name="NOILT.dll" name_reason=NONE entries=1',
        '  imp 0 name="FromIat" hint=0x1 slot=0x2200 reason=NONE flags=-',
        'mod IMPORT 1 status=UNSUPPORTED reason=BOUND_IAT_NO_ILT flags=- name="BOUND.dll" name_reason=NONE entries=0',
        'mod IMPORT 2 status=MALFORMED reason=NO_THUNKS flags=- name="NONE.dll" name_reason=NONE entries=0',
        "mod IMPORT 3 status=ANALYZED reason=NONE flags=- name=- name_reason=NAME_UNMAPPED entries=3",
        "  imp 0 name=- hint=0x0 slot=0x2240 reason=HINTNAME_UNMAPPED flags=-",
        "  imp 1 name=- hint=0x0 slot=0x2248 reason=THUNK_RESERVED_BITS flags=-",
        "  imp 2 ord=7 slot=0x2250 reason=NONE flags=BY_ORDINAL|ORDINAL_RESERVED",
        'mod IMPORT 4 status=MALFORMED reason=THUNKS_UNMAPPED flags=- name="BADILT.dll" name_reason=NONE entries=0',
    ])))

    # descriptor table runs off the end of .rdata after two descriptors (no terminator)
    rd = RD()
    rd.imp(0xFD8, R + 0x100, R + 0x300, R + 0x200)
    rd.imp(0xFEC, R + 0x140, R + 0x310, R + 0x240)
    rd.thunks(0x100, [R + 0x400, 0]); rd.thunks(0x140, [ORD | 1, 0])
    rd.s(0x300, "A.dll"); rd.s(0x310, "B.dll"); rd.hn(0x400, 0, "fa")
    cs.append(("tbl_imp_desc_truncated", tpe(rd, {1: (R + 0xFD8, 0x28)}), expect(imports=[
        "imports status=MALFORMED reason=DESC_TRUNCATED flags=- modules=2",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=- name="A.dll" name_reason=NONE entries=1',
        '  imp 0 name="fa" hint=0x0 slot=0x2200 reason=NONE flags=-',
        'mod IMPORT 1 status=ANALYZED reason=NONE flags=- name="B.dll" name_reason=NONE entries=1',
        "  imp 0 ord=1 slot=0x2240 reason=NONE flags=BY_ORDINAL",
    ])))

    # boundaries: bit 31 alone set in a name thunk; ordinal 0xFFFF; "ext-" upper case is an
    # API-set name (case-insensitive); "apisetlike.dll" is not
    rd = RD()
    rd.imp(0x00, R + 0x100, R + 0x300, R + 0x200)
    rd.imp(0x14, R + 0x140, R + 0x340, 0)
    rd.thunks(0x100, [0x0000000080000400, ORD | 0xFFFF, 0])
    rd.s(0x300, "EXT-MS-WIN-TEST-L1-1-0.dll"); rd.s(0x340, "apisetlike.dll")
    cs.append(("tbl_imp_boundaries", tpe(rd, {1: (R, 0x3C)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=2",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=API_SET name="EXT-MS-WIN-TEST-L1-1-0.dll" name_reason=NONE entries=2',
        "  imp 0 name=- hint=0x0 slot=0x2200 reason=THUNK_RESERVED_BITS flags=-",
        "  imp 1 ord=65535 slot=0x2208 reason=NONE flags=BY_ORDINAL",
        'mod IMPORT 1 status=ANALYZED reason=NONE flags=- name="apisetlike.dll" name_reason=NONE entries=0',
    ])))

    cs.append(("tbl_imp_dir_unmapped", tpe(RD(), {1: (0x9000, 0x28)}), expect(imports=[
        "imports status=MALFORMED reason=DIR_UNMAPPED flags=- modules=0"])))
    cs.append(("tbl_imp_dir_size0", tpe(RD(), {1: (R, 0)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=DIR_SIZE_ZERO modules=0"])))

    # thunk array ends exactly at the end of .rdata's file bytes, no 0 entry in the file:
    # without zero fill it is unterminated; with VirtualSize 0x2000 the zero fill terminates it
    rd = RD()
    rd.imp(0x00, R + 0xFF0, R + 0x300, 0)
    rd.thunks(0xFF0, [R + 0x400, ORD | 2])
    rd.s(0x300, "END.dll"); rd.hn(0x400, 3, "x")
    end_entries = ['  imp 0 name="x" hint=0x3 slot=- reason=NONE flags=-',
                   "  imp 1 ord=2 slot=- reason=NONE flags=BY_ORDINAL"]
    cs.append(("tbl_imp_thunks_at_end", tpe(rd, {1: (R, 0x28)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=1",
        'mod IMPORT 0 status=MALFORMED reason=THUNKS_UNTERMINATED flags=- name="END.dll" name_reason=NONE entries=2',
    ] + end_entries)))
    cs.append(("tbl_imp_thunks_zero_fill", tpe(rd, {1: (R, 0x28)}, vsize=0x2000), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=1",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=- name="END.dll" name_reason=NONE entries=2',
    ] + end_entries)))

    # module names at the end of .rdata's file bytes, and one starting past them
    rd = RD()
    rd.imp(0x00, R + 0x100, R + 0xFF0, 0)
    rd.imp(0x14, R + 0x100, R + 0x1800, 0)
    rd.s(0xFF0, "SIXTEENCHARSNAME")
    cs.append(("tbl_imp_names_at_end", tpe(rd, {1: (R, 0x3C)}), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=2",
        "mod IMPORT 0 status=ANALYZED reason=NONE flags=- name=- name_reason=NAME_UNTERMINATED entries=0",
        "mod IMPORT 1 status=ANALYZED reason=NONE flags=- name=- name_reason=NAME_UNMAPPED entries=0",
    ])))
    cs.append(("tbl_imp_names_zero_fill", tpe(rd, {1: (R, 0x3C)}, vsize=0x2000), expect(imports=[
        "imports status=ANALYZED reason=NONE flags=- modules=2",
        'mod IMPORT 0 status=ANALYZED reason=NONE flags=NAME_IN_ZERO_FILL name="SIXTEENCHARSNAME" name_reason=NONE entries=0',
        'mod IMPORT 1 status=ANALYZED reason=NONE flags=NAME_IN_ZERO_FILL name="" name_reason=NONE entries=0',
    ])))

    # delay imports: RVA form, old VA form, reserved attribute bits, missing INT
    rd = RD()
    rd.delay(0x00, 1, R + 0x300, R + 0x500, R + 0x200, R + 0x100)
    rd.delay(0x20, 0, R + 0x320, R + 0x508, R + 0x220, R + 0x140)
    rd.delay(0x40, 3, R + 0x330, R + 0x510, R + 0x240, R + 0x160)
    rd.delay(0x60, 1, R + 0x340, R + 0x518, R + 0x260, 0)
    rd.thunks(0x100, [R + 0x400, ORD | 5, 0]); rd.thunks(0x160, [ORD | 9, 0])
    rd.s(0x300, "bcryptPrimitives.dll"); rd.s(0x320, "OLD.dll"); rd.s(0x330, "RES.dll"); rd.s(0x340, "NOINT.dll")
    rd.hn(0x400, 2, "GetHashInterface")
    cs.append(("tbl_delay_mixed", tpe(rd, {13: (R, 0xA0)}), expect(delay=[
        "delay status=ANALYZED reason=NONE flags=- modules=4",
        'mod DELAY 0 status=ANALYZED reason=NONE flags=- name="bcryptPrimitives.dll" name_reason=NONE entries=2',
        '  imp 0 name="GetHashInterface" hint=0x2 slot=0x2200 reason=NONE flags=-',
        "  imp 1 ord=5 slot=0x2208 reason=NONE flags=BY_ORDINAL",
        "mod DELAY 1 status=UNSUPPORTED reason=DELAY_VA_FORM flags=- name=- name_reason=NONE entries=0",
        'mod DELAY 2 status=ANALYZED reason=NONE flags=ATTR_RESERVED_BITS name="RES.dll" name_reason=NONE entries=1',
        "  imp 0 ord=9 slot=0x2240 reason=NONE flags=BY_ORDINAL",
        'mod DELAY 3 status=MALFORMED reason=NO_THUNKS flags=- name="NOINT.dll" name_reason=NONE entries=0',
    ])))

    # bound imports: recorded raw only
    rd = RD()
    struct.pack_into("<IHH", rd.b, 0x00, 0x11111111, 0x18, 1)
    struct.pack_into("<IHH", rd.b, 0x08, 0x22222222, 0x24, 0)
    struct.pack_into("<IHH", rd.b, 0x10, 0x33333333, 0x30, 0)
    cs.append(("tbl_bound_basic", tpe(rd, {11: (R, 0x20)}), expect(bound=[
        "bound status=ANALYZED reason=NONE flags=- entries=3",
        "bnd desc ts=0x11111111 omn=0x18 n=0x1",
        "bnd fwd ts=0x22222222 omn=0x24 n=0x0",
        "bnd desc ts=0x33333333 omn=0x30 n=0x0",
    ])))
    rd = RD()
    struct.pack_into("<IHH", rd.b, 0x00, 0x44444444, 0x10, 2)
    cs.append(("tbl_bound_refs_past_size", tpe(rd, {11: (R, 8)}), expect(bound=[
        "bound status=MALFORMED reason=DESC_TRUNCATED flags=- entries=1",
        "bnd desc ts=0x44444444 omn=0x10 n=0x2",
    ])))

    # exports: code, forwarder, unused slot, data, unnamed
    def expdir(rd, off, name, base, nfun, nnames, eat, names, ords):
        struct.pack_into("<IIHHIIIIIII", rd.b, off, 0, 0, 0, 0, name, base, nfun, nnames, eat, names, ords)

    rd = RD()
    expdir(rd, 0, R + 0x300, 5, 5, 3, R + 0x40, R + 0x60, R + 0x80)
    for i, v in enumerate([0x1010, R + 0x100, 0, R + 0x800, 0x1020]):
        rd.u32(0x40 + 4 * i, v)
    for i, v in enumerate([R + 0x320, R + 0x330, R + 0x340]):
        rd.u32(0x60 + 4 * i, v)
    for i, v in enumerate([0, 1, 3]):
        rd.u16(0x80 + 2 * i, v)
    rd.s(0x100, "NTDLL.RtlFoo"); rd.s(0x300, "test.dll")
    rd.s(0x320, "Alpha"); rd.s(0x330, "Beta"); rd.s(0x340, "Gamma")
    cs.append(("tbl_exp_basic", tpe(rd, {0: (R, 0x200)}), expect(exports=[
        'exports status=ANALYZED reason=NONE flags=- name="test.dll" name_reason=NONE base=5 functions=5 names=3 entries=4',
        'exp ord=5 idx=0 rva=0x1010 kind=CODE name="Alpha" fwd=- reason=NONE flags=NAMED',
        'exp ord=6 idx=1 rva=0x2100 kind=FORWARDER name="Beta" fwd="NTDLL.RtlFoo" reason=NONE flags=NAMED|FORWARDER',
        'exp ord=8 idx=3 rva=0x2800 kind=DATA name="Gamma" fwd=- reason=NONE flags=NAMED',
        "exp ord=9 idx=4 rva=0x1020 kind=CODE name=- fwd=- reason=NONE flags=-",
    ])))

    # exports: unmapped target, ordinal index out of range, forwarder string running past the
    # export directory, unsorted names, ordinal base near 2^32 (ordinals > 0xFFFF, no wrap)
    rd = RD()
    expdir(rd, 0, R + 0x300, 0xFFFFFFF0, 3, 3, R + 0x40, R + 0x60, R + 0x80)
    for i, v in enumerate([0x9000, R + 0x110, 0x1000]):
        rd.u32(0x40 + 4 * i, v)
    for i, v in enumerate([R + 0x340, R + 0x350, R + 0x360]):
        rd.u32(0x60 + 4 * i, v)
    for i, v in enumerate([0, 9, 1]):
        rd.u16(0x80 + 2 * i, v)
    rd.s(0x110, "A" * 32); rd.s(0x300, "bad.dll")
    rd.s(0x340, "Zeta"); rd.s(0x350, "Alpha"); rd.s(0x360, "Mid")
    cs.append(("tbl_exp_malformed", tpe(rd, {0: (R, 0x120)}), expect(exports=[
        'exports status=ANALYZED reason=NONE flags=NAMES_UNSORTED name="bad.dll" name_reason=NONE base=4294967280 functions=3 names=3 entries=4',
        'exp ord=4294967280 idx=0 rva=0x9000 kind=UNMAPPED name="Zeta" fwd=- reason=NONE flags=NAMED|ORDINAL_GT_16BIT',
        'exp ord=4294967289 idx=9 rva=0x0 kind=UNMAPPED name="Alpha" fwd=- reason=ORDINAL_INDEX_RANGE flags=NAMED|ORDINAL_GT_16BIT',
        'exp ord=4294967281 idx=1 rva=0x2110 kind=FORWARDER name="Mid" fwd=- reason=NAME_UNTERMINATED flags=NAMED|FORWARDER|ORDINAL_GT_16BIT',
        "exp ord=4294967282 idx=2 rva=0x1000 kind=CODE name=- fwd=- reason=NONE flags=ORDINAL_GT_16BIT",
    ])))

    # boundaries: forwarder at the last bytes of the export directory, EAT value exactly at its
    # end (not a forwarder), ordinal-table index == NumberOfFunctions (out of range)
    rd = RD()
    expdir(rd, 0, R + 0x300, 1, 2, 1, R + 0x40, R + 0x60, R + 0x80)
    rd.u32(0x40, R + 0xF8); rd.u32(0x44, R + 0x100)
    rd.u32(0x60, R + 0x320); rd.u16(0x80, 2)
    rd.s(0xF8, "AB.C"); rd.s(0x300, "edge.dll"); rd.s(0x320, "Edge")
    cs.append(("tbl_exp_boundaries", tpe(rd, {0: (R, 0x100)}), expect(exports=[
        'exports status=ANALYZED reason=NONE flags=- name="edge.dll" name_reason=NONE base=1 functions=2 names=1 entries=3',
        'exp ord=3 idx=2 rva=0x0 kind=UNMAPPED name="Edge" fwd=- reason=ORDINAL_INDEX_RANGE flags=NAMED',
        'exp ord=1 idx=0 rva=0x20F8 kind=FORWARDER name=- fwd="AB.C" reason=NONE flags=FORWARDER',
        "exp ord=2 idx=1 rva=0x2100 kind=DATA name=- fwd=- reason=NONE flags=-",
    ])))

    rd = RD()
    expdir(rd, 0, R + 0x300, 1, 4, 0, R + 0xFF8, 0, 0)
    rd.u32(0xFF8, 0x1000); rd.u32(0xFFC, 0x1004); rd.s(0x300, "t.dll")
    cs.append(("tbl_exp_eat_truncated", tpe(rd, {0: (R, 0x28)}), expect(exports=[
        'exports status=MALFORMED reason=EAT_TRUNCATED flags=- name="t.dll" name_reason=NONE base=1 functions=4 names=0 entries=2',
        "exp ord=1 idx=0 rva=0x1000 kind=CODE name=- fwd=- reason=NONE flags=-",
        "exp ord=2 idx=1 rva=0x1004 kind=CODE name=- fwd=- reason=NONE flags=-",
    ])))

    rd = RD()
    expdir(rd, 0, R + 0x300, 1, 1, 2, R + 0x40, R + 0xFFC, R + 0x80)
    rd.u32(0x40, 0x1000); rd.u32(0xFFC, R + 0x320); rd.s(0x300, "n.dll"); rd.s(0x320, "Only")
    cs.append(("tbl_exp_names_truncated", tpe(rd, {0: (R, 0x28)}), expect(exports=[
        'exports status=MALFORMED reason=NAME_PTRS_TRUNCATED flags=- name="n.dll" name_reason=NONE base=1 functions=1 names=2 entries=1',
        'exp ord=1 idx=0 rva=0x1000 kind=CODE name="Only" fwd=- reason=NONE flags=NAMED',
    ])))

    cs.append(("tbl_exp_dir_truncated", tpe(RD(), {0: (R + 0xFF0, 0x28)}), expect(exports=[
        "exports status=MALFORMED reason=DESC_TRUNCATED flags=- name=- name_reason=NONE base=0 functions=0 names=0 entries=0"])))
    cs.append(("tbl_exp_dir_unmapped", tpe(RD(), {0: (0x9000, 0x28)}), expect(exports=[
        "exports status=MALFORMED reason=DIR_UNMAPPED flags=- name=- name_reason=NONE base=0 functions=0 names=0 entries=0"])))
    return cs


# --- T5 .pdata / UNWIND_INFO (docs/sources.md section 3) ----------------------------------
# Same layout as the table cases: .text 0x1000 (executable, VirtualSize 0x200), .rdata at R.
# UNWIND_INFO byte 0 = Version | Flags << 3; flags EHANDLER 1, UHANDLER 2, CHAININFO 4.
# An unwind code slot is (CodeOffset, UnwindOp | OpInfo << 4). The tail (handler RVA or the
# parent RUNTIME_FUNCTION) sits at UnwindCode[(CountOfCodes + 1) & ~1].
# Expected dump lines are written by hand (format: src/pe/pe_pdata.c).

def uw(rd, off, ver, flags, prolog, codes=(), frame=0, handler=None, parent=None):
    rd.b[off] = ver | flags << 3
    rd.b[off + 1] = prolog
    rd.b[off + 2] = len(codes)
    rd.b[off + 3] = frame
    for i, (co, b) in enumerate(codes):
        rd.b[off + 4 + 2 * i] = co
        rd.b[off + 5 + 2 * i] = b
    tail = off + 4 + 2 * ((len(codes) + 1) & ~1)
    if handler is not None:
        rd.u32(tail, handler)
    if parent is not None:
        struct.pack_into("<III", rd.b, tail, *parent)


def rfs(rd, off, entries):
    for i, e in enumerate(entries):
        struct.pack_into("<III", rd.b, off + 12 * i, *e)


def rf_line(b, e, u, status="ANALYZED", reason="NONE", uw_="ANALYZED", uw_reason="NONE", hdr=None,
            flags="-", handler="-", parent="-", primary=None, depth=None):
    h = "ver=- uwflags=- prolog=- codes=-" if hdr is None else "ver=%d uwflags=0x%X prolog=0x%X codes=%d" % hdr
    prim = "primary=- depth=-" if primary is None else "primary=0x%X depth=%d" % (primary, depth)
    return (f"rf 0x{b:X} 0x{e:X} 0x{u:X} status={status} reason={reason} uw={uw_} uw_reason={uw_reason} {h} "
            f"flags={flags} handler={handler} parent={parent} {prim}")


def pdata_cases():
    """Returns [(name, bytes, expected_lines)]."""
    cs = []
    U = R + 0x400

    # pd_basic: plain, handler, chained (parent in table), ALLOC_LARGE (2 slots)
    rd = RD()
    uw(rd, 0x400, 1, 0, 4, [(4, 0x32)])                                 # ALLOC_SMALL
    uw(rd, 0x420, 1, 1, 8, [(8, 0x30), (4, 0x50)], handler=0x1180)      # 2 x PUSH_NONVOL, EHANDLER
    uw(rd, 0x440, 1, 4, 0, [], parent=(0x1000, 0x1040, U))              # CHAININFO, no codes
    uw(rd, 0x460, 1, 0, 7, [(7, 0x01), (0x10, 0x00)])                   # ALLOC_LARGE OpInfo 0
    rfs(rd, 0, [(0x1000, 0x1040, U), (0x1040, 0x1080, U + 0x20), (0x1080, 0x10A0, U + 0x40),
                (0x10A0, 0x10C0, U + 0x60)])
    cs.append(("pd_basic", tpe(rd, {3: (R, 0x30)}), [
        "pdata status=ANALYZED reason=NONE flags=- entries=4 v1=4 v2=0 unsupported_version=0 chained=1 malformed_unwind=0",
        rf_line(0x1000, 0x1040, U, hdr=(1, 0, 4, 1), primary=0x1000, depth=0),
        rf_line(0x1040, 0x1080, U + 0x20, hdr=(1, 1, 8, 2), flags="HANDLER", handler="0x1180", primary=0x1040, depth=0),
        rf_line(0x1080, 0x10A0, U + 0x40, hdr=(1, 4, 0, 0), flags="CHAINED", parent="0x1000,0x1040,0x2400",
                primary=0x1000, depth=1),
        rf_line(0x10A0, 0x10C0, U + 0x60, hdr=(1, 0, 7, 2), primary=0x10A0, depth=0),
    ]))

    # pd_codes: slot-count boundaries. ALLOC_LARGE OpInfo 1 takes 3 slots (its last slot's high
    # byte is 0x06, an undefined op if mis-read as an opcode); SAVE_NONVOL_FAR (3 slots) with
    # CountOfCodes 2 overruns by exactly one; an odd count puts the handler after a pad slot.
    rd = RD()
    uw(rd, 0x400, 1, 0, 8, [(8, 0x11), (0, 0), (0, 0x06)])
    uw(rd, 0x420, 1, 0, 0, [(0, 0x05), (0, 0)])
    uw(rd, 0x440, 1, 1, 4, [(4, 0x32)], handler=0x1190)
    # version 2: first EPILOG (OpInfo = flags 1, CodeOffset = size 1), a later EPILOG whose
    # offset uses OpInfo as high bits (0x115), ALLOC_SMALL, then a handler after a pad slot;
    # and a version-2 entry with op 7 (undefined in both versions)
    uw(rd, 0x460, 2, 1, 4, [(1, 0x16), (0x15, 0x16), (4, 0x32)], handler=0x11A0)
    uw(rd, 0x480, 2, 0, 0, [(0, 0x07)])
    rfs(rd, 0, [(0x1000, 0x1010, U), (0x1010, 0x1020, U + 0x20), (0x1020, 0x1030, U + 0x40),
                (0x1030, 0x1040, U + 0x60), (0x1040, 0x1050, U + 0x80)])
    cs.append(("pd_codes", tpe(rd, {3: (R, 60)}), [
        "pdata status=ANALYZED reason=NONE flags=- entries=5 v1=3 v2=2 unsupported_version=0 chained=0 malformed_unwind=0",
        rf_line(0x1000, 0x1010, U, hdr=(1, 0, 8, 3), primary=0x1000, depth=0),
        rf_line(0x1010, 0x1020, U + 0x20, hdr=(1, 0, 0, 2), flags="CODES_OVERRUN", primary=0x1010, depth=0),
        rf_line(0x1020, 0x1030, U + 0x40, hdr=(1, 1, 4, 1), flags="HANDLER", handler="0x1190", primary=0x1020, depth=0),
        rf_line(0x1030, 0x1040, U + 0x60, hdr=(2, 1, 4, 3), flags="HANDLER|V2_TOOL_DERIVED", handler="0x11A0",
                primary=0x1030, depth=0),
        rf_line(0x1040, 0x1050, U + 0x80, hdr=(2, 0, 0, 1), flags="CODES_UNSUPPORTED|V2_TOOL_DERIVED",
                primary=0x1040, depth=0),
    ]))

    # pd_chain_bad: self cycle, two-node cycle, unmapped parent, version-2 parent (decoded,
    # tool-derived), own version 2, own version 3 (UNSUPPORTED), version-3 parent
    rd = RD()
    uw(rd, 0x400, 1, 4, 0, [], parent=(0x1000, 0x1010, U))
    uw(rd, 0x410, 1, 4, 0, [], parent=(0x1020, 0x1030, U + 0x20))
    uw(rd, 0x420, 1, 4, 0, [], parent=(0x1010, 0x1020, U + 0x10))
    uw(rd, 0x440, 1, 4, 0, [], parent=(0x1030, 0x1040, 0x9000))
    uw(rd, 0x460, 1, 4, 0, [], parent=(0x1100, 0x1110, U + 0x80))
    uw(rd, 0x480, 2, 0, 0, [])
    uw(rd, 0x4A0, 3, 0, 0, [])
    uw(rd, 0x4C0, 1, 4, 0, [], parent=(0x1200, 0x1210, U + 0xA0))
    rfs(rd, 0, [(0x1000, 0x1010, U), (0x1010, 0x1020, U + 0x10), (0x1020, 0x1030, U + 0x20),
                (0x1030, 0x1040, U + 0x40), (0x1040, 0x1050, U + 0x60), (0x1050, 0x1060, U + 0x80),
                (0x1060, 0x1070, U + 0xA0), (0x1070, 0x1080, U + 0xC0)])
    ch = (1, 4, 0, 0)
    cs.append(("pd_chain_bad", tpe(rd, {3: (R, 96)}), [
        "pdata status=ANALYZED reason=NONE flags=- entries=8 v1=6 v2=1 unsupported_version=2 chained=6 malformed_unwind=4",
        rf_line(0x1000, 0x1010, U, uw_="MALFORMED", uw_reason="CHAIN_CYCLE", hdr=ch, flags="CHAINED",
                parent="0x1000,0x1010,0x2400"),
        rf_line(0x1010, 0x1020, U + 0x10, uw_="MALFORMED", uw_reason="CHAIN_CYCLE", hdr=ch, flags="CHAINED",
                parent="0x1020,0x1030,0x2420"),
        rf_line(0x1020, 0x1030, U + 0x20, uw_="MALFORMED", uw_reason="CHAIN_CYCLE", hdr=ch, flags="CHAINED",
                parent="0x1010,0x1020,0x2410"),
        rf_line(0x1030, 0x1040, U + 0x40, uw_="MALFORMED", uw_reason="CHAIN_UNMAPPED", hdr=ch,
                flags="CHAINED|PARENT_NOT_IN_TABLE", parent="0x1030,0x1040,0x9000"),
        rf_line(0x1040, 0x1050, U + 0x60, hdr=ch, flags="CHAINED|PARENT_NOT_IN_TABLE|V2_TOOL_DERIVED",
                parent="0x1100,0x1110,0x2480", primary=0x1100, depth=1),
        rf_line(0x1050, 0x1060, U + 0x80, hdr=(2, 0, 0, 0), flags="V2_TOOL_DERIVED", primary=0x1050, depth=0),
        rf_line(0x1060, 0x1070, U + 0xA0, uw_="UNSUPPORTED", uw_reason="UNWIND_VERSION", hdr=(3, 0, 0, 0)),
        rf_line(0x1070, 0x1080, U + 0xC0, uw_="UNSUPPORTED", uw_reason="UNWIND_VERSION", hdr=ch,
                flags="CHAINED|PARENT_NOT_IN_TABLE", parent="0x1200,0x1210,0x24A0"),
    ]))

    # pd_chain_deep: node i (0..32) chains to node i+1; node 33 is primary. Default depth
    # limit 32: entry 0 needs 33 hops (CHAIN_TOO_DEEP), entry 1 needs exactly 32 (accepted).
    rd = RD()
    nodes = 34
    ents = [(0x1000 + 4 * i, 0x1004 + 4 * i, U + 0x10 * i) for i in range(nodes)]
    for i in range(nodes - 1):
        uw(rd, 0x400 + 0x10 * i, 1, 4, 0, [], parent=ents[i + 1])
    uw(rd, 0x400 + 0x10 * (nodes - 1), 1, 0, 0, [])
    rfs(rd, 0, ents)
    exp = ["pdata status=ANALYZED reason=NONE flags=- entries=34 v1=34 v2=0 unsupported_version=0 chained=33 malformed_unwind=1"]
    for i, (b, e, u) in enumerate(ents):
        if i == nodes - 1:
            exp.append(rf_line(b, e, u, hdr=(1, 0, 0, 0), primary=b, depth=0))
            continue
        par = "0x%X,0x%X,0x%X" % ents[i + 1]
        if i == 0:
            exp.append(rf_line(b, e, u, uw_="MALFORMED", uw_reason="CHAIN_TOO_DEEP", hdr=ch, flags="CHAINED", parent=par))
        else:
            exp.append(rf_line(b, e, u, hdr=ch, flags="CHAINED", parent=par, primary=ents[-1][0], depth=nodes - 1 - i))
    cs.append(("pd_chain_deep", tpe(rd, {3: (R, 12 * nodes)}), exp))

    # pd_malformed: per-entry problems; the table itself stays ANALYZED
    rd = RD()
    uw(rd, 0x400, 1, 0, 0, [])
    uw(rd, 0x410, 1, 5, 0, [], parent=(0, 0, 0))           # CHAININFO | EHANDLER
    uw(rd, 0x420, 1, 0, 0, [(0, 0x06)])                    # op 6: not in the documented set
    uw(rd, 0x430, 1, 0, 0, [(0, 0x05)])                    # SAVE_NONVOL_FAR needs 3 slots, has 1
    uw(rd, 0x440, 1, 0, 0, [(0, 0x21), (0, 0)])            # ALLOC_LARGE OpInfo 2: undefined
    rfs(rd, 0, [(0x1000, 0x1000, U), (0x1010, 0x1020, U + 2), (0x1020, 0x1030, 0x9000),
                (0x1030, 0x1040, U + 0x10), (0x1040, 0x1050, U + 0x20), (0x1050, 0x1060, U + 0x30),
                (0x1060, 0x1070, U + 0x40), (0x2000, 0x2010, U)])
    cs.append(("pd_malformed", tpe(rd, {3: (R, 96)}), [
        "pdata status=ANALYZED reason=NONE flags=- entries=8 v1=6 v2=0 unsupported_version=0 chained=0 malformed_unwind=3",
        rf_line(0x1000, 0x1000, U, status="MALFORMED", reason="RANGE_INVERTED", hdr=(1, 0, 0, 0), primary=0x1000, depth=0),
        rf_line(0x1010, 0x1020, U + 2, uw_="MALFORMED", uw_reason="UNWIND_UNALIGNED"),
        rf_line(0x1020, 0x1030, 0x9000, uw_="MALFORMED", uw_reason="UNWIND_UNMAPPED"),
        rf_line(0x1030, 0x1040, U + 0x10, uw_="MALFORMED", uw_reason="FLAGS_CONFLICT", hdr=(1, 5, 0, 0)),
        rf_line(0x1040, 0x1050, U + 0x20, hdr=(1, 0, 0, 1), flags="CODES_UNSUPPORTED", primary=0x1040, depth=0),
        rf_line(0x1050, 0x1060, U + 0x30, hdr=(1, 0, 0, 1), flags="CODES_OVERRUN", primary=0x1050, depth=0),
        rf_line(0x1060, 0x1070, U + 0x40, hdr=(1, 0, 0, 2), flags="CODES_UNSUPPORTED", primary=0x1060, depth=0),
        rf_line(0x2000, 0x2010, U, hdr=(1, 0, 0, 0), flags="NOT_EXEC", primary=0x2000, depth=0),
    ]))

    # pd_edge_zf / pd_edge_cut: UNWIND_INFO at R+0xFF8 with 4 codes and EHANDLER; its codes
    # cross the end of raw data (R+0x1000). With VirtualSize 0x1100 the rest is zero fill
    # (zero slots = PUSH_NONVOL, handler RVA 0); with VirtualSize 0x1000 it is unmapped.
    for name, vs in (("pd_edge_zf", 0x1100), ("pd_edge_cut", 0x1000)):
        rd = RD()
        uw(rd, 0xFF8, 1, 1, 0, [(0, 0)])
        rd.b[0xFFA] = 4                                    # CountOfCodes 4; only slot 0 is raw
        rfs(rd, 0, [(0x1000, 0x1010, R + 0xFF8)])
        if vs == 0x1100:
            line = rf_line(0x1000, 0x1010, R + 0xFF8, hdr=(1, 1, 0, 4), flags="HANDLER", handler="0x0",
                           primary=0x1000, depth=0)
            mal = 0
        else:
            line = rf_line(0x1000, 0x1010, R + 0xFF8, uw_="MALFORMED", uw_reason="UNWIND_TRUNCATED", hdr=(1, 1, 0, 4))
            mal = 1
        cs.append((name, tpe(rd, {3: (R, 12)}, vsize=vs), [
            f"pdata status=ANALYZED reason=NONE flags=- entries=1 v1=1 v2=0 unsupported_version=0 chained=0 malformed_unwind={mal}",
            line]))

    # pd_order: overlap, then unsorted; parent lookup is skipped for an unsorted table
    rd = RD()
    uw(rd, 0x400, 1, 0, 0, [])
    uw(rd, 0x440, 1, 4, 0, [], parent=(0x1000, 0x1020, U))
    rfs(rd, 0, [(0x1000, 0x1020, U), (0x1010, 0x1030, U), (0x1008, 0x100C, U), (0x1040, 0x1050, U + 0x40)])
    cs.append(("pd_order", tpe(rd, {3: (R, 48)}), [
        "pdata status=ANALYZED reason=NONE flags=UNSORTED|OVERLAP entries=4 v1=4 v2=0 unsupported_version=0 chained=1 malformed_unwind=0",
        rf_line(0x1000, 0x1020, U, hdr=(1, 0, 0, 0), primary=0x1000, depth=0),
        rf_line(0x1010, 0x1030, U, hdr=(1, 0, 0, 0), primary=0x1010, depth=0),
        rf_line(0x1008, 0x100C, U, hdr=(1, 0, 0, 0), primary=0x1008, depth=0),
        rf_line(0x1040, 0x1050, U + 0x40, hdr=ch, flags="CHAINED", parent="0x1000,0x1020,0x2400", primary=0x1000, depth=1),
    ]))

    # directory-level cases
    rd = RD()
    uw(rd, 0x400, 1, 0, 0, [])
    rfs(rd, 0, [(0x1000, 0x1010, U), (0x1010, 0x1020, U)])
    rfs(rd, 0xFF4, [(0x1000, 0x1010, U)])
    one = lambda b: rf_line(b, b + 0x10, U, hdr=(1, 0, 0, 0), primary=b, depth=0)
    cs.append(("pd_remainder", tpe(rd, {3: (R, 0x1C)}), [
        "pdata status=ANALYZED reason=NONE flags=SIZE_REMAINDER entries=2 v1=2 v2=0 unsupported_version=0 chained=0 malformed_unwind=0",
        one(0x1000), one(0x1010)]))
    cs.append(("pd_dir_truncated", tpe(rd, {3: (R + 0xFF4, 24)}), [
        "pdata status=MALFORMED reason=DESC_TRUNCATED flags=- entries=1 v1=1 v2=0 unsupported_version=0 chained=0 malformed_unwind=0",
        one(0x1000)]))
    cs.append(("pd_dir_unmapped", tpe(rd, {3: (0x9000, 12)}), [
        "pdata status=MALFORMED reason=DIR_UNMAPPED flags=- entries=0 v1=0 v2=0 unsupported_version=0 chained=0 malformed_unwind=0"]))
    cs.append(("pd_size_zero", tpe(rd, {3: (R, 0)}), [
        "pdata status=ANALYZED reason=NONE flags=DIR_SIZE_ZERO entries=0 v1=0 v2=0 unsupported_version=0 chained=0 malformed_unwind=0"]))
    cs.append(("pd_absent", tpe(rd, {}), [
        "pdata status=ABSENT reason=NONE flags=- entries=0 v1=0 v2=0 unsupported_version=0 chained=0 malformed_unwind=0"]))
    return cs


# --- T5 certificate table + overlay (docs/sources.md section 4) ---------------------------
# The security directory holds a FILE OFFSET. WIN_CERTIFICATE = dwLength, wRevision,
# wCertificateType, bCertificate; entries 8-byte aligned. Contents here are filler bytes, not
# certificates. Expected sha256 values come from Python hashlib (independent of our CNG path);
# everything else is written by hand. Table-case files end at 0x1600, so overlays start there.
OVL = 0x1600


def wincert(length, rev, typ, content):
    return struct.pack("<IHH", length, rev, typ) + content


def sha(content):
    return hashlib.sha256(content).hexdigest()


def security_cases():
    cs = []
    c1, c2 = b"QS-TEST-CERT1", b"QSTEST-2"      # 13 and 8 bytes
    e1 = wincert(8 + 13, 0x200, 2, c1) + b"\0" * 3  # 0x15 padded to 0x18
    e2 = wincert(8 + 8, 0x100, 1, c2)
    cs.append(("sec_basic", tpe(RD(), {4: (OVL, 0x28)}, overlay=e1 + e2), [
        "security status=ANALYZED reason=NONE flags=- offset=0x1600 size=0x28 entries=2 context=CODE_SIGNING",
        f"cert off=0x1600 len=0x15 rev=0x200 type=0x2 flags=- sha256={sha(c1)}",
        f"cert off=0x1618 len=0x10 rev=0x100 type=0x1 flags=- sha256={sha(c2)}",
        "overlay off=0x1600 size=0x28 cert_bytes=0x28"]))

    # data before and after the table; unknown revision and type are flagged, not rejected
    e = wincert(16, 0x300, 7, c2)
    cs.append(("sec_appended", tpe(RD(), {4: (OVL + 0x10, 0x10)}, overlay=b"\xAA" * 0x10 + e + b"\xBB" * 0x20), [
        "security status=ANALYZED reason=NONE flags=- offset=0x1610 size=0x10 entries=1 context=CODE_SIGNING",
        f"cert off=0x1610 len=0x10 rev=0x300 type=0x7 flags=UNKNOWN_REVISION|UNKNOWN_TYPE sha256={sha(c2)}",
        "overlay off=0x1600 size=0x40 cert_bytes=0x10 other=0x1600+0x10 other=0x1620+0x20"]))

    cs.append(("sec_bad_length", tpe(RD(), {4: (OVL, 0x10)}, overlay=wincert(4, 0x200, 2, c2)), [
        "security status=MALFORMED reason=CERT_BAD_LENGTH flags=- offset=0x1600 size=0x10 entries=0 context=CODE_SIGNING",
        "overlay off=0x1600 size=0x10 cert_bytes=0x10"]))
    # dwLength 0x30 exceeds Size 0x10 although the file holds all 0x30 bytes
    cs.append(("sec_len_past_size", tpe(RD(), {4: (OVL, 0x10)},
                                        overlay=wincert(0x30, 0x200, 2, c2) + b"\0" * 0x20), [
        "security status=MALFORMED reason=CERT_TRUNCATED flags=- offset=0x1600 size=0x10 entries=0 context=CODE_SIGNING",
        "overlay off=0x1600 size=0x30 cert_bytes=0x10 other=0x1610+0x20"]))
    # second header has only 4 bytes inside Size (the file continues past Size)
    cs.append(("sec_hdr_truncated", tpe(RD(), {4: (OVL, 0x14)}, overlay=e2 + b"\0" * 12), [
        "security status=MALFORMED reason=CERT_TRUNCATED flags=- offset=0x1600 size=0x14 entries=1 context=CODE_SIGNING",
        f"cert off=0x1600 len=0x10 rev=0x100 type=0x1 flags=- sha256={sha(c2)}",
        "overlay off=0x1600 size=0x1C cert_bytes=0x14 other=0x1614+0x8"]))
    cs.append(("sec_pad_past_size", tpe(RD(), {4: (OVL, 0x15)}, overlay=e1[:0x15]), [
        "security status=ANALYZED reason=NONE flags=PAD_PAST_SIZE offset=0x1600 size=0x15 entries=1 context=CODE_SIGNING",
        f"cert off=0x1600 len=0x15 rev=0x200 type=0x2 flags=- sha256={sha(c1)}",
        "overlay off=0x1600 size=0x15 cert_bytes=0x15"]))
    # Size claims 0x100 bytes; the file has 0x10 after the offset
    cs.append(("sec_past_eof", tpe(RD(), {4: (OVL, 0x100)}, overlay=e2), [
        "security status=MALFORMED reason=CERT_TRUNCATED flags=PAST_EOF offset=0x1600 size=0x100 entries=1 context=CODE_SIGNING",
        f"cert off=0x1600 len=0x10 rev=0x100 type=0x1 flags=- sha256={sha(c2)}",
        "overlay off=0x1600 size=0x10 cert_bytes=0x10"]))
    # table inside .rdata raw data (file offset 0x600), not in the overlay
    rd = RD()
    rd.b[0:0x10] = e2
    cs.append(("sec_not_in_overlay", tpe(rd, {4: (0x600, 0x10)}), [
        "security status=ANALYZED reason=NONE flags=NOT_IN_OVERLAY offset=0x600 size=0x10 entries=1 context=CODE_SIGNING",
        f"cert off=0x600 len=0x10 rev=0x100 type=0x1 flags=- sha256={sha(c2)}",
        "overlay off=0x1600 size=0x0 cert_bytes=0x0"]))
    cs.append(("sec_unaligned_eof", tpe(RD(), {4: (OVL + 3, 0x10)}), [
        "security status=MALFORMED reason=DIR_UNMAPPED flags=UNALIGNED|PAST_EOF offset=0x1603 size=0x10 entries=0 context=CODE_SIGNING",
        "overlay off=0x1600 size=0x0 cert_bytes=0x0"]))
    cs.append(("sec_absent", tpe(RD(), {}, overlay=b"\xCC" * 0x20), [
        "security status=ABSENT reason=NONE flags=- offset=0x0 size=0x0 entries=0 context=CODE_SIGNING",
        "overlay off=0x1600 size=0x20 cert_bytes=0x0 other=0x1600+0x20"]))
    return cs


def main(out):
    os.makedirs(out, exist_ok=True)
    cases = []   # (name, bytes)
    lines = []   # manifest lines

    def case(name, data, outcome, reason, anomalies="-", overlay="-"):
        cases.append((name, bytes(data)))
        lines.append(f"case {name} {outcome} {reason} {anomalies} {overlay}")

    def m(name, rva, off, rc, flags):
        lines.append(f"map {name} {rva:X} {'-' if off is None else format(off, 'X')} {rc} {flags}")

    def om(name, off, rva, secn, rc, flags):
        lines.append(f"omap {name} {off:X} {'-' if rva is None else format(rva, 'X')} "
                     f"{'-' if secn is None else secn} {rc} {flags}")

    one = [sec(".text", 0x1000, 0x180, 0x400, 0x200)]
    vmin = build(one)  # len 0x600

    # --- valid -----------------------------------------------------------------------
    case("valid_min", vmin, "VALID", "NONE", "-", "600")
    m("valid_min", 0x1000, 0x400, "OK", "FILE|RVA|SEC")
    m("valid_min", 0x117F, 0x57F, "OK", "FILE|RVA|SEC")
    m("valid_min", 0x1180, None, "RANGE", "RVA")          # past VirtualSize
    m("valid_min", 0x10, 0x10, "OK", "FILE|RVA|HDR")
    m("valid_min", 0x3FF, 0x3FF, "OK", "FILE|RVA|HDR")
    m("valid_min", 0x400, None, "RANGE", "RVA")           # past SizeOfHeaders, below .text
    m("valid_min", 0xFFFFFFFF, None, "RANGE", "RVA")
    om("valid_min", 0x0, 0x0, None, "OK", "FILE|RVA|HDR")
    om("valid_min", 0x400, 0x1000, 0, "OK", "FILE|RVA|SEC")
    om("valid_min", 0x57F, 0x117F, 0, "OK", "FILE|RVA|SEC")
    om("valid_min", 0x580, None, 0, "OK", "FILE|SEC")      # raw bytes beyond VirtualSize: unmapped
    om("valid_min", 0x5FF, None, 0, "OK", "FILE|SEC")
    om("valid_min", 0x600, None, None, "RANGE", "-")

    two = [sec(".text", 0x1000, 0x200, 0x400, 0x200), sec(".data", 0x2000, 0x300, 0x600, 0x200, DATA)]
    case("valid_overlay", build(two, overlay=b"\xEE" * 0x80), "VALID", "NONE", "-", "800")
    m("valid_overlay", 0x2000, 0x600, "OK", "FILE|RVA|SEC")
    m("valid_overlay", 0x21FF, 0x7FF, "OK", "FILE|RVA|SEC")
    m("valid_overlay", 0x2200, None, "OK", "RVA|SEC|ZERO")  # VirtualSize > SizeOfRawData
    m("valid_overlay", 0x22FF, None, "OK", "RVA|SEC|ZERO")
    m("valid_overlay", 0x2300, None, "RANGE", "RVA")
    om("valid_overlay", 0x7FF, 0x21FF, 1, "OK", "FILE|RVA|SEC")
    om("valid_overlay", 0x800, None, None, "OK", "FILE|OVL")
    om("valid_overlay", 0x87F, None, None, "OK", "FILE|OVL")
    om("valid_overlay", 0x880, None, None, "RANGE", "-")

    gap = [sec(".text", 0x1000, 0x200, 0x400, 0x200), sec(".data", 0x2000, 0x200, 0x800, 0x200, DATA)]
    case("valid_gap", build(gap), "VALID", "NONE", "-", "A00")
    om("valid_gap", 0x600, None, None, "OK", "FILE|GAP")
    om("valid_gap", 0x7FF, None, None, "OK", "FILE|GAP")
    om("valid_gap", 0x800, 0x2000, 1, "OK", "FILE|RVA|SEC")

    case("valid_vsize0", build([sec(".text", 0x1000, 0, 0x400, 0x200)]), "VALID", "NONE", "-", "600")
    m("valid_vsize0", 0x11FF, 0x5FF, "OK", "FILE|RVA|SEC")  # VirtualSize 0 => extent = SizeOfRawData
    m("valid_vsize0", 0x1200, None, "RANGE", "RVA")

    case("valid_numrva0", build(one, opt_size=112, num_rva=0), "VALID", "NONE", "-", "600")
    case("valid_numrva_huge", build(one, num_rva=0xFFFFFFFF), "VALID", "NONE", "NUMRVA_GT_16", "600")

    # --- valid but empty ---------------------------------------------------------------
    case("empty_nosections", build([]), "VALID_EMPTY", "NONE", "-", "400")
    m("empty_nosections", 0x10, 0x10, "OK", "FILE|RVA|HDR")
    bss = [sec(".bss", 0x1000, 0x1000, 0, 0, DATA)]
    case("empty_bss_only", build(bss), "VALID_EMPTY", "NONE", "-", "400")
    m("empty_bss_only", 0x1000, None, "OK", "RVA|SEC|ZERO")
    m("empty_bss_only", 0x1FFF, None, "OK", "RVA|SEC|ZERO")
    case("empty_extent", build([sec(".z", 0x1000, 0, 0, 0, DATA)]), "VALID_EMPTY", "NONE",
         "SECTION_EMPTY_EXTENT", "400")

    # --- not a PE / unsupported --------------------------------------------------------
    case("notpe_empty", b"", "UNSUPPORTED", "NOT_PE")
    case("notpe_one_byte", b"M", "UNSUPPORTED", "NOT_PE")
    case("notpe_text", b"hello, this is not a PE file\n", "UNSUPPORTED", "NOT_PE")
    case("lfanew_past_eof", patch(vmin, 0x3C, "<I", len(vmin) + 100), "UNSUPPORTED", "NO_PE_HEADER")
    case("lfanew_huge", patch(vmin, 0x3C, "<I", 0xFFFFFFF0), "UNSUPPORTED", "NO_PE_HEADER")
    case("sig_ne", build(one, sig=b"NE\0\0"), "UNSUPPORTED", "NO_PE_HEADER")
    # --- 32-bit images (SPEC D32) -------------------------------------------------------
    case("valid_i386", build(one, machine=0x14C, magic=0x10B), "VALID", "NONE", "-", "600")
    m("valid_i386", 0x1000, 0x400, "OK", "FILE|RVA|SEC")
    case("clr_basic", clr_pe(), "VALID", "NONE", "-", "600")
    case("clr_defs", clr_defs_pe(), "VALID", "NONE", "-", "800")
    case("key_rsa", key_pe(), "VALID", "NONE", "RAW_IN_HEADERS", "400")
    case("key_locked", key_locked_pe(), "VALID", "NONE", "RAW_IN_HEADERS", "400")
    case("i386_numrva0", build(one, machine=0x14C, magic=0x10B, opt_size=96, num_rva=0), "VALID", "NONE", "-", "600")
    case("i386_opt_short", build(one, machine=0x14C, magic=0x10B, opt_size=95, num_rva=0), "MALFORMED", "OPT_HEADER_TOO_SMALL")
    case("i386_pe32plus", build(one, machine=0x14C), "MALFORMED", "BAD_OPT_MAGIC")
    case("i386_chpe", lc32_pe(0xC0, 0x402000), "UNSUPPORTED", "HYBRID")
    case("i386_lc_short", lc32_pe(124, 0x402000), "VALID", "NONE", "-", "800")
    case("machine_arm64", build(one, machine=0xAA64), "VALID", "NONE", "-", "600")
    case("machine_arm64ec", build(one, machine=0xA641), "UNSUPPORTED", "ARCH")
    case("machine_arm64x", build(one, machine=0xA64E), "UNSUPPORTED", "ARCH")
    case("pe32_on_amd64", build(one, magic=0x10B), "UNSUPPORTED", "PE32")
    case("rom_magic", build(one, magic=0x107), "UNSUPPORTED", "ROM")

    # --- malformed ---------------------------------------------------------------------
    case("mz_short", b"MZ" + b"\0" * 10, "MALFORMED", "TRUNCATED_DOS_HEADER")
    case("coff_truncated", vmin[: 0x80 + 4 + 10], "MALFORMED", "TRUNCATED_COFF_HEADER")
    case("bad_opt_magic", build(one, magic=0x1234), "MALFORMED", "BAD_OPT_MAGIC")
    case("opt_size_1", build(one, opt_size=1), "MALFORMED", "OPT_HEADER_TOO_SMALL")
    case("opt_size_96", build(one, opt_size=96), "MALFORMED", "OPT_HEADER_TOO_SMALL")
    case("dirs_exceed_opt", build(one, opt_size=112 + 32, num_rva=16), "MALFORMED", "DATA_DIRS_EXCEED_OPT_HEADER")
    case("opt_past_eof", vmin[: 0x80 + 24 + 100], "MALFORMED", "TRUNCATED_OPT_HEADER")
    case("section_table_truncated", patch(vmin, 0x80 + 6, "<H", 40), "MALFORMED", "SECTION_TABLE_TRUNCATED")
    case("too_many_sections", patch(vmin, 0x80 + 6, "<H", 97), "MALFORMED", "TOO_MANY_SECTIONS")
    # Boundary: exactly QS_PE_MAX_SECTIONS (96) is accepted. Headers end at 0x80+4+20+240+96*40 = 0x1088.
    s96 = [sec(".s%d" % i, 0x2000 + i * 0x1000, 0x100, 0x1200 + i * 0x200, 0x200) for i in range(96)]
    case("sections_96", build(s96, size_of_headers=0x1200), "VALID", "NONE")
    m("sections_96", 0x2000 + 95 * 0x1000 + 0xFF, 0x1200 + 95 * 0x200 + 0xFF, "OK", "FILE|RVA|SEC")
    om("sections_96", 0x1200 + 95 * 0x200, 0x2000 + 95 * 0x1000, 95, "OK", "FILE|RVA|SEC")
    ovl = [sec(".a", 0x1000, 0x200, 0x400, 0x200), sec(".b", 0x1100, 0x200, 0x600, 0x200)]
    case("va_overlap", build(ovl), "MALFORMED", "SECTION_VA_OVERLAP")
    case("va_overflow", build([sec(".a", 0xFFFFF000, 0x2000, 0x400, 0x200)]), "MALFORMED", "SECTION_VA_OVERFLOW")
    case("va_ends_at_4g", build([sec(".a", 0xFFFFF000, 0x1000, 0x400, 0x200)]), "VALID", "NONE", "-", "600")
    m("va_ends_at_4g", 0xFFFFF1FF, 0x5FF, "OK", "FILE|RVA|SEC")
    m("va_ends_at_4g", 0xFFFFFFFF, None, "OK", "RVA|SEC|ZERO")

    # --- valid with anomalies --------------------------------------------------------
    # file cut at 0x500: .text claims 0x300 raw bytes at 0x400, only 0x100 exist
    case("raw_truncated", build([sec(".text", 0x1000, 0x300, 0x400, 0x300)])[:0x500], "VALID", "NONE",
         "SECTION_RAW_TRUNCATED", "500")
    m("raw_truncated", 0x10FF, 0x4FF, "OK", "FILE|RVA|SEC")
    m("raw_truncated", 0x1100, None, "OK", "RVA|SEC|ZERO")
    # SizeOfRawData 0xFFFFFF00 at 0x400 and the file ends at 0x400: nothing is backed at all
    case("raw_huge", build([sec(".text", 0x1000, 0x180, 0x400, 0xFFFFFF00)]), "VALID_EMPTY", "NONE",
         "SECTION_RAW_TRUNCATED", "400")
    m("raw_huge", 0x1000, None, "OK", "RVA|SEC|ZERO")
    # Windows drops the low 9 bits of PointerToRawData (docs/sources.md S43)
    case("raw_unaligned", build([sec(".text", 0x1000, 0x200, 0x410, 0x200)]), "VALID", "NONE", "-", "610")
    m("raw_unaligned", 0x1000, 0x400, "OK", "FILE|RVA|SEC")
    case("raw_unaligned_low", build([sec(".text", 0x1000, 0x200, 0x410, 0x200)], sect_align=0x200), "VALID", "NONE", "-", "610")  # left as it is
    m("raw_unaligned_low", 0x1000, 0x410, "OK", "FILE|RVA|SEC")
    m("raw_unaligned", 0x11FF, 0x5FF, "OK", "FILE|RVA|SEC")
    rov = [sec(".a", 0x1000, 0x200, 0x400, 0x200), sec(".b", 0x2000, 0x200, 0x400, 0x200)]
    case("raw_overlap", build(rov), "VALID", "NONE", "SECTION_RAW_OVERLAP", "600")
    om("raw_overlap", 0x400, 0x1000, 0, "OK", "FILE|RVA|SEC|AMB")
    m("raw_overlap", 0x2000, 0x400, "OK", "FILE|RVA|SEC")
    case("headers_overlap", build(one, size_of_headers=0x2000, pad_headers=False), "VALID", "NONE",
         "HEADERS_OVERLAP_SECTIONS|RAW_IN_HEADERS", "600")
    om("headers_overlap", 0x400, 0x400, None, "OK", "FILE|RVA|HDR|AMB")

    # --- hybrid (docs/sources.md section 6) -----------------------------------------
    case("hybrid_chpe_set", lc_pe(328, 0x140002100), "UNSUPPORTED", "HYBRID")
    case("hybrid_chpe_zero", lc_pe(328, 0), "VALID", "NONE", "-", "800")
    case("hybrid_outside", lc_pe(328, 0x140002200), "VALID", "NONE", "-", "800")  # one past the image: packed bytes, not a pointer
    case("hybrid_below", lc_pe(328, 0x13FFFFFFF), "VALID", "NONE", "-", "800")
    case("hybrid_lc_too_old", lc_pe(200, 0x140002100), "VALID", "NONE", "-", "800")  # Size 200 < 208
    case("hybrid_lc_unmapped", lc_pe(328, 0x140002100, dir_rva=0x9000), "VALID", "NONE",
         "HYBRID_CHECK_INCONCLUSIVE", "800")
    # Size (328) readable at .rdata+0x1F8, but CHPEMetadataPointer would lie past the section
    case("hybrid_lc_cut", lc_pe(328, 0x140002100, lc_at=0x1F8), "VALID", "NONE",
         "HYBRID_CHECK_INCONCLUSIVE", "800")

    # --- T7 packing (pe_packing.h). Line: pack NAME IMPORTS SIGS OUTCOME INDICATORS TLS ENTROPY0
    # INDICATORS: distinct names sorted, '|'-joined (hand-written). ENTROPY0 = entropy of
    # section 0's file bytes in milli-bits, computed here with math.log2 (independent of C).
    def ent(data):
        if not data:
            return 0
        n = len(data)
        h = -sum(c / n * math.log2(c / n) for c in (data.count(bytes([v])) for v in range(256)) if c)
        return int(h * 1000 + 0.5)

    WX = TEXT | 0x80000000
    low = bytes(b"\x90\x90\xC3\x00" * 0x80)                      # 0x200 bytes, entropy 1.5 bits
    rnd = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(16))  # 0x200 high-entropy bytes

    def pack(name, data, imports, sigs, outcome, inds, tls, sec0):
        cases.append((name, bytes(data)))
        lines.append(f"pack {name} {imports} {sigs} {outcome} {inds} {tls} {ent(sec0)}")

    pk_plain = build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low)])
    pack("pk_plain", pk_plain, 0, 0, "NOT_INDICATED", "FEW_IMPORTS", 0, low)
    pack("pk_sig", pk_plain, 0, 1, "CONFIRMED", "FEW_IMPORTS|PACKER_SIGNATURE", 0, low)
    pack("pk_entropy_only", build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, rnd)]), 10, 0,
         "NOT_INDICATED", "HIGH_ENTROPY_EXEC", 0, rnd)
    wx = build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low), sec(".data", 0x2000, 0x200, 0x600, 0x200, DATA, low),
                sec(".pk", 0x3000, 0x200, 0x800, 0x200, WX, low)])
    pack("pk_wx_ep_last", patch(wx, 0xA8, "<I", 0x3010), 2, 0, "SUSPECTED",
         "EP_IN_WRITABLE|EP_NOT_FIRST_EXEC|FEW_IMPORTS|WX_SECTION", 0, low)
    upx = build([sec(".s0", 0x1000, 0x2000, 0, 0, WX), sec(".s1", 0x3000, 0x200, 0x400, 0x200, WX, rnd)])
    pack("pk_upx_like", patch(upx, 0xA8, "<I", 0x3020), 3, 0, "SUSPECTED",
         "EP_IN_WRITABLE|EP_NOT_FIRST_EXEC|EXEC_NO_RAW|FEW_IMPORTS|FIRST_NO_RAW|HIGH_ENTROPY_EXEC|WX_SECTION", 0, b"")
    first = lambda *s: patch(build(list(s)), 0xA8, "<I", 0x3010)  # SPEC D52: .text emptied, no longer executable
    pack("pk_first_empty", first(sec(".text", 0x1000, 0x2000, 0, 0, DATA), sec(".v", 0x3000, 0x200, 0x400, 0x200, TEXT, low)), 10, 0, "SUSPECTED", "FIRST_NO_RAW", 0, b"")
    pack("pk_second_empty", patch(build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low), sec(".bss", 0x2000, 0x2000, 0, 0, DATA)]), 0xA8, "<I", 0x1010), 10, 0, "NOT_INDICATED", "-", 0, low)
    grow = lambda v: build([sec(".t", 0x1000, v, 0x400, 0x200, TEXT, rnd), sec(".d", 0x4000, 0x2000, 0x600, 0x200, DATA, low)])
    pack("pk_grows", grow(0x1200), 10, 0, "SUSPECTED", "EXEC_GROWS|HIGH_ENTROPY_EXEC", 0, rnd)
    pack("pk_grows_little", grow(0x11FF), 10, 0, "NOT_INDICATED", "HIGH_ENTROPY_EXEC", 0, rnd)
    # SPEC D54: a Go function table (Go 1.20 layout, text address in the header)
    go, names = bytearray(0x200), [b"go:buildid", b"crypto/rsa.SignPSS", b"crypto/ecdh.(*nistCurve[go.shape.int]).ecdh"]
    struct.pack_into("<IBBBBQQQQQQQQ", go, 0, 0xFFFFFFF1, 0, 0, 1, 8, 3, 0, 0x140001000, 0x100, 0, 0, 0, 0x60)
    at = 0x100
    for i, s in enumerate(names):
        struct.pack_into("<II", go, 0x60 + 8 * i, 0x20 * i, 0x40 + 16 * i)
        struct.pack_into("<Ii", go, 0xA0 + 16 * i, 0x20 * i, at - 0x100)
        go[at:at + len(s)] = s
        at += len(s) + 1
    pack("pk_go", build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low), sec(".rdata", 0x2000, 0x200, 0x600, 0x200, RDATA, bytes(go))]), 10, 0,
         "NOT_INDICATED", "-", 0, low)
    pack("pk_opaque", build([sec(".s0", 0x1000, 0x2000, 0, 0, TEXT)]), 10, 0, "OPAQUE", "EXEC_NO_RAW", 0, b"")
    pack("pk_ep_outside", patch(pk_plain, 0xA8, "<I", 0x9000), 10, 0, "NOT_INDICATED", "EP_OUTSIDE_SECTIONS", 0, low)
    # TLS directory at .rdata+0; AddressOfCallBacks (offset 24, a VA) -> .rdata+0x100 holding
    # two callbacks and a 0 terminator. ImageBase is 0x140000000 (build()).
    rd = bytearray(0x200)
    struct.pack_into("<Q", rd, 24, 0x140000000 + 0x2100)
    struct.pack_into("<QQQ", rd, 0x100, 0x140001000, 0x140001010, 0)
    tls_pe = build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low),
                    sec(".rdata", 0x2000, 0x200, 0x600, 0x200, RDATA, bytes(rd))], dirs={9: (0x2000, 40)})
    pack("pk_tls", tls_pe, 10, 0, "NOT_INDICATED", "TLS_CALLBACKS", 2, low)
    # callback array runs off the end of .rdata without a terminator: count stops, no guess
    rd2 = bytearray(0x200)
    struct.pack_into("<Q", rd2, 24, 0x140000000 + 0x21F8)
    struct.pack_into("<Q", rd2, 0x1F8, 0x140001000)
    tls_cut = build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, low),
                     sec(".rdata", 0x2000, 0x200, 0x600, 0x200, RDATA, bytes(rd2))], dirs={9: (0x2000, 40)})
    pack("pk_tls_cut", tls_cut, 10, 0, "NOT_INDICATED", "TLS_CALLBACKS", 1, low)
    # Boundaries. edge: 62 values x5 + 101 values x2 = 512 bytes, entropy exactly 7200 milli
    # (found by search, checked by ent() below) -> threshold is inclusive.
    edge = bytes(v for v in range(62) for _ in range(5)) + bytes(v for v in range(62, 163) for _ in range(2))
    assert len(edge) == 0x200 and ent(edge) == 7200
    pack("pk_entropy_edge", build([sec(".text", 0x1000, 0x200, 0x400, 0x200, TEXT, edge)]), 10, 0,
         "NOT_INDICATED", "HIGH_ENTROPY_EXEC", 0, edge)
    short = rnd[:0x1F0]  # high entropy but fewer than 512 backed bytes -> not assessed
    pack("pk_entropy_short", build([sec(".text", 0x1000, 0x200, 0x400, 0x1F0, TEXT, short)]), 0, 0,
         "NOT_INDICATED", "FEW_IMPORTS", 0, short)
    pack("pk_imports4", pk_plain, 4, 0, "NOT_INDICATED", "FEW_IMPORTS", 0, low)
    pack("pk_ep_at_end", patch(pk_plain, 0xA8, "<I", 0x1200), 10, 0, "NOT_INDICATED", "EP_OUTSIDE_SECTIONS", 0, low)
    # VirtualSize 0: extent falls back to SizeOfRawData, so EP 0x11F0 is inside .text
    v0 = build([sec(".text", 0x1000, 0, 0x400, 0x200, TEXT, low)])
    pack("pk_vsize0", patch(v0, 0xA8, "<I", 0x11F0), 0, 0, "NOT_INDICATED", "FEW_IMPORTS", 0, low)

    ntables = 0
    for name, data, exp in table_cases():
        cases.append((name, bytes(data)))
        lines.append(f"tables {name}")
        with open(os.path.join(out, name + ".tables"), "w", newline="\n") as fh:
            fh.write("\n".join(exp) + "\n")
        ntables += 1
    for kind, fn in (("pdata", pdata_cases), ("security", security_cases)):
        for name, data, exp in fn():
            cases.append((name, bytes(data)))
            lines.append(f"{kind} {name}")
            with open(os.path.join(out, name + "." + kind), "w", newline="\n") as fh:
                fh.write("\n".join(exp) + "\n")
            ntables += 1

    for name, data in cases:
        with open(os.path.join(out, name + ".bin"), "wb") as fh:
            fh.write(data)
    with open(os.path.join(out, "manifest.txt"), "w", newline="\n") as fh:
        fh.write("# generated by tools/make_test_pe.py - do not edit\n")
        fh.write("\n".join(lines) + "\n")
    print(f"make_test_pe: {len(cases)} files ({ntables} with expected tables), {len(lines)} manifest lines -> {out}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_test_pe.py OUT_DIR")
    main(sys.argv[1])
