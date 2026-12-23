"""Function table of a Go program, read in Python (independent of src/pe/gotab.c). Source: Go's src/debug/gosym/pclntab.go
and src/runtime/symtab.go. functions(path) -> (table file offset, version, [(rva or None, name)]) or None."""
import struct

MAGIC = {0xFFFFFFFA: 116, 0xFFFFFFF0: 118, 0xFFFFFFF1: 120, 0xFFFFFFFB: 12}


def sections(b):
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    n, opt = struct.unpack_from("<H", b, pe + 6)[0], struct.unpack_from("<H", b, pe + 20)[0]
    plus = struct.unpack_from("<H", b, pe + 24)[0] == 0x20B
    base = struct.unpack_from("<Q", b, pe + 48)[0] if plus else struct.unpack_from("<I", b, pe + 52)[0]
    s = [struct.unpack_from("<IIII", b, pe + 24 + opt + 40 * i + 8) for i in range(n)]
    return (8 if plus else 4), base, [(va, raw, min(rs, len(b) - raw)) for vs, va, rs, raw in s if raw and raw < len(b)]


def functions(path):
    b = open(path, "rb").read()
    if b[:2] != b"MZ": return None
    w, base, sec = sections(b)
    U = "<Q" if w == 8 else "<I"
    u = lambda o: struct.unpack_from(U, b, o)[0]
    rva = lambda o: next((va + o - raw for va, raw, n in sec if raw <= o < raw + n), None)
    for magic, ver in MAGIC.items():
        tag, at = struct.pack("<I", magic) + bytes([0, 0, 1, w]), -1
        while (at := b.find(tag, at + 1)) >= 0:
            try:
                n = u(at + 8)
                if not 0 < n < 5_000_000: continue
                if ver == 12:
                    names, ft, fs, text = at, at + 8 + w, w, None
                    fdata = at
                elif ver == 116:
                    names, ft, fs, text = at + u(at + 8 + 2 * w), at + u(at + 8 + 6 * w), w, None
                    fdata = ft
                else:
                    names, ft, fs, text = at + u(at + 8 + 3 * w), at + u(at + 8 + 7 * w), 4, u(at + 8 + 2 * w)
                    fdata = ft
                    if not text:  # newer Go: only runtime.firstmoduledata has it
                        me, q = struct.pack(U, base + rva(at)) + struct.pack(U, base + rva(names)), -1
                        while (q := b.find(me, q + 1)) >= 0:
                            text = u(q + 22 * w)
                            if text + struct.unpack_from("<I", b, ft)[0] == u(q + 20 * w): break
                            text = None
                out = []
                for i in range(n):
                    pc, fo = struct.unpack_from("<II" if fs == 4 else "<QQ", b, ft + 2 * i * fs)
                    no = struct.unpack_from("<i", b, fdata + fo + (4 if ver >= 118 else w))[0]
                    e = b.index(b"\0", names + no)
                    out.append(((pc + (text or 0) - base) if ver < 118 or text else None, b[names + no:e].decode("utf-8", "replace")))
                return at, ver, out
            except (struct.error, ValueError, TypeError): continue
    return None
