"""Generate hand-crafted PE test files and their expected parser results (M1_PLAN T3).

Pure standard library; never executes anything. Usage:  python -I make_test_pe.py OUT_DIR

Every layout offset used here is in docs/sources.md section 1 (PE Format + SDK compiler check).
Expected results are written BY HAND per case: they are not computed from the parser's
logic, so a parser bug can't hide behind an identical bug here.

Manifest lines (whitespace separated, '#' comments):
  case <name> <OUTCOME> <REASON> <ANOMALIES|-> <overlay_offset_hex|->
  map  <name> <rva_hex> <file_off_hex|-> <RC> <FLAGS|->
  omap <name> <file_off_hex> <rva_hex|-> <section|-> <RC> <FLAGS|->
FLAGS: FILE RVA HDR SEC ZERO OVL GAP AMB joined by '|'.
"""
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


def build(sections=(), machine=0x8664, magic=0x20B, e_lfanew=0x80, opt_size=240, num_rva=16,
          size_of_headers=0x400, dirs=None, overlay=b"", nsec=None, sig=b"PE\0\0",
          sect_align=0x1000, file_align=0x200, pad_headers=True):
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
    struct.pack_into("<Q", o, 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", o, 32, sect_align)
    struct.pack_into("<I", o, 36, file_align)
    img = max([s["va"] + max(s["vsize"], s["raw_size"]) for s in sections] + [size_of_headers])
    struct.pack_into("<I", o, 56, min(img, 0xFFFFFFFF))  # SizeOfImage (not validated)
    struct.pack_into("<I", o, 60, size_of_headers)
    struct.pack_into("<I", o, 108, num_rva)
    for i, (va, size) in (dirs or {}).items():
        struct.pack_into("<II", o, 112 + 8 * i, va, size)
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


def lc_pe(size, chpe, lc_at=0, dir_rva=None, dir_size=328, rdata_raw=0x200):
    # Load config placed at .rdata + lc_at; bytes past the section end are cut off.
    rd = bytearray(rdata_raw)
    lc = load_config(size, chpe)
    end = min(len(rd), lc_at + len(lc))
    rd[lc_at:end] = lc[: end - lc_at]
    return build([sec(".text", 0x1000, 0x180, 0x400, 0x200),
                  sec(".rdata", 0x2000, rdata_raw, 0x600, rdata_raw, RDATA, bytes(rd))],
                 dirs={10: (0x2000 + lc_at if dir_rva is None else dir_rva, dir_size)})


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
    case("machine_i386", build(one, machine=0x14C, magic=0x10B), "UNSUPPORTED", "ARCH")
    case("machine_arm64", build(one, machine=0xAA64), "UNSUPPORTED", "ARCH")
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
    rov = [sec(".a", 0x1000, 0x200, 0x400, 0x200), sec(".b", 0x2000, 0x200, 0x400, 0x200)]
    case("raw_overlap", build(rov), "VALID", "NONE", "SECTION_RAW_OVERLAP", "600")
    om("raw_overlap", 0x400, 0x1000, 0, "OK", "FILE|RVA|SEC|AMB")
    m("raw_overlap", 0x2000, 0x400, "OK", "FILE|RVA|SEC")
    case("headers_overlap", build(one, size_of_headers=0x2000, pad_headers=False), "VALID", "NONE",
         "HEADERS_OVERLAP_SECTIONS|RAW_IN_HEADERS", "600")
    om("headers_overlap", 0x400, 0x400, None, "OK", "FILE|RVA|HDR|AMB")

    # --- hybrid (docs/sources.md section 6) -----------------------------------------
    case("hybrid_chpe_set", lc_pe(328, 0x140003000), "UNSUPPORTED", "HYBRID")
    case("hybrid_chpe_zero", lc_pe(328, 0), "VALID", "NONE", "-", "800")
    case("hybrid_lc_too_old", lc_pe(200, 0x140003000), "VALID", "NONE", "-", "800")  # Size 200 < 208
    case("hybrid_lc_unmapped", lc_pe(328, 0x140003000, dir_rva=0x9000), "VALID", "NONE",
         "HYBRID_CHECK_INCONCLUSIVE", "800")
    # Size (328) readable at .rdata+0x1F8, but CHPEMetadataPointer would lie past the section
    case("hybrid_lc_cut", lc_pe(328, 0x140003000, lc_at=0x1F8), "VALID", "NONE",
         "HYBRID_CHECK_INCONCLUSIVE", "800")

    for name, data in cases:
        with open(os.path.join(out, name + ".bin"), "wb") as fh:
            fh.write(data)
    with open(os.path.join(out, "manifest.txt"), "w", newline="\n") as fh:
        fh.write("# generated by tools/make_test_pe.py - do not edit\n")
        fh.write("\n".join(lines) + "\n")
    print(f"make_test_pe: {len(cases)} files, {len(lines)} manifest lines -> {out}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_test_pe.py OUT_DIR")
    main(sys.argv[1])
