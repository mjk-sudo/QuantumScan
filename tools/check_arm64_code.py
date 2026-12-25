"""Independent check of ARM64 decoding (SPEC D78) against Microsoft's disassembler.

  python -I tools/check_arm64_code.py QS_PEDUMP DUMPBIN FILE...
From dumpbin's text every address that an ADRP or ADR builds together with a following ADD, LDR or STR in the same straight line is worked
out again; each must be among the references of qs-pedump --code, and each of those must be confirmed by dumpbin's text."""
import re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
ped, dumpbin, *files = sys.argv[1:]
LINE = re.compile(r"^  ([0-9A-F]{16}): ([0-9A-F]{8})  (\S+)\s*(.*)$")
def num(s, word=0, sc=0):
    if not re.match(r"^\s*#?-?(0x)?[0-9A-Fa-f]+$", s): return (word >> 10 & 0xFFF) << sc # a name: the number is in the word
    s = s.strip().lstrip("#"); return int(s, 16) if s.startswith("0x") else -int(s[3:], 16) if s.startswith("-0x") else int(s)
def one(f):
    h = open(f, "rb").read(4096); e = int.from_bytes(h[60:64], "little")
    if h[e + 4:e + 6] != b"\x64\xAA" or any(h[e + 24 + 112 + 14 * 8:][:4]): return f, 0, 0, [], [], 0 # an x86 or .NET program in the ARM64 folder
    base = int(re.search(r"([0-9A-F]+) image base", subprocess.run([dumpbin, "/headers", f], capture_output=True, text=True, errors="replace").stdout)[1], 16)
    size = int(re.search(r"([0-9A-F]+) size of image", subprocess.run([dumpbin, "/headers", f], capture_output=True, text=True, errors="replace").stdout)[1], 16)
    T = subprocess.run([dumpbin, "/disasm", "/nologo", f], capture_output=True, text=True, errors="replace").stdout
    S19 = {str(i) for i in range(19, 30)}
    regs, want, seen = {}, set(), 0
    NAMES = {"ip0": "16", "ip1": "17", "pr": "18"}
    T = re.sub(r"\b([xw])(ip0|ip1|pr)\b", lambda m: m[1] + NAMES[m[2]], T)
    T = re.sub(r"\bfp\b", "x29", re.sub(r"\blr\b", "x30", T))
    for l in T.splitlines():
        m = LINE.match(l)
        if not m: regs = regs if l.strip().endswith(":") or not l.strip() else {}; continue # data between the functions
        seen += 1
        pc, op, a = int(m[1], 16), m[3].lower(), re.split(r",(?![^\[]*\])", m[4])
        a = [x.strip() for x in a]; word = int(m[2], 16)
        if op in ("adrp", "adr"): # dumpbin prints a name or a page; the word itself holds the number
            im = ((word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3); im -= (im >> 20) << 21
            regs[a[0]] = ((pc & ~4095) + im * 4096, 1) if op == "adrp" else (pc + im, 1)
            if op == "adr": want.add((regs[a[0]][0] - base, pc - base))
            continue
        if op in ("b", "br", "ret", "brk", "braa", "retaa", "retab", "drps", "eret", "dcd", "dci") or (op.startswith("ret")): regs = {}; continue
        if op in ("bl", "blr"): regs = {k: v for k, v in regs.items() if k[1:] in S19}; continue
        if op.startswith(("b.", "cb", "tb")) or re.fullmatch(r"b(eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|cs|cc)", op): continue
        if op in ("add", "sub") and len(a) >= 3 and a[1] in regs and not re.match(r"[xw]\d|sp", a[2]) and a[0].startswith("x"):
            v = num(a[2], word) << (12 if len(a) > 3 and "12" in a[3] else 0); t = regs[a[1]][0] + (v if op == "add" else -v)
            regs[a[0]] = (t, 1); want.add((t - base, pc - base)); continue
        mm = re.search(r"\[(x\d+)(?:,\s*((?![xw]\d)\S+?))?\](!?)(?:,\s*#\S+)?$", m[4])
        if mm and mm[1] in regs and not op.startswith(("ldx", "stx", "ldax", "stlx", "ldar", "stlr", "ldap", "cas", "swp", "ldadd", "ldclr", "ldset", "ldeor", "stadd", "ld1", "st1", "ld2", "st2", "ld3", "st3", "ld4", "st4")):
            want.add((regs[mm[1]][0] + (num(mm[2], word, word >> 30) if mm[2] else 0) - base, pc - base))
        if op == "mov" and len(a) == 2 and re.fullmatch(r"x\d+", a[0]) and a[1] in regs: regs[a[0]] = regs[a[1]]; continue
        if op.startswith(("cmp", "cmn", "tst", "ccmp", "ccmn", "fcmp", "nop", "prfm", "dmb", "dsb", "isb", "svc", "pac", "aut")) or (op.startswith("st") and "]!" not in m[4] and "]," not in m[4] and not op.startswith(("stx", "stlx"))): continue
        for r in {x.replace("w", "x", 1) for x in re.findall(r"\b[wx]\d+\b", ",".join(a[:2] if op.startswith(("ld", "stx", "stlx", "cas", "swp")) else a[:1]).split("[")[0])}: regs.pop(r, None) # may be written
        if (b := re.search(r"\[(x\d+).*(\]!$|\],)", m[4])): regs.pop(b[1], None)
        if op.startswith(("cas", "swp", "ldadd", "ldclr", "ldset", "ldeor", "stx", "stlx")): regs = {}
    out = subprocess.run([ped, "--code", f], capture_output=True, text=True, errors="replace").stdout
    have = {(int(t, 16), int(s, 16)) for t, s in re.findall(r"^ref ([0-9A-F]+) <- ([0-9A-F]+) rip", out, re.M)}
    want = {(t, s) for t, s in want if 0 <= t < size}
    lit = {x for x in have - want if re.search(rf"^  {base + x[1]:016X}: \S+  ldr\s+\S+,(?!\s*\[)", T, re.M)} if have - want else set()
    return f, seen, len(have), sorted(want - have), sorted(have - want - lit), len(lit)
tot = [0] * 5
with ThreadPoolExecutor(6) as ex:
    for f, seen, h, miss, extra, lit in ex.map(one, files):
        for i, v in enumerate((seen, h, len(miss), len(extra), lit)): tot[i] += v
        if miss or extra: print(f[-50:], "missed", len(miss), [f"{t:X}<-{s:X}" for t, s in miss[:4]], "not confirmed", len(extra), [f"{t:X}<-{s:X}" for t, s in extra[:4]])
print(len(files), "files,", tot[0], "instructions,", tot[1], "references;", tot[2], "missed,", tot[3], "not confirmed;", tot[4], "through literals")
sys.exit(bool(tot[2] or tot[3]))
