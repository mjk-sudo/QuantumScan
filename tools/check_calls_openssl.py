"""Independent check of constants passed to OpenSSL (SPEC D80), x64 programs, against Microsoft's disassembler.
usage: python -I tools/check_calls_openssl.py QUANTUMSCAN DB DUMPBIN WORK FILE...      (files are only read)
From dumpbin's text: every call of a watched import (directly or through a jump stub); the last instruction before it, in the same straight
line, that writes the argument register. If that is an immediate, the report must have the same meaning; and a value the report gives without
"followed" must be that immediate (or a text address for names)."""
import glob, json, os, re, shutil, subprocess, sys, collections
from concurrent.futures import ThreadPoolExecutor
QS, DB, DUMP, WORK, *F = sys.argv[1:]
R = [("rcx", "ecx"), ("rdx", "edx"), ("r8", "r8d"), ("r9", "r9d")]
NID = {409: 192, 713: 224, 415: 256, 715: 384, 716: 521, 714: 256, 927: 256, 931: 384, 933: 512, 1172: 256}
PK = {6: "RSA", 19: "RSA", 912: "RSA", 116: "DSA", 28: "FFDH", 920: "FFDH", 408: "EC_UNSPECIFIED", 1172: "EC_UNSPECIFIED", 1034: "X25519", 1035: "X448", 1087: "ED25519", 1088: "ED448"}
size = lambda a: lambda v: (a, v if 128 <= v <= 65535 else None)
curve = lambda v: ("EC_UNSPECIFIED", NID.get(v)); pkey = lambda v: (PK.get(v), None)
API = {"RSA_generate_key_ex": (1, size("RSA")), "RSA_generate_key": (0, size("RSA")), "RSA_generate_multi_prime_key": (1, size("RSA")), "EVP_PKEY_CTX_set_rsa_keygen_bits": (1, size("RSA")),
       "DH_generate_parameters_ex": (1, size("FFDH")), "EVP_PKEY_CTX_set_dh_paramgen_prime_len": (1, size("FFDH")), "DSA_generate_parameters_ex": (1, size("DSA")),
       "EVP_PKEY_CTX_set_dsa_paramgen_bits": (1, size("DSA")), "EC_KEY_new_by_curve_name": (0, curve), "EC_KEY_new_by_curve_name_ex": (2, curve), "EC_GROUP_new_by_curve_name": (0, curve),
       "EC_GROUP_new_by_curve_name_ex": (2, curve), "EVP_PKEY_CTX_set_ec_paramgen_curve_nid": (1, curve), "EVP_PKEY_CTX_new_id": (0, pkey), "EVP_PKEY_new_raw_private_key": (0, pkey), "EVP_PKEY_new_raw_public_key": (0, pkey)}
run = lambda *a: subprocess.run(a, capture_output=True, text=True, errors="replace").stdout
def disasm(f):
    base = int(re.search(r"([0-9A-F]+) image base", run(DUMP, "/headers", f))[1], 16)
    T = [(int(m[1], 16), m[2].lower(), m[3]) for m in re.finditer(r"^  ([0-9A-F]{16}): (\S+) *(.*)$", run(DUMP, "/disasm:nobytes", "/nologo", f), re.M)]
    slots, mod = {}, ""
    for l in run(DUMP, "/imports", "/nologo", f).splitlines():
        if re.fullmatch(r"    \S+", l): mod, n = l.strip(), 0
        elif m := re.fullmatch(r"\s+([0-9A-F]+) Import Address Table", l): iat = int(m[1], 16)
        elif m := re.fullmatch(r"\s+([0-9A-F]+) (\w+)", l):
            if len(m[1]) <= 4 and "time" not in l and "Index" not in l: slots[iat + 8 * n] = m[2]; n += 1
        elif re.search(r"Ordinal\s+\d+$", l): n += 1
    stub = {}; out = {}
    def target(a):
        if m := re.search(r"\[([0-9A-F]+)h\]", a): return slots.get(int(m[1], 16))
        if re.fullmatch(r"[0-9A-F]{16}", a): return stub.get(int(a, 16))
    for v, op, a in T:
        if op == "jmp" and target(a): stub[v] = target(a)
    for i, (v, op, a) in enumerate(T):
        n = target(a) if op == "call" else None
        if n not in API: continue
        arg, mean = API[n]; imm = None
        for w, o, b in reversed(T[max(0, i - 40):i]):
            d = b.split(",")[0]
            if o in ("call", "ret", "int", "nop") or o[0] == "j": break
            if d in R[arg]:
                if o == "mov" and re.fullmatch(r"[0-9A-F]+h?", b.split(",")[1]): x = b.split(",")[1]; imm = int(x[:-1], 16) if x.endswith("h") else int(x)
                break
        out[v - base] = (n, mean(imm) if imm is not None else None)
    return out
shutil.rmtree(WORK, ignore_errors=True); os.makedirs(WORK)
for i in range(0, len(F), 60): subprocess.run([QS, "--db", DB, "--no-archives", "--json-dir", f"{WORK}/{i}", *F[i:i + 60]], capture_output=True)
rep = {}
for p in glob.glob(WORK + "/*/*.json"):
    j = json.load(open(p, encoding="utf-8")); rep[os.path.normcase(os.path.abspath(j["run_metadata"]["input_path"]))] = j["canonical"].get("crypto_calls") or {"listed": []}
bad = 0; c = collections.Counter()
with ThreadPoolExecutor(8) as ex: D = list(ex.map(disasm, F))
for f, want in zip(F, D):
    have = collections.defaultdict(list)
    for y in rep.get(os.path.normcase(os.path.abspath(f)), {"listed": []})["listed"]:
        if y["api"] in API: have[y["rva"]].append(y)
    for a, (n, m) in want.items():
        c["calls"] += 1; h = have.get(a, [])
        if m and m[0]:
            c["constants"] += 1
            if [(y.get("algorithm"), y.get("key_bits")) for y in h] != [m]: bad += 1; print(os.path.basename(f), hex(a), n, m, h)
        elif not m: c["followed"] += any(y.get("followed") for y in h); c["no size or name"] += not any(y.get("followed") for y in h)
    for a in set(have) - set(want): c["only in the report (dumpbin does not see the call)"] += 1; print("extra", os.path.basename(f), hex(a), have[a][0]["api"])
    if want: c["files"] += 1
print(dict(c), bad, "different"); sys.exit(bool(bad))
