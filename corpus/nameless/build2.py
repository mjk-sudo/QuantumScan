"""Second unseen set (SPEC D63): RSA and other public-key code of libraries that no rule was made from, by two compilers.

  corpus\\nameless\\build.cmd 2 [LIBRARY...]        nothing built here is ever run

Output like build.py: DOWNLOADS/nameless2/samples/ID.exe and truth/ID.map, ID = driver-compiler. No symbols, no debug data.
A source file that a compiler refuses is left out (printed); the linker then says whether the driver needs it."""
import concurrent.futures as cf, glob, os, subprocess, sys
DL = "E:/QuantumScan-downloads"; OUT = DL + "/nameless2"; ONLY = sys.argv[2:]
G = lambda *p: [f.replace("\\", "/") for x in p for f in sorted(glob.glob(DL + "/" + x, recursive=True))]
COMP = ("cl-O2-x64", "cl-O1-x64", "gcc-O2-x64", "gcc-Os-x64")
STUB = OUT + "/stub"
LIBS = {  # sources, include folders, defines
    "axtls": (G("nm2-axtls/src/crypto/*.c"), ["nm2-axtls/src/ssl", "nm2-axtls/src/crypto"], ["WIN32"]),
    "hostap": (G(*("nm2-hostap/src/src/tls/" + f for f in ("rsa.c", "pkcs1.c", "bignum.c", "asn1.c", "libtommath.c", "pkcs8.c", "pkcs5.c")), "nm2-hostap/src/src/crypto/crypto_internal*.c",
                 "nm2-hostap/src/src/crypto/*-internal*.c", "nm2-hostap/src/src/crypto/dh_group*.c", "nm2-hostap/src/src/crypto/rc4.c", "nm2-hostap/src/src/crypto/md5.c", "nm2-hostap/src/src/crypto/sha1.c", "nm2-hostap/src/src/crypto/sha1-pbkdf2.c", "nm2-hostap/src/src/crypto/sha256.c", "nm2-hostap/src/src/crypto/aes-ctr.c", "nm2-hostap/src/src/utils/wpabuf.c", "nm2-hostap/src/src/utils/common.c", "nm2-hostap/src/src/utils/os_win32.c"),
               ["nm2-hostap/src/src", "nm2-hostap/src/src/utils"], ["CONFIG_NATIVE_WINDOWS", "CONFIG_INTERNAL_LIBTOMMATH", "CONFIG_CRYPTO_INTERNAL", "CONFIG_NO_STDOUT_DEBUG", "CONFIG_NO_WPA_MSG", "ALL_DH_GROUPS"]),
    "putty": (G("nm2-putty/src/crypto/*.c", "nm2-putty/src/utils/*.c", "nm2-putty/src/stubs/null-key.c"), ["nm2-putty/src", "nm2-putty/src/windows"], ["_WINDOWS", "SECURITY_WIN32"]),
    "vboot": (G(*("nm2-vboot/src/firmware/2lib/" + f for f in ("2rsa.c", "2sha256.c", "2sha512.c", "2sha1.c", "2sha_utility.c", "2common.c", "2hmac.c", "2stub_hwcrypto.c"))),
              ["nm2-vboot/src/firmware/2lib/include", "nm2-vboot/src/firmware/include"], []),
    "avb": (G("nm2-avb/src/libavb/avb_rsa.c", "nm2-avb/src/libavb/avb_util.c", "nm2-avb/src/libavb/avb_crypto.c", "nm2-avb/src/libavb/avb_sysdeps_posix.c", "nm2-avb/src/libavb/crypto/sha*_impl.c"),
            ["nm2-avb/src/libavb", "nm2-avb/src/libavb/crypto", "nm2-avb/src"], ["AVB_COMPILATION"]),
}
P = """#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static unsigned char in[4096], a[4096], b[4096], c[4096];
#define LOAD if (n < 2) return 2; { size_t z = strlen(v[1]); memcpy(in, v[1], z > 4000 ? 4000 : z); }
#define SHOW { int i; for (i = 0; i < 64; i++) printf("%02x", a[i]); return 0; }
"""
HO = P + '#include "utils/includes.h"\n#include "utils/common.h"\n#include "crypto/crypto.h"\n#include "crypto/dh_groups.h"\nint main(int n, char **v) { size_t l = sizeof a; LOAD '
AX = P + '#include "os_port.h"\n#include "crypto.h"\nuint8_t ax_array_read_u8(const uint8_t *p, int i) { return p[i]; }\nvoid ax_wdt_feed(void) {}\n#ifdef _MSC_VER\nvoid gettimeofday(struct timeval *t, void *z) { memset(t, 0, 8); }\n#endif\nint rand_r(unsigned *s) { return (int)(*s = *s * 1103515245u + 12345u) & 0x7fff; }\n'
PU = P + '#include "putty.h"\n#include "ssh.h"\n#include "mpint.h"\nvoid random_read(void *p, size_t z) { memcpy(p, in, z); }\nvoid modalfatalbox(const char *p, ...) { exit(1); }\nvoid out_of_memory(void) { exit(1); }\n'
VB = P + '#include "2sysincludes.h"\n#include "2common.h"\n#include "2rsa.h"\n#include "2sha.h"\n#include "2api.h"\nvoid vb2ex_printf(const char *f, const char *t, ...) {}\nvoid vb2ex_abort(void) { exit(1); }\n'
D = {  # driver: (library, truth families joined by +, source)
    "ax_rsa_sign": ("axtls", "RSA", AX + "int main(int n, char **v) { RSA_CTX *k = NULL; LOAD RSA_priv_key_new(&k, in, 256, in + 256, 3, in + 300, 256, in, 128, in + 128, 128, in + 600, 128, in + 800, 128, in + 1000, 128); RSA_encrypt(k, in, 32, a, 1); SHOW }"),
    "ax_rsa_dec": ("axtls", "RSA", AX + "int main(int n, char **v) { RSA_CTX *k = NULL; LOAD RSA_priv_key_new(&k, in, 256, in + 256, 3, in + 300, 256, in, 128, in + 128, 128, in + 600, 128, in + 800, 128, in + 1000, 128); RSA_decrypt(k, in + 700, a, 256, 1); SHOW }"),
    "ax_neg": ("axtls", "", AX + "int main(int n, char **v) { SHA256_CTX s; AES_CTX k; LOAD SHA256_Init(&s); SHA256_Update(&s, in, 500); SHA256_Final(a, &s); AES_set_key(&k, in, in + 16, AES_MODE_128); AES_cbc_encrypt(&k, in, a + 32, 64); SHOW }"),
    "ho_rsa_sign": ("hostap", "RSA", HO + "{ struct crypto_private_key *k = crypto_private_key_import(in, 1200, NULL); crypto_private_key_sign_pkcs1(k, in, 32, a, &l); } SHOW }"),
    "ho_rsa_enc": ("hostap", "RSA", HO + "{ struct crypto_public_key *k = crypto_public_key_import(in, 270); crypto_public_key_encrypt_pkcs1_v15(k, in, 32, a, &l); } SHOW }"),
    "ho_dh": ("hostap", "DH", HO + "{ const struct dh_group *g = dh_groups_get(14); if (g) crypto_mod_exp(g->generator, g->generator_len, in, 256, g->prime, g->prime_len, a, &l); } SHOW }"),
    "ho_neg": ("hostap", "", HO + "{ const u8 *p = in; size_t q = 500; void *k = aes_encrypt_init(in, 16); sha256_vector(1, &p, &q, a); aes_encrypt(k, in, a + 32); (void)l; } SHOW }"),
    "pu_rsa1": ("putty", "RSA", PU + "int main(int n, char **v) { RSAKey k; LOAD memset(&k, 0, sizeof k); k.modulus = mp_from_bytes_be(make_ptrlen(in, 256)); k.exponent = mp_from_integer(65537); k.bytes = 256; memcpy(a, in, 32); rsa_ssh1_encrypt(a, 32, &k); SHOW }"),
    "pu_neg": ("putty", "", PU + "int main(int n, char **v) { mp_int *x, *y; char *s; LOAD x = mp_from_decimal(v[1]); y = mp_mul(x, x); s = mp_get_decimal(y); puts(s); return 0; }"),
    "avb_rsa": ("avb", "RSA", P + '#include "avb_rsa.h"\nint main(int n, char **v) { LOAD a[0] = (unsigned char)avb_rsa_verify(AVB_ALGORITHM_TYPE_SHA256_RSA2048, in, 520, in + 600, 256, in, 32); SHOW }'),
    "vb_rsa": ("vboot", "RSA", VB + "int main(int n, char **v) { static struct vb2_public_key k; struct vb2_workbuf w; LOAD k.arrsize = 64; k.n0inv = in[0]; k.n = (const uint32_t *)in; k.rr = (const uint32_t *)(in + 256); k.sig_alg = VB2_SIG_RSA2048; k.hash_alg = VB2_HASH_SHA256; vb2_workbuf_init(&w, b, sizeof b); a[0] = (unsigned char)vb2_rsa_verify_digest(&k, c, in, &w); SHOW }"),
}
def run(cmd, cwd): return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace")
def one(lib, comp):
    if lib in ("hostap", "vboot", "avb") and comp[:2] == "cl": return []  # needs GNU C
    if lib == "axtls" and comp[:3] == "gcc": return []  # its Windows branch uses Microsoft's i64 suffix
    src, inc, de = LIBS[lib]; obj = f"{OUT}/obj/{lib}/{comp}"; os.makedirs(obj, exist_ok=True); log = []
    cc, opt, _ = comp.split("-"); I = [STUB + "/" + lib, *(DL + "/" + i for i in inc)]
    if cc == "cl": com = ["cl", "/nologo", "/c", "/w", "/MT", "/Gy", "/Gw", "/" + opt, "/std:c17", "/D_CRT_SECURE_NO_WARNINGS", *("/D" + x for x in de), *("/I" + i for i in I)]
    else: com = ["gcc", "-c", "-w", *(["-DHAVE_STRTOUMAX=1"] if lib == "putty" else []), "-" + opt, "-ffunction-sections", "-fdata-sections", *("-D" + x for x in de), *("-I" + i for i in I)]
    if lib == "vboot":  # weak functions do not resolve in PE files: the same source without the attribute
        w = [x for x in src if x.endswith("2stub_hwcrypto.c")][0]; t = open(w, encoding="utf-8").read()
        for a in ("__attribute__((weak))", "__weak"): t = t.replace(a, "")
        open(obj + "/2stub_strong.c", "w").write(t); src = [x for x in src if x != w] + [obj + "/2stub_strong.c"]
    def cmp(s, o): return s, run([*com, *(["/Fo" + o, s] if cc == "cl" else ["-o", o, s])], obj)
    if not os.path.exists(obj + "/done"):
        with cf.ThreadPoolExecutor(4) as ex:
            for s, r in ex.map(lambda t: cmp(t[1], f"{obj}/{t[0]}.obj"), enumerate(src)):
                if r.returncode: log.append("left out " + os.path.basename(s) + ": " + next((l for l in (r.stdout + r.stderr).split("\n") if "error" in l), "?")[-150:])
        open(obj + "/done", "w").write("")
    objs = [o for k in range(len(src)) for o in [f"{obj}/{k}.obj"] if os.path.exists(o)]
    lp = f"{obj}/l.lib"
    if os.path.exists(lp): os.remove(lp)
    open(obj + "/l.rsp", "w").write("\n".join(objs))
    run(["lib", "/nologo", "/OUT:" + lp, "@" + obj + "/l.rsp"] if cc == "cl" else ["ar", "rcs", lp, "@" + obj + "/l.rsp"], obj)
    for d, (l, _, text) in D.items():
        if l != lib: continue
        i = f"{d}-{comp}"; c = f"{obj}/{d}.c"; open(c, "w").write(text); r = cmp(c, f"{obj}/{d}.o")[1]
        if not r.returncode:
            if cc == "cl": r = run(["link", "/nologo", "/OPT:REF", "/OPT:ICF", f"/OUT:{OUT}/samples/{i}.exe", f"/MAP:{OUT}/truth/{i}.map", f"{obj}/{d}.o", lp, "advapi32.lib", "bcrypt.lib", "user32.lib", "ws2_32.lib", "shell32.lib"], obj)
            else: r = run(["gcc", "-static", "-s", "-Wl,--gc-sections", f"-Wl,-Map={OUT}/truth/{i}.map", "-o", f"{OUT}/samples/{i}.exe", f"{obj}/{d}.o", *(objs if lib == "vboot" else [lp]), "-ladvapi32", "-lbcrypt", "-lws2_32"], obj)
        log.append(("ok " if not r.returncode else "FAILED ") + i + ("" if not r.returncode else ": " + " | ".join([x[-170:] for x in (r.stdout + r.stderr).split("\n") if "error" in x or "undefined" in x][:4])))
    return log
if __name__ == "__main__":
    for x in ("samples", "truth", "obj"): os.makedirs(f"{OUT}/{x}", exist_ok=True)
    for lib, name, text in (("putty", "cmake.h", ""),
                            ("vboot", "endian.h", "#include <stdlib.h>\n#ifdef _MSC_VER\n#define htobe32 _byteswap_ulong\n#define be32toh _byteswap_ulong\n#define htobe64 _byteswap_uint64\n#define be64toh _byteswap_uint64\n#else\n#define htobe32 __builtin_bswap32\n#define be32toh __builtin_bswap32\n#define htobe64 __builtin_bswap64\n#define be64toh __builtin_bswap64\n#endif\n")):
        os.makedirs(f"{STUB}/{lib}", exist_ok=True); open(f"{STUB}/{lib}/{name}", "w").write(text)
    for lib in LIBS: os.makedirs(f"{STUB}/{lib}", exist_ok=True)
    with cf.ThreadPoolExecutor(2) as ex:
        for f in [ex.submit(one, l, c) for l in (ONLY or LIBS) for c in COMP]: print("\n".join(f.result()), flush=True)
