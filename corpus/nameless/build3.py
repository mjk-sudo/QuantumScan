"""Third unseen set (SPEC D86): RSA code of wolfSSL, Mongoose, Nettle and SymCrypt, fetched after the rules of rsapad.c were final.

  corpus\\nameless\\build.cmd 3 [LIBRARY...]        nothing built here is ever run

Same output and tools as build2.py: DOWNLOADS/nameless3/samples/ID.exe and truth/ID.map."""
import concurrent.futures as cf, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build2
from build2 import G, DL, P
OUT = build2.OUT = DL + "/nameless3"; STUB = build2.STUB = OUT + "/stub"; ONLY = sys.argv[2:]
W, M, N, S = (f"nm3-{x}/src" for x in ("wolfssl", "mongoose", "nettle", "symcrypt"))
build2.LIBS = LIBS = {
    "wolf": (G(W + "/wolfcrypt/src/*.c"), [W], ["WOLFSSL_USER_SETTINGS"]),
    "goose": (G(M + "/mongoose.c"), [M], ["MG_TLS=MG_TLS_BUILTIN"]),
    "nettle": ([f for f in G(*(N + "/" + x for x in ("rsa*.c", "pkcs1*.c", "pss*.c", "sha1*.c", "sha2*.c", "sha5*.c", "md5*.c", "mini-gmp.c", "gmp-glue.c", "bignum*.c", "memxor*.c", "memeql*.c", "cnd-*.c", "write-*.c",
                                                       "nettle-internal.c", "buffer*.c", "realloc.c", "aes*.c", "cbc.c", "yarrow*.c"))) if "2sexp" not in f], [N], ["HAVE_CONFIG_H"]),
    "symcrypt": ([f for f in G(S + "/lib/*.c") if not os.path.basename(f).startswith(("env_", "FatalIntercept", "libmain"))] + G(S + "/lib/env_generic.c", S + "/lib/libmain.c"),
                 [S + "/inc", S + "/lib"], ["SYMCRYPT_IGNORE_PLATFORM"]),
}
WO = P + '#include <wolfssl/wolfcrypt/settings.h>\n#include <wolfssl/wolfcrypt/rsa.h>\n#include <wolfssl/wolfcrypt/aes.h>\n#include <wolfssl/wolfcrypt/sha256.h>\nstatic RsaKey k; static WC_RNG g;\nint main(int n, char **v) { word32 x = 0; LOAD '
WK = "wc_InitRsaKey(&k, NULL); wc_InitRng(&g); wc_RsaPrivateKeyDecode(in, &x, &k, 1200); "
MG = P + '#include "mongoose.h"\nint mg_rsa_mod_pow(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);\nbool mg_rsa_verify(const uint8_t *, size_t, const uint8_t *);\n' \
         "bool mg_rsa_pkcs_verify(const uint8_t *, size_t, const uint8_t *, size_t);\nint main(int n, char **v) { LOAD "
NE = P + '#include "config.h"\n#include "rsa.h"\n#include "aes.h"\n#include "cbc.h"\nstatic void rnd(void *c, size_t z, uint8_t *d) { memcpy(d, in, z); }\nint main(int n, char **v) { struct rsa_public_key u; struct rsa_private_key k; struct sha256_ctx h; mpz_t s; LOAD ' \
         "rsa_public_key_init(&u); rsa_private_key_init(&k); mpz_init(s); sha256_init(&h); sha256_update(&h, 500, in); "
NS = "nettle_mpz_get_str_256(256, a, s); SHOW }"
SY = P + '#include <symcrypt.h>\nSYMCRYPT_ENVIRONMENT_GENERIC\nPVOID SYMCRYPT_CALL SymCryptCallbackAlloc(SIZE_T z) { return malloc(z); }\nVOID SYMCRYPT_CALL SymCryptCallbackFree(PVOID p) { free(p); }\n' \
         "SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptCallbackRandom(PBYTE p, SIZE_T z) { memcpy(p, in, z); return SYMCRYPT_NO_ERROR; }\n" \
         "PVOID SYMCRYPT_CALL SymCryptCallbackAllocateMutexInprocForQuickAcquire(VOID) { return in; }\nVOID SYMCRYPT_CALL SymCryptCallbackAcquireMutexInproc(PVOID p) {}\nVOID SYMCRYPT_CALL SymCryptCallbackReleaseMutexInproc(PVOID p) {}\nVOID SYMCRYPT_CALL SymCryptCallbackFreeMutexInproc(PVOID p) {}\n" \
         "VOID SYMCRYPT_CALL SymCryptFatalIntercept(UINT32 c) { exit(1); }\nint main(int n, char **v) { SIZE_T z; UINT64 e = 3; LOAD "
SK = "SYMCRYPT_RSA_PARAMS q = {1, 2048, 2, 1}; PCBYTE pp[2] = {in, in + 128}; SIZE_T pc[2] = {128, 128}; PSYMCRYPT_RSAKEY k = SymCryptRsakeyAllocate(&q, 0); " \
     "SymCryptRsakeySetValue(in, 256, &e, 1, pp, pc, 2, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, SYMCRYPT_FLAG_RSAKEY_SIGN, k); "
D = {
    "wf_sign": ("wolf", "RSA", WO + WK + "wc_RsaSSL_Sign(in, 32, a, 256, &k, &g); SHOW }"),
    "wf_verify": ("wolf", "RSA", WO + "wc_InitRsaKey(&k, NULL); wc_RsaPublicKeyDecodeRaw(in, 256, in + 300, 3, &k); wc_RsaSSL_Verify(in, 256, a, 256, &k); SHOW }"),
    "wf_dec": ("wolf", "RSA", WO + WK + "wc_RsaPrivateDecrypt(in, 256, a, 256, &k); SHOW }"),
    "wf_pss": ("wolf", "RSA", WO + WK + "wc_RsaPSS_Sign(in, 32, a, 256, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &k, &g); SHOW }"),
    "wf_neg": ("wolf", "", WO + "{ Aes c; wc_Sha256 h; wc_AesInit(&c, NULL, 0); wc_AesSetKey(&c, in, 16, in + 16, AES_ENCRYPTION); wc_AesCbcEncrypt(&c, a, in, 64); wc_InitSha256(&h); wc_Sha256Update(&h, in, 500); wc_Sha256Final(&h, a + 64); } SHOW }"),
    "mg_pkcs": ("goose", "RSA", MG + "mg_rsa_mod_pow(in, 256, in + 300, 3, in + 400, 256, a, 256); a[900] = mg_rsa_pkcs_verify(a, 256, in, 32); SHOW }"),
    "mg_pss": ("goose", "RSA", MG + "mg_rsa_mod_pow(in, 256, in + 300, 3, in + 400, 256, a, 256); a[900] = mg_rsa_verify(a, 256, in); SHOW }"),
    "mg_neg": ("goose", "", MG + "{ uint8_t h[32]; mg_sha256(h, in, 500); mg_aes_gcm_encrypt(a, in, 64, in + 100, 16, in + 200, 12, in + 300, 5, a + 80, 16); a[70] = h[0]; } SHOW }"),
    "ne_sign": ("nettle", "RSA", NE + "nettle_mpz_set_str_256_u(k.p, 128, in); k.size = 256; rsa_sha256_sign(&k, &h, s); " + NS),
    "ne_verify": ("nettle", "RSA", NE + "nettle_mpz_set_str_256_u(u.n, 256, in); u.size = 256; a[90] = rsa_sha256_verify(&u, &h, s); " + NS),
    "ne_enc": ("nettle", "RSA", NE + "nettle_mpz_set_str_256_u(u.n, 256, in); u.size = 256; rsa_encrypt(&u, NULL, rnd, 32, in, s); " + NS),
    "ne_dec": ("nettle", "RSA", NE + "{ size_t l = 256; nettle_mpz_set_str_256_u(k.p, 128, in); k.size = 256; rsa_decrypt(&k, &l, b, s); } " + NS),
    "ne_neg": ("nettle", "", P + '#include "config.h"\n#include "bignum.h"\n#include "sha2.h"\nint main(int n, char **v) { mpz_t x, y; struct sha256_ctx h; LOAD mpz_init(x); mpz_init(y); mpz_set_str(x, v[1], 10); mpz_mul(y, x, x); puts(mpz_get_str(NULL, 10, y)); sha256_init(&h); sha256_update(&h, 500, in); SHOW }'),
    "sy_sign": ("symcrypt", "RSA", SY + SK + "SymCryptRsaPkcs1Sign(k, in, 32, SymCryptSha256OidList, 1, 0, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, a, 256, &z); SHOW }"),
    "sy_dec": ("symcrypt", "RSA", SY + SK + "SymCryptRsaPkcs1Decrypt(k, in, 256, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, 0, a, 256, &z); SHOW }"),
    "sy_pss": ("symcrypt", "RSA", SY + SK + "SymCryptRsaPssSign(k, in, 32, SymCryptSha256Algorithm, 32, 0, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, a, 256, &z); SHOW }"),
    "sy_neg": ("symcrypt", "", SY + "{ SYMCRYPT_AES_EXPANDED_KEY k; SymCryptAesExpandKey(&k, in, 16); SymCryptAesEncrypt(&k, in, a); SymCryptSha256(in, 500, a + 16); (void)z; (void)e; } SHOW }"),
}
build2.D = D
STUBS = (("wolf", "user_settings.h", "#include <stddef.h>\n#include <stdio.h>\n#include <stdarg.h>\n#define SINGLE_THREADED\n#define WOLFSSL_SMALL_STACK\n#define WOLFSSL_SP_NO_DYN_STACK\n#define WOLFCRYPT_ONLY\n#define NO_FILESYSTEM\n#define NO_ERROR_STRINGS\n#define WOLFSSL_SP_MATH_ALL\n#define WC_RSA_PSS\n#define NO_DSA\n#define NO_DH\n#define NO_DES3\n#define NO_MD4\n#define NO_RC4\n#define NO_OLD_TLS\n#define NO_PWDBASED\n#define WC_RSA_BLINDING\n#define HAVE_HASHDRBG\n"),
         ("nettle", "version.h", "#define NETTLE_VERSION_MAJOR 3\n#define NETTLE_VERSION_MINOR 10\n#define NETTLE_VERSION_PATCH_LEVEL 0\n#define NETTLE_USE_MINI_GMP 1\n#define GMP_NUMB_BITS 32\n"),
         ("nettle", "config.h", "#define SIZEOF_LONG 4\n#define SIZEOF_SIZE_T 8\n#define LSX_FPU 0\n#define NORETURN\n#define PRINTF_STYLE(f, a)\n#define UNUSED\n#include <malloc.h>\n#define HAVE_MALLOC_H 1\n#ifdef __GNUC__\n#define HAVE_ALLOCA 1\n#endif\n"),
         ("nettle", "mini-gmp-config.h", ""))
if __name__ == "__main__":
    for x in ("samples", "truth", "obj"): os.makedirs(f"{OUT}/{x}", exist_ok=True)
    for lib in LIBS: os.makedirs(f"{STUB}/{lib}", exist_ok=True)
    for lib, name, text in STUBS: open(f"{STUB}/{lib}/{name}", "w").write(text)
    for name in ("symcrypt_internal_shared.inc", "buildInfo.h"):  # what scripts/version.py does
        t = open(f"{DL}/{S}/conf/{name}.in", encoding="utf-8").read()
        for a, b in (("@SYMCRYPT_VERSION_MAJOR@", "103"), ("@SYMCRYPT_VERSION_MINOR@", "0"), ("@SYMCRYPT_VERSION_PATCH@", "0")): t = t.replace(a, b)
        open(f"{STUB}/symcrypt/{name}", "w", encoding="utf-8").write(t)
    with cf.ThreadPoolExecutor(2) as ex:
        for f in [ex.submit(build2.one, l, c) for l in (ONLY or LIBS) for c in build2.COMP if l != "symcrypt" or c[:2] == "cl"]: print("\n".join(f.result()), flush=True)
