"""Fourth unseen set (SPEC D86): RSA code of libecc and Dropbear, for the rule as changed after the third set was read.

  corpus\\nameless\\build.cmd 4 [LIBRARY...]        nothing built here is ever run

Same output and tools as build2.py: DOWNLOADS/nameless4/samples/ID.exe and truth/ID.map."""
import concurrent.futures as cf, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build2
from build2 import G, DL, P
OUT = build2.OUT = DL + "/nameless4"; STUB = build2.STUB = OUT + "/stub"; ONLY = sys.argv[2:]
L, R = "nm4-libecc/src", "nm3-dropbear/src"
build2.LIBS = LIBS = {
    "libecc": (G(*(L + "/src/" + x for x in ("nn/*.c", "fp/*.c", "hash/*.c", "utils/utils*.c", "utils/print_buf.c", "external_deps/*.c", "examples/sig/rsa/rsa.c", "examples/hash/*.c"))) + [STUB + "/libecc/rnd.c"], [L + "/include", L + "/src/examples/sig/rsa", L + "/src"], ["WITH_STDLIB", "WORDSIZE=32"]),
    "dropbear": (G(*(R + "/src/" + x for x in ("rsa.c", "buffer.c", "bignum.c")), R + "/libtommath/*.c", *(R + "/libtomcrypt/src/" + x for x in ("hashes/sha1.c", "hashes/sha2/sha256.c", "hashes/sha2/sha512.c", "misc/zeromem.c", "misc/crypt/crypt_argchk.c", "ciphers/aes/aes.c"))),
                 [R + "/src", R + "/libtomcrypt/src/headers", R + "/libtommath"], ["LTC_SOURCE", "DROPBEAR_CLIENT=1", "DROPBEAR_SERVER=1", "HAVE_CRYPT=1", "BUNDLED_LIBTOM=1", "DROPBEAR_FUZZ=0"]),
}
LE = P + '#include "rsa.h"\nint main(int n, char **v) { rsa_priv_key k; rsa_pub_key u; u16 s = 256; u32 t = 256; LOAD rsa_import_simple_priv_key(&k, in, 256, in + 300, 256, NULL, 0, NULL, 0); rsa_import_pub_key(&u, in, 256, in + 600, 3); (void)s; (void)t; '
DR = P + '#include "includes.h"\n#include "dbutil.h"\n#include "rsa.h"\n#include "buffer.h"\nint main(int n, char **v) { dropbear_rsa_key k; buffer *q, *w; LOAD q = buf_new(4000); w = buf_new(500); buf_putbytes(q, in, 3000); buf_setpos(q, 0); buf_putbytes(w, in + 90, 200); '
D = build2.D = {
    "le_sign": ("libecc", "RSA", LE + "rsassa_pkcs1_v1_5_sign(&k, in, 100, a, &s, 2048, HASH_SHA256); SHOW }"),
    "le_verify": ("libecc", "RSA", LE + "a[0] = rsassa_pkcs1_v1_5_verify(&u, in, 100, in + 700, 256, 2048, HASH_SHA256); SHOW }"),
    "le_enc": ("libecc", "RSA", LE + "rsaes_pkcs1_v1_5_encrypt(&u, in, 32, a, &t, 2048, NULL, 0); SHOW }"),
    "le_dec": ("libecc", "RSA", LE + "rsaes_pkcs1_v1_5_decrypt(&k, in, 256, a, &t, 2048); SHOW }"),
    "le_pss": ("libecc", "RSA", LE + "rsassa_pss_sign(&k, in, 100, a, &s, 2048, HASH_SHA256, HASH_SHA256, 32, NULL); SHOW }"),
    "le_neg": ("libecc", "", P + '#include "rsa.h"\nint main(int n, char **v) { nn x, y, z; LOAD nn_init_from_buf(&x, in, 64); nn_init_from_buf(&y, in + 64, 64); nn_init(&z, 0); nn_mul(&z, &x, &y); nn_export_to_buf(a, 128, &z); SHOW }'),
    "db_sign": ("dropbear", "RSA", DR + "buf_get_rsa_priv_key(q, &k); buf_put_rsa_sign(q, &k, DROPBEAR_SIGNATURE_RSA_SHA256, w); memcpy(a, q->data, 64); SHOW }"),
    "db_verify": ("dropbear", "RSA", DR + "buf_get_rsa_pub_key(q, &k); a[0] = buf_rsa_verify(q, &k, DROPBEAR_SIGNATURE_RSA_SHA256, w); SHOW }"),
    "db_neg": ("dropbear", "", P + '#include "includes.h"\nint main(int n, char **v) { hash_state h; mp_int x, y; LOAD mp_init(&x); mp_init(&y); mp_from_ubin(&x, in, 100); mp_mul(&x, &x, &y); { size_t w; mp_to_ubin(&y, a, 256, &w); } sha256_init(&h); sha256_process(&h, in, 500); sha256_done(&h, a + 32); SHOW }'),
}
INC = """#ifndef DROPBEAR_INCLUDES_H_
#define DROPBEAR_INCLUDES_H_
#define DROPBEAR_COMPAT_H_
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <assert.h>
#include <limits.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <sys/types.h>
struct timeval; struct iovec { void *iov_base; size_t iov_len; };
typedef int uid_t; typedef int gid_t; typedef int socklen_t; typedef int fd_set;
#define TRACE(x)
#define LOG_WARNING 4
#define TRACE2(x)
#include "options.h"
#include "tommath.h"
#undef LTC_SOURCE
#include "tomcrypt.h"
#endif
"""
DB = """#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"
void die(const char *f, ...) { exit(1); }
void dropbear_exit(const char *f, ...) { exit(1); }
void dropbear_log(int p, const char *f, ...) {}
void fail_assert(const char *e, const char *f, int l) { exit(1); }
void m_burn(void *d, unsigned int n) { memset(d, 0, n); }
void *m_malloc(size_t z) { return calloc(1, z); }
void *m_calloc(size_t n, size_t z) { return calloc(n, z); }
void *m_realloc(void *p, size_t z) { return realloc(p, z); }
void m_free_direct(void *p) { free(p); }
void m_free_ltm(void *p, size_t n) { free(p); }
void *m_realloc_ltm(void *p, size_t o, size_t n) { return realloc(p, n); }
void *m_calloc_ltm(size_t n, size_t z) { return calloc(n, z); }
void genrandom(unsigned char *b, unsigned int n) { while (n--) *b++ = rand(); }
const char *signature_name_from_type(int t, unsigned int *n) { *n = 0; return ""; }
void gen_random_mpint(const mp_int *m, mp_int *r) { mp_rand(r, 30); }
int constant_time_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
"""
if __name__ == "__main__":
    for x in ("samples", "truth", "obj"): os.makedirs(f"{OUT}/{x}", exist_ok=True)
    for lib in LIBS: os.makedirs(f"{STUB}/{lib}", exist_ok=True)
    s = f"{STUB}/dropbear"  # copies, so that the header below is found before the one that needs a Unix system
    for f in ("rsa.c", "buffer.c", "bignum.c"):
        with open(f"{s}/{f}", "w") as o: o.write(open(f"{DL}/{R}/src/{f}", encoding="utf-8").read())
    for n, t in (("includes.h", INC), ("glue.c", DB), ("config.h", "#define BUNDLED_LIBTOM 1\n#define DROPBEAR_FUZZ 0\n"), ("localoptions.h", "")): open(f"{s}/{n}", "w").write(t)
    open(f"{STUB}/libecc/rnd.c", "w").write("#include <stdlib.h>\n#ifdef _MSC_VER\nint get_random(unsigned char *b, unsigned short n) { while (n--) *b++ = (unsigned char)rand(); return 0; }\nint get_ms_time(unsigned long long *t) { *t = 1; return 0; }\n#endif\n")
    import re  # what the Makefile does with ifndef_wrapper.sh
    open(f"{s}/default_options_guard.h", "w").write(re.sub(r"(?m)^#define ([A-Za-z0-9_]+).*$", r"#ifndef \1\n\g<0>\n#endif", open(f"{DL}/{R}/src/default_options.h", encoding="utf-8").read()))
    src = LIBS["dropbear"]; LIBS["dropbear"] = ([f"{s}/{f}" for f in ("rsa.c", "buffer.c", "bignum.c", "glue.c")] + src[0][3:], src[1], src[2])
    with cf.ThreadPoolExecutor(2) as ex:
        for f in [ex.submit(build2.one, l, c) for l in (ONLY or LIBS) for c in build2.COMP if l != "dropbear" or c[0] == "g"]: print("\n".join(f.result()), flush=True)
