/* Version texts of crypto libraries (SPEC D57); contract: include/qs/libver.h.
 * Texts: opensslv.h OPENSSL_VERSION_TEXT, mbedtls/build_info.h MBEDTLS_VERSION_STRING_FULL, wolfSSL's version text as built in the corpus,
 * Go's debug/buildinfo/buildinfo.go. First versions with ML-KEM: OpenSSL 3.5 NEWS.md, Go api/go1.24.txt (docs/sources.md S53, S54). */
#include "qs/libver.h"
#include <string.h>

static const struct { const char *head; uint8_t lib; char first; } T[] = {
    {"OpenSSL ", QS_LIB_OPENSSL, 'O'}, {"LibreSSL ", QS_LIB_LIBRESSL, 'L'}, {"Mbed TLS ", QS_LIB_MBEDTLS, 'M'},
    {"mbed TLS ", QS_LIB_MBEDTLS, 'm'}, {"wolfSSL ", QS_LIB_WOLFSSL, 'w'}};

/* digits "." digits "." digits, then letters or digits ("1.1.1w"); go: two or three numbers and "rc1"-like ends. 0 = not a version */
static uint32_t version(const uint8_t *p, uint64_t n, int go, char *out) {
    uint32_t k = 0, dots = 0, digits = 0;
    for (; k < n && k < 15; k++) {
        uint8_t c = p[k];
        if (c >= '0' && c <= '9') digits++;
        else if (c == '.' && digits) dots++, digits = 0;
        else break;
        out[k] = (char)c;
    }
    if (!digits || dots < (go ? 1u : 2u) || dots > 2) return 0;
    for (; k < n && k < 15 && ((p[k] >= 'a' && p[k] <= 'z') || (p[k] >= '0' && p[k] <= '9')); k++) out[k] = (char)p[k];
    out[k] = 0;
    return k;
}

static void add(qs_libvers *r, uint8_t lib, const char *v, uint64_t off) {
    for (uint32_t i = 0; i < r->n; i++)
        if (r->v[i].lib == lib && strcmp(r->v[i].version, v) == 0) return;
    if (r->n == QS_LIBVER_MAX) return;
    qs_libver *q = &r->v[r->n++];
    q->lib = lib, q->off = off;
    memcpy(q->version, v, strlen(v) + 1);
}

void qs_libver_scan(qs_buf f, qs_libvers *r) {
    static const uint8_t GO[] = "\xff Go buildinf:";
    memset(r, 0, sizeof *r);
    for (uint64_t i = 0; f.ptr && i + 12 < f.len; i++) {
        uint8_t c = f.ptr[i];
        char v[16];
        if (c == 0xFF) {
            /* 14-byte mark, pointer size, flags; since Go 1.18 (flag 2) the version is a length-prefixed text at byte 32 */
            if (f.len - i < 48 || memcmp(f.ptr + i, GO, 14) != 0 || !(f.ptr[i + 15] & 2)) continue;
            uint8_t n = f.ptr[i + 32];
            if (n >= 5 && n < 128 && n <= f.len - i - 33 && memcmp(f.ptr + i + 33, "go", 2) == 0 && version(f.ptr + i + 35, n - 2u, 1, v)) add(r, QS_LIB_GO, v, i);
            continue;
        }
        if (c != 'O' && c != 'L' && c != 'M' && c != 'm' && c != 'w') continue;
        for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
            size_t h = strlen(T[k].head);
            if (c != (uint8_t)T[k].first || f.len - i <= h || memcmp(f.ptr + i, T[k].head, h) != 0) continue;
            if (version(f.ptr + i + h, f.len - i - h, 0, v)) add(r, T[k].lib, v, i);
        }
    }
}

const char *qs_libver_name(uint32_t lib) {
    static const char *const N[] = {"?", "OpenSSL", "LibreSSL", "Mbed TLS", "wolfSSL", "Go"};
    return lib < QS_LIB_COUNT_ ? N[lib] : N[0];
}

const char *qs_libver_pq_since(const qs_libver *v, int *has) {
    uint32_t want = v->lib == QS_LIB_OPENSSL ? 3005 : v->lib == QS_LIB_GO ? 1024 : 0, a = 0, b = 0;
    const char *p = v->version;
    for (; *p >= '0' && *p <= '9' && a < 1000; p++) a = a * 10 + (uint32_t)(*p - '0');
    if (*p == '.')
        for (p++; *p >= '0' && *p <= '9' && b < 1000; p++) b = b * 10 + (uint32_t)(*p - '0');
    *has = want && a * 1000 + b >= want;
    return want == 3005 ? "3.5" : want ? "1.24" : NULL;
}

qs_rc qs_libver_write(qs_json *j, const qs_libvers *r) {
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < r->n; i++) {
        int has;
        const char *since = qs_libver_pq_since(&r->v[i], &has);
        qs_json_obj_begin(j);
        qs_json_kstr(j, "library", qs_libver_name(r->v[i].lib));
        qs_json_kstr(j, "version", r->v[i].version);
        qs_json_ku64(j, "file_offset", r->v[i].off);
        if (since) {
            qs_json_kstr(j, "post_quantum_since", since);
            qs_json_kbool(j, "post_quantum", has);
        }
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    return QS_RC_OK;
}
