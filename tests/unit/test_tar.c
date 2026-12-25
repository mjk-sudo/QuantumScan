/* SPEC D64: tar, gzip and key store structure, one field wrong at a time, against a guard page. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/keystore.h"
#include "qs/streams.h"
#include "qs/tar.h"
#include "qs_test.h"

static uint8_t T[8192];
static void sum(uint8_t *h) {
    uint32_t s = 0;
    memset(h + 148, ' ', 8);
    for (int i = 0; i < 512; i++) s += h[i];
    snprintf((char *)h + 148, 8, "%06o", s);
}
static uint32_t put(uint32_t o, const char *name, char type, const char *data, uint32_t n) {
    uint8_t *h = T + o;
    memset(h, 0, 512 + (n + 511) / 512 * 512);
    memcpy(h, name, strlen(name));
    snprintf((char *)h + 124, 12, "%011o", n);
    h[156] = (uint8_t)type;
    memcpy(h + 257, "ustar\0" "00", 8);
    if (n) memcpy(h + 512, data, n);
    sum(h);
    return o + 512 + (n + 511) / 512 * 512;
}
static qs_buf B(uint32_t n) { qs_buf b = {T, n}; return b; }
static int named(const qs_zip *z, uint32_t i, const char *s) { return z->e[i].name_len == strlen(s) && memcmp(z->names + z->e[i].name_off, s, strlen(s)) == 0; }

static void tar(void) {
    qs_zip z;
    uint8_t *b;
    uint64_t n;
    memset(T, 0, sizeof T);
    uint32_t e = put(0, "a.exe", '0', "MZ123", 5);
    e = put(e, "dir", '5', "", 0);
    e = put(e, "x", 'x', "17 path=long.pem\n", 17);
    e = put(e, "short", 0, "any", 3);
    e = put(e, "L", 'L', "gnu.key", 8);
    e = put(e, "short", '0', "k", 1);
    e = put(e, "link", '2', "", 0);
    uint32_t last = e;
    e = put(e, "b.txt", '0', "text", 4);
    memset(T + e, 0, 1024);
    QS_CHECK(qs_zip_is(B(e + 1024)));
    QS_REQUIRE(qs_zip_open(B(e + 1024), &z) == QS_RC_OK && z.n == 6);
    QS_CHECK(z.format == QS_AF_TAR && !z.damaged && z.files == 3 && z.unreadable == 0);
    QS_CHECK(z.e[0].kind == QS_ZK_FILE && z.e[1].kind == QS_ZK_FOLDER && z.e[4].kind == QS_ZK_OTHER && z.e[5].kind == QS_ZK_OTHER);
    QS_CHECK(named(&z, 0, "a.exe") && named(&z, 2, "long.pem") && named(&z, 3, "gnu.key") && named(&z, 5, "b.txt"));
    QS_REQUIRE(qs_zip_extract(B(e + 1024), &z, 0, &b, &n) == QS_RC_OK);
    QS_CHECK(n == 5 && memcmp(b, "MZ123", 5) == 0);
    free(b), qs_zip_free(&z);
    T[last + 200] ^= 1; /* a wrong checksum ends the list, and says so */
    QS_REQUIRE(qs_zip_open(B(e + 1024), &z) == QS_RC_OK);
    QS_CHECK(z.n == 5 && z.damaged);
    qs_zip_free(&z);
    /* prefix and name; the size in base 256; a size past the end */
    e = put(0, "n.key", '0', "MZ", 2);
    memcpy(T + 345, "pre/fix", 7), memset(T + 124, 0, 12), T[124] = 0x80, T[135] = 2, sum(T);
    QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK && z.n == 1);
    QS_CHECK(!z.damaged && named(&z, 0, "pre/fix/n.key") && z.e[0].usize == 2);
    qs_zip_free(&z);
    memcpy(T + 257, "ustar  ", 8), sum(T); /* GNU: no prefix */
    QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK && z.n == 1);
    QS_CHECK(named(&z, 0, "n.key"));
    qs_zip_free(&z);
    T[134] = 4, sum(T);
    QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK);
    QS_CHECK(z.n == 0 && z.damaged);
    qs_zip_free(&z);
    static const char *const PAX[] = {"9 size=1\n", "99 size=1\n", "9 size=x\n", "3 a", "8 size=1\n"};
    for (int i = 0; i < 5; i++) {
        e = put(0, "x", 'x', PAX[i], (uint32_t)strlen(PAX[i])), e = put(e, "q.key", '0', "MZ", 2);
        QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK);
        QS_CHECK(z.damaged == (i != 0) && (i || (z.n == 1 && z.e[0].usize == 1)));
        qs_zip_free(&z);
    }
}

static void hostile(void) {
    qs_zip z;
    /* a size from a pax header is for one member only; a link has no data whatever its size field says */
    uint32_t e = put(0, "x", 'x', "9 size=1\n", 9);
    e = put(e, "q.key", '0', "MZ", 2), e = put(e, "r.key", '0', "MZ3", 3);
    uint32_t link = e;
    e = put(e, "l", '2', "", 0);
    snprintf((char *)T + link + 124, 12, "%011o", 512), sum(T + link);
    e = put(e, "s.key", '0', "MZ", 2);
    QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK && z.n == 4);
    QS_CHECK(!z.damaged && z.e[0].usize == 1 && z.e[1].usize == 3 && named(&z, 3, "s.key"));
    qs_zip_free(&z);
    /* number fields: negative, more than 55 bits, no digit, not octal */
    static const uint8_t N[4][12] = {{0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, {0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}, {' ', 0}, {'1', '9', 0}};
    for (int i = 0; i < 4; i++) {
        e = put(0, "a.key", '0', "M", 1);
        memcpy(T + 124, N[i], 12), sum(T);
        QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK);
        QS_CHECK(z.n == 0 && z.damaged);
        qs_zip_free(&z);
    }
    /* a pax record longer than its data, shorter than its own number, or without its end: the member keeps nothing from it */
    static const char *const PAX[] = {"600 path=long.key\n", "2 path=a\n", "4 \n=\n", "17 path=long.keyX"};
    for (int i = 0; i < 4; i++) {
        e = put(0, "x", 'x', PAX[i], (uint32_t)strlen(PAX[i])), e = put(e, "q.key", '0', "MZ", 2);
        QS_REQUIRE(qs_zip_open(B(e), &z) == QS_RC_OK);
        QS_CHECK(z.damaged || (z.n == 1 && named(&z, 0, "q.key")));
        QS_CHECK(i == 2 || z.damaged);
        qs_zip_free(&z);
    }
    /* every length, ending at the guard page */
    e = put(0, "x", 'x', "17 path=long.key\n", 17), e = put(e, "q.key", '0', "MZ", 2);
    static const uint8_t G[24] = {0x1F, 0x8B, 8, 4, 0, 0, 0, 0, 0, 3, 0xFF, 0xFF};
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(e, &g) == 0);
    for (uint32_t n = 1; n <= e; n += n < 700 ? 1 : 7) {
        uint8_t *p = qs_gp_trailing(&g, n);
        memcpy(p, T, n);
        qs_buf f = {p, n};
        if (qs_zip_is(f) && qs_zip_open(f, &z) == QS_RC_OK) {
            for (uint32_t i = 0; i < z.n; i++) {
                uint8_t *b;
                uint64_t got;
                if (qs_zip_extract(f, &z, i, &b, &got) == QS_RC_OK) free(b);
            }
            qs_zip_free(&z);
        }
        if (n > sizeof G) continue;
        for (int fl = 0; fl < 32; fl++) {
            memcpy(p, G, n);
            if (n > 3) p[3] = (uint8_t)fl;
            QS_CHECK((qs_stream_of(f) == QS_ST_GZIP) == (n >= 18));
            if (n < 18) continue;
            QS_CHECK(qs_stream_open(f, NULL, 0, &z) == QS_RC_OK);
            qs_zip_free(&z);
        }
    }
    qs_gp_free(&g);
}

static void gz(void) {
    /* gzip of "MZhello" (stored block), with a file name */
    static const uint8_t G[] = {0x1F, 0x8B, 8, 8, 0, 0, 0, 0, 0, 3, 'a', '.', 'e', 'x', 'e', 0, 1, 7, 0, 0xF8, 0xFF, 'M', 'Z', 'h', 'e', 'l', 'l', 'o', 0, 0, 0, 0, 7, 0, 0, 0};
    uint8_t g[sizeof G];
    memcpy(g, G, sizeof g);
    uint32_t c = qs_crc32((const uint8_t *)"MZhello", 7);
    memcpy(g + sizeof g - 8, &c, 4);
    qs_buf f = {g, sizeof g};
    qs_zip z;
    uint8_t *b;
    uint64_t n;
    QS_REQUIRE(qs_zip_is(f) && qs_zip_open(f, &z) == QS_RC_OK && z.n == 1);
    QS_CHECK(z.files == 1 && named(&z, 0, "a.exe"));
    QS_REQUIRE(qs_zip_extract(f, &z, 0, &b, &n) == QS_RC_OK);
    QS_CHECK(n == 7 && memcmp(b, "MZhello", 7) == 0);
    free(b), qs_zip_free(&z);
    g[sizeof g - 8] ^= 1; /* CRC */
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.unreadable == 1);
    QS_CHECK(qs_zip_extract(f, &z, 0, &b, &n) == QS_RC_BAD_ARG);
    qs_zip_free(&z);
    g[sizeof g - 8] ^= 1, g[sizeof g - 1] = 0x10; /* 256 MB out of 20 bytes */
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.unreadable == 1);
    qs_zip_free(&z);
    g[3] = 0x28; /* a reserved flag */
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.n == 1 && z.unreadable == 1);
    qs_zip_free(&z);
}

/* SPEC D68: is a gzip file without a telling name a compressed tar (a container layer)? */
static void layer(void) {
    static uint8_t g[2000];
    uint32_t n = put(0, "a.exe", '0', "MZ", 2);
    for (int fl = 0; fl < 32; fl++) { /* every combination of the optional header fields */
        uint32_t o = 10;
        memset(g, 0, sizeof g);
        g[0] = 0x1F, g[1] = 0x8B, g[2] = 8, g[3] = (uint8_t)fl;
        if (fl & 4) g[o] = 3, o += 5;
        if (fl & 8) g[o] = 'n', o += 2;
        if (fl & 16) g[o] = 'c', o += 2;
        if (fl & 2) o += 2;
        g[o] = 1, g[o + 1] = (uint8_t)n, g[o + 2] = (uint8_t)(n >> 8), g[o + 3] = (uint8_t)~n, g[o + 4] = (uint8_t)(~n >> 8);
        memcpy(g + o + 5, T, n);
        #define K(len) qs_zip_kind_of(g, len, len, (const uint8_t *)"layer", 5)
        QS_CHECK(K(o + 5 + n + 8) == QS_ZK_ARCHIVE);
        QS_CHECK(K(o + 5 + 511) == QS_ZK_UNREADABLE); /* not even one header */
        g[o + 5 + 257] = 'x'; /* no tar */
        QS_CHECK(K(o + 5 + n + 8) == QS_ZK_OTHER);
        #undef K
    }
}

static void jks(void) {
    static const uint8_t J[] = {0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 2,
        0, 0, 0, 1, 0, 1, 'k', 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 9, 9, 0, 0, 0, 1, 0, 1, 'X', 0, 0, 0, 1, 7,
        0, 0, 0, 2, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 'X', 0, 0, 0, 1, 7,
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(sizeof J, &g) == 0);
    uint8_t *p = qs_gp_trailing(&g, sizeof J);
    memcpy(p, J, sizeof J);
    qs_buf f = {p, sizeof J};
    qs_keystore k;
    QS_CHECK(qs_keystore_jks(f, &k) && k.kind == QS_KS_JKS && k.complete && k.keys == 1 && k.certs == 2 && k.secrets == 0);
    p[11] = 3;
    QS_CHECK(qs_keystore_jks(f, &k) && !k.complete);
    p[11] = 1;
    QS_CHECK(qs_keystore_jks(f, &k) && !k.complete && k.certs == 1);
    p[11] = 2, p[15] = 3; /* a secret key exists in JCEKS only */
    QS_CHECK(qs_keystore_jks(f, &k) && k.secrets == 0 && !k.complete);
    memset(p, 0xCE, 4);
    QS_CHECK(qs_keystore_jks(f, &k) && k.kind == QS_KS_JCEKS && k.secrets == 1 && !k.complete);
    p[7] = 3;
    QS_CHECK(!qs_keystore_jks(f, &k));
    memcpy(p, J, sizeof J);
    p[33] = 2; /* a chain of two: what follows is not a second certificate */
    QS_CHECK(qs_keystore_jks(f, &k) && k.certs == 1 && !k.complete);
    memcpy(p, J, sizeof J), p[38] = 0xFF; /* a certificate of 4 GB */
    QS_CHECK(qs_keystore_jks(f, &k) && k.certs == 0 && k.keys == 1 && !k.complete);
    for (uint32_t i = 1; i < sizeof J; i++) { /* every shorter prefix, ending at the guard page */
        memcpy(p + i, J, sizeof J - i);
        qs_buf c = {p + i, sizeof J - i};
        qs_keystore_jks(c, &k);
        QS_CHECK(!k.complete);
    }
    qs_gp_free(&g);
}

QS_TEST_MAIN(QS_T(tar), QS_T(hostile), QS_T(gz), QS_T(layer), QS_T(jks))
