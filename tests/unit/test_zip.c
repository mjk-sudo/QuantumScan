/* SPEC D58: ZIP members and the DEFLATE decoder. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/zip.h"
#include "qs_test.h"
#include "zip_data.h"

static qs_buf buf(const uint8_t *p, uint64_t n) { qs_buf b = {p, n}; return b; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
/* central directory record k */
static uint32_t dir_at(const uint8_t *z, uint32_t n, uint32_t k) {
    uint32_t p = rd32(z + n - 6);
    while (k--) p += 46u + z[p + 28] + z[p + 30] + z[p + 32];
    return p;
}

static void members(void) {
    static const uint8_t want[10] = {QS_ZK_FOLDER, QS_ZK_FILE, QS_ZK_FILE, QS_ZK_FILE, QS_ZK_JAVA, QS_ZK_ARCHIVE, QS_ZK_FILE, QS_ZK_OTHER, QS_ZK_FILE /* bzip2, SPEC D73 */, QS_ZK_OTHER};
    qs_zip z;
    qs_buf f = buf(ZIP, sizeof ZIP);
    QS_CHECK(qs_zip_is(f));
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK && z.n == 10);
    for (int i = 0; i < 10; i++) QS_CHECK(z.e[i].kind == want[i]);
    QS_CHECK(!z.damaged && z.files == 5 && z.archives == 1 && z.java == 1 && z.unreadable == 0);
    uint8_t *b;
    uint64_t n;
    QS_REQUIRE(qs_zip_extract(f, &z, 1, &b, &n) == QS_RC_OK);
    QS_CHECK(n == BIG_LEN && qs_crc32(b, n) == BIG_CRC && memcmp(b, "MZ", 2) == 0);
    free(b);
    QS_REQUIRE(qs_zip_extract(f, &z, 2, &b, &n) == QS_RC_OK && n == 4 && memcmp(b, "MZ12", 4) == 0);
    free(b);
    QS_REQUIRE(qs_zip_extract(f, &z, 3, &b, &n) == QS_RC_OK && n == 11 && memcmp(b, "\x7f" "ELF stored", 11) == 0);
    free(b);
    QS_REQUIRE(qs_zip_extract(f, &z, 8, &b, &n) == QS_RC_OK && n == z.e[8].usize && memcmp(b, "MZ", 2) == 0);
    free(b);
    QS_CHECK(qs_zip_extract(f, &z, 9, &b, &n) == QS_RC_BAD_ARG && qs_zip_extract(f, &z, 10, &b, &n) == QS_RC_BAD_ARG && b == NULL);
    QS_REQUIRE(qs_zip_extract(f, &z, 5, &b, &n) == QS_RC_OK);
    qs_zip in;
    QS_REQUIRE(qs_zip_open(buf(b, n), &in) == QS_RC_OK && in.n == 2);
    QS_CHECK(in.e[0].kind == QS_ZK_FILE && in.e[1].kind == QS_ZK_OTHER);
    qs_zip_free(&in);
    free(b);
    qs_zip_free(&z);
}

static void changed(void) { /* one field wrong at a time */
    static uint8_t c[sizeof ZIP + 100];
    const uint32_t n = sizeof ZIP;
    qs_zip z;
    uint8_t *b;
    uint64_t len;
#define FRESH() memcpy(c, ZIP, n)
#define OPEN() QS_REQUIRE(qs_zip_open(buf(c, n), &z) == QS_RC_OK)
    uint32_t p = dir_at(ZIP, n, 1);
    FRESH(), c[p + 16] ^= 1; OPEN(); /* CRC */
    QS_CHECK(qs_zip_extract(buf(c, n), &z, 1, &b, &len) == QS_RC_BAD_ARG);
    qs_zip_free(&z);
    for (int d = -1; d <= 1; d += 2) { /* size too small, too large */
        FRESH(), wr32(c + p + 24, (uint32_t)(BIG_LEN + d)); OPEN();
        QS_CHECK(qs_zip_extract(buf(c, n), &z, 1, &b, &len) == QS_RC_BAD_ARG);
        qs_zip_free(&z);
    }
    FRESH(), c[p + 8] |= 1; OPEN(); /* encrypted */
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE && z.unreadable == 1 && z.encrypted == 1);
    qs_zip_free(&z);
    FRESH(), c[p + 10] = 9; OPEN(); /* Deflate64 */
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE && z.unreadable == 1 && z.encrypted == 0);
    qs_zip_free(&z);
    FRESH(), wr32(c + p + 24, (512u << 20) + 1); OPEN(); /* over the member limit */
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE);
    qs_zip_free(&z);
    FRESH(), wr32(c + p + 24, 512u << 20); OPEN();
    QS_CHECK(z.e[1].kind == QS_ZK_FILE);
    qs_zip_free(&z);
    FRESH(), wr32(c + p + 20, n); OPEN(); /* data past the end */
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE);
    qs_zip_free(&z);
    FRESH(), c[rd32(ZIP + p + 42)] = 0; OPEN(); /* no local header where the directory points */
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE);
    qs_zip_free(&z);
    FRESH(), wr32(c + n - 10, 0xFFFFFFFEu); OPEN(); /* directory larger than the file */
    QS_CHECK(z.n == 0 && z.damaged);
    qs_zip_free(&z);
    FRESH(), wr32(c + n - 6, rd32(ZIP + n - 6) + 1); OPEN(); /* directory said to start later than it can */
    QS_CHECK(z.n == 0 && z.damaged);
    qs_zip_free(&z);
    uint32_t st = dir_at(ZIP, n, 3); /* stored.so */
    FRESH(), c[rd32(ZIP + st + 42) + 30 + 9] = 'M'; OPEN();
    QS_CHECK(z.e[3].kind == QS_ZK_OTHER); /* "MELF": one letter does not make a program */
    qs_zip_free(&z);
    FRESH(), memcpy(c + st + 46, "ab0.class", 9); OPEN(); /* named .class, is something else */
    QS_CHECK(z.e[3].kind == QS_ZK_FILE);
    qs_zip_free(&z);
    FRESH(), memcpy(c + st + 46, "ab0.class", 9), c[rd32(ZIP + st + 42) + 30 + 9] = 0; OPEN();
    QS_CHECK(z.e[3].kind == QS_ZK_OTHER);
    qs_zip_free(&z);
    FRESH(), c[p] = 0; OPEN(); /* the directory breaks off */
    QS_CHECK(z.n == 1 && z.damaged);
    qs_zip_free(&z);
    FRESH(), c[n - 12]++; OPEN(); /* one entry more than there is */
    QS_CHECK(z.n == 10 && z.damaged);
    qs_zip_free(&z);
    memset(c, 'x', 100), memcpy(c + 100, ZIP, n); /* bytes in front of the archive */
    QS_REQUIRE(qs_zip_open(buf(c, n + 100), &z) == QS_RC_OK && z.n == 10 && !z.damaged && z.files == 5);
    qs_zip_free(&z);
    memcpy(c, ZIP, n), memset(c + n, 'c', 100), c[n - 2] = 100; /* a comment behind it */
    QS_REQUIRE(qs_zip_open(buf(c, n + 100), &z) == QS_RC_OK && z.n == 10 && !z.damaged);
    qs_zip_free(&z);
    c[n - 2] = 30, memset(c + n, 0, 30), wr32(c + n + 2, 0x06054b50u), c[n + 2 + 20] = 200; /* the comment holds an end record that does not fit */
    QS_REQUIRE(qs_zip_open(buf(c, n + 30), &z) == QS_RC_OK && z.n == 10 && !z.damaged);
    qs_zip_free(&z);
}

static void limits(void) { /* copies of small.dll's entry: total size and number of members */
    uint32_t src = dir_at(ZIP, sizeof ZIP, 2), rec = 46u + ZIP[src + 28], start = (uint32_t)sizeof ZIP;
    enum { N = 20003 };
    uint8_t *c = (uint8_t *)malloc(start + N * rec + 22);
    QS_REQUIRE(c != NULL);
    for (int big = 0; big < 2; big++) {
        uint32_t k = big ? 20 : N, at = start + k * rec;
        memcpy(c, ZIP, start);
        for (uint32_t i = 0; i < k; i++) {
            memcpy(c + start + i * rec, ZIP + src, rec);
            if (big) wr32(c + start + i * rec + 24, 512u << 20);
        }
        memcpy(c + at, ZIP + sizeof ZIP - 22, 22);
        c[at + 10] = (uint8_t)k, c[at + 11] = (uint8_t)(k >> 8);
        wr32(c + at + 12, k * rec), wr32(c + at + 16, start);
        qs_zip z;
        QS_REQUIRE(qs_zip_open(buf(c, at + 22), &z) == QS_RC_OK && z.n == k && !z.damaged);
        QS_CHECK(z.files == (big ? 16u : QS_ZIP_MAX_SCANNED) && z.files + z.unreadable == k);
        qs_zip_free(&z);
    }
    free(c);
}

typedef struct bitw { uint8_t b[256]; uint32_t n; } bitw;
static void put(bitw *w, uint32_t v, uint32_t k) { for (uint32_t i = 0; i < k; i++, w->n++) w->b[w->n >> 3] |= (uint8_t)((v >> i & 1) << (w->n & 7)); }
/* A block with its own codes: "A" and the end code are one bit each, then nd distance codes of length dl. Codes used for the
 * lengths: 1 -> "0", 18 -> "01" (sent 1,0), 0 -> "11". */
static int own_codes(uint32_t nl, uint32_t nd, uint32_t dl, int end_code, uint32_t n_a, uint64_t cap, uint64_t *got) {
    static const uint8_t ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    bitw w = {{0}, 0};
    uint8_t out[16];
    put(&w, 1, 1), put(&w, 2, 2), put(&w, nl - 257, 5), put(&w, nd - 1, 5), put(&w, 15, 4);
    for (int i = 0; i < 19; i++) put(&w, ORDER[i] == 1 ? 1 : ORDER[i] == 0 || ORDER[i] == 18 ? 2 : 0, 3);
#define ONE() put(&w, 0, 1)
#define ZERO() put(&w, 1, 2) /* symbol 0 has the first 2-bit code, 10 */
#define ZEROS(k) (put(&w, 3, 2), put(&w, (k) - 11, 7))
    ZEROS(65), ONE(), ZEROS(138), ZEROS(51); /* up to 255 */
    if (end_code) ZERO(), ONE(); else ONE(), ZERO();
    for (uint32_t i = 257; i < nl; i++) ZERO();
    for (uint32_t i = 0; i < nd; i++) if (dl) ONE(); else ZERO();
    while (n_a--) put(&w, 0, 1);
    put(&w, 1, 1); /* the second one-bit code */
    return qs_inflate(w.b, (w.n + 7) / 8, out, cap, got);
}

static void codes(void) {
    uint64_t got;
    QS_CHECK(own_codes(257, 1, 1, 1, 3, 16, &got) == 1 && got == 3);
    QS_CHECK(own_codes(286, 30, 0, 1, 3, 16, &got) == 1 && got == 3); /* the largest numbers of codes */
    QS_CHECK(own_codes(287, 1, 1, 1, 3, 16, &got) == 0 && own_codes(257, 31, 0, 1, 3, 16, &got) == 0);
    QS_CHECK(own_codes(257, 2, 1, 1, 3, 16, &got) == 1 && own_codes(257, 3, 1, 1, 3, 16, &got) == 0); /* three codes of one bit */
    QS_CHECK(own_codes(257, 1, 1, 0, 3, 2, &got) == 0); /* no code for the end */
    qs_zip z;
    static uint8_t out[BIG_LEN + 1];
    QS_REQUIRE(qs_zip_open(buf(ZIP, sizeof ZIP), &z) == QS_RC_OK && z.n == 10);
    const uint8_t *p = ZIP + z.e[1].data_off;
    uint32_t n = (uint32_t)z.e[1].csize;
    QS_CHECK((p[0] & 6) == 4 && qs_inflate(p, n, out, sizeof out, &got) == 1 && got == BIG_LEN);
    uint8_t *c = (uint8_t *)malloc(n);
    QS_REQUIRE(c != NULL);
    memcpy(c, p, n), c[0] |= 2; /* the same block with type 3 */
    QS_CHECK(qs_inflate(c, n, out, sizeof out, &got) == 0);
    for (uint32_t i = 0; i < n; i++) QS_CHECK(qs_inflate(p, i, out, sizeof out, &got) == 0); /* cut short: never a normal end */
    free(c);
    static const uint8_t ten[] = {0x4B, 0x4C, 0x84, 0x01, 0x00};
    for (uint32_t i = 0; i < 4; i++) QS_CHECK(qs_inflate(ten, i, out, sizeof out, &got) == 0);
    qs_zip_free(&z);
}

static void bomb(void) { /* many entries that share one member's data are not all read */
    enum { N = 1000 };
    static uint8_t c[100000];
    uint32_t local = 0, first = dir_at(ZIP, sizeof ZIP, 1), at = first, clen = rd32(ZIP + first + 20);
    memcpy(&local, ZIP + first + 42, 4);
    uint32_t rec = 46u + ZIP[first + 28], start = (uint32_t)sizeof ZIP;
    memcpy(c, ZIP, sizeof ZIP);
    for (uint32_t i = 0; i < N; i++) memcpy(c + start + i * rec, ZIP + first, rec);
    at = start + N * rec;
    memcpy(c + at, ZIP + sizeof ZIP - 22, 22);
    c[at + 10] = c[at + 8] = N & 255, c[at + 11] = c[at + 9] = N >> 8;
    wr32(c + at + 12, N * rec), wr32(c + at + 16, start);
    qs_zip z;
    QS_REQUIRE(qs_zip_open(buf(c, at + 22), &z) == QS_RC_OK && z.n == N && !z.damaged);
    QS_CHECK(z.files == (at + 22) / clen && z.files + z.unreadable == N);
    qs_zip_free(&z);
}

static void zip64(void) { /* sizes, offset and counts moved into the 64-bit fields */
    static uint8_t c[512];
    memset(c, 0, sizeof c);
    wr32(c, 0x04034b50u), c[26] = 1, c[28] = 3, c[30] = 'k', memcpy(c + 34, "MZ64", 4); /* 3 bytes of local extra data */
    uint32_t p = 38;
    wr32(c + p, 0x02014b50u), wr32(c + p + 16, qs_crc32((const uint8_t *)"MZ64", 4));
    memset(c + p + 20, 0xFF, 8), memset(c + p + 42, 0xFF, 4), c[p + 28] = 1, c[p + 30] = 34, c[p + 46] = 'k';
    c[p + 47] = 9, c[p + 49] = 2; /* another extra field comes first */
    c[p + 53] = 1, c[p + 55] = 24, c[p + 57] = 4, c[p + 65] = 4;
    uint32_t e = p + 47 + 34;
    wr32(c + e, 0x06064b50u), c[e + 32] = 1, c[e + 40] = 81, c[e + 48] = 38;
    wr32(c + e + 56, 0x07064b50u), c[e + 64] = (uint8_t)e;
    uint32_t q = e + 76;
    wr32(c + q, 0x06054b50u), memset(c + q + 8, 0xFF, 12);
    qs_zip z;
    QS_REQUIRE(qs_zip_open(buf(c, q + 22), &z) == QS_RC_OK && z.n == 1 && !z.damaged);
    QS_CHECK(z.e[0].kind == QS_ZK_FILE && z.e[0].usize == 4 && z.e[0].csize == 4 && z.e[0].data_off == 34);
    uint8_t *b;
    uint64_t n;
    QS_REQUIRE(qs_zip_extract(buf(c, q + 22), &z, 0, &b, &n) == QS_RC_OK && n == 4);
    free(b);
    qs_zip_free(&z);
    wr32(c + p + 20, 4), c[p + 55] = 16, c[p + 30] = 26, c[p + 53 + 8 + 4] = 0; /* the packed size fits: only two fields follow */
    memmove(c + p + 47 + 26, c + e, 98), wr32(c + p + 47 + 26 + 40, 73), c[p + 47 + 26 + 64] -= 8;
    QS_REQUIRE(qs_zip_open(buf(c, q + 14), &z) == QS_RC_OK && z.n == 1);
    QS_CHECK(z.e[0].kind == QS_ZK_FILE && z.e[0].usize == 4 && z.e[0].data_off == 34);
    qs_zip_free(&z);
    c[p + 55] = 15; /* one byte short for the offset */
    QS_REQUIRE(qs_zip_open(buf(c, q + 14), &z) == QS_RC_OK && z.n == 1);
    QS_CHECK(z.e[0].kind == QS_ZK_UNREADABLE);
    qs_zip_free(&z);
}

static void streams(void) { /* RFC 1951, bit by bit */
    uint8_t out[600];
    uint64_t got;
    static const uint8_t stored[] = {1, 3, 0, 0xFC, 0xFF, 'a', 'b', 'c'}, fixed[] = {0x4B, 0x4C, 0x84, 0x01, 0x00}; /* zlib: ten times "a" */
    QS_CHECK(qs_inflate(stored, 8, out, 600, &got) == 1 && got == 3 && memcmp(out, "abc", 3) == 0);
    QS_CHECK(qs_inflate(stored, 8, out, 2, &got) == 2 && got == 2);
    QS_CHECK(qs_inflate(stored, 7, out, 600, &got) == 0);
    uint8_t bad[8];
    memcpy(bad, stored, 8), bad[3] ^= 1;
    QS_CHECK(qs_inflate(bad, 8, out, 600, &got) == 0);
    int r = qs_inflate(fixed, sizeof fixed, out, 600, &got); /* literal 'a' and a copy from one byte back */
    QS_CHECK(r == 1 && got == 10 && out[0] == 'a' && out[got - 1] == 'a');
    QS_CHECK(qs_inflate(fixed, sizeof fixed, out, 3, &got) == 2 && got == 3);
    static const uint8_t type3[] = {7}, far_back[] = {0x03, 0x02, 0x00}; /* block type 3; a copy before the first byte */
    QS_CHECK(qs_inflate(type3, 1, out, 600, &got) == 0 && qs_inflate(far_back, 3, out, 600, &got) == 0 && qs_inflate(NULL, 0, out, 600, &got) == 0);
    QS_CHECK(qs_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u && qs_crc32(NULL, 0) == 0);
}

static void hostile(void) { /* every cut and every changed byte, with the file against a guard page */
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(sizeof ZIP, &g) == 0);
    for (uint32_t round = 0; round < 2 * sizeof ZIP; round++) {
        uint32_t i = round / 2, n = round & 1 ? (uint32_t)sizeof ZIP : i;
        uint8_t *p = qs_gp_trailing(&g, n);
        memcpy(p, ZIP, n);
        if (round & 1) p[i] ^= (uint8_t)(1u << (i & 7)) | 0x80;
        qs_zip z;
        QS_REQUIRE(qs_zip_open(buf(p, n), &z) == QS_RC_OK);
        for (uint32_t k = 0; k < z.n; k++) {
            uint8_t *b;
            uint64_t len;
            if (z.e[k].usize < 100000 && qs_zip_extract(buf(p, n), &z, k, &b, &len) == QS_RC_OK) {
                QS_CHECK(qs_crc32(b, len) == z.e[k].crc && len == z.e[k].usize);
                free(b);
            }
        }
        qs_zip_free(&z);
    }
    qs_gp_free(&g);
    FILE *f = NULL; /* a seed for the fuzzers */
    if (fopen_s(&f, QS_TEST_OUT_DIR "/other_zip.bin", "wb") == 0 && f) fwrite(ZIP, 1, sizeof ZIP, f), fclose(f);
}

QS_TEST_MAIN(QS_T(members), QS_T(changed), QS_T(limits), QS_T(codes), QS_T(bomb), QS_T(zip64), QS_T(streams), QS_T(hostile))
