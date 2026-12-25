/* SPEC D60: cabinets (stored, MSZIP, LZX), compound files, installer tables. The cabinets come from makecab.exe (tools/gen_cab_data.py). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cab_data.h"
#include "guardpage.h"
#include "qs/cab.h"
#include "qs_test.h"

static qs_buf buf(const uint8_t *p, uint64_t n) { qs_buf b = {p, n}; return b; }
static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v), w16(p + 2, v >> 16); }
static uint32_t g32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the files of tools/gen_cab_data.py */
#define NA 70001u
#define NC 3001u
#define NB 40000u
static uint8_t A[NA + 32], B[NB], RND[NC];
static const char PEM[] = "-----BEGIN CERTIFICATE-----\nAAAA\n";
static const uint8_t *const WANT[5] = {A, RND, B, (const uint8_t *)PEM, (const uint8_t *)""};
static const uint32_t LEN[5] = {NA, NC, NB, sizeof PEM - 1, 0};
static uint32_t seed;
static uint32_t rnd(void) { seed = seed * 1103515245u + 12345u; return seed >> 16 & 0x7FFF; }
static void make(void) {
    static const struct { const char *s; uint32_t n; } W[8] = {{"the quick brown fox ", 20}, {"jumps over ", 11}, {"a lazy dog; ", 12}, {"RSA ", 4}, {"elliptic curve ", 15}, {"0123456789", 10}, {"\0\0\0\0\0\0", 6}, {"signature ", 10}};
    uint32_t n = 2;
    seed = 1;
    memcpy(A, "MZ", 2);
    while (n < NA) { uint32_t k = rnd() & 7; memcpy(A + n, W[k].s, W[k].n), n += W[k].n; }
    for (uint32_t i = 0; i < NC; i++) RND[i] = (uint8_t)rnd();
    for (uint32_t i = 0; i < NB; i += 8) {
        B[i] = 0xE8, w32(B + i + 1, 4096u * (1 + (rnd() & 3)) - i);
        B[i + 5] = 0x90, B[i + 6] = 0x8B, B[i + 7] = 0xC0;
    }
}

static void check_all(const uint8_t *p, uint32_t n) {
    static const uint8_t kind[5] = {QS_ZK_FILE, QS_ZK_OTHER, QS_ZK_OTHER, QS_ZK_FILE, QS_ZK_OTHER};
    qs_zip z, q;
    qs_buf f = buf(p, n);
    QS_CHECK(qs_zip_is(f) && qs_cab_is(f));
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK && z.n == 5 && qs_zip_open_quick(f, &q) == QS_RC_OK && q.n == 5);
    QS_CHECK(!z.damaged && z.files == 2 && z.archives == 0 && z.unreadable == 0);
    for (uint32_t i = 0; i < 5; i++) {
        QS_CHECK(z.e[i].kind == kind[i] && z.e[i].usize == LEN[i] && q.e[i].data_off == z.e[i].data_off);
        if (!LEN[i]) continue;
        uint8_t *b;
        uint64_t len;
        QS_REQUIRE(qs_zip_extract(f, &q, i, &b, &len) == QS_RC_OK && len == LEN[i]);
        QS_CHECK(memcmp(b, WANT[i], (size_t)len) == 0);
        free(b);
    }
    QS_CHECK(z.e[0].name_len == 5 && memcmp(qs_zip_name(f, &z, 0), "a.dll", 5) == 0);
    qs_zip_free(&z), qs_zip_free(&q);
}

/* the same files stored, with a reserve area in every record, a name of a next cabinet, and no checksums */
static uint8_t STORED[130000];
static uint32_t stored(void) {
    static const char *const N[5] = {"a.dll", "random.bin", "code.bin", "site.pem", "empty.txt"};
    uint32_t total = NA + NC + NB + sizeof PEM - 1, blocks = (total + 32767) / 32768, p = 0, at = 0;
    uint8_t *c = STORED;
    memset(c, 0, sizeof STORED);
    memcpy(c, "MSCF", 4), c[24] = 3, c[25] = 1, c[26] = 1, c[28] = 5, c[30] = 4 | 2;
    c[36] = 3, c[38] = 2, c[39] = 5;      /* reserved bytes: header 3, folder 2, data 5 */
    p = 43;
    memcpy(c + p, "next.cab\0disk 2", 16), p += 16;
    uint32_t fold = p;
    p += 10;
    w32(c + 16, p);
    for (int i = 0; i < 5; i++) {
        w32(c + p, LEN[i]), w32(c + p + 4, at), at += LEN[i];
        memcpy(c + p + 16, N[i], strlen(N[i]) + 1), p += 17 + (uint32_t)strlen(N[i]);
    }
    w32(c + fold, p), w16(c + fold + 4, blocks);
    static uint8_t all[NA + NC + NB + 64];
    for (uint32_t i = 0, o = 0; i < 5; i++) memcpy(all + o, WANT[i], LEN[i]), o += LEN[i];
    for (uint32_t o = 0; o < total; o += 32768) {
        uint32_t k = total - o < 32768 ? total - o : 32768;
        w16(c + p + 4, k), w16(c + p + 6, k), memset(c + p + 8, 0xEE, 5), memcpy(c + p + 13, all + o, k), p += 13 + k;
    }
    return p;
}

static void contents(void) {
    make();
    check_all(CAB_ZIP, sizeof CAB_ZIP);
    check_all(CAB_LZX15, sizeof CAB_LZX15);
    check_all(CAB_LZX21, sizeof CAB_LZX21);
    check_all(STORED, stored());
}

static uint64_t try_all(const uint8_t *p, uint64_t n) { /* number of right members; nothing else may happen */
    qs_zip z;
    qs_buf f = buf(p, n);
    uint64_t good = 0;
    if (qs_zip_open(f, &z) != QS_RC_OK) return 0;
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t len;
        if (z.e[i].usize > 1u << 20) continue;
        if (qs_zip_extract(f, &z, i, &b, &len) == QS_RC_OK) good += i < 5 && len == LEN[i] && memcmp(b, WANT[i], (size_t)len) == 0, free(b);
    }
    qs_zip_free(&z);
    return good;
}

static void damaged_cabinets(void) {
    static const struct { const uint8_t *p; uint32_t n; } K[2] = {{CAB_ZIP, sizeof CAB_ZIP}, {CAB_LZX21, sizeof CAB_LZX21}};
    static uint8_t c[sizeof CAB_ZIP];
    make();
    for (int k = 0; k < 2; k++) {
        uint32_t n = K[k].n, first = g32(K[k].p + 36);
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
        for (uint32_t cut = 0; cut < n; cut += cut < 300 ? 1 : 397) { /* ends at a page that cannot be read */
            uint8_t *p = qs_gp_trailing(&g, cut);
            memcpy(p, K[k].p, cut);
            try_all(p, cut);
        }
        qs_gp_free(&g);
        for (uint32_t i = first; i < n; i += 211) { /* a changed byte of the data is seen by the checksum */
            memcpy(c, K[k].p, n), c[i] ^= 0x10;
            qs_zip z;
            uint8_t *b;
            uint64_t len;
            QS_REQUIRE(qs_zip_open(buf(c, n), &z) == QS_RC_OK && z.n == 5);
            QS_CHECK(z.unreadable > 0);
            QS_CHECK(qs_zip_extract(buf(c, n), &z, 3, &b, &len) == QS_RC_BAD_ARG);
            qs_zip_free(&z);
        }
        uint32_t wrong = 0; /* without checksums the decoder itself meets every change */
        for (uint32_t i = first; i < n; i += 97) {
            memcpy(c, K[k].p, n);
            for (uint32_t p = first; p + 8 <= n; p += 8 + (c[p + 4] | (uint32_t)c[p + 5] << 8)) w32(c + p, 0);
            c[i] ^= 1u << (i % 8);
            wrong += try_all(c, n) < 4;
        }
        QS_CHECK(wrong > 0);
        for (uint32_t i = 0; i < first; i++) memcpy(c, K[k].p, n), c[i] ^= 0xFF, try_all(c, n);
    }
}

static void cabinet_fields(void) {
    static uint8_t c[sizeof CAB_ZIP];
    const uint32_t n = sizeof CAB_ZIP;
    qs_zip z;
    make();
#define CASE(change, cond) \
    memcpy(c, CAB_ZIP, n); change; QS_REQUIRE(qs_zip_open(buf(c, n), &z) == QS_RC_OK); QS_CHECK(cond); qs_zip_free(&z)
    uint32_t files = g32(CAB_ZIP + 16);
    CASE(c[42] = 2, z.unreadable == 4 && z.files == 0);                 /* Quantum */
    CASE(c[42] = 4, z.unreadable == 4);
    CASE((c[42] = 3, c[43] = 14), z.unreadable == 4);                   /* LZX window too small, too large */
    CASE((c[42] = 3, c[43] = 22), z.unreadable == 4);
    CASE(w16(c + files + 8, 0xFFFE), z.e[0].kind == QS_ZK_UNREADABLE && z.unreadable == 1); /* goes on in the next cabinet */
    CASE(w16(c + files + 8, 1), z.e[0].kind == QS_ZK_UNREADABLE);
    CASE(w32(c + files, 1u << 30), z.e[0].kind == QS_ZK_UNREADABLE);
    CASE(w32(c + files, NA + NC + NB + sizeof PEM), z.e[0].kind == QS_ZK_UNREADABLE); /* one byte more than the folder holds */
    CASE(w32(c + files, NA + NC + NB + sizeof PEM - 1), z.e[0].kind == QS_ZK_FILE);
    CASE(c[28] = 6, z.damaged || z.n == 6);
    CASE(w32(c + 16, n - 3), z.damaged && z.n == 0);
    CASE(w16(c + 26, 0xFFFF), z.damaged && z.n == 0);
    CASE(w16(c + 40, 1), z.e[0].kind == QS_ZK_UNREADABLE);              /* fewer blocks */
    CASE(memcpy(c + files + 16, "a.cla", 5), z.e[0].kind == QS_ZK_FILE);
    CASE(memcpy(c + files + 16, "a.pfx", 5), z.e[0].kind == QS_ZK_FILE);
#undef CASE
    QS_CHECK(qs_lzx_new(14) == NULL && qs_lzx_new(22) == NULL);
    qs_lzx *x = qs_lzx_new(15);
    const uint8_t *o;
    QS_REQUIRE(x != NULL);
    QS_CHECK(!qs_lzx_frame(x, A, 0, 100, &o) && !qs_lzx_frame(x, A, 10, 0, &o) && !qs_lzx_frame(x, A, 10, 32769, &o));
    qs_lzx_free(x);
}

/* An LZX stream of uncompressed blocks, one of odd length, written out by hand. */
static void lzx_uncompressed(void) {
    uint8_t s[80] = {0};
    const uint8_t *o;
    /* bits: 0 (no translation), 011, 24-bit size 5, then up to the 16-bit boundary */
    uint32_t v = 3u << 28 | 5u << 4;
    w16(s, v >> 16), w16(s + 2, v);
    w32(s + 4, 1), w32(s + 8, 1), w32(s + 12, 1), memcpy(s + 16, "hello", 5); /* and one byte of padding */
    v = 3u << 29 | 4u << 5;
    w16(s + 22, v >> 16), w16(s + 24, v), w32(s + 26, 7), w32(s + 30, 8), w32(s + 34, 9), memcpy(s + 38, "1234", 4);
    qs_lzx *x = qs_lzx_new(16);
    QS_REQUIRE(x != NULL);
    QS_CHECK(qs_lzx_frame(x, s, 42, 9, &o) && memcmp(o, "hello1234", 9) == 0);
    qs_lzx_free(x), x = qs_lzx_new(16);
    QS_REQUIRE(x != NULL);
    QS_CHECK(!qs_lzx_frame(x, s, 41, 9, &o));
    qs_lzx_free(x);
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(42, &g) == 0);
    for (uint32_t cut = 0; cut <= 42; cut++) { /* the stream ends where reading faults */
        uint8_t *p = qs_gp_trailing(&g, cut);
        memcpy(p, s, cut);
        QS_REQUIRE((x = qs_lzx_new(16)) != NULL);
        QS_CHECK(qs_lzx_frame(x, p, cut, 9, &o) == (cut == 42));
        qs_lzx_free(x);
    }
    qs_gp_free(&g);
    /* other block types and an empty block */
    for (uint32_t t = 0; t < 8; t++) {
        v = t << 28 | 5u << 4, w16(s, v >> 16), w16(s + 2, v);
        QS_REQUIRE((x = qs_lzx_new(16)) != NULL);
        QS_CHECK(qs_lzx_frame(x, s, 42, 9, &o) == (t == 3));
        qs_lzx_free(x);
    }
    v = 3u << 28, w16(s, v >> 16), w16(s + 2, v);
    QS_REQUIRE((x = qs_lzx_new(16)) != NULL);
    QS_CHECK(!qs_lzx_frame(x, s, 42, 9, &o));
    qs_lzx_free(x);
}

static uint32_t sum_of(const uint8_t *p, uint32_t n, uint32_t c) { /* 3.1 of [MS-CAB], written a second way */
    uint32_t i = 0;
    for (; i < n - n % 4; i++) c ^= (uint32_t)p[i] << (8 * (i % 4));
    uint32_t r = n - i;
    for (uint32_t k = 0; k < r; k++) c ^= (uint32_t)p[i + k] << (8 * (r - 1 - k));
    return c;
}
static void stored_cabinet(void) {
    qs_zip z;
    make();
    uint32_t n = stored(), fold = 59, d = g32(STORED + fold), files = g32(STORED + 16);
#define KIND0(want) QS_REQUIRE(qs_zip_open(buf(STORED, n), &z) == QS_RC_OK && z.n == 5); QS_CHECK(z.e[0].kind == (want)); qs_zip_free(&z)
    KIND0(QS_ZK_FILE);
    /* the reserved bytes belong to the checksum of a block */
    w32(STORED + d, sum_of(STORED + d + 4, 9, sum_of(STORED + d + 13, 32768, 0)));
    KIND0(QS_ZK_FILE);
    STORED[d + 9] ^= 1;
    KIND0(QS_ZK_UNREADABLE);
    n = stored(), w16(STORED + d + 6, 32767); /* the two sizes of a stored block differ */
    KIND0(QS_ZK_UNREADABLE);
    n = stored(), w16(STORED + d + 6, 32769);
    KIND0(QS_ZK_UNREADABLE);
    n = stored(), memcpy(STORED + d + 13, "\xCA\xFE\xBA\xBE\0\0\0\x34", 8), memcpy(STORED + files + 16, "a.dll", 5);
    KIND0(QS_ZK_OTHER);
    /* a Java class is only read in ZIP archives: said, not left out in silence */
    uint32_t second = files + 22; /* random.bin */
    memcpy(STORED + second + 16, "ra.o.class", 10), w32(STORED + second + 4, 0);
    QS_REQUIRE(qs_zip_open(buf(STORED, n), &z) == QS_RC_OK && z.n == 5);
    QS_CHECK(z.e[1].kind == QS_ZK_UNREADABLE); qs_zip_free(&z);
#undef KIND0
}

/* ---- compound files ---- */
typedef struct stm { const char *name; const uint8_t *p; uint32_t n; } stm;
static uint8_t C[400000];
static uint32_t put_name(uint8_t *e, const char *s) { /* '!' starts a table: packed names as in installers */
    static const char T[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    uint32_t u = 0, pack = *s == '!';
    if (pack) w16(e, 0x4840), u = 1, s++;
    while (*s) {
        if (!pack) w16(e + 2 * u++, (uint8_t)*s++);
        else if (s[1]) w16(e + 2 * u++, 0x3800u + (uint32_t)(strchr(T, s[0]) - T) + ((uint32_t)(strchr(T, s[1]) - T) << 6)), s += 2;
        else w16(e + 2 * u++, 0x4800u + (uint32_t)(strchr(T, *s++) - T));
    }
    return u;
}
/* sectors: 0.. FAT, directory, mini FAT, mini stream, then the large streams. Returns the length. */
static uint32_t compound(uint32_t shift, const stm *v, uint32_t n) {
    uint32_t ss = 1u << shift, at = 0, fat[600], nf = shift == 9 ? 3 : 1, mini = 0, mt[700], m = 0;
    static uint8_t ms[40000];
#define SEC(k) (C + ((k) + 1) * ss)
    memset(C, 0, sizeof C), memset(fat, 0xFF, sizeof fat), memset(mt, 0xFF, sizeof mt), memset(ms, 0, sizeof ms);
    memcpy(C, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8), w16(C + 26, shift == 9 ? 3 : 4), w16(C + 30, shift), w16(C + 32, 6), w32(C + 44, nf), w32(C + 56, 4096);
    w32(C + 68, 0xFFFFFFFE);
    for (uint32_t i = 0; i < 109; i++) w32(C + 76 + 4 * i, i < nf ? i : 0xFFFFFFFF);
    for (; at < nf; at++) fat[at] = 0xFFFFFFFD;
    uint32_t dir = at, nd = ((n + 1) * 128 + ss - 1) / ss;
    w32(C + 48, dir);
    for (uint32_t i = 0; i < nd; i++, at++) fat[at] = i + 1 < nd ? at + 1 : 0xFFFFFFFE;
    uint32_t start[40];
    for (uint32_t i = 0; i < n; i++)
        if (v[i].n < 4096) {
            start[i] = m, memcpy(ms + 64 * m, v[i].p, v[i].n);
            for (uint32_t k = (v[i].n + 63) / 64; k; k--, m++) mt[m] = k > 1 ? m + 1 : 0xFFFFFFFE;
        }
    mini = m * 64;
    uint32_t mf = at, nmf = (m * 4 + ss - 1) / ss;
    w32(C + 60, mf), w32(C + 64, nmf);
    for (uint32_t i = 0; i < nmf; i++, at++) fat[at] = i + 1 < nmf ? at + 1 : 0xFFFFFFFE;
    for (uint32_t i = 0; i < m; i++) w32(SEC(mf) + 4 * i, mt[i]);
    uint32_t mst = at, nm = (mini + ss - 1) / ss;
    for (uint32_t i = 0; i < nm; i++, at++) fat[at] = i + 1 < nm ? at + 1 : 0xFFFFFFFE;
    memcpy(SEC(mst), ms, mini);
    for (uint32_t i = 0; i < n; i++)
        if (v[i].n >= 4096) {
            uint32_t k = (v[i].n + ss - 1) / ss; /* backwards, so that the order in the file is not the order of the chain */
            start[i] = at + k - 1;
            for (uint32_t j = 0; j < k; j++) {
                uint32_t left = v[i].n - j * ss, s = at + k - 1 - j;
                memcpy(SEC(s), v[i].p + j * ss, left < ss ? left : ss), fat[s] = j + 1 < k ? s - 1 : 0xFFFFFFFE;
            }
            at += k;
        }
    for (uint32_t i = 0; i < nf * ss / 4; i++) w32(SEC(0) + 4 * i, i < 600 ? fat[i] : 0xFFFFFFFF);
    uint8_t *e = SEC(dir);
    w16(e + 64, 2 * put_name(e, "Root Entry") + 2), e[66] = 5, w32(e + 116, mst), w32(e + 120, mini);
    for (uint32_t i = 0; i < n; i++) e += 128, w16(e + 64, 2 * put_name(e, v[i].name) + 2), e[66] = 2, w32(e + 116, start[i]), w32(e + 120, v[i].n);
    return (at + 1) * ss;
#undef SEC
}

/* string pool with 1-based numbers; File table: File, Component_, FileName, FileSize, Version */
static uint8_t POOL[400], DATA[800], COLS[200], ROWS[200];
static uint32_t npool, ndata, ncols, nrows;
static void tables(uint32_t w) { /* w: bytes of a string number */
    static char lng[301];
    memset(lng, 'L', 300);
    const char *const S[] = {"File", "Component_", "FileName", "FileSize", "FileName2", "FileX", "fil2", "fil1", "SHORT~1.DLL|long name.dll", "plain.exe", "a.dll", "tool.exe", lng, "comp"};
    enum { T = sizeof S / sizeof *S };
    memset(POOL, 0, sizeof POOL), memset(COLS, 0, sizeof COLS), memset(ROWS, 0, sizeof ROWS);
    w32(POOL, w == 3 ? 0x80000000u | 1252 : 1252), npool = 4, ndata = 0;
    for (int i = 0; i < T; i++, npool += 4) {
        uint32_t l = (uint32_t)strlen(S[i]);
        w16(POOL + npool, l), w16(POOL + npool + 2, 1), memcpy(DATA + ndata, S[i], l), ndata += l;
    }
    /* table, number, name, type: first a column of another table, then File in mixed order */
    static const uint32_t R[7][4] = {{6, 1, 3, 0x8502}, {1, 3, 3, 0x8FFF}, {1, 1, 1, 0xAD48}, {1, 2, 2, 0x8D48}, {1, 5, 5, 0x9D48}, {1, 4, 4, 0x8104}, {6, 2, 3, 0x8502}};
    for (uint32_t i = 0; i < 7; i++) w16(COLS + i * w, R[i][0]), w16(COLS + 7 * w + 2 * i, 0x8000 | R[i][1]), w16(COLS + 7 * (w + 2) + i * w, R[i][2]), w16(COLS + 7 * (2 * w + 2) + 2 * i, R[i][3]);
    ncols = 7 * (2 * w + 4);
    static const uint32_t F[4][3] = {{7, 9, 0}, {8, 10, 0}, {11, 12, 0}, {13, 13, 0}}; /* fil2, fil1, a.dll, the long one */
    for (uint32_t i = 0; i < 4; i++) w16(ROWS + i * w, F[i][0]), w16(ROWS + 4 * w + i * w, 14), w16(ROWS + 8 * w + i * w, F[i][1]), w32(ROWS + 12 * w + 4 * i, 0x80000000u + 77);
    nrows = 4 * (4 * w + 4);
}
static int name_is(const qs_msi_names *m, const char *key, const char *want) {
    const struct qs_msi_name *e = qs_msi_find(m, (const uint8_t *)key, (uint32_t)strlen(key));
    return want ? e && e->name_len == strlen(want) && memcmp(m->text + e->name, want, e->name_len) == 0 : e == NULL;
}

static uint32_t installer(uint32_t shift, uint32_t w) {
    make(), tables(w);
    stm v[] = {{"!_StringPool", POOL, npool}, {"!_StringData", DATA, ndata}, {"!_Columns", COLS, ncols}, {"!File", ROWS, nrows},
               {"cab1.cab", CAB_ZIP, sizeof CAB_ZIP}, {"Binary.Tool", A, 4095}, {"Binary.Big", A, 4096}, {"notes", (const uint8_t *)"text", 4}, {"none", A, 0}, {"site.key", RND, 100}};
    return compound(shift, v, 10);
}

static void installers(void) {
    for (int k = 0; k < 2; k++) {
        uint32_t n = installer(k ? 12 : 9, k ? 3 : 2);
        static const uint8_t kind[10] = {QS_ZK_OTHER, QS_ZK_OTHER, QS_ZK_OTHER, QS_ZK_OTHER, QS_ZK_ARCHIVE, QS_ZK_FILE, QS_ZK_FILE, QS_ZK_OTHER, QS_ZK_OTHER, QS_ZK_FILE};
        qs_zip z;
        qs_buf f = buf(C, n);
        uint8_t *b;
        uint64_t len;
#ifdef QS_TEST_OUT_DIR
        FILE *fp;
        if (!k && fopen_s(&fp, QS_TEST_OUT_DIR "/other_installer.bin", "wb") == 0 && fp) fwrite(C, 1, n, fp), fclose(fp); /* test_cli.py, fuzz seeds */
#endif
        QS_REQUIRE(qs_zip_is(f) && qs_zip_open(f, &z) == QS_RC_OK && z.n == 10);
        QS_CHECK(z.format == QS_AF_CFB && z.msi && z.msi_files && !z.damaged && z.files == 3 && z.archives == 1 && !z.unreadable);
        for (int i = 0; i < 10; i++) QS_CHECK(z.e[i].kind == kind[i]);
        QS_CHECK(z.e[0].name_len == 12 && memcmp(qs_zip_name(f, &z, 0), "!_StringPool", 12) == 0);
        QS_CHECK(z.e[3].name_len == 5 && memcmp(qs_zip_name(f, &z, 3), "!File", 5) == 0);
        QS_CHECK(z.e[5].name_len == 11 && memcmp(qs_zip_name(f, &z, 5), "Binary.Tool", 11) == 0);
        QS_REQUIRE(qs_zip_extract(f, &z, 5, &b, &len) == QS_RC_OK && len == 4095);
        QS_CHECK(memcmp(b, A, 4095) == 0); free(b);
        QS_REQUIRE(qs_zip_extract(f, &z, 6, &b, &len) == QS_RC_OK && len == 4096);
        QS_CHECK(memcmp(b, A, 4096) == 0); free(b);
        QS_REQUIRE(qs_zip_extract(f, &z, 4, &b, &len) == QS_RC_OK && len == sizeof CAB_ZIP);
        QS_CHECK(memcmp(b, CAB_ZIP, sizeof CAB_ZIP) == 0); free(b);
        qs_zip_free(&z);
        qs_msi_names m;
        QS_REQUIRE(qs_msi_read(f, &m) == QS_RC_OK && m.n == 4);
        QS_CHECK(name_is(&m, "fil1", "plain.exe") && name_is(&m, "fil2", "long name.dll") && name_is(&m, "a.dll", "tool.exe"));
        QS_CHECK(name_is(&m, "fil", NULL) && name_is(&m, "fil3", NULL) && name_is(&m, "", NULL) && name_is(&m, "zzzz", NULL));
        qs_msi_free(&m);
    }
}

static void msi_tables_that_do_not_fit(void) {
    qs_msi_names m;
    uint32_t n;
    /* a string longer than 65,535 bytes takes two records of the pool */
    static uint8_t big[70000];
    make(), tables(2);
    memset(big, 'x', sizeof big), memcpy(big + 66000, DATA, ndata);
    static uint8_t pool[500];
    memset(pool, 0, sizeof pool), memcpy(pool, POOL, 4), w16(pool + 6, 1), w32(pool + 8, 66000), memcpy(pool + 12, POOL + 4, npool - 4);
    for (uint32_t i = 0; i < 7; i++) COLS[2 * i]++, COLS[28 + 2 * i]++; /* every number is one higher */
    for (uint32_t i = 0; i < 4; i++) ROWS[2 * i]++, ROWS[8 + 2 * i]++, ROWS[16 + 2 * i]++;
    stm l[] = {{"!_StringPool", pool, npool + 8}, {"!_StringData", big, 66000 + ndata}, {"!_Columns", COLS, ncols}, {"!File", ROWS, nrows}};
    n = compound(9, l, 4);
    QS_CHECK(qs_msi_read(buf(C, n), &m) == QS_RC_OK && m.n == 4 && name_is(&m, "fil1", "plain.exe"));
    qs_msi_free(&m);
    for (int k = 0; k < 7; k++) {
        tables(2);
        uint32_t cut = 0;
        if (k == 0) ndata -= 5;                      /* less text than the pool says */
        if (k == 1) w16(ROWS, 500);                  /* no such string */
        if (k == 2) nrows -= 2;                      /* not whole rows */
        if (k == 3) w16(COLS + 2 * 14 + 2, 6);       /* the column is not called FileName */
        if (k == 4) w16(ROWS + 16, 500);
        if (k == 5) cut = 1;                         /* no File table */
        if (k == 6) w16(COLS + 14 + 4, 0x8041);      /* a column number that no table has */
        stm v[] = {{"!_StringPool", POOL, npool}, {"!_StringData", DATA, ndata}, {"!_Columns", COLS, ncols}, {cut ? "!Filx" : "!File", ROWS, nrows}};
        n = compound(9, v, 4);
        QS_CHECK(qs_msi_read(buf(C, n), &m) == QS_RC_OK && m.n == 0 && m.v == NULL);
        qs_msi_free(&m);
    }
    QS_CHECK(qs_msi_read(buf(CAB_ZIP, sizeof CAB_ZIP), &m) == QS_RC_OK && m.n == 0);
}

static void damaged_compound_files(void) {
    uint32_t n = installer(9, 2);
    static uint8_t keep[sizeof C];
    memcpy(keep, C, n);
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
    for (uint32_t cut = 0; cut < n; cut += cut < 1600 ? 7 : 397) {
        uint8_t *p = qs_gp_trailing(&g, cut);
        qs_msi_names m;
        memcpy(p, keep, cut);
        try_all(p, cut);
        if (qs_msi_read(buf(p, cut), &m) == QS_RC_OK) qs_msi_free(&m);
    }
    uint8_t *p = qs_gp_trailing(&g, n);
    for (uint32_t i = 8; i < 512 * 9; i += i < 80 ? 1 : 3) { /* header, FAT, directory: loops and wrong numbers */
        static const uint8_t V[3] = {0xFF, 0x01, 0x80};
        for (int k = 0; k < 3; k++) {
            qs_msi_names m;
            memcpy(p, keep, n), p[i] ^= V[k];
            try_all(p, n);
            if (qs_msi_read(buf(p, n), &m) == QS_RC_OK) qs_msi_free(&m);
        }
    }
    qs_zip z;
    memcpy(p, keep, n), w32(p + 44, 0xFFFFFF); /* more FAT sectors than the file can need */
    QS_REQUIRE(qs_zip_open(buf(p, n), &z) == QS_RC_OK);
    QS_CHECK(z.damaged); qs_zip_free(&z);
    /* sizes in the directory: larger than the file; the upper half does not count in version 3 */
    memcpy(p, keep, n), w32(p + (g32(keep + 48) + 1) * 512 + 128 * 5 + 120, n + 1);
    QS_REQUIRE(qs_zip_open(buf(p, n), &z) == QS_RC_OK);
    QS_CHECK(z.e[4].kind == QS_ZK_UNREADABLE); qs_zip_free(&z);
    memcpy(p, keep, n), w32(p + (g32(keep + 48) + 1) * 512 + 128 * 5 + 124, 0xDEAD);
    QS_REQUIRE(qs_zip_open(buf(p, n), &z) == QS_RC_OK);
    QS_CHECK(z.e[4].kind == QS_ZK_ARCHIVE && z.e[4].usize == sizeof CAB_ZIP); qs_zip_free(&z);
    /* a chain that ends early, and one that never ends */
    uint32_t dir = g32(keep + 48), at = (dir + 1) * 512 + 128 * 5 + 116, first = g32(keep + at);
    memcpy(p, keep, n), w32(p + 512 + 4 * first, 0xFFFFFFFE);
    QS_REQUIRE(qs_zip_open(buf(p, n), &z) == QS_RC_OK);
    uint8_t *b;
    uint64_t len;
    QS_CHECK(qs_zip_extract(buf(p, n), &z, 4, &b, &len) == QS_RC_BAD_ARG); qs_zip_free(&z);
    memcpy(p, keep, n), w32(p + 512 + 4 * dir, dir);
    QS_CHECK(qs_zip_open(buf(p, n), &z) == QS_RC_OK); qs_zip_free(&z);
    qs_gp_free(&g);
}

static void kinds(void) {
    static const uint8_t cfb[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
#define KIND(b, n, name) qs_zip_kind_of((const uint8_t *)(b), n, n, (const uint8_t *)(name), (uint32_t)strlen(name))
    QS_CHECK(KIND(cfb, 8, "x.msi") == QS_ZK_ARCHIVE && KIND(cfb, 8, "x.MSP") == QS_ZK_ARCHIVE && KIND(cfb, 8, "x.msm") == QS_ZK_ARCHIVE);
    QS_CHECK(KIND(cfb, 8, "x.doc") == QS_ZK_OTHER && KIND(cfb, 7, "x.msi") == QS_ZK_OTHER);
    QS_CHECK(KIND("MSCF\0\0\0\0", 8, "x") == QS_ZK_ARCHIVE && KIND("MSCF\0\0\0\1", 8, "x") == QS_ZK_OTHER);
}

QS_TEST_MAIN(QS_T(contents), QS_T(damaged_cabinets), QS_T(cabinet_fields), QS_T(lzx_uncompressed), QS_T(stored_cabinet), QS_T(installers), QS_T(msi_tables_that_do_not_fit),
             QS_T(damaged_compound_files), QS_T(kinds))
