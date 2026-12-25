/* SPEC D73: 7z, xz, Zstandard, bzip2, LZMA, .deb, .rpm, cpio and the newer ZIP methods. archive_data.h: made by 7-Zip and Python. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "archive_data.h"
#include "guardpage.h"
#include "qs/cab.h"
#include "qs/sevenzip.h"
#include "qs/streams.h"
#include "qs_test.h"

#define N (sizeof ARCHIVES / sizeof *ARCHIVES)

static int ends(const char *s, const char *e) { size_t a = strlen(s), b = strlen(e); return a >= b && strcmp(s + a - b, e) == 0; }
static qs_zip_kind kind_wanted(const char *name) {
    if (ends(name, ".exe") || ends(name, ".pem")) return QS_ZK_FILE;
    if (ends(name, ".txt") || strcmp(name, "debian-binary") == 0) return QS_ZK_OTHER;
    return strcmp(name, "control.tar.gz") == 0 || strstr(name, "content") || strstr(name, "tar") || strstr(name, "cpio") ? QS_ZK_ARCHIVE : QS_ZK_UNREADABLE;
}

static void good(void) {
    for (size_t a = 0; a < N; a++) {
        qs_buf f = {ARCHIVES[a].p, ARCHIVES[a].n};
        for (int mode = 0; mode < 4; mode++) { /* full or quick; keeping the solid block or not, members forwards or backwards */
            qs_zip z;
            QS_CHECK(qs_zip_is(f));
            QS_REQUIRE(qs_zip_open_as(f, mode & 1, NULL, 0, &z) == QS_RC_OK);
            z.keep = mode >> 1;
            QS_CHECK(z.format == ARCHIVES[a].format);
            if (strcmp(ARCHIVES[a].name, "7z_locked") == 0) {
                QS_CHECK(z.n == 1 && z.unreadable == 1 && z.encrypted == 1 && z.e[0].kind == QS_ZK_UNREADABLE && !z.damaged);
                qs_zip_free(&z);
                continue;
            }
            if (z.damaged || z.n != (uint32_t)ARCHIVES[a].members || z.unreadable) printf("    %s: n %u damaged %d unreadable %u\n", ARCHIVES[a].name, z.n, z.damaged, z.unreadable);
            QS_REQUIRE(!z.damaged && z.n == (uint32_t)ARCHIVES[a].members && z.unreadable == 0 && z.encrypted == 0);
            for (uint32_t k = 0; k < z.n; k++) {
                uint32_t i = mode & 2 ? z.n - 1 - k : k;
                const char *name = ARCHIVES[a].m[i].name;
                QS_CHECK(z.e[i].name_len == strlen(name) && memcmp(qs_zip_name(f, &z, i), name, strlen(name)) == 0);
                qs_zip_kind want = kind_wanted(name);
                if ((mode & 1) || z.format != QS_AF_7Z) QS_CHECK(z.e[i].kind == want);
                uint8_t *b;
                uint64_t len;
                qs_rc rc = qs_zip_extract(f, &z, i, &b, &len);
                if (z.e[i].kind == QS_ZK_OTHER) { QS_CHECK(rc == QS_RC_BAD_ARG && b == NULL); continue; }
                QS_REQUIRE(rc == QS_RC_OK);
                QS_CHECK(len == ARCHIVES[a].m[i].n && memcmp(b, ARCHIVES[a].m[i].p, (size_t)len) == 0);
                free(b);
            }
            qs_zip_free(&z);
        }
    }
}

/* every member that can be read must be one of the real ones (or its beginning); exact: damage must not go unnoticed */
static uint32_t all_members(size_t a, qs_buf f, int full, int exact) {
    qs_zip z;
    uint32_t read = 0;
    if (!qs_zip_is(f)) return 0;
    int ok = qs_zip_open_as(f, full, NULL, 0, &z) == QS_RC_OK;
    QS_CHECK(ok);
    if (!ok) return 0;
    QS_CHECK(z.n == 0 || z.names != NULL || z.format < QS_AF_TAR); /* no entries of a list that is not valid */
    z.keep = full;
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t len;
        QS_CHECK(qs_zip_name(f, &z, i) != NULL);
        if (qs_zip_extract(f, &z, i, &b, &len) != QS_RC_OK) continue;
        int same = 0;
        for (int k = 0; k < ARCHIVES[a].members; k++) same |= (len == ARCHIVES[a].m[k].n || (exact == 2 && len < ARCHIVES[a].m[k].n)) && memcmp(b, ARCHIVES[a].m[k].p, (size_t)len) == 0;
        if (exact && !same) printf("    %s: other bytes were accepted\n", ARCHIVES[a].name);
        QS_CHECK(same || !exact);
        read += same;
        free(b);
    }
    qs_zip_free(&z);
    return read;
}

static void cut(void) { /* every length, ending at an unreadable page. Between two members of a gzip file, or in a package, no reader can tell */
    for (size_t a = 0; a < N; a++) {
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(ARCHIVES[a].n, &g) == 0);
        for (uint32_t n = 1; n <= ARCHIVES[a].n; n += n < 200 || n + 60 > ARCHIVES[a].n ? 1 : 9) {
            uint8_t *p = qs_gp_trailing(&g, n);
            memcpy(p, ARCHIVES[a].p, n);
            all_members(a, (qs_buf){p, n}, (int)(n & 1), 2);
        }
        qs_gp_free(&g);
    }
}

static void changed(void) { /* one byte wrong */
    uint32_t s = 12345, runs = 0;
    for (size_t a = 0; a < N; a++) {
        int f = ARCHIVES[a].format, exact = f != QS_AF_LZMA && f != QS_AF_DEB && f != QS_AF_RPM && f != QS_AF_CPIO; /* these have no checksums */
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(ARCHIVES[a].n, &g) == 0);
        uint8_t *p = qs_gp_trailing(&g, ARCHIVES[a].n);
        memcpy(p, ARCHIVES[a].p, ARCHIVES[a].n);
        for (uint32_t i = 0; i < ARCHIVES[a].n; i++) {
            for (int k = i & 1; k < 2; k += 2) {
                s = s * 1103515245u + 12345u;
                uint8_t x = s >> 30 ? (uint8_t)(1u << (s >> 16 & 7)) : (uint8_t)((s >> 16) | 1);
                p[i] ^= x;
                all_members(a, (qs_buf){p, ARCHIVES[a].n}, k, exact);
                p[i] ^= x, runs++;
            }
        }
        qs_gp_free(&g);
    }
    printf("    %u damaged archives\n", runs);
}

static void header_changed(void) { /* 7z: the header with its checksum made good again, so that the parser sees the damage */
    uint32_t s = 99, opened = 0, runs = 0;
    for (size_t a = 0; a < N; a++) {
        if (ARCHIVES[a].format != QS_AF_7Z) continue;
        uint32_t n = ARCHIVES[a].n, off, size;
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
        uint8_t *p = qs_gp_trailing(&g, n);
        memcpy(&off, ARCHIVES[a].p + 12, 4), memcpy(&size, ARCHIVES[a].p + 20, 4);
        for (uint32_t i = 0; i < size; i++)
            for (int k = 0; k < 24; k += size > 100 ? 3 : 1) {
                memcpy(p, ARCHIVES[a].p, n);
                s = s * 1103515245u + 12345u;
                p[32 + off + i] ^= (uint8_t)(k < 8 ? 1 << k : (s >> 16) | 1);
                if (k > 15) p[32 + off + (s >> 8) % size] = (uint8_t)(s >> 24);
                uint32_t c = qs_crc32(p + 32 + off, size);
                memcpy(p + 28, &c, 4);
                c = qs_crc32(p + 12, 20);
                memcpy(p + 8, &c, 4);
                opened += all_members(a, (qs_buf){p, n}, k & 1, 0) != 0, runs++;
            }
        qs_gp_free(&g);
    }
    printf("    %u changed 7z headers, %u still give a member\n", runs, opened);
    QS_CHECK(opened > 0 && opened < runs);
}

static void names(void) {
    static const struct { const char *archive, *content; } T[] = {{"x.key.gz", "x.key"}, {"X.KEY.GZ", "X.KEY"}, {"a.tgz", "a.tar"}, {"b.txz", "b.tar"}, {"data.tar.xz", "data.tar"}, {".gz", ".gz"}, {"", "content"},
                                                                  {"c.zst", "c"}, {"noext", "noext"}, {"d.bz2", "d"}, {"e.lzma", "e"}, {"f.crate", "f.tar"}};
    for (size_t i = 0; i < sizeof T / sizeof *T; i++) {
        qs_zip z;
        qs_buf f = {ARCHIVES[0].p, ARCHIVES[0].n};
        QS_REQUIRE(qs_zip_open_as(f, 1, (const uint8_t *)T[i].archive, (uint32_t)strlen(T[i].archive), &z) == QS_RC_OK && z.n == 1);
        QS_CHECK(z.e->name_len == strlen(T[i].content) && memcmp(z.names, T[i].content, z.e->name_len) == 0);
        qs_zip_free(&z);
    }
}

/* what a stream is worth when it is a member of another archive */
static void kinds(void) {
#define K(p, n, size, name) qs_zip_kind_of(p, n, size, (const uint8_t *)(name), (uint32_t)strlen(name))
    static const uint8_t TEXT[] = {0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 1, 4, 0, 0xFB, 0xFF, 't', 'e', 'x', 't', 0, 0, 0, 0, 4, 0, 0, 0};
    uint8_t t[sizeof TEXT];
    memcpy(t, TEXT, sizeof t);
    uint32_t c = qs_crc32((const uint8_t *)"text", 4);
    memcpy(t + 19, &c, 4);
    QS_CHECK(K(t, sizeof t, sizeof t, "page.1.gz") == QS_ZK_OTHER);
    QS_CHECK(K(t, sizeof t, sizeof t, "server.key.gz") == QS_ZK_ARCHIVE);  /* named like a key inside */
    QS_CHECK(K(t, sizeof t, sizeof t, "x.tar.gz") == QS_ZK_ARCHIVE);       /* by its name */
    QS_CHECK(K(t, 15, 15, "page.1.gz") == QS_ZK_OTHER);                    /* too short to be gzip */
    for (size_t a = 0; a < N; a++) {
        if (ARCHIVES[a].format < QS_AF_XZ || ARCHIVES[a].format > QS_AF_BZIP2) continue;
        QS_CHECK(K(ARCHIVES[a].p, ARCHIVES[a].n, ARCHIVES[a].n, "x") == QS_ZK_ARCHIVE);
        QS_CHECK(K(ARCHIVES[a].p, 20, ARCHIVES[a].n, "x") == QS_ZK_ARCHIVE);   /* not enough to tell */
        QS_CHECK(K(ARCHIVES[a].p, 20, 20, "x") == QS_ZK_UNREADABLE);           /* cut off */
    }
    QS_CHECK(K((const uint8_t *)"Rar!\x1A\x07\1\0", 8, 8, "x.rar") == QS_ZK_UNREADABLE);
}

static void empties(void) {
    static const uint8_t E7[32] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 0x8D, 0x9B, 0xD5, 0x0F}; /* 7-Zip's empty archive */
    qs_zip z;
    qs_buf f = {E7, sizeof E7};
    QS_REQUIRE(qs_zip_is(f) && qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.n == 0 && !z.damaged && z.format == QS_AF_7Z);
    qs_zip_free(&z);
    for (uint8_t i = 0; i < QS_AF_COUNT; i++) QS_CHECK(qs_zip_format_name(i)[0] != 0 && qs_zip_format_name(i)[0] != '?');
    QS_CHECK(strcmp(qs_zip_format_name(QS_AF_COUNT), "?") == 0);
}

QS_TEST_MAIN(QS_T(good), QS_T(cut), QS_T(changed), QS_T(header_changed), QS_T(names), QS_T(kinds), QS_T(empties))
