/* SPEC D75: files that programs and shell scripts carry. carrier_data.h: made by tools/gen_carrier_data.py, which gave the NSIS files to 7-Zip too. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "carrier_data.h"
#include "guardpage.h"
#include "qs/carrier.h"
#include "qs/zip.h"
#include "qs_test.h"

#define N (sizeof CARRIERS / sizeof *CARRIERS)

static uint8_t *file(size_t a) {
    uint8_t *p = malloc(CARRIERS[a].n + 1u);
    uint64_t got = 0;
    if (p && (qs_inflate(CARRIERS[a].z, CARRIERS[a].zn, p, CARRIERS[a].n + 1u, &got) != 1 || got != CARRIERS[a].n)) free(p), p = NULL;
    return p;
}

static void good(void) {
    for (size_t a = 0; a < N; a++) {
        uint8_t *p = file(a);
        QS_REQUIRE(p != NULL);
        qs_buf f = {p, CARRIERS[a].n};
        int before = qs__test_failed;
        QS_CHECK(qs_zip_is(f) == CARRIERS[a].script && (qs_script_payload(f) != 0) == CARRIERS[a].script);
        int inno = strncmp(CARRIERS[a].what, "Inno", 4) == 0;
        QS_CHECK(CARRIERS[a].script || (qs_carrier_may(p, f.len, f.len) &&
                 /* the header alone shows a Linux one only when it is as large as real ones */
                 (strncmp(CARRIERS[a].name, "pyinstaller_elf", 15) == 0 || qs_carrier_may(p, f.len < QS_CARRIER_HEAD ? f.len : QS_CARRIER_HEAD, f.len))));
        for (int mode = 0; mode < 4 && CARRIERS[a].members >= 0; mode++) { /* full or quick; keeping the solid block or not, forwards or backwards */
            qs_zip z;
            QS_REQUIRE(qs_zip_open_as(f, mode & 1, NULL, 0, &z) == QS_RC_OK);
            z.keep = mode >> 1;
            if (z.n != (uint32_t)CARRIERS[a].members || z.damaged || (int)z.unreadable != CARRIERS[a].unreadable || strcmp(z.what, CARRIERS[a].what) != 0) printf("    %s: n %u damaged %d unreadable %u what \"%s\"\n", CARRIERS[a].name, z.n, z.damaged, z.unreadable, z.what);
            QS_CHECK(z.format == QS_AF_EXE && !z.damaged && strcmp(z.what, CARRIERS[a].what) == 0 && (int)z.unreadable == CARRIERS[a].unreadable);
            QS_CHECK((int)z.encrypted == CARRIERS[a].encrypted && (int)z.bytecode == CARRIERS[a].bytecode && z.opaque == 0);
            QS_REQUIRE(z.n == (uint32_t)CARRIERS[a].members);
            /* the quick way fetches members that were listed before: it must not count files it has not looked at towards QS_ZIP_MAX_SCANNED */
            QS_CHECK(!inno || (mode & 1) || z.files + z.archives == 0);
            for (uint32_t k = 0; k < z.n; k++) {
                uint32_t i = mode & 2 ? z.n - 1 - k : k;
                const carried *m = &CARRIERS[a].m[i];
                uint8_t *b;
                uint64_t len;
                int looked = (mode & 1) || !inno; /* the quick way does not unpack Inno Setup's files to see what they are */
                if (z.e[i].name_len != strlen(m->name) || memcmp(qs_zip_name(f, &z, i), m->name, z.e[i].name_len) != 0 || (looked && (z.e[i].kind != m->kind || z.e[i].carries != m->carries)))
                    printf("    %s: member %u \"%.*s\" kind %u carries %u, not \"%s\" %u %u\n", CARRIERS[a].name, i, z.e[i].name_len, (const char *)qs_zip_name(f, &z, i), z.e[i].kind, z.e[i].carries, m->name, m->kind, m->carries);
                QS_CHECK(z.e[i].name_len == strlen(m->name) && memcmp(qs_zip_name(f, &z, i), m->name, z.e[i].name_len) == 0);
                QS_CHECK(!looked || (z.e[i].kind == m->kind && z.e[i].carries == m->carries));
                qs_rc rc = qs_zip_extract(f, &z, i, &b, &len);
                if ((m->kind == QS_ZK_OTHER && looked) || m->kind == QS_ZK_UNREADABLE) { QS_CHECK(rc == QS_RC_BAD_ARG && b == NULL); continue; }
                if (rc != QS_RC_OK || len != m->size) printf("    %s: member %u rc %d size %llu, not %u\n", CARRIERS[a].name, i, (int)rc, (unsigned long long)len, m->size);
                QS_REQUIRE(rc == QS_RC_OK);
                QS_CHECK(len == m->size && qs_crc32(b, len) == m->crc);
                free(b);
            }
            qs_zip_free(&z);
        }
        if (qs__test_failed != before) printf("    in %s\n", CARRIERS[a].name);
        free(p);
    }
}

static void all_locked(void) { /* the whole installer is encrypted: said, not guessed at */
    for (size_t a = 0; a < N; a++) {
        if (CARRIERS[a].members >= 0) continue;
        uint8_t *p = file(a);
        qs_zip z;
        QS_REQUIRE(p != NULL && qs_zip_open_as((qs_buf){p, CARRIERS[a].n}, 1, NULL, 0, &z) == QS_RC_OK);
        QS_CHECK(strcmp(z.what, CARRIERS[a].what) == 0 && z.unreadable >= 1 && z.encrypted >= 1 && z.files == 0);
        qs_zip_free(&z);
        free(p);
    }
}

/* every member that can be read; Inno Setup has hashes: a wrong byte in what they cover must not go unnoticed */
static int all_members(size_t a, qs_buf f, int full) {
    qs_zip z;
    int read = 0, hashes, ok = qs_zip_open_as(f, full, NULL, 0, &z) == QS_RC_OK;
    QS_CHECK(ok);
    if (!ok) return 0;
    z.keep = full;
    hashes = strncmp(z.what, "Inno", 4) == 0; /* when its tables are damaged, whatever lies in the file as it is is found by its form */
    for (uint32_t i = 0; i < z.n; i++) {
        uint8_t *b;
        uint64_t len;
        qs_buf v;
        QS_CHECK(qs_zip_name(f, &z, i) != NULL);
        if (qs_zip_view(f, &z, i, &v)) QS_CHECK(v.ptr >= f.ptr && v.len <= f.len && (uint64_t)(v.ptr - f.ptr) <= f.len - v.len);
        (void)qs_carrier_block(&z, i);
        if (qs_zip_extract(f, &z, i, &b, &len) != QS_RC_OK) continue;
        int same = 0;
        for (int k = 0; k < CARRIERS[a].members; k++) same |= len == CARRIERS[a].m[k].size && qs_crc32(b, len) == CARRIERS[a].m[k].crc;
        if (hashes && !same) printf("    %s: other bytes were accepted\n", CARRIERS[a].name);
        QS_CHECK(same || !hashes);
        read += same;
        free(b);
    }
    qs_zip_free(&z);
    return read;
}
static void damaged(void) {
    uint32_t r = 12345;
    #define RND(n) (r = r * 1664525u + 1013904223u, (r >> 8) % (uint32_t)(n))
    for (size_t a = 0; a < N; a++) {
        uint8_t *p = file(a);
        qs_gp_region g;
        QS_REQUIRE(p != NULL);
        uint32_t n = CARRIERS[a].n;
        QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
        for (int k = 0; k < 260; k++) { /* one to four bytes changed, or the end missing; the byte after the file cannot be read */
            uint32_t len = k % 3 == 0 ? 1 + RND(n) : n;
            uint8_t *q = qs_gp_trailing(&g, len);
            memcpy(q, p, len);
            for (uint32_t c = k % 3 == 0 ? 0 : 1 + RND(4); c; c--) {
                uint32_t at = k & 1 ? RND(len) : n > 4096 && RND(2) ? len - 1 - RND(2048) : RND(len < 2048 ? len : 2048);
                q[at] = k & 4 ? (uint8_t)RND(256) : (uint8_t)(q[at] ^ (1u << RND(8)));
            }
            qs_buf f = {q, len};
            (void)qs_carrier_may(q, len < QS_CARRIER_HEAD ? len : QS_CARRIER_HEAD, len);
            (void)qs_zip_is(f);
            all_members(a, f, k & 1);
        }
        qs_gp_free(&g);
        free(p);
    }
}

static void nothing_inside(void) {
    for (size_t a = 0; a < N; a++) {
        if (strcmp(CARRIERS[a].name, "nsis_un") != 0) continue;
        uint8_t *p = file(a);
        qs_zip z;
        QS_REQUIRE(p != NULL);
        /* the program alone: 1536 bytes, nothing behind it */
        QS_CHECK(!qs_carrier_may(p, 1536, 1536) && !qs_zip_is((qs_buf){p, 1536}));
        QS_CHECK(qs_zip_open_as((qs_buf){p, 1536}, 1, NULL, 0, &z) == QS_RC_OK && z.n == 0 && !z.damaged && !z.what[0] && !z.opaque);
        qs_zip_free(&z);
        /* 200 KB behind it that look encrypted: said */
        uint8_t *q = malloc(1536 + 200000);
        QS_REQUIRE(q != NULL);
        memcpy(q, p, 1536);
        uint32_t r = 99;
        for (uint32_t i = 0; i < 200000; i++) r = r * 1664525u + 1013904223u, q[1536 + i] = (uint8_t)(r >> 24);
        QS_CHECK(qs_zip_open_as((qs_buf){q, 1536 + 200000}, 1, NULL, 0, &z) == QS_RC_OK && z.n == 0 && z.opaque == 200000);
        qs_zip_free(&z);
        for (uint32_t i = 0; i < 200000; i++) q[1536 + i] = "a text that was put behind it. "[i % 31];
        QS_CHECK(qs_zip_open_as((qs_buf){q, 1536 + 200000}, 1, NULL, 0, &z) == QS_RC_OK && z.n == 0 && z.opaque == 0);
        qs_zip_free(&z);
        free(q);
        free(p);
    }
    static const char sh[] = "#!/bin/sh\necho this is a script, PK\3\4 stands in it\n\x1F\x8B";
    uint8_t t[2048];
    memset(t, '\n', sizeof t);
    memcpy(t, sh, sizeof sh - 1);
    QS_CHECK(!qs_zip_is((qs_buf){t, sizeof t}) && qs_script_payload((qs_buf){t, sizeof t}) == 0);
}
QS_TEST_MAIN(QS_T(good), QS_T(all_locked), QS_T(damaged), QS_T(nothing_inside))
