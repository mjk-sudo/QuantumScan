/* qs-bench-scan: times the byte scanner on real files with a real signature DB.
 *
 *   qs-bench-scan DB PUBFILE SIGNER [--reps N] FILE...
 *
 * Loads DB (verified with the P-384 public key blob PUBFILE and SIGNER, as qsdb-tool verify
 * does), reads each FILE into memory and runs the whole-file scan with every kernel, N times
 * (default 5); prints the best time and MB/s per kernel and checks that all kernels return
 * identical matches. The files are only read; nothing is executed. Developer tool, not shipped.
 */
#include "qs/scan.h"
#include "qs/sigdb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>

static uint8_t *read_all(const char *path, uint64_t *len) {
    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || f == NULL) return NULL;
    _fseeki64(f, 0, SEEK_END);
    long long n = _ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    uint8_t *p = n >= 0 ? (uint8_t *)malloc((size_t)n + 1) : NULL;
    if (p && fread(p, 1, (size_t)n, f) != (size_t)n) {
        free(p);
        p = NULL;
    }
    fclose(f);
    *len = (uint64_t)n;
    return p;
}

/* Whole-file scan; matches go to *out (grown as needed). Returns the match count or -1. */
static long long scan_all(const qs_scan_impl *impl, const uint8_t *p, uint64_t len, const qs_db *db, qs_match **out,
                          uint32_t *cap) {
    qs_cursor cur;
    qs_cursor_init(&cur, len, db);
    uint64_t total = 0;
    for (;;) {
        if (*cap - total < 4096) {
            uint32_t nc = *cap ? *cap * 2 : 65536;
            qs_match *q = (qs_match *)realloc(*out, (size_t)nc * sizeof *q);
            if (q == NULL) return -1;
            *out = q;
            *cap = nc;
        }
        uint32_t cnt = 0, req = 0;
        qs_status st = qs_scan(impl, p, len, db, &cur, *out + total, (uint32_t)(*cap - total), &cnt, UINT64_MAX, &req);
        total += cnt;
        if (st == QS_DONE) return (long long)total;
        if (st != QS_OUTPUT_FULL) return -1;
    }
}

static double now_s(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fputs("usage: qs-bench-scan DB PUBFILE SIGNER [--reps N] FILE...\n", stderr);
        return 64;
    }
    int reps = 5, first = 4;
    if (strcmp(argv[4], "--reps") == 0 && argc > 6) {
        reps = atoi(argv[5]);
        first = 6;
        if (reps < 1) reps = 1;
    }
    uint64_t dl = 0, pl = 0;
    uint8_t *dbb = read_all(argv[1], &dl), *pub = read_all(argv[2], &pl);
    if (dbb == NULL || pub == NULL || pl != QS_P384_PUB_BLOB) {
        fputs("cannot read the DB or the public key blob\n", stderr);
        return 66;
    }
    qs_trusted_key k = {QS_SIGALG_ECDSA_P384_SHA384, argv[3], {0}};
    memcpy(k.pub, pub, QS_P384_PUB_BLOB);
    qs_sigdb db;
    qs_sigdb_rc r = qs_sigdb_load(dbb, dl, &k, 1, (uint64_t)time(NULL), 0, &db);
    if (r != QS_DB_OK) {
        fprintf(stderr, "DB refused: %s\n", qs_sigdb_rc_name(r));
        return 65;
    }
    static const qs_impl_request req[] = {QS_IMPL_SCALAR_ASM, QS_IMPL_SCALAR_C};
    enum { NI = sizeof req / sizeof req[0] };
    printf("DB: %u patterns; %d reps, best time per kernel\n", db.n, reps);
    int bad = 0;
    double sum_mb = 0, sum_t[NI] = {0};
    for (int a = first; a < argc; a++) {
        uint64_t len = 0;
        uint8_t *p = read_all(argv[a], &len);
        if (p == NULL) {
            fprintf(stderr, "%s: cannot read\n", argv[a]);
            bad = 1;
            continue;
        }
        qs_match *m[NI] = {0};
        uint32_t cap[NI] = {0};
        long long cnt[NI];
        double best[NI];
        for (int i = 0; i < NI; i++) {
            const qs_scan_impl *impl;
            best[i] = 1e30;
            cnt[i] = -1;
            if (qs_select_impl(req[i], &impl) != QS_DONE) continue;
            for (int r2 = 0; r2 < reps; r2++) {
                double t0 = now_s();
                cnt[i] = scan_all(impl, p, len, &db.scan, &m[i], &cap[i]);
                double t = now_s() - t0;
                if (t < best[i]) best[i] = t;
            }
        }
        int same = cnt[0] >= 0 && cnt[0] == cnt[1] && memcmp(m[0], m[1], (size_t)cnt[0] * sizeof(qs_match)) == 0;
        double mb = (double)len / 1e6;
        printf("%-40s %9.2f MB  matches %6lld  masm %8.2f ms (%7.1f MB/s)  c %8.2f ms (%7.1f MB/s)  %s\n", argv[a], mb,
               cnt[0], best[0] * 1e3, mb / best[0], best[1] * 1e3, mb / best[1], same ? "identical" : "DIFFERENT");
        if (!same) bad = 1;
        sum_mb += mb;
        for (int i = 0; i < NI; i++) sum_t[i] += best[i];
        for (int i = 0; i < NI; i++) free(m[i]);
        free(p);
    }
    printf("total %.2f MB: masm %.1f MB/s, c %.1f MB/s\n", sum_mb, sum_mb / sum_t[0], sum_mb / sum_t[1]);
    qs_sigdb_free(&db);
    free(dbb);
    free(pub);
    return bad;
}
