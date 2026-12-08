/* D9 kernels: MASM vs C twin vs a third, naive formulation, plus guard pages.
 *   qs_byte_histogram_asm  (src/core/histogram.asm)
 *   qs_next_run_asm        (src/core/textrun.asm)
 * Both are also exercised end-to-end through test_strings and test_pe_packing. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/kernels.h"

#include <string.h>

static uint64_t rng = 0xD1B54A32D192ED03ull;
static uint32_t rnd32(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

/* ---- histogram ---- */

/* naive: one pass over the buffer per byte value */
static void hist_naive(const uint8_t *p, uint64_t n, uint64_t h[256]) {
    for (int b = 0; b < 256; b++) {
        uint64_t c = 0;
        for (uint64_t i = 0; i < n; i++) c += p[i] == b;
        h[b] = c;
    }
}

static int hist_check(const uint8_t *p, uint64_t n) {
    uint64_t a[256], c[256], w[256];
    memset(a, 0xCC, sizeof a); /* garbage: the kernel must clear every counter */
    memset(c, 0xCC, sizeof c);
    qs_byte_histogram_asm(p, n, a);
    qs_byte_histogram_c(p, n, c);
    hist_naive(p, n, w);
    uint64_t sum = 0;
    for (int b = 0; b < 256; b++) sum += a[b];
    return memcmp(a, w, sizeof w) == 0 && memcmp(c, w, sizeof w) == 0 && sum == n;
}

static void histogram(void) {
    static uint8_t buf[6000];
    uint32_t cases = 0, bad = 0;
    for (uint32_t it = 0; it < 400; it++) {
        uint64_t n = it < 64 ? it : rnd32() % 5000;
        uint64_t off = rnd32() % 64;
        uint32_t mode = rnd32() % 3; /* random / few values / single value */
        for (uint64_t i = 0; i < n; i++)
            buf[off + i] = (uint8_t)(mode == 0 ? rnd32() : mode == 1 ? rnd32() % 3 : 0xFF);
        bad += !hist_check(buf + off, n);
        cases++;
    }
    fprintf(stdout, "    %u histograms (lengths 0..4999, offsets 0..63), %u disagreements (naive vs C vs MASM)\n",
            cases, bad);
    QS_CHECK_EQ_U64(bad, 0);
}

static void histogram_guard(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(4096, &r) == 0);
    QS_REQUIRE(qs_gp_read_faults(r.data - 1) && qs_gp_read_faults(r.data + r.data_size));
    uint32_t runs = 0, bad = 0;
    for (size_t len = 0; len <= 300; len++)
        for (int edge = 0; edge < 2; edge++) {
            uint8_t *b = edge ? qs_gp_leading(&r) : qs_gp_trailing(&r, len);
            for (size_t i = 0; i < len; i++) b[i] = (uint8_t)(i * 37);
            bad += !hist_check(b, len);
            runs++;
        }
    /* output array flush against a guard page: a write past hist[255] faults */
    uint64_t *h = (uint64_t *)qs_gp_trailing(&r, 256 * sizeof(uint64_t));
    static const uint8_t x[] = {0, 255, 255, 7};
    qs_byte_histogram_asm(x, sizeof x, h);
    QS_CHECK(h[0] == 1 && h[7] == 1 && h[255] == 2);
    /* and flush against the leading guard: a write before hist[0] faults */
    h = (uint64_t *)qs_gp_leading(&r);
    qs_byte_histogram_asm(x, sizeof x, h);
    QS_CHECK(h[0] == 1 && h[255] == 2);
    fprintf(stdout, "    %u guard-page histogram runs, %u disagreements\n", runs, bad);
    QS_CHECK_EQ_U64(bad, 0);
    qs_gp_free(&r);
}

/* ---- text runs ---- */

/* naive: classify every unit up front, then search */
static uint32_t run_naive(const uint8_t *p, uint64_t len, uint64_t pos, uint32_t step, uint64_t *lo, uint64_t *hi) {
    static uint8_t ok[4096];
    for (uint64_t i = 0; i < len; i++) {
        int fit = i + step <= len;
        uint8_t c = p[i];
        ok[i] = (uint8_t)(fit && (c == 9 || (c >= 32 && c <= 126)) && (step == 1 || p[i + 1] == 0));
    }
    uint64_t i = pos;
    while (i < len && !ok[i]) i += step;
    if (i >= len) return 0;
    *lo = i;
    while (i < len && ok[i]) i += step;
    *hi = i;
    return 1;
}

static int run_check(const uint8_t *p, uint64_t len, uint64_t pos, uint32_t step) {
    qs_run_job a = {p, len, pos, 0xAAAA, 0xBBBB, step, 0}, c = a;
    uint32_t ra = qs_next_run_asm(&a), rc = qs_next_run_c(&c);
    uint64_t lo = 0xAAAA, hi = 0xBBBB;
    uint32_t rn = run_naive(p, len, pos, step, &lo, &hi);
    if (ra != rn || rc != rn) return 0;
    if (!rn) return a.lo == 0xAAAA && a.hi == 0xBBBB; /* outputs untouched when nothing found */
    return a.lo == lo && a.hi == hi && c.lo == lo && c.hi == hi;
}

static void runs_hand(void) {
    /* every class boundary, ANSI */
    static const struct { uint8_t c; int text; } t[] = {{0x00, 0}, {0x08, 0}, {0x09, 1}, {0x0A, 0}, {0x1F, 0},
                                                       {0x20, 1}, {0x41, 1}, {0x7E, 1}, {0x7F, 0}, {0x80, 0},
                                                       {0xA0, 0}, {0xFF, 0}};
    for (size_t k = 0; k < sizeof t / sizeof t[0]; k++) {
        uint8_t b[3] = {0x00, t[k].c, 0x00};
        qs_run_job j = {b, 3, 0, 0, 0, 1, 0};
        QS_CHECK_EQ_U64(qs_next_run_asm(&j), (uint64_t)t[k].text);
        if (t[k].text) QS_CHECK(j.lo == 1 && j.hi == 2);
        /* UTF-16LE: unit at offset 0 is (c, 0) */
        uint8_t u[4] = {t[k].c, 0x00, 0x01, 0x01};
        qs_run_job w = {u, 4, 0, 0, 0, 2, 0};
        QS_CHECK_EQ_U64(qs_next_run_asm(&w), (uint64_t)t[k].text);
        if (t[k].text) QS_CHECK(w.lo == 0 && w.hi == 2);
    }
    /* UTF-16 unit with a non-zero high byte is not text */
    uint8_t u2[2] = {'A', 0x01};
    qs_run_job w2 = {u2, 2, 0, 0, 0, 2, 0};
    QS_CHECK_EQ_U64(qs_next_run_asm(&w2), 0);
    /* a UTF-16 unit cut by the end of the buffer does not count */
    uint8_t u3[3] = {'A', 0, 'B'};
    qs_run_job w3 = {u3, 3, 0, 0, 0, 2, 0};
    QS_CHECK_EQ_U64(qs_next_run_asm(&w3), 1);
    QS_CHECK(w3.lo == 0 && w3.hi == 2);
    w3.pos = 2;
    QS_CHECK_EQ_U64(qs_next_run_asm(&w3), 0);
    /* pos at or past len */
    qs_run_job e = {u3, 3, 3, 0, 0, 1, 0};
    QS_CHECK_EQ_U64(qs_next_run_asm(&e), 0);
    e.pos = UINT64_MAX;
    QS_CHECK_EQ_U64(qs_next_run_asm(&e), 0);
}

static void runs_random(void) {
    static const uint8_t alpha[] = {0x00, 0x00, 0x00, 0x08, 0x09, 0x0A, 0x1F, 0x20, 'a', 'b', 0x7E, 0x7F, 0x80, 0xFF};
    static uint8_t buf[2100];
    uint32_t checks = 0, bad = 0;
    for (int it = 0; it < 300; it++) {
        uint64_t len = it < 40 ? (uint64_t)it : rnd32() % 700;
        uint64_t off = rnd32() % 64;
        for (uint64_t i = 0; i < len; i++) buf[off + i] = alpha[rnd32() % sizeof alpha];
        for (uint32_t step = 1; step <= 2; step++)
            for (uint64_t pos = 0; pos <= len + 2; pos++) {
                bad += !run_check(buf + off, len, pos, step);
                checks++;
            }
    }
    fprintf(stdout, "    %u text-run searches (every start position, both steps), %u disagreements\n", checks, bad);
    QS_CHECK_EQ_U64(bad, 0);
}

static void runs_guard(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(4096, &r) == 0);
    static const uint8_t pat[][2] = {{'A', 'A'}, {'A', 0}, {0, 'A'}, {0, 0}};
    uint32_t runs = 0, bad = 0;
    for (size_t len = 0; len <= 70; len++)
        for (size_t k = 0; k < 4; k++)
            for (int edge = 0; edge < 2; edge++) {
                uint8_t *b = edge ? qs_gp_leading(&r) : qs_gp_trailing(&r, len);
                for (size_t i = 0; i < len; i++) b[i] = pat[k][i & 1];
                for (uint32_t step = 1; step <= 2; step++)
                    for (uint64_t pos = 0; pos <= len; pos++) {
                        bad += !run_check(b, len, pos, step);
                        runs++;
                    }
            }
    fprintf(stdout, "    %u guard-page text-run searches, %u disagreements\n", runs, bad);
    QS_CHECK_EQ_U64(bad, 0);
    qs_gp_free(&r);
}

QS_TEST_MAIN(QS_T(histogram), QS_T(histogram_guard), QS_T(runs_hand), QS_T(runs_random), QS_T(runs_guard))
