/* T8: scanner (SPEC §6). Three matchers must agree:
 *   naive()          - written here, independently: offsets outer, patterns inner, byte loop
 *   qs_scan_seg_c    - the C twin
 *   qs_scan_seg_asm  - the MASM x64 kernel (product path)
 * plus the driver contract: out_cap sweep, random resume/budget/impl switching, exact fill,
 * cursor misuse, and guard pages on both sides of the input. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/scan.h"

#include <stdlib.h>
#include <string.h>

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd32(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

static const uint8_t ID0[32] = {1};
static const uint8_t ID1[32] = {2};

/* ---- independent oracle ---- */
static uint32_t naive(const uint8_t *in, uint64_t len, const qs_pattern *p, uint32_t n, qs_match *out,
                      uint32_t cap) {
    uint32_t c = 0;
    for (uint64_t i = 0; i < len; i++)
        for (uint32_t k = 0; k < n; k++) {
            if (p[k].len > len - i) continue;
            uint32_t j = 0;
            while (j < p[k].len && in[i + j] == p[k].bytes[j]) j++;
            if (j != p[k].len) continue;
            if (c < cap) out[c] = (qs_match){i, p[k].id, p[k].len};
            c++;
        }
    return c;
}

static int same(const qs_match *a, const qs_match *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        if (a[i].offset != b[i].offset || a[i].id != b[i].id || a[i].len != b[i].len) return 0;
    return 1;
}

static const qs_scan_impl *impl(qs_impl_request r) {
    const qs_scan_impl *x = NULL;
    if (qs_select_impl(r, &x) != QS_DONE) {
        fprintf(stderr, "qs_select_impl(%d) failed\n", (int)r);
        exit(1);
    }
    return x;
}

/* Whole input in one call with ample output and budget. Returns count. */
static uint32_t scan_all(const qs_scan_impl *im, const uint8_t *in, uint64_t len, const qs_db *db,
                         qs_match *out, uint32_t cap) {
    qs_cursor cur;
    qs_cursor_init(&cur, len, db);
    uint32_t cnt = 0, req = 0;
    qs_status s = qs_scan(im, in, len, db, &cur, out, cap, &cnt, UINT64_MAX, &req);
    QS_CHECK_EQ_U64(s, QS_DONE);
    QS_CHECK_EQ_U64(cur.pos, len);
    return cnt;
}

/* ---- hand cases ---- */
static void hand_cases(void) {
    static uint8_t in[8192 + 3];
    memset(in, 'x', sizeof in);
    memcpy(in + 0, "AAAA", 4);              /* overlapping "AA" at 0,1,2 */
    memcpy(in + 4093, "RSA1", 4);           /* straddles the 4096 boundary: belongs to segment 0 */
    memcpy(in + sizeof in - 3, "RSA", 3);   /* "RSA1" would run past the end: no match;
                                               "A" matches in the very last byte */
    static const uint8_t aa[] = "AA", rsa1[] = "RSA1", rsa[] = "RSA", a1[] = "A";
    qs_pattern p[] = {{aa, 2, 10}, {rsa, 3, 20}, {rsa1, 4, 30}, {a1, 1, 40}};
    qs_db db;
    QS_REQUIRE(qs_db_init(&db, p, 4, ID0) == QS_DONE);
    /* order: offset first, then id */
    qs_match want[] = {{0, 10, 2}, {0, 40, 1}, {1, 10, 2}, {1, 40, 1}, {2, 10, 2}, {2, 40, 1}, {3, 40, 1},
                       {4093, 20, 3}, {4093, 30, 4}, {4095, 40, 1}, {sizeof in - 3, 20, 3},
                       {sizeof in - 1, 40, 1}};
    for (int k = 0; k < 2; k++) {
        qs_match out[16];
        uint32_t n = scan_all(impl(k ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C), in, sizeof in, &db, out, 16);
        QS_CHECK_EQ_U64(n, 12);
        QS_CHECK(same(out, want, 12));
    }
    /* empty input and empty db are DONE immediately */
    qs_db empty;
    QS_REQUIRE(qs_db_init(&empty, NULL, 0, ID0) == QS_DONE);
    qs_match o[1];
    QS_CHECK_EQ_U64(scan_all(impl(QS_IMPL_AUTO), in, sizeof in, &empty, o, 0), 0);
    QS_CHECK_EQ_U64(scan_all(impl(QS_IMPL_AUTO), NULL, 0, &db, o, 0), 0);
}

static void api(void) {
    const qs_scan_impl *x = NULL;
    QS_CHECK_EQ_U64(qs_select_impl(QS_IMPL_AUTO, &x), QS_DONE);
    QS_CHECK_STR_EQ(qs_impl_name(x), "scalar-masm");
    QS_CHECK_EQ_U64(qs_select_impl(QS_IMPL_SSE42, &x), QS_ERR_UNSUPPORTED);
    QS_CHECK(x == NULL);
    QS_CHECK_EQ_U64(qs_select_impl(QS_IMPL_AVX2, &x), QS_ERR_UNSUPPORTED);
    QS_CHECK_EQ_U64(qs_select_impl((qs_impl_request)99, &x), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(qs_select_impl(QS_IMPL_AUTO, NULL), QS_ERR_BAD_ARG);

    static const uint8_t ab[] = "ab";
    qs_db db;
    qs_pattern bad_order[] = {{ab, 2, 5}, {ab, 2, 5}};
    QS_CHECK_EQ_U64(qs_db_init(&db, bad_order, 2, ID0), QS_ERR_BAD_ARG);
    qs_pattern zero[] = {{ab, 0, 1}};
    QS_CHECK_EQ_U64(qs_db_init(&db, zero, 1, ID0), QS_ERR_BAD_ARG);
    qs_pattern longp[] = {{ab, QS_SCAN_MAX_PATTERN_LEN + 1, 1}};
    QS_CHECK_EQ_U64(qs_db_init(&db, longp, 1, ID0), QS_ERR_BAD_ARG);
    qs_pattern nul[] = {{NULL, 1, 1}};
    QS_CHECK_EQ_U64(qs_db_init(&db, nul, 1, ID0), QS_ERR_BAD_ARG);
    qs_pattern ok[] = {{ab, 2, 1}};
    QS_REQUIRE(qs_db_init(&db, ok, 1, ID0) == QS_DONE);

    uint8_t in[100] = {0};
    qs_match out[4];
    uint32_t cnt = 7, req = 7;
    qs_cursor cur;
    qs_cursor_init(&cur, sizeof in, &db);
    const qs_scan_impl *a = impl(QS_IMPL_AUTO);
    QS_CHECK_EQ_U64(qs_scan(NULL, in, sizeof in, &db, &cur, out, 4, &cnt, 1, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(cnt, 0);
    QS_CHECK_EQ_U64(qs_scan(a, NULL, sizeof in, &db, &cur, out, 4, &cnt, 1, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, NULL, 4, &cnt, 1, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 0, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, NULL, 1, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 1, NULL), QS_ERR_BAD_ARG);
    qs_cursor junk;
    memset(&junk, 0, sizeof junk);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &junk, out, 4, &cnt, 1, &req), QS_ERR_BAD_ARG);
    QS_CHECK_EQ_U64(cur.pos, 0); /* errors make no progress */
}

/* ---- cursor misuse ---- */
static void cursor_misuse(void) {
    static uint8_t in[3 * 4096];
    static const uint8_t ab[] = "ab";
    qs_pattern p[] = {{ab, 2, 1}}, p2[] = {{ab, 2, 1}, {ab, 1, 2}};
    qs_db db, db_other_id, db_other_n;
    QS_REQUIRE(qs_db_init(&db, p, 1, ID0) == QS_DONE);
    QS_REQUIRE(qs_db_init(&db_other_id, p, 1, ID1) == QS_DONE);
    QS_REQUIRE(qs_db_init(&db_other_n, p2, 2, ID0) == QS_DONE);
    const qs_scan_impl *a = impl(QS_IMPL_AUTO);
    qs_match out[4];
    uint32_t cnt, req;
    qs_cursor cur;
    qs_cursor_init(&cur, sizeof in, &db);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(cur.pos, 4096);
    qs_cursor saved = cur;
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in - 1, &db, &cur, out, 4, &cnt, 4096, &req), QS_ERR_STATE_MISMATCH);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db_other_id, &cur, out, 4, &cnt, 4096, &req), QS_ERR_STATE_MISMATCH);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db_other_n, &cur, out, 4, &cnt, 4096, &req), QS_ERR_STATE_MISMATCH);
    cur.pos = 4097;
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_ERR_STATE_MISMATCH);
    cur.pos = sizeof in + 4096;
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_ERR_STATE_MISMATCH);
    cur = saved; /* switching implementation between calls is allowed */
    QS_CHECK_EQ_U64(qs_scan(impl(QS_IMPL_SCALAR_C), in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req),
                    QS_BUDGET_EXHAUSTED);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_DONE);
    QS_CHECK_EQ_U64(qs_scan(a, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_DONE); /* idempotent */
    QS_CHECK_EQ_U64(cnt, 0);
}

/* ---- random inputs: three matchers agree ---- */
typedef struct rcase {
    uint8_t *in;
    uint64_t len;
    uint8_t pb[8][8];
    qs_pattern p[8];
    uint32_t n;
    qs_db db;
} rcase;

static void make_case(rcase *c, uint64_t len) {
    uint32_t alpha = 2 + rnd32() % 3; /* small alphabet => many matches */
    c->len = len;
    c->in = (uint8_t *)malloc(len ? len : 1);
    QS_REQUIRE(c->in != NULL);
    for (uint64_t i = 0; i < len; i++) c->in[i] = (uint8_t)('a' + rnd32() % alpha);
    c->n = 1 + rnd32() % 8;
    uint32_t id = rnd32() % 5;
    for (uint32_t k = 0; k < c->n; k++) {
        uint32_t pl = 1 + rnd32() % 8;
        for (uint32_t j = 0; j < pl; j++) c->pb[k][j] = (uint8_t)('a' + rnd32() % alpha);
        id += 1 + rnd32() % 3;
        c->p[k] = (qs_pattern){c->pb[k], pl, id};
    }
    QS_REQUIRE(qs_db_init(&c->db, c->p, c->n, ID0) == QS_DONE);
}

static void reference(void) {
    uint32_t cases = 0, bad = 0;
    uint64_t total = 0;
    for (int it = 0; it < 300; it++) {
        rcase c;
        uint64_t len = it < 40 ? (uint64_t)it : rnd32() % 20000;
        make_case(&c, len);
        uint32_t cap = (uint32_t)(len * c.n + 1);
        qs_match *w = (qs_match *)malloc(sizeof(qs_match) * cap), *a = (qs_match *)malloc(sizeof(qs_match) * cap),
                 *b = (qs_match *)malloc(sizeof(qs_match) * cap);
        QS_REQUIRE(w && a && b);
        uint32_t nw = naive(c.in, len, c.p, c.n, w, cap);
        uint32_t na = scan_all(impl(QS_IMPL_SCALAR_ASM), c.in, len, &c.db, a, cap);
        uint32_t nb = scan_all(impl(QS_IMPL_SCALAR_C), c.in, len, &c.db, b, cap);
        if (na != nw || nb != nw || !same(a, w, nw) || !same(b, w, nw)) bad++;
        cases++;
        total += nw;
        free(w), free(a), free(b), free(c.in);
    }
    fprintf(stdout, "    %u random inputs, %llu matches, %u disagreements (naive vs C vs MASM)\n", cases,
            (unsigned long long)total, bad);
    QS_CHECK_EQ_U64(bad, 0);
    QS_CHECK(total > 100000);
}

/* ---- every out_cap from 0 to total+1 ---- */
static void out_cap_sweep(void) {
    rcase c;
    make_case(&c, 3 * 4096 + 100);
    c.n = 1; /* one 1-byte pattern: per-segment counts are easy to compute */
    c.p[0] = (qs_pattern){c.pb[0], 1, 1};
    c.pb[0][0] = 'a';
    QS_REQUIRE(qs_db_init(&c.db, c.p, 1, ID0) == QS_DONE);
    uint32_t segc[4] = {0}, max_seg = 0;
    for (uint64_t i = 0; i < c.len; i++) segc[i / 4096] += c.in[i] == 'a';
    for (int s = 0; s < 4; s++) max_seg = segc[s] > max_seg ? segc[s] : max_seg;
    uint32_t total = segc[0] + segc[1] + segc[2] + segc[3];
    qs_match *full = (qs_match *)malloc(sizeof(qs_match) * total), *got = (qs_match *)malloc(sizeof(qs_match) * (total + 2));
    QS_REQUIRE(full && got);
    naive(c.in, c.len, c.p, 1, full, total);
    uint32_t sweeps = 0;
    for (int k = 0; k < 2; k++) {
        const qs_scan_impl *im = impl(k ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C);
        for (uint32_t cap = 0; cap <= total + 1; cap++) {
            qs_cursor cur;
            qs_cursor_init(&cur, c.len, &c.db);
            uint32_t have = 0, calls = 0;
            qs_status s;
            do {
                uint32_t cnt = 0, req = 0;
                qs_match buf[1];
                s = qs_scan(im, c.in, c.len, &c.db, &cur, cap ? got + have : buf, cap, &cnt, UINT64_MAX, &req);
                calls++;
                if (s == QS_ERR_OUT_CAP) {
                    /* only when the segment at the cursor alone exceeds cap */
                    QS_CHECK_EQ_U64(cnt, 0);
                    QS_CHECK_EQ_U64(req, segc[cur.pos / 4096]);
                    QS_CHECK(req > cap);
                    break;
                }
                QS_CHECK(s == QS_DONE || s == QS_OUTPUT_FULL);
                QS_CHECK(cnt <= cap);
                if (s == QS_OUTPUT_FULL) QS_CHECK(cnt > 0);
                have += cnt;
            } while (s != QS_DONE && calls < 100);
            if (cap >= max_seg) {
                QS_CHECK_EQ_U64(s, QS_DONE);
                QS_CHECK_EQ_U64(have, total);
                QS_CHECK(same(got, full, total));
            } else {
                QS_CHECK_EQ_U64(s, QS_ERR_OUT_CAP);
            }
            sweeps++;
        }
    }
    fprintf(stdout, "    %u out_cap values swept (per-segment matches %u/%u/%u/%u)\n", sweeps, segc[0], segc[1],
            segc[2], segc[3]);
    free(full), free(got), free(c.in);
}

/* ---- random resume: random caps, budgets, and kernel per call ---- */
static void random_resume(void) {
    uint32_t runs = 0, calls_total = 0, bad = 0;
    for (int it = 0; it < 200; it++) {
        rcase c;
        make_case(&c, rnd32() % 30000);
        uint32_t cap = (uint32_t)(c.len * c.n + 1);
        qs_match *full = (qs_match *)malloc(sizeof(qs_match) * cap), *got = (qs_match *)malloc(sizeof(qs_match) * cap);
        QS_REQUIRE(full && got);
        uint32_t nf = naive(c.in, c.len, c.p, c.n, full, cap);
        qs_cursor cur;
        qs_cursor_init(&cur, c.len, &c.db);
        uint32_t have = 0, calls = 0;
        qs_status s;
        do {
            uint32_t ocap = rnd32() % 40000, cnt = 0, req = 0;
            if (ocap > cap - have) ocap = cap - have;
            uint64_t budget = 1 + rnd32() % 10000;
            const qs_scan_impl *im = impl(rnd32() & 1 ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C);
            uint64_t before = cur.pos;
            s = qs_scan(im, c.in, c.len, &c.db, &cur, got + have, ocap, &cnt, budget, &req);
            calls++;
            if (s == QS_ERR_OUT_CAP) {
                QS_CHECK(cur.pos == before && cnt == 0 && req > ocap);
                continue;
            }
            QS_CHECK(cur.pos > before || (s == QS_DONE && before == c.len));
            have += cnt;
        } while (s != QS_DONE && calls < 100000);
        if (s != QS_DONE || have != nf || !same(got, full, nf)) bad++;
        runs++;
        calls_total += calls;
        free(full), free(got), free(c.in);
    }
    fprintf(stdout, "    %u resumed scans, %u calls, %u differ from single-call output\n", runs, calls_total, bad);
    QS_CHECK_EQ_U64(bad, 0);
}

/* ---- exact fill: the last segment exactly fills out_cap / exactly uses the budget ---- */
static void exact_fill(void) {
    static uint8_t in[2 * 4096 + 10];
    memset(in, 'x', sizeof in);
    in[5] = 'a';
    in[4096 + 7] = 'a';
    in[8192 + 1] = 'a';
    in[8192 + 9] = 'a';
    static const uint8_t a1[] = "a";
    qs_pattern p[] = {{a1, 1, 1}};
    qs_db db;
    QS_REQUIRE(qs_db_init(&db, p, 1, ID0) == QS_DONE);
    for (int k = 0; k < 2; k++) {
        const qs_scan_impl *im = impl(k ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C);
        qs_match out[4];
        uint32_t cnt, req;
        qs_cursor cur;
        /* out_cap == total: DONE in one call, no extra empty call */
        qs_cursor_init(&cur, sizeof in, &db);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, UINT64_MAX, &req), QS_DONE);
        QS_CHECK_EQ_U64(cnt, 4);
        /* after resuming, the last segment's 2 matches exactly fill out_cap 2 */
        qs_cursor_init(&cur, sizeof in, &db);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 2, &cnt, UINT64_MAX, &req), QS_OUTPUT_FULL);
        QS_CHECK_EQ_U64(cnt, 2);
        QS_CHECK_EQ_U64(cur.pos, 8192);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 2, &cnt, UINT64_MAX, &req), QS_DONE);
        QS_CHECK_EQ_U64(cnt, 2);
        QS_CHECK_EQ_U64(out[0].offset, 8193);
        QS_CHECK_EQ_U64(out[1].offset, 8201);
        /* budget exactly the whole input => DONE */
        qs_cursor_init(&cur, sizeof in, &db);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, sizeof in, &req), QS_DONE);
        /* budget exactly one segment: BUDGET_EXHAUSTED twice, then the 10-byte tail with budget 10 => DONE */
        qs_cursor_init(&cur, sizeof in, &db);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_BUDGET_EXHAUSTED);
        QS_CHECK_EQ_U64(cnt, 1);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, 4096, &req), QS_BUDGET_EXHAUSTED);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, 10, &req), QS_DONE);
        QS_CHECK_EQ_U64(cnt, 2);
        /* budget smaller than a segment still advances one whole segment */
        qs_cursor_init(&cur, sizeof in, &db);
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 4, &cnt, 1, &req), QS_BUDGET_EXHAUSTED);
        QS_CHECK_EQ_U64(cur.pos, 4096);
        /* out_cap 1 and a segment with 2 matches at the cursor => OUT_CAP, required 2 */
        qs_cursor_init(&cur, sizeof in, &db);
        cur.pos = 8192;
        QS_CHECK_EQ_U64(qs_scan(im, in, sizeof in, &db, &cur, out, 1, &cnt, UINT64_MAX, &req), QS_ERR_OUT_CAP);
        QS_CHECK_EQ_U64(req, 2);
        QS_CHECK_EQ_U64(cur.pos, 8192);
    }
}

/* ---- guard pages on both sides of the input ---- */
static void guard_pages(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(3 * 4096, &r) == 0);
    QS_REQUIRE(qs_gp_read_faults(r.data - 1));
    QS_REQUIRE(qs_gp_read_faults(r.data + r.data_size));
    static const uint8_t p8[] = "AAAAAAAA", p1[] = "A", pz[] = "AAAz";
    qs_pattern p[] = {{p1, 1, 1}, {pz, 4, 2}, {p8, 8, 3}};
    qs_db db;
    QS_REQUIRE(qs_db_init(&db, p, 3, ID0) == QS_DONE);
    static qs_match out[3 * 8300], want[3 * 8300];
    uint32_t runs = 0, bad = 0;
    for (size_t len = 0; len <= 8300; len += (len < 300 || (len > 4080 && len < 4110) || len > 8180) ? 1 : 97) {
        for (int edge = 0; edge < 2; edge++) {
            uint8_t *b = edge ? qs_gp_leading(&r) : qs_gp_trailing(&r, len);
            memset(b, 'A', len); /* every pattern prefix matches up to the edge */
            uint32_t nw = naive(b, len, p, 3, want, 3 * 8300);
            for (int k = 0; k < 2; k++) {
                uint32_t n = scan_all(impl(k ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C), b, len, &db, out, 3 * 8300);
                if (n != nw || !same(out, want, n)) bad++;
                runs++;
            }
        }
    }
    fprintf(stdout, "    %u guard-page runs (both edges, both kernels), %u mismatches\n", runs, bad);
    QS_CHECK_EQ_U64(bad, 0);
    qs_gp_free(&r);
}

/* ---- kernels called directly: output flush against a guard page, job.total == return ---- */
static void kernel_direct(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(4096, &r) == 0);
    static uint8_t in[600];
    memset(in, 'a', sizeof in);
    static const uint8_t a1[] = "a", a2[] = "aa";
    qs_pattern p[] = {{a1, 1, 1}, {a2, 2, 2}};
    uint32_t runs = 0;
    for (uint32_t cap = 0; cap <= 8; cap++) {
        for (int k = 0; k < 2; k++) {
            /* out[cap] would be the first byte of the guard page: writing it faults */
            qs_match *out = (qs_match *)qs_gp_trailing(&r, (size_t)cap * sizeof(qs_match));
            qs_seg_job job = {in, sizeof in, 100, 500, p, out, 2, cap, 0xDEADu, 0, NULL}; /* no table: the first-byte bitmap alone */
            uint32_t ret = k ? qs_scan_seg_asm(&job) : qs_scan_seg_c(&job);
            QS_CHECK_EQ_U64(ret, 800); /* 400 offsets x 2 patterns, all fit before len */
            QS_CHECK_EQ_U64(job.total, 800);
            for (uint32_t i = 0; i < cap; i++) {
                QS_CHECK_EQ_U64(out[i].offset, 100 + i / 2);
                QS_CHECK_EQ_U64(out[i].id, 1 + i % 2);
            }
            runs++;
        }
    }
    fprintf(stdout, "    %u direct kernel runs with output against a guard page\n", runs);
    qs_gp_free(&r);
}

QS_TEST_MAIN(QS_T(hand_cases), QS_T(kernel_direct), QS_T(api), QS_T(cursor_misuse), QS_T(reference), QS_T(out_cap_sweep),
             QS_T(random_resume), QS_T(exact_fill), QS_T(guard_pages))
