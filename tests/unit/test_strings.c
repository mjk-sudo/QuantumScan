/* T5: string extraction. Hand cases first; then a same-author naive reference (a second,
 * deliberately simple implementation of the SAME policy - it catches slips, not policy errors)
 * and guard-page runs at both buffer edges. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/strings.h"

static qs_strings run(const void *p, size_t n, uint32_t min_chars, uint32_t max_hits) {
    qs_strings s;
    qs_strings_opts o = qs_strings_opts_default();
    if (min_chars) o.min_chars = min_chars;
    if (max_hits) o.max_hits = max_hits;
    qs_buf b = {(const uint8_t *)p, n};
    QS_CHECK_EQ_U64(qs_strings_extract(b, &o, &s), QS_RC_OK);
    return s;
}

#define S QS_STRF_STARTS_AFTER_NUL
#define T QS_STRF_TERMINATED

static void hit_is(const qs_strings *s, uint32_t i, uint64_t off, uint32_t n, int kind, int flags) {
    QS_REQUIRE(i < s->n);
    QS_CHECK_EQ_U64(s->v[i].off, off);
    QS_CHECK_EQ_U64(s->v[i].nchars, n);
    QS_CHECK_EQ_U64(s->v[i].kind, kind);
    QS_CHECK_EQ_U64(s->v[i].flags, flags);
}

static void hand_cases(void) {
    qs_strings s;
    s = run("\0abcd\0", 6, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 1, 4, QS_STRK_ANSI, S | T);
    QS_CHECK(qs_string_is_whole(&s.v[0]));
    qs_strings_free(&s);

    s = run("abc", 3, 0, 0); /* below min_chars */
    QS_CHECK_EQ_U64(s.n, 0);
    qs_strings_free(&s);

    s = run("abcd", 4, 0, 0); /* offset 0 counts as a start; buffer end is not a terminator */
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 0, 4, QS_STRK_ANSI, S);
    QS_CHECK(!qs_string_is_whole(&s.v[0]));
    qs_strings_free(&s);

    s = run("xx\x01" "abcde\x80", 9, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 3, 5, QS_STRK_ANSI, 0);
    qs_strings_free(&s);

    s = run("\0a\tbc\0", 6, 0, 0); /* tab is a character */
    hit_is(&s, 0, 1, 4, QS_STRK_ANSI, S | T);
    qs_strings_free(&s);

    s = run("RSA\0", 4, 0, 0); /* 3 chars: needs min_chars 3 */
    QS_CHECK_EQ_U64(s.n, 0);
    qs_strings_free(&s);
    s = run("RSA\0", 4, 3, 0);
    hit_is(&s, 0, 0, 3, QS_STRK_ANSI, S | T);
    qs_strings_free(&s);

    static const uint8_t u16[] = {'A', 0, 'B', 0, 'C', 0, 'D', 0, 0, 0};
    s = run(u16, sizeof u16, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 0, 4, QS_STRK_UTF16LE, S | T);
    qs_strings_free(&s);

    /* odd parity: one stray byte before offset 1 is not a boundary */
    static const uint8_t odd[] = {1, 'A', 0, 'B', 0, 'C', 0, 'D', 0, 0, 0};
    s = run(odd, sizeof odd, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 1, 4, QS_STRK_UTF16LE, T);
    qs_strings_free(&s);

    /* odd parity after a full NUL unit */
    static const uint8_t odd2[] = {7, 0, 0, 'W', 0, 'X', 0, 'Y', 0, 'Z', 0};
    s = run(odd2, sizeof odd2, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 3, 4, QS_STRK_UTF16LE, S);
    qs_strings_free(&s);

    /* a unit with a high byte ends the run; ANSI and UTF-16 hits sorted by offset */
    static const uint8_t mix[] = {'a', 0, 'b', 0, 'c', 0, 'd', 0, 'e', 0x01, 0, 'w', 'x', 'y', 'z', 0};
    s = run(mix, sizeof mix, 0, 0);
    QS_CHECK_EQ_U64(s.n, 2);
    hit_is(&s, 0, 0, 4, QS_STRK_UTF16LE, S);
    hit_is(&s, 1, 11, 4, QS_STRK_ANSI, S | T);
    qs_strings_free(&s);

    /* budget */
    s = run("\0aaaa\0bbbb\0cccc\0", 16, 0, 2);
    QS_CHECK_EQ_U64(s.n, 2);
    QS_CHECK_EQ_U64(s.partial, 1);
    qs_strings_free(&s);
    s = run("\0aaaa\0bbbb\0", 11, 0, 2);
    QS_CHECK_EQ_U64(s.n, 2);
    QS_CHECK_EQ_U64(s.partial, 0);
    qs_strings_free(&s);

    /* one long run */
    static uint8_t big[100000];
    memset(big, 'q', sizeof big);
    s = run(big, sizeof big, 0, 0);
    QS_CHECK_EQ_U64(s.n, 1);
    hit_is(&s, 0, 0, 100000, QS_STRK_ANSI, S);
    qs_strings_free(&s);
}

static void bad_args(void) {
    qs_strings s;
    qs_strings_opts o = qs_strings_opts_default();
    qs_buf b = {(const uint8_t *)"abcd", 4};
    o.min_chars = 0;
    QS_CHECK_EQ_U64(qs_strings_extract(b, &o, &s), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_strings_extract(b, NULL, NULL), QS_RC_BAD_ARG);
    qs_buf nb = {NULL, 4};
    QS_CHECK_EQ_U64(qs_strings_extract(nb, NULL, &s), QS_RC_BAD_ARG);
    qs_buf eb = {NULL, 0};
    QS_CHECK_EQ_U64(qs_strings_extract(eb, NULL, &s), QS_RC_OK);
    QS_CHECK_EQ_U64(s.n, 0);
    qs_strings_free(&s);
    qs_strings_free(NULL);
}

/* ---- same-author naive reference: classify every position, then cut maximal runs ---- */

typedef struct ref_hit { uint64_t off; uint32_t n; int kind, flags; } ref_hit;

static int rc_ch(uint32_t c) { return c == 9 || (c >= 0x20 && c <= 0x7E); }

static int ref_extract(const uint8_t *p, size_t len, uint32_t min, ref_hit *out, int cap) {
    int k = 0;
    for (size_t i = 0; i < len; i++) { /* ANSI: a run starts where the previous byte is not a char */
        if (!rc_ch(p[i]) || (i > 0 && rc_ch(p[i - 1]))) continue;
        size_t j = i;
        while (j < len && rc_ch(p[j])) j++;
        if (j - i < min) continue;
        int f = ((j < len && p[j] == 0) ? T : 0) | ((i == 0 || p[i - 1] == 0) ? S : 0);
        if (k < cap) out[k++] = (ref_hit){i, (uint32_t)(j - i), QS_STRK_ANSI, f};
    }
    for (size_t i = 0; i + 1 < len; i++) {
        uint32_t u = p[i] | (uint32_t)p[i + 1] << 8;
        int prev_is = i >= 2 && rc_ch(p[i - 2] | (uint32_t)p[i - 1] << 8);
        if (!rc_ch(u) || prev_is) continue;
        size_t j = i;
        while (j + 1 < len && rc_ch(p[j] | (uint32_t)p[j + 1] << 8)) j += 2;
        if ((j - i) / 2 < min) continue;
        int f = ((j + 1 < len && p[j] == 0 && p[j + 1] == 0) ? T : 0) |
                ((i == 0 || (i >= 2 && p[i - 2] == 0 && p[i - 1] == 0)) ? S : 0);
        if (k < cap) out[k++] = (ref_hit){i, (uint32_t)((j - i) / 2), QS_STRK_UTF16LE, f};
    }
    /* insertion sort by (off, kind) */
    for (int a = 1; a < k; a++) {
        ref_hit x = out[a];
        int b = a - 1;
        while (b >= 0 && (out[b].off > x.off || (out[b].off == x.off && out[b].kind > x.kind))) { out[b + 1] = out[b]; b--; }
        out[b + 1] = x;
    }
    return k;
}

static uint32_t lcg(uint32_t *s) { *s = *s * 1664525u + 1013904223u; return *s >> 24; }

static void reference(void) {
    static uint8_t buf[512];
    static ref_hit want[1024];
    uint32_t seed = 12345, cases = 0, hits = 0;
    int bad = 0;
    /* byte alphabet biased toward chars, NUL and a few non-chars so runs actually form */
    static const uint8_t alpha[] = {0, 0, 0, 'a', 'B', 'z', '0', ' ', '\t', 0x7E, 0x7F, 0x1F, 0x80, 0xFF, 0x01, 'Q'};
    for (int c = 0; c < 4000; c++) {
        size_t len = c < 64 ? (size_t)c : lcg(&seed) * 2u % sizeof buf; /* all short lengths, then random */
        int mode = c % 3; /* 0 random, 1 UTF-16-ish (every other byte 0), 2 ANSI-ish */
        for (size_t i = 0; i < len; i++) {
            uint8_t v = alpha[lcg(&seed) % sizeof alpha];
            if (mode == 1 && (i & 1) == (size_t)(c & 1) && lcg(&seed) % 8) v = 0;
            if (mode == 2 && lcg(&seed) % 4) v = (uint8_t)('a' + lcg(&seed) % 26);
            buf[i] = v;
        }
        uint32_t min = 1 + (uint32_t)(c % 5);
        int nw = ref_extract(buf, len, min, want, 1024);
        qs_strings s = run(buf, len, min, 0);
        cases++;
        hits += s.n;
        if ((int)s.n != nw) { bad++; qs_strings_free(&s); continue; }
        for (int i = 0; i < nw; i++) {
            if (s.v[i].off != want[i].off || s.v[i].nchars != want[i].n || s.v[i].kind != want[i].kind ||
                s.v[i].flags != want[i].flags) { bad++; break; }
        }
        qs_strings_free(&s);
    }
    fprintf(stdout, "    %u random buffers, %u hits, %d disagreements with the naive reference\n", cases, hits, bad);
    QS_CHECK_EQ_U64(bad, 0);
    QS_CHECK(hits > 1000);
}

/* ---- both buffer edges against a guard page ---- */

static void guard_pages(void) {
    static qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(4096, &r) == 0);
    static const uint8_t pat[][4] = {{'a', 'b', 'c', 'd'}, {'a', 0, 'b', 0}, {0, 'a', 0, 'b'}, {0, 0, 0, 0}};
    uint32_t runs = 0;
    for (size_t len = 0; len <= 64; len++) {
        for (size_t k = 0; k < 4; k++) {
            for (int edge = 0; edge < 2; edge++) {
                uint8_t *b = edge ? qs_gp_leading(&r) : qs_gp_trailing(&r, len);
                for (size_t i = 0; i < len; i++) b[i] = pat[k][i & 3];
                qs_strings s = run(b, len, 1, 0);
                runs++;
                for (uint32_t i = 0; i < s.n; i++) {
                    uint64_t w = s.v[i].kind == QS_STRK_UTF16LE ? 2u : 1u;
                    QS_CHECK(s.v[i].off + s.v[i].nchars * w <= len);
                }
                qs_strings_free(&s);
            }
        }
    }
    fprintf(stdout, "    %u guard-page runs\n", runs);
    qs_gp_free(&r);
}

QS_TEST_MAIN(QS_T(hand_cases), QS_T(bad_args), QS_T(reference), QS_T(guard_pages))
