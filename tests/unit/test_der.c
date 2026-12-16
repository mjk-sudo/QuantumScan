/* DER TLV header kernel (src/core/der_header.asm) vs its C twin vs hand-written expectations,
 * guard pages, and the tree walker (src/core/der.c). Rules: include/qs/der.h. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/der.h"

#include <string.h>

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd32(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

typedef uint32_t (*hdr_fn)(qs_der_job *);
static const hdr_fn IMPLS[2] = {qs_der_header_asm, qs_der_header_c};

/* Run both implementations; they must agree on the result and, on OK, on every out field. */
static uint32_t both(const uint8_t *p, uint64_t len, uint64_t pos, qs_der_job *out) {
    qs_der_job j[2];
    uint32_t r[2];
    for (int k = 0; k < 2; k++) {
        memset(&j[k], 0, sizeof j[k]);
        j[k].p = p, j[k].len = len, j[k].pos = pos;
        r[k] = IMPLS[k](&j[k]);
    }
    QS_CHECK_EQ_U64(r[0], r[1]);
    if (r[0] == QS_DER_OK && r[1] == QS_DER_OK) {
        QS_CHECK_EQ_U64(j[0].value_off, j[1].value_off);
        QS_CHECK_EQ_U64(j[0].value_len, j[1].value_len);
        QS_CHECK_EQ_U64(j[0].tag, j[1].tag);
        QS_CHECK_EQ_U64(j[0].flags, j[1].flags);
    }
    if (out) *out = j[0];
    return r[0];
}

typedef struct hcase {
    const char *what;
    uint8_t b[12];
    uint64_t len, pos;
    uint32_t result;
    uint64_t voff, vlen; /* checked when result == OK */
    uint32_t tag, flags;
} hcase;

#define C_ QS_DER_F_CONSTRUCTED
#define L_ QS_DER_F_LONG_FORM
#define N_ QS_DER_F_NONMINIMAL

static const hcase HAND[] = {
    {"NULL 05 00", {0x05, 0x00}, 2, 0, QS_DER_OK, 2, 0, 0x05, 0},
    {"SEQUENCE short", {0x30, 0x03, 1, 2, 3}, 5, 0, QS_DER_OK, 2, 3, 0x30, C_},
    {"OID at pos 1", {0xFF, 0x06, 0x01, 0x2A}, 4, 1, QS_DER_OK, 3, 1, 0x06, 0},
    {"short form 127", {0x04, 0x7F}, 2 + 127, 0, QS_DER_OK, 2, 127, 0x04, 0},
    {"long 81 9F (S13 example)", {0x30, 0x81, 0x9F}, 3 + 0x9F, 0, QS_DER_OK, 3, 0x9F, 0x30, C_ | L_},
    {"long 81 80", {0x04, 0x81, 0x80}, 3 + 128, 0, QS_DER_OK, 3, 128, 0x04, L_},
    {"long 82 01 00", {0x04, 0x82, 0x01, 0x00}, 4 + 256, 0, QS_DER_OK, 4, 256, 0x04, L_},
    {"long 81 05 nonminimal", {0x04, 0x81, 0x05}, 3 + 5, 0, QS_DER_OK, 3, 5, 0x04, L_ | N_},
    {"long 82 00 9F nonminimal", {0x04, 0x82, 0x00, 0x9F}, 4 + 0x9F, 0, QS_DER_OK, 4, 0x9F, 0x04, L_ | N_},
    {"long 84 00 00 00 00", {0x04, 0x84, 0, 0, 0, 0}, 6, 0, QS_DER_OK, 6, 0, 0x04, L_ | N_},
    {"context tag A0 constructed", {0xA0, 0x00}, 2, 0, QS_DER_OK, 2, 0, 0xA0, C_},
    {"tag 1E (BMPString) is low form", {0x1E, 0x00}, 2, 0, QS_DER_OK, 2, 0, 0x1E, 0},
    {"end: pos == len", {0x05, 0x00}, 2, 2, QS_DER_END},
    {"empty buffer", {0}, 0, 0, QS_DER_END},
    {"pos past len", {0x05, 0x00}, 2, 3, QS_DER_BAD_POS},
    {"tag only", {0x05}, 1, 0, QS_DER_TRUNCATED},
    {"high tag 1F", {0x1F, 0x01, 0x00}, 3, 0, QS_DER_HIGH_TAG},
    {"high tag 3F", {0x3F, 0x01, 0x00}, 3, 0, QS_DER_HIGH_TAG},
    {"high tag FF", {0xFF, 0x00}, 2, 0, QS_DER_HIGH_TAG},
    {"0x80 length", {0x30, 0x80, 0x00, 0x00}, 4, 0, QS_DER_NO_LEN_BYTES},
    {"85: five length bytes", {0x04, 0x85, 0, 0, 0, 0, 1}, 7, 0, QS_DER_LEN_TOO_LONG},
    {"FF: 127 length bytes", {0x04, 0xFF}, 2, 0, QS_DER_LEN_TOO_LONG},
    {"long form cut", {0x04, 0x82, 0x01}, 3, 0, QS_DER_TRUNCATED},
    {"long form, no length bytes present", {0x04, 0x81}, 2, 0, QS_DER_TRUNCATED},
    {"value one byte short", {0x04, 0x03, 1, 2}, 4, 0, QS_DER_VALUE_PAST_END},
    {"huge long length", {0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF}, 6, 0, QS_DER_VALUE_PAST_END},
};

static void hand(void) {
    static uint8_t buf[512];
    for (size_t i = 0; i < sizeof HAND / sizeof HAND[0]; i++) {
        const hcase *c = &HAND[i];
        memset(buf, 0xEE, sizeof buf);
        memcpy(buf, c->b, sizeof c->b);
        qs_der_job j;
        uint32_t r = both(buf, c->len, c->pos, &j);
        if (r != c->result) printf("  case '%s': got %u want %u\n", c->what, r, c->result);
        QS_CHECK_EQ_U64(r, c->result);
        if (c->result == QS_DER_OK && r == QS_DER_OK) {
            QS_CHECK_EQ_U64(j.value_off, c->voff);
            QS_CHECK_EQ_U64(j.value_len, c->vlen);
            QS_CHECK_EQ_U64(j.tag, c->tag);
            QS_CHECK_EQ_U64(j.flags, c->flags);
        }
    }
}

/* Every 1-, 2- and 3-byte buffer, at every start position: asm == C. */
static void exhaustive_small(void) {
    uint8_t b[3];
    uint64_t ok = 0, n = 0;
    for (uint32_t v = 0; v < (1u << 24); v++) {
        b[0] = (uint8_t)v, b[1] = (uint8_t)(v >> 8), b[2] = (uint8_t)(v >> 16);
        for (uint64_t len = (v < 256 ? 1 : v < 65536 ? 2 : 3); len <= 3; len++) {
            if (len < 3 && (v >> (8 * len)) != 0) continue;
            for (uint64_t pos = 0; pos <= len; pos++) {
                ok += both(b, len, pos, NULL) == QS_DER_OK;
                n++;
            }
        }
    }
    printf("    %llu (buffer, pos) pairs, %llu decoded OK\n", (unsigned long long)n,
           (unsigned long long)ok);
    QS_CHECK(n > (1u << 24));
}

/* Random headers biased towards interesting length bytes, longer buffers. */
static void random_diff(void) {
    uint8_t b[64];
    uint64_t counts[QS_DER_RESULT_COUNT_] = {0};
    for (int it = 0; it < 2000000; it++) {
        uint64_t len = rnd32() % sizeof b;
        for (uint64_t i = 0; i < len; i++) b[i] = (uint8_t)rnd32();
        if (len > 1 && (rnd32() & 1)) b[1] = (uint8_t)(0x80 | (rnd32() % 6)); /* long form */
        if (len > 2 && (rnd32() & 1)) b[2] = 0;
        uint64_t pos = len ? rnd32() % (len + 1) : 0;
        uint32_t r = both(b, len, pos, NULL);
        if (r < QS_DER_RESULT_COUNT_) counts[r]++;
    }
    for (int r = 0; r < QS_DER_RESULT_COUNT_; r++) {
        printf("    %-16s %llu\n", qs_der_result_name((uint32_t)r), (unsigned long long)counts[r]);
        QS_CHECK(counts[r] > 0 || r == QS_DER_BAD_POS); /* every result reached */
    }
}

/* Header flush against a NOACCESS page: no implementation may read past len. */
static void guard(void) {
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(4096, &g) == 0);
    static const uint8_t pats[][6] = {
        {0x30, 0x84, 0x00, 0x00, 0x00, 0x00}, {0x04, 0x82, 0x01, 0x00, 0, 0},
        {0x30, 0x81, 0x00, 0, 0, 0},           {0x05, 0x00, 0, 0, 0, 0},
        {0x04, 0x85, 0, 0, 0, 0},              {0x1F, 0x00, 0, 0, 0, 0}};
    uint64_t runs = 0;
    for (size_t k = 0; k < sizeof pats / sizeof pats[0]; k++) {
        for (uint64_t len = 0; len <= 6; len++) {
            uint8_t *p = qs_gp_trailing(&g, (size_t)len);
            memcpy(p, pats[k], (size_t)len);
            for (uint64_t pos = 0; pos <= len; pos++) {
                both(p, len, pos, NULL);
                runs++;
            }
            p = qs_gp_leading(&g);
            memcpy(p, pats[k], (size_t)len);
            both(p, len, 0, NULL);
            runs++;
        }
    }
    printf("    %llu guarded decodes, no fault\n", (unsigned long long)runs);
    qs_gp_free(&g);
}

/* ---- walker ---- */

/* AlgorithmIdentifier { rsaEncryption, NULL }: 06 09 prefix and OID content as cited in
 * docs/sources.md §7 (S5 App. A.1, C). */
static const uint8_t ALG_RSA[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                  0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

static void walk_both(const uint8_t *p, uint64_t len, uint64_t pos, uint32_t maxn, uint32_t maxd,
                      qs_der_node *out, qs_der_walk_result *res) {
    qs_der_node a[64], c[64];
    QS_REQUIRE(maxn <= 64);
    qs_der_walk_result ra = qs_der_walk(p, len, pos, a, maxn, maxd, QS_DER_IMPL_ASM);
    qs_der_walk_result rc = qs_der_walk(p, len, pos, c, maxn, maxd, QS_DER_IMPL_C);
    QS_CHECK_EQ_U64(ra.status, rc.status);
    QS_CHECK_EQ_U64(ra.error, rc.error);
    QS_CHECK_EQ_U64(ra.error_offset, rc.error_offset);
    QS_CHECK_EQ_U64(ra.count, rc.count);
    QS_CHECK(memcmp(a, c, sizeof(qs_der_node) * (ra.count < 64 ? ra.count : 64)) == 0);
    memcpy(out, a, sizeof a);
    *res = ra;
}

static void walk_alg_id(void) {
    qs_der_node n[64];
    qs_der_walk_result r;
    walk_both(ALG_RSA, sizeof ALG_RSA, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_COMPLETE);
    QS_CHECK_EQ_U64(r.count, 3);
    QS_CHECK_EQ_U64(n[0].tag, 0x30); QS_CHECK_EQ_U64(n[0].depth, 0);
    QS_CHECK_EQ_U64(n[0].parent, UINT32_MAX); QS_CHECK_EQ_U64(n[0].value_len, 13);
    QS_CHECK_EQ_U64(n[1].tag, 0x06); QS_CHECK_EQ_U64(n[1].depth, 1); QS_CHECK_EQ_U64(n[1].parent, 0);
    QS_CHECK_EQ_U64(n[1].offset, 2); QS_CHECK_EQ_U64(n[1].value_off, 4); QS_CHECK_EQ_U64(n[1].value_len, 9);
    QS_CHECK_EQ_U64(n[2].tag, 0x05); QS_CHECK_EQ_U64(n[2].offset, 13); QS_CHECK_EQ_U64(n[2].value_len, 0);
    QS_CHECK_STR_EQ(qs_der_tag_name(0x06), "OBJECT IDENTIFIER");
    QS_CHECK(qs_der_tag_name(0x07) == NULL);

    /* the walk is bounded to one top-level element: trailing bytes are ignored */
    uint8_t t[sizeof ALG_RSA + 3];
    memcpy(t, ALG_RSA, sizeof ALG_RSA);
    t[sizeof ALG_RSA] = 0xFF, t[sizeof ALG_RSA + 1] = 0xFF, t[sizeof ALG_RSA + 2] = 0xFF;
    walk_both(t, sizeof t, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_COMPLETE);
    QS_CHECK_EQ_U64(r.count, 3);
}

static void walk_errors(void) {
    qs_der_node n[64];
    qs_der_walk_result r;
    uint8_t b[32];

    /* child longer than its parent: 30 03 { 04 05 ... } -> the child is decoded with the
     * parent's end as its limit, so its value runs past that end */
    const uint8_t over[] = {0x30, 0x03, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00};
    walk_both(over, sizeof over, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_ERROR);
    QS_CHECK_EQ_U64(r.error, QS_DER_VALUE_PAST_END);
    QS_CHECK_EQ_U64(r.error_offset, 2);
    QS_CHECK_EQ_U64(r.count, 1);

    /* a bad header deep inside */
    const uint8_t bad[] = {0x30, 0x04, 0x30, 0x02, 0x1F, 0x00};
    walk_both(bad, sizeof bad, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_ERROR);
    QS_CHECK_EQ_U64(r.error, QS_DER_HIGH_TAG);
    QS_CHECK_EQ_U64(r.error_offset, 4);
    QS_CHECK_EQ_U64(r.count, 2);

    /* top-level element past the buffer */
    walk_both(ALG_RSA, sizeof ALG_RSA - 1, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_ERROR);
    QS_CHECK_EQ_U64(r.error, QS_DER_VALUE_PAST_END);
    QS_CHECK_EQ_U64(r.count, 0);

    /* depth: 30 80-free nesting of 5 empty-ending SEQUENCEs */
    memset(b, 0, sizeof b);
    for (int d = 0; d < 5; d++) b[2 * d] = 0x30, b[2 * d + 1] = (uint8_t)(2 * (4 - d));
    walk_both(b, 10, 0, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_COMPLETE);
    QS_CHECK_EQ_U64(r.count, 5);
    QS_CHECK_EQ_U64(n[4].depth, 4);
    walk_both(b, 10, 0, 64, 2, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_DEPTH);
    QS_CHECK_EQ_U64(r.error_offset, 6);
    QS_CHECK_EQ_U64(r.count, 3);

    /* node budget */
    walk_both(ALG_RSA, sizeof ALG_RSA, 0, 2, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_NODES);
    QS_CHECK_EQ_U64(r.count, 2);
    QS_CHECK_EQ_U64(r.error_offset, 13);

    /* pos at the end / past the end */
    walk_both(ALG_RSA, sizeof ALG_RSA, sizeof ALG_RSA, 64, 32, n, &r);
    QS_CHECK_EQ_U64(r.status, QS_DER_WALK_ERROR);
    QS_CHECK_EQ_U64(r.error, QS_DER_END);
}

/* Random nested structures: walker over asm == walker over C, and every node lies inside
 * its parent's value. */
static void walk_random(void) {
    uint8_t b[256];
    qs_der_node n[64];
    qs_der_walk_result r;
    uint64_t complete = 0;
    for (int it = 0; it < 200000; it++) {
        uint64_t len = 2 + rnd32() % (sizeof b - 2);
        for (uint64_t i = 0; i < len; i++) {
            uint32_t x = rnd32() % 8;
            b[i] = x < 3 ? (uint8_t)(0x30 | (rnd32() & 1)) : x < 6 ? (uint8_t)(rnd32() % 24) : (uint8_t)rnd32();
        }
        walk_both(b, len, 0, 64, 16, n, &r);
        complete += r.status == QS_DER_WALK_COMPLETE;
        for (uint32_t i = 0; i < r.count && i < 64; i++) {
            QS_CHECK(n[i].value_off + n[i].value_len <= len);
            if (n[i].parent != UINT32_MAX) {
                const qs_der_node *pa = &n[n[i].parent];
                QS_CHECK(n[i].offset >= pa->value_off);
                QS_CHECK(n[i].value_off + n[i].value_len <= pa->value_off + pa->value_len);
                QS_CHECK_EQ_U64(n[i].depth, pa->depth + 1);
            }
        }
    }
    printf("    200000 random walks, %llu complete\n", (unsigned long long)complete);
    QS_CHECK(complete > 0);
}

QS_TEST_MAIN(QS_T(hand), QS_T(exhaustive_small), QS_T(random_diff), QS_T(guard), QS_T(walk_alg_id),
             QS_T(walk_errors), QS_T(walk_random))
