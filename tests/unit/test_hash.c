/* T2: SHA-256 / SHA-384 through CNG against NIST example values.
 * Vectors: docs/sources.md §8 (S10: NIST CSRC example values, SHA256.pdf / SHA384.pdf). */
#include "qs_test.h"
#include "qs/hash.h"

/* Parse hex (spaces ignored) into out; returns byte count or -1 on bad input. */
static int hex_parse(const char *hex, uint8_t *out, size_t cap) {
    size_t n = 0;
    int hi = -1;
    for (const char *p = hex; *p; p++) {
        int v;
        if (*p == ' ') continue;
        if (*p >= '0' && *p <= '9') v = *p - '0';
        else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
        else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
        else return -1;
        if (hi < 0) { hi = v; continue; }
        if (n >= cap) return -1;
        out[n++] = (uint8_t)(hi << 4 | v);
        hi = -1;
    }
    return hi < 0 ? (int)n : -1;
}

typedef struct { qs_hash_alg alg; const char *msg; const char *digest; } kat;

static const kat KATS[] = {
    {QS_HASH_SHA256, "abc",
     "BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD"},
    {QS_HASH_SHA256, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248D6A61 D20638B8 E5C02693 0C3E6039 A33CE459 64FF2167 F6ECEDD4 19DB06C1"},
    {QS_HASH_SHA384, "abc",
     "CB00753F 45A35E8B B5A03D69 9AC65007 272C32AB 0EDED163 1A8B605A 43FF5BED "
     "8086072B A1E7CC23 58BAECA1 34C825A7"},
    {QS_HASH_SHA384,
     "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
     "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
     "09330C33 F71147E8 3D192FC7 82CD1B47 53111B17 3B3B05D2 2FA08086 E3B0F712 "
     "FCC7C71A 557E2DB9 66C3E9FA 91746039"},
};

static void nist_known_answers(void) {
    for (size_t i = 0; i < sizeof KATS / sizeof KATS[0]; i++) {
        uint8_t want[64], got[64];
        int wn = hex_parse(KATS[i].digest, want, sizeof want);
        size_t dl = qs_hash_len(KATS[i].alg);
        QS_REQUIRE(wn > 0 && (size_t)wn == dl);
        qs_rc rc = qs_hash(KATS[i].alg, (const uint8_t *)KATS[i].msg, strlen(KATS[i].msg), got, dl);
        QS_CHECK_EQ_U64(rc, QS_RC_OK);
        QS_CHECK_MEM_EQ(got, want, dl);
    }
}

/* The 896-bit SHA-384 message must be exactly 112 bytes (guards against a typo in the vector). */
static void kat_message_lengths(void) {
    QS_CHECK_EQ_U64(strlen(KATS[1].msg) * 8, 448);
    QS_CHECK_EQ_U64(strlen(KATS[3].msg) * 8, 896);
}

static void bad_arguments(void) {
    uint8_t out[48];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, NULL, 1, out, 32), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, (const uint8_t *)"a", 1, out, 31), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, (const uint8_t *)"a", 1, out, 48), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA384, (const uint8_t *)"a", 1, NULL, 48), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_hash((qs_hash_alg)99, (const uint8_t *)"a", 1, out, 32), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_hash_len((qs_hash_alg)99), 0);
}

static void empty_input_is_allowed(void) {
    uint8_t a[32], b[32];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, NULL, 0, a, 32), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, (const uint8_t *)"x", 0, b, 32), QS_RC_OK);
    QS_CHECK_MEM_EQ(a, b, 32); /* NULL and non-NULL empty inputs agree */
}

/* Chunking (64 MiB) is internal and not observable through the API, so check that
 * hashing is deterministic and that a byte past the chunk boundary is included. */
static void large_input_deterministic_and_sensitive(void) {
    const size_t n = (size_t)65 * 1024 * 1024 + 3; /* crosses one chunk boundary */
    uint8_t *buf = (uint8_t *)malloc(n);
    QS_REQUIRE(buf != NULL);
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(i * 131u + 7u);
    uint8_t d1[32], d2[32], d3[32];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, buf, n, d1, 32), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, buf, n, d2, 32), QS_RC_OK);
    QS_CHECK_MEM_EQ(d1, d2, 32);
    buf[n - 1] ^= 1; /* last byte lies after the chunk boundary */
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, buf, n, d3, 32), QS_RC_OK);
    QS_CHECK(memcmp(d1, d3, 32) != 0);
    free(buf);
}

QS_TEST_MAIN(
    QS_T(nist_known_answers),
    QS_T(kat_message_lengths),
    QS_T(bad_arguments),
    QS_T(empty_input_is_allowed),
    QS_T(large_input_deterministic_and_sensitive))
