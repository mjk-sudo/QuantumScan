/* T11/T10: the strict JSON reader for untrusted worker output (src/core/jsonv.c). */
#include "qs_test.h"
#include "qs/json.h"
#include "qs/jsonv.h"

#include <string.h>

static int ok(const char *s) {
    qs_jv d;
    int r = qs_jv_parse(&d, s, strlen(s), 0);
    if (r == 0) qs_jv_free(&d);
    return r == 0;
}

static uint64_t root_int(const char *s, int *neg) {
    qs_jv d;
    if (qs_jv_parse(&d, s, strlen(s), 0) != 0) return 0xDEADu;
    uint64_t u = d.v[0].type == QS_JV_INT ? d.v[0].u : 0xBEEFu;
    *neg = d.v[0].neg;
    qs_jv_free(&d);
    return u;
}

/* T10 fuzz find (fuzz_pe): a PE header field of UINT64_MAX made our own report unreadable. */
static void integer_bounds(void) {
    int neg = 0;
    QS_CHECK_EQ_U64(root_int("18446744073709551615", &neg), UINT64_MAX);
    QS_CHECK(!neg);
    QS_CHECK_EQ_U64(root_int("18446744073709551610", &neg), UINT64_MAX - 5);
    QS_CHECK_EQ_U64(root_int("18446744073709551609", &neg), UINT64_MAX - 6);
    QS_CHECK(!ok("18446744073709551616"));  /* 2^64 */
    QS_CHECK(!ok("18446744073709551620"));
    QS_CHECK(!ok("184467440737095516150")); /* one digit more */
    QS_CHECK(!ok("99999999999999999999"));
    QS_CHECK_EQ_U64(root_int("-9223372036854775808", &neg), (uint64_t)INT64_MAX + 1);
    QS_CHECK(neg);
    QS_CHECK(!ok("-9223372036854775809"));
    QS_CHECK_EQ_U64(root_int("0", &neg), 0);
    QS_CHECK(ok("-0"));
}

static void strictness(void) {
    QS_CHECK(ok("{\"a\":1,\"b\":[true,false,null,\"x\"]}"));
    QS_CHECK(ok("  {\"a\" : { } }  "));
    QS_CHECK(!ok(""));
    QS_CHECK(!ok("01"));           /* leading zero */
    QS_CHECK(!ok("1.5"));          /* integers only */
    QS_CHECK(!ok("1e3"));
    QS_CHECK(!ok("{\"a\":1,\"a\":2}")); /* duplicate key */
    QS_CHECK(!ok("{\"a\":1,}"));   /* trailing comma */
    QS_CHECK(!ok("[1,]"));
    QS_CHECK(!ok("{\"a\":1} x"));  /* trailing garbage */
    QS_CHECK(!ok("{a:1}"));
    QS_CHECK(!ok("\"\xC3\xA9\""));   /* ASCII only */
    QS_CHECK(!ok("\"a\x01\""));    /* raw control character */
    QS_CHECK(ok("\"\\u0041\\n\\\\\""));
    QS_CHECK(!ok("\"\\x41\""));
    QS_CHECK(!ok("\"\\u00G1\""));
    QS_CHECK(!ok("tru"));
    QS_CHECK(!ok("{\"a\":1"));
}

static void depth_and_width(void) {
    char deep[200];
    for (int n = 60; n <= 70; n++) {
        memset(deep, '[', (size_t)n);
        memset(deep + n, ']', (size_t)n);
        deep[2 * n] = 0;
        if (n <= 64) QS_CHECK(ok(deep));
        else QS_CHECK(!ok(deep));
    }
    char wide[8192];
    for (int keys = 255; keys <= 257; keys++) {
        size_t w = 0;
        wide[w++] = '{';
        for (int k = 0; k < keys; k++) w += (size_t)sprintf_s(wide + w, sizeof wide - w, "%s\"k%d\":0", k ? "," : "", k);
        wide[w++] = '}';
        wide[w] = 0;
        if (keys <= 256) QS_CHECK(ok(wide));
        else QS_CHECK(!ok(wide));
    }
    qs_jv d;
    QS_CHECK(qs_jv_parse(&d, "[1,2,3,4]", 9, 3) != 0); /* node budget */
    QS_CHECK(qs_jv_parse(&d, "[1,2,3,4]", 9, 5) == 0);
    qs_jv_free(&d);
}

static void truncations(void) {
    const char *s = "{\"schema\":\"x\",\"canonical\":{\"a\":[1,-2,{\"b\":null}],\"c\":\"\\u0041\"}}";
    size_t n = strlen(s), passed = 0;
    for (size_t k = 0; k < n; k++) {
        qs_jv d;
        if (qs_jv_parse(&d, s, k, 0) == 0) {
            passed++;
            qs_jv_free(&d);
        }
    }
    QS_CHECK_EQ_U64(passed, 0);
    QS_CHECK(ok(s));
}

/* the writer's own number conversion, against the C library's */
static void written_numbers(void) {
    static const uint64_t V[] = {0, 1, 9, 10, 99, 100, 4294967295u, 4294967296u, 9999999999999999999u, 10000000000000000000u, UINT64_MAX};
    for (size_t i = 0; i < sizeof V / sizeof V[0]; i++) {
        qs_json j;
        char want[24];
        qs_json_init(&j, 0, 0);
        qs_json_u64(&j, V[i]);
        QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
        int n = snprintf(want, sizeof want, "%llu", (unsigned long long)V[i]);
        QS_CHECK(j.len == (size_t)n && memcmp(j.buf, want, (size_t)n) == 0);
        qs_json_free(&j);
    }
}

QS_TEST_MAIN(QS_T(written_numbers), QS_T(integer_bounds), QS_T(strictness), QS_T(depth_and_width), QS_T(truncations))
