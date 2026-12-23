/* SPEC D44: post-quantum evidence. The tables are checked against the numbers printed in FIPS 203 App. A and
 * FIPS 204 App. B (not against the formula again). */
#include <string.h>

#include "qs/pqscan.h"
#include "qs/report.h"
#include "qs/report_check.h"
#include "qs_test.h"

static void tables(void) {
    static const int K[] = {1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296};
    static const int D[] = {4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734,
                            3542485, 2682288, 2129892, 3764867, 7375178, 557458, 7159240, 5010068};
    uint8_t t[64];
    QS_CHECK(qs_pq_table(0, t) == 32);
    for (int i = 0; i < 16; i++) QS_CHECK((t[2 * i] | t[2 * i + 1] << 8) == K[i]);
    QS_CHECK(qs_pq_table(4, t) == 64);
    for (int i = 0; i < 16; i++) QS_CHECK((t[4 * i] | t[4 * i + 1] << 8 | t[4 * i + 2] << 16 | t[4 * i + 3] << 24) == D[i]);
    for (uint32_t f = 0; f < 8; f++) { /* the other forms, element by element */
        uint32_t w = qs_pq_table(f, t) / 16;
        int64_t q = f < 4 ? 3329 : 8380417, r = f & 1 ? f < 4 ? 65536 : 4294967296ll : 1;
        for (int i = 0; i < 16; i++) {
            uint32_t x = 0;
            memcpy(&x, t + (size_t)i * w, w);
            int64_t v = w == 2 ? (int16_t)x : (int32_t)x, want = (f < 4 ? K[i] : D[i]) * r % q;
            QS_CHECK(((v - want) % q) == 0 && (f & 2 ? v <= q / 2 && v >= -q / 2 : v >= 0 && v < q));
        }
    }
}

static uint8_t b[4096];
static qs_pq_result r;
/* the only item found, "ALG EVIDENCE SET", or a count of items */
static const char *found(size_t n) {
    static char s[96];
    uint32_t k = 0;
    QS_CHECK(qs_pq_scan((qs_buf){b, n}, 0, 0, &r) == QS_RC_OK);
    s[0] = 0;
    for (uint32_t i = 0; i < qs_pq_n_items(); i++) {
        const qs_pq_item *t = qs_pq_item_at(i);
        if (!r.count[i]) continue;
        k++;
        snprintf(s, sizeof s, "%s %s %s", t->algorithm, t->evidence, t->set ? t->set : "-");
    }
    if (k > 1) snprintf(s, sizeof s, "%u items", k);
    return s;
}
static void name(const char *text, const char *want) {
    for (int wide = 0; wide < 2; wide++) {
        memset(b, 0, sizeof b);
        size_t n = strlen(text);
        for (size_t i = 0; i < n; i++) b[100 + i * (wide ? 2 : 1)] = (uint8_t)text[i];
        const char *g = found(sizeof b);
        if (strcmp(g, want) != 0) printf("  %s (%d): got '%s', want '%s'\n", text, wide, g, want);
        QS_CHECK(strcmp(g, want) == 0);
        g = found(100 + n * (wide ? 2 : 1)); /* the text ends with the file */
        QS_CHECK(strcmp(g, want) == 0);
    }
}
static void names(void) {
    name("ML-KEM", "ML-KEM NAME -");
    name("ML-KEM-768", "ML-KEM NAME ML-KEM-768");
    name("MLKEM1024", "ML-KEM NAME ML-KEM-1024");
    name("MLKEM_512", "ML-KEM NAME ML-KEM-512");
    name("ML-DSA:65", "ML-DSA NAME ML-DSA-65");
    name("ML-DSA-87", "ML-DSA NAME ML-DSA-87");
    name("MLDSA44", "ML-DSA NAME ML-DSA-44");
    name("SLH-DSA-SHA2-128s", "SLH-DSA NAME -");
    name("MLKEMPUBLICBLOB", "ML-KEM NAME -");
    name("X25519MLKEM768", "ML-KEM HYBRID_NAME ML-KEM-768");
    name("SecP256r1MLKEM768", "ML-KEM HYBRID_NAME ML-KEM-768");
    name("SECP384R1_MLKEM1024", "ML-KEM HYBRID_NAME ML-KEM-1024");
    name("mlkem768x25519-sha256", "ML-KEM HYBRID_NAME ML-KEM-768");
    memset(b, 0, sizeof b);
    for (int i = 0; i < 9; i++) b[100 + 2 * i] = (uint8_t)"MLKEM1024"[i];
    QS_CHECK(strcmp(found(118), "ML-KEM NAME ML-KEM-1024") == 0 && !found(117)[0]); /* half a UTF-16 character */
    b[111] = 1;
    QS_CHECK(!found(sizeof b)[0]); /* U+0131 is not '1' */
    static const char *const no[] = {"MLKEM", "MLKEM7681", "ML-KEMx", "HTML-KE", "MLDSA4", "mlkem768", "ML-KE", "SLH-DSAx", "MLKEMabc", "ML-DSA2"};
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++) name(no[i], "");
}
static void bytes(void) {
    uint8_t t[64];
    for (uint32_t f = 0; f < 8; f++) {
        uint32_t n = qs_pq_table(f, t);
        const char *want = f < 4 ? "ML-KEM NTT_TABLE -" : "ML-DSA NTT_TABLE -";
        memset(b, 0xEE, sizeof b), memcpy(b + 7, t, n);
        QS_CHECK(strcmp(found(sizeof b), want) == 0 && r.first[f >= 4] == 7 && r.count[f >= 4] == 1);
        QS_CHECK(strcmp(found(7 + n), want) == 0);
        QS_CHECK(!found(6 + n)[0]);
        b[7 + n - 1] ^= 1;
        QS_CHECK(!found(sizeof b)[0]);
    }
    static const uint8_t oid[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04};
    static const struct { uint8_t arc, n; const char *want; } O[] = {
        {4, 1, "ML-KEM OID ML-KEM-512"}, {4, 3, "ML-KEM OID ML-KEM-1024"}, {4, 0, ""}, {4, 4, ""}, {3, 16, ""}, {3, 17, "ML-DSA OID ML-DSA-44"},
        {3, 19, "ML-DSA OID ML-DSA-87"}, {3, 20, "SLH-DSA OID SLH-DSA-SHA2-128s"}, {3, 25, "SLH-DSA OID SLH-DSA-SHA2-256f"},
        {3, 26, "SLH-DSA OID SLH-DSA-SHAKE-128s"}, {3, 31, "SLH-DSA OID SLH-DSA-SHAKE-256f"}, {3, 32, ""}, {1, 2, ""}, {2, 1, ""}};
    for (size_t i = 0; i < sizeof O / sizeof O[0]; i++) {
        memset(b, 0, sizeof b), memcpy(b + 50, oid, 7), b[57] = O[i].arc, b[58] = O[i].n;
        QS_CHECK(strcmp(found(sizeof b), O[i].want) == 0 && strcmp(found(59), O[i].want) == 0 && !found(58)[0]);
    }
    /* two places, and the part to skip */
    memset(b, 0, sizeof b), memcpy(b + 50, "ML-DSA", 6), memcpy(b + 90, "ML-DSA", 6);
    QS_CHECK(strcmp(found(sizeof b), "ML-DSA NAME -") == 0 && r.count[24] == 2 && r.first[24] == 50);
    QS_CHECK(qs_pq_scan((qs_buf){b, sizeof b}, 50, 90, &r) == QS_RC_OK && r.count[24] == 1 && r.first[24] == 90);
    QS_CHECK(qs_pq_scan((qs_buf){b, sizeof b}, 0, 91, &r) == QS_RC_OK && !qs_pq_any(&r));
    QS_CHECK(qs_pq_scan((qs_buf){NULL, 0}, 0, 0, &r) == QS_RC_OK && !qs_pq_any(&r));
}

static const char *check(const char *pq) {
    static char s[2000];
    qs_report_view v;
    snprintf(s, sizeof s, "{\"schema\":\"%s\",\"canonical\":{\"result\":\"COMPLETE\",\"coverage\":[],\"evidence\":[],\"findings\":[],"
             "\"post_quantum\":%s,\"summary\":{\"exit_class\":0}}}", QS_REPORT_SCHEMA, pq);
    const char *why = NULL;
    if (qs_report_check(s, strlen(s), &v, &why) == 0) { qs_report_view_free(&v); return ""; }
    return why ? why : "?";
}
#define I1 "{\"algorithm\":\"ML-KEM\",\"evidence\":\"NTT_TABLE\",\"count\":1,\"first_file_offset\":0}"
#define I2 "{\"algorithm\":\"ML-DSA\",\"evidence\":\"OID\",\"parameter_set\":\"ML-DSA-65\",\"count\":2,\"first_file_offset\":9}"
#define PQ(st, l) "{\"status\":\"" st "\",\"items\":[" l "]}"
static void report_check(void) {
    QS_CHECK(!strcmp(qs_pq_status(1, 1), "BOTH") && !strcmp(qs_pq_status(1, 0), "VULNERABLE_ONLY") &&
             !strcmp(qs_pq_status(0, 1), "POST_QUANTUM_ONLY") && !strcmp(qs_pq_status(0, 0), "NO_EVIDENCE"));
    QS_CHECK(!check(PQ("NO_EVIDENCE", ""))[0]);
    QS_CHECK(!check(PQ("POST_QUANTUM_ONLY", I1 "," I2))[0]);
    static const char *const bad[] = {
        "[]", PQ("NO_EVIDENCE", I1), PQ("BOTH", I1), PQ("POST_QUANTUM_ONLY", ""), PQ("POST_QUANTUM_ONLY", I2 "," I1), PQ("POST_QUANTUM_ONLY", I1 "," I1),
        PQ("POST_QUANTUM_ONLY", "{\"algorithm\":\"ML-KEM\",\"evidence\":\"OID\",\"count\":1,\"first_file_offset\":0}"),
        PQ("POST_QUANTUM_ONLY", "{\"algorithm\":\"ML-KEM\",\"evidence\":\"NTT_TABLE\",\"parameter_set\":\"ML-KEM-768\",\"count\":1,\"first_file_offset\":0}"),
        PQ("POST_QUANTUM_ONLY", "{\"algorithm\":\"ML-KEM\",\"evidence\":\"NTT_TABLE\",\"count\":0,\"first_file_offset\":0}"),
        PQ("POST_QUANTUM_ONLY", "{\"algorithm\":\"ML-KEM\",\"evidence\":\"NTT_TABLE\",\"count\":1,\"x\":0}"),
        PQ("POST_QUANTUM_ONLY", "{\"algorithm\":\"ML-KEM\",\"evidence\":\"NTT_TABLE\",\"count\":1,\"first_file_offset\":0,\"x\":0}"), "{\"status\":\"NO_EVIDENCE\",\"items\":[],\"x\":1}"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        const char *w = check(bad[i]);
        if (strncmp(w, "post_quantum", 12) != 0) printf("  case %zu: '%s'\n", i, w);
        QS_CHECK(strncmp(w, "post_quantum", 12) == 0);
    }
}

QS_TEST_MAIN(QS_T(tables), QS_T(names), QS_T(bytes), QS_T(report_check))
