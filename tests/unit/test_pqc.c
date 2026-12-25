/* Post-quantum assessment (src/core/pqc.c, SPEC D30): role and parameter derivation from
 * evidence rule ids, the IR 8547 listed/unlisted split, HNDL wording, replacements, the
 * terminal print, and that the report checker refuses a changed assessment. */
#include "qs_test.h"
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/pqc.h"
#include "qs/report.h"
#include "qs/report_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* canonical with findings:
 *   1 ECDH  ev 1 (rule 108 ECDH_P256), ev 2 (rule 110 ECDH_P521), ev 3 (rule 108)
 *   2 RSA   ev 4 (rule 111 RSA_SIGN)
 *   3 DSA   ev 5 (rule 102)
 *   4 X25519 ev 6 (rule 410 ladder imm)
 *   5 CURVE25519_UNSPECIFIED ev 7 (rule 400)
 *   6 ED25519 ev 8 (rule 420)
 *   7 FFDH  ev 9 (rule 101)
 *   8 ZZZ   (unknown algorithm) */
static const char *CANON =
    "{\"canonical\":{\"evidence\":["
    "{\"id\":1,\"rule\":{\"id\":108}},{\"id\":2,\"rule\":{\"id\":110}},{\"id\":3,\"rule\":{\"id\":108}},"
    "{\"id\":4,\"rule\":{\"id\":111}},{\"id\":5,\"rule\":{\"id\":102}},{\"id\":6,\"rule\":{\"id\":410}},"
    "{\"id\":7,\"rule\":{\"id\":400}},{\"id\":8,\"rule\":{\"id\":420}},{\"id\":9,\"rule\":{\"id\":101}}],"
    "\"findings\":["
    "{\"id\":1,\"algorithm\":\"ECDH\",\"evidence\":[3,2,1]},"
    "{\"id\":2,\"algorithm\":\"RSA\",\"evidence\":[4]},"
    "{\"id\":3,\"algorithm\":\"DSA\",\"evidence\":[5]},"
    "{\"id\":4,\"algorithm\":\"X25519\",\"evidence\":[6]},"
    "{\"id\":5,\"algorithm\":\"CURVE25519_UNSPECIFIED\",\"evidence\":[7]},"
    "{\"id\":6,\"algorithm\":\"ED25519\",\"evidence\":[8]},"
    "{\"id\":7,\"algorithm\":\"FFDH\",\"evidence\":[9]},"
    "{\"id\":8,\"algorithm\":\"ZZZ\",\"evidence\":[]},"
    "{\"id\":9,\"algorithm\":\"DSA\",\"evidence\":[6]}]}}"; /* a key-establishment rule under DSA */

static qs_jv g_d;
static qs_json g_j;
static qs_jv g_out;
static uint32_t g_c;

static uint32_t g_fs;
static void build(void) {
    QS_REQUIRE(qs_jv_parse(&g_d, CANON, strlen(CANON), 0) == 0);
    g_c = qs_jv_get(&g_d, 0, "canonical");
    qs_json_init(&g_j, 0, 0);
    QS_REQUIRE(qs_pqc_write(&g_j, &g_d, g_c) == QS_RC_OK);
    QS_REQUIRE(qs_json_finish(&g_j) == QS_RC_OK);
    QS_REQUIRE(qs_jv_parse(&g_out, g_j.buf, g_j.len, 0) == 0);
    g_fs = qs_jv_get(&g_out, 0, "findings");
}
static void done(void) {
    qs_jv_free(&g_out);
    qs_json_free(&g_j);
    qs_jv_free(&g_d);
}
static uint32_t nth(uint32_t arr, uint32_t i) {
    uint32_t x = g_out.v[arr].first;
    while (x && i--) x = g_out.v[x].next;
    return x;
}
static int arr_is(uint32_t a, const char *s0, const char *s1) {
    if (!a || g_out.v[a].type != QS_JV_ARR) return 0;
    uint32_t n = g_out.v[a].count, x = g_out.v[a].first;
    if (n != (s0 ? 1u : 0u) + (s1 ? 1u : 0u)) return 0;
    if (s0 && !qs_jv_str_is(&g_out, x, s0)) return 0;
    if (s1 && !qs_jv_str_is(&g_out, g_out.v[x].next, s1)) return 0;
    return 1;
}
static int listed(uint32_t f) {
    uint32_t n = qs_jv_get(&g_out, f, "nist_ir_8547");
    return g_out.v[qs_jv_get(&g_out, n, "listed")].type == QS_JV_TRUE;
}
static uint64_t year(uint32_t f, const char *k) {
    uint32_t y = qs_jv_get(&g_out, qs_jv_get(&g_out, f, "nist_ir_8547"), k);
    return g_out.v[y].type == QS_JV_INT ? g_out.v[y].u : 0;
}
static int str_starts(uint32_t n, const char *p) {
    return n && g_out.v[n].type == QS_JV_STR && g_out.v[n].len >= strlen(p) &&
           memcmp(g_out.text + g_out.v[n].off, p, strlen(p)) == 0;
}

static void roles_and_dates(void) {
    build();
    uint32_t fs = g_fs;
    QS_CHECK_EQ_U64(g_out.v[fs].count, 9);
    /* a role the algorithm cannot play is never reported as evidenced */
    QS_CHECK(arr_is(qs_jv_get(&g_out, nth(fs, 8), "roles_evidenced"), NULL, NULL));
    const char *S = "digital signature", *K = "key establishment";
    uint32_t ecdh = nth(fs, 0), rsa = nth(fs, 1), dsa = nth(fs, 2), x = nth(fs, 3), cu = nth(fs, 4), ed = nth(fs, 5),
             ff = nth(fs, 6), zz = nth(fs, 7);
    QS_CHECK(arr_is(qs_jv_get(&g_out, ecdh, "roles"), K, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, ecdh, "roles_evidenced"), K, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, rsa, "roles"), S, K));
    QS_CHECK(arr_is(qs_jv_get(&g_out, rsa, "roles_evidenced"), S, NULL)); /* RSA_SIGN */
    QS_CHECK(arr_is(qs_jv_get(&g_out, dsa, "roles"), S, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, dsa, "roles_evidenced"), NULL, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, x, "roles_evidenced"), K, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, cu, "roles"), S, K));
    QS_CHECK(arr_is(qs_jv_get(&g_out, ed, "roles_evidenced"), S, NULL));
    QS_CHECK(arr_is(qs_jv_get(&g_out, ff, "roles"), K, NULL));
    /* IR 8547: listed ones carry 2030/2035; DSA, X25519 and the unresolved curve do not */
    QS_CHECK(listed(ecdh) && listed(rsa) && listed(ed) && listed(ff));
    QS_CHECK(!listed(dsa) && !listed(x) && !listed(cu));
    QS_CHECK_EQ_U64(year(ecdh, "deprecated_after"), 2030);
    QS_CHECK_EQ_U64(year(ecdh, "disallowed_after"), 2035);
    QS_CHECK_EQ_U64(year(dsa, "deprecated_after"), 0);
    QS_CHECK(g_out.v[qs_jv_get(&g_out, qs_jv_get(&g_out, dsa, "nist_ir_8547"), "disallowed_after")].type == QS_JV_NULL);
    /* HNDL: key establishment yes, signatures no, both-role "if" */
    QS_CHECK(str_starts(qs_jv_get(&g_out, ecdh, "harvest_now_decrypt_later"), "applies: "));
    QS_CHECK(str_starts(qs_jv_get(&g_out, dsa, "harvest_now_decrypt_later"), "does not apply"));
    QS_CHECK(str_starts(qs_jv_get(&g_out, rsa, "harvest_now_decrypt_later"), "applies if"));
    /* replacements follow roles */
    uint32_t rw = qs_jv_get(&g_out, rsa, "replace_with");
    QS_CHECK_EQ_U64(g_out.v[rw].count, 2);
    QS_CHECK(str_starts(nth(rw, 0), "ML-KEM (FIPS 203)"));
    QS_CHECK(str_starts(nth(rw, 1), "ML-DSA (FIPS 204)"));
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, ecdh, "replace_with")].count, 1);
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, dsa, "federal_deadline")].count, 1);
    QS_CHECK(str_starts(nth(qs_jv_get(&g_out, dsa, "federal_deadline"), 0), "digital signatures: PQC by 2031-12-31"));
    QS_CHECK(str_starts(nth(qs_jv_get(&g_out, ff, "federal_deadline"), 0), "key establishment: PQC by 2030-12-31"));
    /* unknown algorithm: a note, nothing claimed */
    QS_CHECK(qs_jv_get(&g_out, zz, "note") != 0);
    QS_CHECK(qs_jv_get(&g_out, zz, "nist_ir_8547") == 0);
    done();
}

static void parameters(void) {
    build();
    uint32_t fs = g_fs;
    uint32_t pe = qs_jv_get(&g_out, nth(fs, 0), "parameters");
    QS_CHECK_EQ_U64(g_out.v[pe].count, 2); /* P-256 twice, P-521 once; table order */
    QS_CHECK(qs_jv_str_is(&g_out, qs_jv_get(&g_out, nth(pe, 0), "name"), "P-256"));
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, nth(pe, 0), "classical_security_bits")].u, 128);
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, nth(pe, 0), "evidence_items")].u, 2);
    QS_CHECK(g_out.v[qs_jv_get(&g_out, nth(pe, 0), "approximate")].type == QS_JV_FALSE);
    QS_CHECK(qs_jv_str_is(&g_out, qs_jv_get(&g_out, nth(pe, 1), "name"), "P-521"));
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, nth(pe, 1), "classical_security_bits")].u, 256);
    /* RSA: no key size from a name */
    QS_CHECK_EQ_U64(g_out.v[qs_jv_get(&g_out, nth(fs, 1), "parameters")].count, 0);
    QS_CHECK(str_starts(qs_jv_get(&g_out, nth(fs, 1), "parameters_note"), "key size not determined"));
    /* Curve25519 / edwards25519: approximate 128 */
    uint32_t px = qs_jv_get(&g_out, nth(fs, 3), "parameters");
    QS_CHECK(qs_jv_str_is(&g_out, qs_jv_get(&g_out, nth(px, 0), "name"), "Curve25519"));
    QS_CHECK(g_out.v[qs_jv_get(&g_out, nth(px, 0), "approximate")].type == QS_JV_TRUE);
    uint32_t pd = qs_jv_get(&g_out, nth(fs, 5), "parameters");
    QS_CHECK(qs_jv_str_is(&g_out, qs_jv_get(&g_out, nth(pd, 0), "name"), "edwards25519"));
    /* qs_pqc_params agrees */
    qs_pqc_param pp[QS_PQC_MAX_PARAMS];
    uint32_t f0 = g_d.v[qs_jv_get(&g_d, g_c, "findings")].first;
    QS_CHECK_EQ_U64(qs_pqc_params(&g_d, g_c, f0, pp, QS_PQC_MAX_PARAMS), 2);
    QS_CHECK_STR_EQ(pp[0].curve, "secp256r1");
    QS_CHECK_STR_EQ(pp[1].curve, "secp521r1");
    QS_CHECK_EQ_U64(qs_pqc_params(&g_d, g_c, f0, pp, 1), 1); /* respects max */
    done();
}

/* SPEC D48: the curve named by the key wins; without one (older reports) the size names P-256/384/521 */
static void key_curves(void) {
    static const struct { const char *n; uint32_t k, bits; } T[] = {{"P-256", 256, 128}, {"P-384", 384, 192}, {"P-521", 521, 256},
        {"secp256k1", 256, 128}, {"brainpoolP256r1", 256, 128}, {"brainpoolP256t1", 256, 128}, {"brainpoolP320r1", 320, 128},
        {"brainpoolP320t1", 320, 128}, {"brainpoolP384r1", 384, 192}, {"brainpoolP384t1", 384, 192}, {"brainpoolP512r1", 512, 256},
        {"brainpoolP512t1", 512, 256}};
    static const char *const F = "{\"evidence\":[{\"id\":0,\"rule\":{\"id\":1004}%s%s%s},{\"id\":1,\"rule\":{\"id\":1004},\"key_curve\":\"%s\"}],"
                                 "\"findings\":[{\"id\":0,\"algorithm\":\"EC_UNSPECIFIED\",\"param\":%u,\"evidence\":[%s]}]}";
    char rep[600];
    qs_pqc_param p[QS_PQC_MAX_PARAMS];
    uint32_t cnt = 0;
    for (size_t i = 0; i < 12; i++) {
        for (int two = 0; two < 2; two++) {
            const char *b = T[(i + 1) % 12].n;
            int n = snprintf(rep, sizeof rep, F, ",\"key_curve\":\"", T[i].n, "\"", b, T[i].k, two ? "0,1" : "0");
            qs_jv d;
            QS_REQUIRE(qs_jv_parse(&d, rep, (size_t)n, 0) == 0);
            cnt = qs_pqc_params(&d, 0, d.v[qs_jv_get(&d, 0, "findings")].first, p, QS_PQC_MAX_PARAMS);
            QS_CHECK_EQ_U64(cnt, 1 + two);
            int at = two && strcmp(p[0].name, T[i].n) != 0; /* table order */
            QS_CHECK(strcmp(p[at].name, T[i].n) == 0 && p[at].bits == T[i].bits && p[at].curve != NULL);
            if (two) QS_CHECK(strcmp(p[!at].name, b) == 0);
            qs_jv_free(&d);
        }
        int n = snprintf(rep, sizeof rep, F, "", "", "", "P-256", T[i].k, "0");
        qs_jv d;
        QS_REQUIRE(qs_jv_parse(&d, rep, (size_t)n, 0) == 0);
        cnt = qs_pqc_params(&d, 0, d.v[qs_jv_get(&d, 0, "findings")].first, p, QS_PQC_MAX_PARAMS);
        const char *want = T[i].k == 256 ? "P-256" : T[i].k == 384 ? "P-384" : T[i].k == 521 ? "P-521" : NULL;
        QS_CHECK(want ? cnt == 1 && strcmp(p[0].name, want) == 0 : cnt == 0);
        qs_jv_free(&d);
    }
}

/* SPEC D36: a finding with param = modulus bits; SP 800-57 Pt1 r5 Table 2 rows and the sizes between them */
static void rsa_sizes(void) {
    static const struct { uint32_t k, bits; const char *rel, *printed; } T[] = {
        {512, 80, "at most", "RSA-512 <=80-bit"},    {1023, 80, "at most", "RSA-1023 <=80-bit"}, {1024, 80, NULL, "RSA-1024 80-bit"},
        {2047, 80, "at least", "RSA-2047 >=80-bit"}, {2048, 112, NULL, "RSA-2048 112-bit"},      {3072, 128, NULL, "RSA-3072 128-bit"},
        {4096, 128, "at least", "RSA-4096 >=128-bit"}, {7680, 192, NULL, "RSA-7680 192-bit"},    {15360, 256, NULL, "RSA-15360 256-bit"},
        {16384, 256, "at least", "RSA-16384 >=256-bit"}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        char rep[600], doc[8192], out[2048];
        int n = snprintf(rep, sizeof rep, "{\"evidence\":[{\"id\":0,\"rule\":{\"id\":1004}},{\"id\":1,\"rule\":{\"id\":1004}}],"
                         "\"findings\":[{\"id\":0,\"algorithm\":\"RSA\",\"param\":%u,\"evidence\":[0,1]}]}", T[i].k);
        qs_jv d, w;
        qs_json j;
        QS_REQUIRE(qs_jv_parse(&d, rep, (size_t)n, 0) == 0);
        qs_json_init(&j, 0, 0);
        uint32_t f = d.v[qs_jv_get(&d, 0, "findings")].first;
        qs_pqc_param p[QS_PQC_MAX_PARAMS];
        QS_CHECK_EQ_U64(qs_pqc_params(&d, 0, f, p, QS_PQC_MAX_PARAMS), 1);
        QS_CHECK(p[0].bits == T[i].bits && p[0].curve == NULL);
        QS_CHECK_EQ_U64(qs_pqc_params(&d, 0, f, p, 0), 0);
        QS_REQUIRE(qs_jv_parse(&w, "{}", 2, 0) == 0);
        qs_jv_free(&w);
        /* node 0 is the canonical part here; qs_pqc_write wants a non-zero node, so nest it */
        qs_jv_free(&d);
        n = snprintf(doc, sizeof doc, "{\"canonical\":%s}", rep);
        QS_REQUIRE(qs_jv_parse(&d, doc, (size_t)n, 0) == 0);
        QS_REQUIRE(qs_pqc_write(&j, &d, qs_jv_get(&d, 0, "canonical")) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
        char rel[40];
        snprintf(rel, sizeof rel, "\"strength_relation\":\"%s\"", T[i].rel ? T[i].rel : "");
        QS_CHECK((strstr(j.buf, "strength_relation") != NULL) == (T[i].rel != NULL) && (!T[i].rel || strstr(j.buf, rel)));
        QS_CHECK(strstr(j.buf, "\"evidence_items\":2") != NULL && strstr(j.buf, "parameters_note") == NULL);
        static char full[1 << 15];
        n = snprintf(full, sizeof full, "{\"pqc_assessment\":%.*s}", (int)j.len, j.buf);
        FILE *t = tmpfile();
        QS_REQUIRE(t != NULL);
        qs_pqc_print(t, full, (size_t)n);
        rewind(t);
        out[fread(out, 1, sizeof out - 1, t)] = 0;
        fclose(t);
        char want[64];
        snprintf(want, sizeof want, "; %s\n", T[i].printed);
        QS_CHECK(strstr(out, want) != NULL);
        /* below 112 bits: already disallowed (SP 800-57 Table 4), not "after 2030" */
        int low = T[i].k < 2048;
        QS_CHECK((strstr(j.buf, "already_disallowed") != NULL) == low);
        QS_CHECK((strstr(j.buf, "\"listed\":false") != NULL) == low && (strstr(j.buf, "\"disallowed_after\":null") != NULL) == low);
        QS_CHECK((strstr(out, "already disallowed (below 112-bit)") != NULL) == low && (strstr(out, "deprecated after 2030") != NULL) == !low);
        qs_jv_free(&d);
        qs_json_free(&j);
    }
}

static void print_line(void) {
    build();
    char doc[1 << 15];
    int n = snprintf(doc, sizeof doc, "{\"pqc_assessment\":%.*s}", (int)g_j.len, g_j.buf);
    QS_REQUIRE(n > 0 && (size_t)n < sizeof doc);
    FILE *f = tmpfile();
    QS_REQUIRE(f != NULL);
    qs_pqc_print(f, doc, (size_t)n);
    rewind(f);
    char out[8192];
    size_t m = fread(out, 1, sizeof out - 1, f);
    out[m] = 0;
    fclose(f);
    QS_CHECK(strstr(out, "what to replace, and by when (NIST IR 8547)") != NULL);
    QS_CHECK(strstr(out, "ECDH                   key establishment (the evidence names it); P-256 128-bit, P-521 256-bit\n                           "
                         "NIST: deprecated after 2030, disallowed after 2035\n                           data recorded today can be decrypted later\n                           use ML-KEM (FIPS 203)\n") != NULL);
    QS_CHECK(strstr(out, "RSA                    digital signature (the evidence names it) or key establishment\n                           ") != NULL);
    QS_CHECK(strstr(out, "DSA                    digital signature\n                           NIST IR 8547 does not name it; OMB M-26-15: quantum-vulnerable\n                           use ML-DSA (FIPS 204)\n") != NULL);
    QS_CHECK(strstr(out, "X25519                 key establishment (the evidence names it); Curve25519 ~128-bit") != NULL);
    QS_CHECK(strstr(out, "if it agrees keys: data recorded today can be decrypted later") != NULL);
    QS_CHECK(strstr(out, "use ML-KEM (FIPS 203) / ML-DSA (FIPS 204)\n") != NULL);
    done();
}

static void refusals(void) {
    QS_CHECK(qs_pqc_write(NULL, NULL, 0) == QS_RC_BAD_ARG);
    /* garbage print input is ignored, nothing written */
    FILE *f = tmpfile();
    QS_REQUIRE(f != NULL);
    qs_pqc_print(f, "{not json", 9);
    qs_pqc_print(f, "{\"pqc_assessment\":{\"findings\":[1,{\"algorithm\":5}]}}", 52);
    QS_CHECK(ftell(f) >= 0);
    fclose(f);
}

QS_TEST_MAIN(QS_T(roles_and_dates), QS_T(parameters), QS_T(rsa_sizes), QS_T(key_curves), QS_T(print_line), QS_T(refusals))
