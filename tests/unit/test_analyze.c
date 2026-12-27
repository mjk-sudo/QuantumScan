/* T11: the per-file analysis pipeline (qs_analyze) and the controller-side report check.
 *
 *   synthetic       a valid PE with known strings in its overlay: exact findings
 *   cert_context    a match inside the Authenticode certificate table: CODE_SIGNING evidence,
 *                   no hypothesis (principle 8)
 *   corpus          every hand-made PE: never fails, MASM and C kernels give byte-identical
 *                   canonical JSON, and qs_report_check accepts it with the same exit class
 *   check_rejects   qs_report_check refuses tampered reports
 * Added after a mutation run on analyze.c (docs/m1_log.md):
 *   coverage_from_expectations  table/pdata/security status (hand-written .tables/.pdata/.security)
 *                               -> the coverage record analyze emits
 *   security_budget     64 certificate entries: SECURITY ANALYZED; 65: PARTIAL(BUDGET_EXHAUSTED)
 *   whole_string_edges  one non-zero neighbour on either side rejects; UTF-16 checks a 2-byte unit
 *   signing_edges       a match on the first or last byte of a certificate entry is code-signing
 *                       context, the byte after it is not
 *   packed_region       IN_PACKED_REGION only inside the high-entropy section of a packed file;
 *                       PACKING coverage reason follows the packing outcome
 *   match_budget        one pattern may use half of QS_ANALYZE_MAX_MATCHES: complete; one more: PARTIAL, and a
 *                       pattern behind the flood is still found (SPEC D50)
 *   failed_input        no input: FAILED with the caller's reason, else IO_ERROR
 *   oid_value           a bare OID value (no 06/len header) is IMPLEMENTATION evidence; the same
 *                       bytes inside a full DER OID are counted once, as OID_DER
 */
#include "qs_test.h"
#include "qs/analyze.h"
#include "qs/input.h"
#include "qs/pe_packing.h"
#include "qs/numscan.h"
#include "qs/report_check.h"
#include "qs/rsakey.h"
#include "qs/sigdb.h"

#include <string.h>

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

#define T_NOW 2000u
static uint8_t g_priv[QS_P384_PRIV_BLOB], g_pub[QS_P384_PUB_BLOB];
static qs_trusted_key g_key;
static qs_sigdb g_db_dh; /* only L"DH" (SPEC D35) */
static qs_sigdb g_db_use; /* a DH prime, a DigestInfo prefix and an OID of RSA, by their real ids (SPEC D89) */
static qs_sigdb g_db_curve; /* numbers of curves, by their real ids (SPEC D88) */
static qs_sigdb g_db_def, g_db_sym; /* function names of the tbl_* fixtures (SPEC D34) */
static qs_sigdb g_db, g_db_hdr; /* g_db_hdr: one BYTES pattern = sec_basic.bin's first cert header */
static const qs_sigdb *g_run_db = &g_db;
/* edwards25519 d as libsodium fe_25_5 limbs (db/m1_db.tsv id 400, tools/c25519_constants.py) */
static const uint8_t P_C25D[40] = {0xB6, 0x78, 0x59, 0xFF, 0x85, 0x72, 0xD3, 0x00, 0xBD, 0x6E, 0x15, 0xFF, 0x0F, 0x0A,
                                   0x6A, 0x00, 0x29, 0xC0, 0x01, 0x00, 0x98, 0xE8, 0x79, 0xFF, 0xBC, 0x3C, 0xA0, 0xFF,
                                   0x99, 0x71, 0xCE, 0xFF, 0x00, 0xB7, 0xE2, 0xFE, 0xB4, 0x0D, 0x48, 0xFF};
static int g_ready;
static const uint8_t P_IMM[8] = {0x42, 0xDB, 0x01, 0, 0, 0, 0, 0}; /* 121666 */

static const uint8_t P_CLR[] = "System.Security.Cryptography.ECDiffieHellmanCng";
static const uint8_t P_RSA[] = {'R', 'S', 'A'};
static const uint8_t P_ECDH[] = {'E', 0, 'C', 0, 'D', 0, 'H', 0};
static const uint8_t P_OID[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
static const uint8_t P_HDR[] = {0x15, 0, 0, 0, 0x00, 0x02, 0x02, 0x00}; /* dwLength 0x15, rev 0x200, type 2 */

/* stand-ins for numbers of curves: only the ids and the stored form matter to the rule */
static const struct { uint16_t id, alg; } CV[] = {{403, QS_ALG_CURVE25519_UNSPECIFIED}, {404, QS_ALG_CURVE25519_UNSPECIFIED}, {411, QS_ALG_X25519}, {421, QS_ALG_ED448}, {2011, QS_ALG_EC_UNSPECIFIED}, {2012, QS_ALG_EC_UNSPECIFIED}, {2013, QS_ALG_EC_UNSPECIFIED}, {2014, QS_ALG_EC_UNSPECIFIED},
    {2015, QS_ALG_EC_UNSPECIFIED}, {2016, QS_ALG_EC_UNSPECIFIED}, {2023, QS_ALG_EC_UNSPECIFIED}, {2026, QS_ALG_EC_UNSPECIFIED}, {2091, QS_ALG_CURVE25519_UNSPECIFIED},
    {2092, QS_ALG_CURVE25519_UNSPECIFIED}, {2094, QS_ALG_CURVE25519_UNSPECIFIED}, {2095, QS_ALG_CURVE25519_UNSPECIFIED}, {2101, QS_ALG_FFDH}, {2151, QS_ALG_ED448}};
#define N_CV (sizeof CV / sizeof CV[0])
static void cv_number(uint32_t id, uint8_t v[32]) {
    uint32_t x = id * 2654435761u;
    for (int i = 0; i < 32; i++) x = x * 1103515245u + 12345u, v[i] = (uint8_t)(x >> 16 | 1);
    v[0] = 0x5A;
}

static const uint8_t P_DI[] = {0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
static int setup(void) {
    if (g_ready) return 1;
    if (qs_p384_generate(g_priv, g_pub) != QS_RC_OK) return 0;
    g_key.sig_alg = QS_SIGALG_ECDSA_P384_SHA384;
    g_key.signer = "test-analyze";
    memcpy(g_key.pub, g_pub, QS_P384_PUB_BLOB);
    qs_db_builder b;
    qs_dbb_init(&b, 1, 1000, 5000);
    qs_dbb_pattern(&b, 10, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, QS_PATF_WHOLE_STRING, P_RSA, 3, "src-a", 5);
    qs_dbb_pattern(&b, 20, QS_PK_UTF16LE, QS_STR_MODERATE, QS_ALG_ECDH, QS_PATF_WHOLE_STRING, P_ECDH, 8, "src-b", 5);
    qs_dbb_pattern(&b, 30, QS_PK_OID_DER, QS_STR_STRONG, QS_ALG_RSA, 0, P_OID, sizeof P_OID, "src-c", 5);
    qs_dbb_pattern(&b, 50, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_RSA, 0, P_OID + 2, sizeof P_OID - 2, "src-e", 5);
    qs_dbb_pattern(&b, 60, QS_PK_BYTES, QS_STR_MODERATE, QS_ALG_CURVE25519_UNSPECIFIED, 0, P_C25D, sizeof P_C25D, "src-f", 5);
    qs_dbb_pattern(&b, 70, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, P_IMM, sizeof P_IMM, "src-g", 5);
    qs_dbb_pattern(&b, 80, QS_PK_CLR_TYPE, QS_STR_MODERATE, QS_ALG_ECDH, 0, P_CLR, sizeof P_CLR - 1, "src-h", 5);
    int ok = qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db) == QS_DB_OK;
    qs_dbb_free(&b);
    qs_dbb_init(&b, 1, 1000, 5000);
    qs_dbb_pattern(&b, 40, QS_PK_BYTES, QS_STR_STRONG, QS_ALG_RSA, 0, P_HDR, sizeof P_HDR, "src-d", 5);
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_hdr) == QS_DB_OK;
    qs_dbb_free(&b);
    static const uint8_t dh[] = {'D', 0, 'H', 0};
    qs_dbb_init(&b, 1, 1000, 5000);
    qs_dbb_pattern(&b, 101, QS_PK_UTF16LE, QS_STR_WEAK, QS_ALG_FFDH, QS_PATF_WHOLE_STRING, dh, 4, "src-d", 5);
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_dh) == QS_DB_OK;
    qs_dbb_free(&b);
    qs_dbb_init(&b, 1, 1000, 5000);
    for (uint32_t i = 0; i < N_CV; i++) {
        uint8_t v[32];
        cv_number(CV[i].id, v);
        if (CV[i].id == 411) qs_dbb_pattern(&b, 411, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, P_IMM, sizeof P_IMM, "src-g", 5);
        else qs_dbb_pattern(&b, CV[i].id, CV[i].id < 2000 ? QS_PK_BYTES : QS_PK_NUMBER, QS_STR_MODERATE, (uint8_t)CV[i].alg, CV[i].id < 2000 ? 0 : QS_PATF_WHOLE_STRING, v, sizeof v, "src-n", 5);
    }
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_curve) == QS_DB_OK;
    qs_dbb_free(&b);
    uint8_t prime[32];
    cv_number(2101, prime);
    qs_dbb_init(&b, 1, 1000, 5000);
    static const uint8_t wide_rsa[] = {'R', 0, 'S', 0, 'A', 0};
    qs_dbb_pattern(&b, 20, QS_PK_UTF16LE, QS_STR_MODERATE, QS_ALG_RSA, QS_PATF_WHOLE_STRING, wide_rsa, 6, "src-a", 5);
    qs_dbb_pattern(&b, 303, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_RSA, 0, P_OID + 2, sizeof P_OID - 2, "src-e", 5);
    qs_dbb_pattern(&b, 2101, QS_PK_NUMBER, QS_STR_MODERATE, QS_ALG_FFDH, 0, prime, sizeof prime, "src-n", 5);
    for (uint32_t id = 2112; id <= 2114; id++) {
        uint8_t di[sizeof P_DI];
        memcpy(di, P_DI, sizeof di);
        di[14] = (uint8_t)(id - 2111); /* 2.16.840.1.101.3.4.2.1, .2, .3: SHA-256, SHA-384, SHA-512 */
        qs_dbb_pattern(&b, id, QS_PK_BYTES, QS_STR_WEAK, QS_ALG_RSA, 0, di, sizeof di, "src-n", 5);
    }
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_use) == QS_DB_OK;
    qs_dbb_free(&b);
    static const struct { const char *name; uint16_t alg; } SYM[] = {
        {"Alpha", QS_ALG_ECDSA}, {"Beta", QS_ALG_DSA}, {"Gamma", QS_ALG_FFDH}, {"CreateFileW", QS_ALG_ED25519},
        {"BCryptSignHash", QS_ALG_X25519}, {"ExitProces", QS_ALG_RSA}, {"exitprocess", QS_ALG_RSA},
        {"crypto/rsa.SignPSS", QS_ALG_RSA}, {"crypto/ecdh.(*nistCurve).ecdh", QS_ALG_ECDH}};
    qs_dbb_init(&b, 1, 1000, 5000);
    for (uint32_t i = 0; i < 9; i++)
        qs_dbb_pattern(&b, 100 + i, QS_PK_SYMBOL, QS_STR_MODERATE, (uint8_t)SYM[i].alg, 0, (const uint8_t *)SYM[i].name,
                       (uint16_t)strlen(SYM[i].name), "src-s", 5);
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_sym) == QS_DB_OK;
    qs_dbb_free(&b);
    static const struct { const char *name; uint16_t alg; } DEF[] = {{"Org.Test.Crypto.RsaEngine", QS_ALG_RSA}, {"Org.Test.Crypto.Dh", QS_ALG_FFDH},
        {"Org.Test.Crypto.Empty", QS_ALG_DSA}, {"System.Test.Sys", QS_ALG_ED25519}, {"Org.Test.Crypto.Near", QS_ALG_ECDSA}};
    qs_dbb_init(&b, 1, 1000, 5000);
    for (uint32_t i = 0; i < 5; i++)
        qs_dbb_pattern(&b, 100 + i, QS_PK_CLR_TYPE, QS_STR_MODERATE, (uint8_t)DEF[i].alg, 0, (const uint8_t *)DEF[i].name, (uint16_t)strlen(DEF[i].name), "src-t", 5);
    ok = ok && qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db_def) == QS_DB_OK;
    qs_dbb_free(&b);
    g_ready = ok;
    return ok;
}

static uint8_t *read_corpus(const char *name, size_t *len) {
    char path[MAX_PATH];
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s/%s", QS_PE_TESTDATA_DIR, name);
    FILE *f = NULL;
    if (fopen_s(&f, path, "rb") || !f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *p = (uint8_t *)malloc((size_t)n + 4096);
    if (p && fread(p, 1, (size_t)n, f) != (size_t)n) { free(p); p = NULL; }
    fclose(f);
    *len = (size_t)n;
    return p;
}

/* Runs the pipeline on bytes and writes canonical JSON (caller frees *json). */
static int run(const uint8_t *bytes, size_t len, qs_impl_request req, qs_analysis *a, char **json, size_t *jlen) {
    const qs_scan_impl *impl;
    if (qs_select_impl(req, &impl) != QS_DONE) return 0;
    qs_input in;
    if (qs_input_from_memory(bytes, len, 0, &in) != QS_RC_OK) return 0;
    memset(a, 0, sizeof *a);
    qs_rc rc = qs_analyze(&in, NULL, g_run_db, impl, a);
    qs_input_free(&in);
    if (rc != QS_RC_OK) return 0;
    qs_report_info info;
    qs_analysis_info(a, g_run_db, &info);
    qs_json j;
    qs_json_init(&j, 0, 0);
    if (qs_report_write(&j, &a->m, &info, 1) != QS_RC_OK || qs_json_finish(&j) != QS_RC_OK) {
        qs_json_free(&j);
        return 0;
    }
    *json = j.buf;
    *jlen = j.len;
    return 1;
}

static const qs_hypothesis *find_hyp(const qs_model *m, uint16_t alg, uint16_t ac) {
    for (uint32_t i = 0; i < m->n_hyp; i++)
        if (m->hyp[i].algorithm == alg && m->hyp[i].asset_class == ac) return &m->hyp[i];
    return NULL;
}

/* pk_plain.bin (COMPLETE, no packing indicator) plus an appended region: "\0RSA\0", UTF-16 "\0ECDH\0", the rsaEncryption
 * OID, and a non-whole "xRSAx" that must be rejected. */
static void synthetic(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p);
    static const uint8_t tail[] = {0, 0, 'R', 'S', 'A', 0, 0, 0, 'E', 0, 'C', 0, 'D', 0, 'H', 0, 0, 0,
                                   0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0,
                                   'x', 'R', 'S', 'A', 'x', 0};
    memcpy(p + n, tail, sizeof tail);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + sizeof tail, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    QS_CHECK_EQ_U64(a.result, QS_FILE_COMPLETE);
    QS_CHECK_EQ_U64(a.n_whole_rejected, 1); /* xRSAx */
    QS_CHECK_EQ_U64(a.n_oid_value_in_der, 1); /* the OID's value bytes inside its own DER encoding */

    const qs_hypothesis *ecdh = find_hyp(&a.m, QS_ALG_ECDH, QS_AC_API_DEPENDENCY);
    const qs_hypothesis *rsa_api = find_hyp(&a.m, QS_ALG_RSA, QS_AC_API_DEPENDENCY);
    const qs_hypothesis *rsa_impl = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
    QS_REQUIRE(ecdh && rsa_api && !rsa_impl); /* SPEC D83: no code multiplies big numbers here, so the OID makes no finding; the name does */
    uint32_t names = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++) names += a.m.ev[i].kind == QS_EV_STRING_ANSI;
    QS_CHECK_EQ_U64(names, 1);
    QS_CHECK_EQ_U64(a.m.n_hyp, 2);
    QS_CHECK_EQ_U64(ecdh->outcome, QS_OUT_UNRESOLVED); /* SPEC D82: a name that no code refers to */
    QS_CHECK_EQ_U64(rsa_api->outcome, QS_OUT_UNRESOLVED);
    for (uint32_t i = 0; i < a.m.n_hyp; i++) {
        QS_CHECK_EQ_U64(a.m.hyp[i].reach, QS_REACH_NO_REFERENCE_FOUND);
        QS_CHECK_EQ_U64(a.m.hyp[i].runtime, QS_RT_NOT_TESTED);
        QS_CHECK_EQ_U64(a.m.hyp[i].n_ev, 1);
    }
    QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 0);

    /* the report the controller would receive passes its check with the same exit class */
    qs_report_view v;
    const char *why = NULL;
    QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
    if (why) fprintf(stdout, "    why: %s\n", why);
    QS_CHECK_EQ_U64(v.exit_class, 0);
    qs_report_view_free(&v);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* sec_basic.bin: certificate entry 0 is at 0x1600, length 0x15 (header 8 bytes). A whole
 * "RSA" inside it is code-signing context: evidence yes, hypothesis no. */
static void cert_context(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("sec_basic.bin", &n);
    QS_REQUIRE(p && n >= 0x1615);
    memcpy(p + 0x1608, "\0RSA\0", 5);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    uint32_t signing = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_STRING_ANSI) {
            QS_CHECK(a.m.ev[i].flags & QS_EVF_CODE_SIGNING_CONTEXT);
            QS_CHECK_EQ_U64(a.m.ev[i].loc.file_offset, 0x1609);
            signing++;
        }
    QS_CHECK_EQ_U64(signing, 1);
    QS_CHECK_EQ_U64(a.m.n_hyp, 0);
    QS_CHECK(qs_report_exit_class(&a.m, a.result) != 1);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* T10 fuzz find (fuzz_pe): ImageBase = UINT64_MAX is a legal (hostile) header value; the
 * report must still pass the controller's check, i.e. the strict reader takes 2^64 - 1. */
static void max_u64_fields(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p && n > 0x40);
    uint32_t lfanew;
    memcpy(&lfanew, p + 0x3C, 4);
    QS_REQUIRE((size_t)lfanew + 24 + 32 <= n);
    memset(p + lfanew + 24 + 24, 0xFF, 8); /* PE32+ optional header: ImageBase at +24 */
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    QS_CHECK(strstr(js, "\"image_base\":18446744073709551615") != NULL);
    qs_report_view v;
    const char *why = NULL;
    QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
    if (why) fprintf(stdout, "    why: %s\n", why);
    else qs_report_view_free(&v);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

static void corpus(void) {
    QS_REQUIRE(setup());
    char pattern[MAX_PATH];
    _snprintf_s(pattern, sizeof pattern, _TRUNCATE, "%s/*.bin", QS_PE_TESTDATA_DIR);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    unsigned files = 0, by_result[5] = {0};
    do {
        size_t n;
        uint8_t *p = read_corpus(fd.cFileName, &n);
        QS_CHECK(p != NULL);
        if (!p) continue;
        qs_analysis a1, a2;
        char *j1 = NULL, *j2 = NULL;
        size_t l1 = 0, l2 = 0;
        int ok1 = run(p, n, QS_IMPL_SCALAR_ASM, &a1, &j1, &l1);
        int ok2 = run(p, n, QS_IMPL_SCALAR_C, &a2, &j2, &l2);
        QS_CHECK(ok1 && ok2);
        if (ok1 && ok2) {
            if (l1 != l2 || memcmp(j1, j2, l1)) {
                fprintf(stdout, "    %s: masm and c reports differ\n", fd.cFileName);
                QS_CHECK(0);
            }
            qs_report_view v;
            const char *why = NULL;
            if (qs_report_check(j1, l1, &v, &why) != 0) {
                fprintf(stdout, "    %s: report_check: %s\n", fd.cFileName, why ? why : "?");
                QS_CHECK(0);
            } else {
                QS_CHECK_EQ_U64(v.exit_class, qs_report_exit_class(&a1.m, a1.result));
                qs_report_view_free(&v);
            }
            if (a1.result >= 1 && a1.result <= 4) by_result[a1.result]++;
        }
        free(j1);
        free(j2);
        if (ok1) qs_analysis_free(&a1);
        if (ok2) qs_analysis_free(&a2);
        free(p);
        files++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    fprintf(stdout, "    %u corpus files: COMPLETE %u, PARTIAL %u, UNSUPPORTED %u, FAILED %u\n", files,
            by_result[1], by_result[2], by_result[3], by_result[4]);
    QS_CHECK(files >= 100);
    QS_CHECK_EQ_U64(by_result[4], 0); /* bytes in memory: nothing may FAIL */
}

/* Replace the first occurrence of `from` with `to` (same length) and expect a refusal. */
static int tampered_rejected(const char *js, size_t jl, const char *from, const char *to) {
    char *c = (char *)malloc(jl + 1);
    memcpy(c, js, jl + 1);
    char *at = strstr(c, from);
    int r = -2;
    if (at && strlen(from) == strlen(to)) {
        memcpy(at, to, strlen(to));
        qs_report_view v;
        const char *why = NULL;
        r = qs_report_check(c, jl, &v, &why);
        if (r == 0) qs_report_view_free(&v);
    }
    free(c);
    return r == -1;
}

static const qs_coverage *find_cov(const qs_model *m, uint16_t stage) {
    for (uint32_t i = 0; i < m->n_cov; i++)
        if (m->cov[i].stage == stage) return &m->cov[i];
    return NULL;
}

static uint32_t count_whole_rsa_api(const qs_model *m) {
    const qs_hypothesis *h = find_hyp(m, QS_ALG_RSA, QS_AC_API_DEPENDENCY);
    return h ? h->n_ev : 0;
}

/* Expectation files are written by tools/make_test_pe.py by hand, never from the parser. Each
 * "<table> status=X" line must turn into this coverage record (analyze.c cov_table):
 *   ABSENT -> ANALYZED/ABSENT, ANALYZED -> ANALYZED/NONE, PARTIAL -> PARTIAL/BUDGET_EXHAUSTED,
 *   MALFORMED -> PARTIAL/MALFORMED, UNSUPPORTED -> UNSUPPORTED/NOT_IMPLEMENTED. */
static void coverage_from_expectations(void) {
    QS_REQUIRE(setup());
    static const char *const globs[] = {"*.tables", "*.pdata", "*.security"};
    static const struct { const char *key; uint16_t stage; } K[] = {
        {"imports", QS_STAGE_IMPORTS}, {"delay", QS_STAGE_DELAY_IMPORTS}, {"bound", QS_STAGE_BOUND_IMPORTS},
        {"exports", QS_STAGE_EXPORTS}, {"pdata", QS_STAGE_PDATA}, {"security", QS_STAGE_SECURITY}};
    static const struct { const char *st; uint8_t status; uint16_t reason; } S[] = {
        {"ABSENT", QS_COV_ANALYZED, QS_CR_ABSENT}, {"ANALYZED", QS_COV_ANALYZED, QS_CR_NONE},
        {"PARTIAL", QS_COV_PARTIAL, QS_CR_BUDGET_EXHAUSTED}, {"MALFORMED", QS_COV_PARTIAL, QS_CR_MALFORMED},
        {"UNSUPPORTED", QS_COV_UNSUPPORTED, QS_CR_NOT_IMPLEMENTED}};
    unsigned checked = 0, by_st[5] = {0};
    for (int gi = 0; gi < 3; gi++) {
        char pattern[MAX_PATH];
        _snprintf_s(pattern, sizeof pattern, _TRUNCATE, "%s/%s", QS_PE_TESTDATA_DIR, globs[gi]);
        WIN32_FIND_DATAA fd;
        HANDLE h = FindFirstFileA(pattern, &fd);
        QS_REQUIRE(h != INVALID_HANDLE_VALUE);
        do {
            size_t tn;
            char *txt = (char *)read_corpus(fd.cFileName, &tn);
            QS_REQUIRE(txt);
            txt[tn] = 0;
            char bin[MAX_PATH];
            _snprintf_s(bin, sizeof bin, _TRUNCATE, "%s", fd.cFileName);
            *strrchr(bin, '.') = 0;
            strcat_s(bin, sizeof bin, ".bin");
            size_t n;
            uint8_t *p = read_corpus(bin, &n);
            QS_REQUIRE(p);
            qs_analysis a;
            char *js = NULL;
            size_t jl;
            QS_REQUIRE(run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
            for (char *line = txt; line && *line; line = strchr(line, '\n') ? strchr(line, '\n') + 1 : NULL) {
                char key[16], st[32];
                if (sscanf_s(line, "%15s status=%31[A-Z_]", key, (unsigned)sizeof key, st, (unsigned)sizeof st) != 2)
                    continue;
                for (size_t k = 0; k < sizeof K / sizeof K[0]; k++) {
                    if (strcmp(key, K[k].key) != 0) continue;
                    size_t si = 0;
                    while (si < 5 && strcmp(st, S[si].st) != 0) si++;
                    QS_REQUIRE(si < 5);
                    const qs_coverage *c = find_cov(&a.m, K[k].stage);
                    if (!c || c->status != S[si].status || c->reason != S[si].reason)
                        fprintf(stdout, "    %s: %s status=%s -> coverage %u/%u\n", bin, key, st,
                                c ? c->status : 99u, c ? c->reason : 99u);
                    QS_CHECK(c && c->status == S[si].status && c->reason == S[si].reason);
                    checked++;
                    by_st[si]++;
                }
            }
            free(js);
            qs_analysis_free(&a);
            free(p);
            free(txt);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    fprintf(stdout, "    %u table statuses checked: ABSENT %u, ANALYZED %u, PARTIAL %u, MALFORMED %u, UNSUPPORTED %u\n",
            checked, by_st[0], by_st[1], by_st[2], by_st[3], by_st[4]);
    QS_CHECK(checked >= 100);
    QS_CHECK(by_st[3] > 0); /* MALFORMED reaches the mapping; PARTIAL is covered by security_budget */
}

/* One non-zero neighbour on either side is enough to reject; a UTF-16 neighbour is 2 bytes. */
static void whole_string_edges(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p);
    static const uint8_t tail[] = {0, 0, 'x', 'R', 'S', 'A', 0,      /* bad before (ANSI)  */
                                   0, 'R', 'S', 'A', 'x', 0,         /* bad after (ANSI)   */
                                   'A', 0, 'E', 0, 'C', 0, 'D', 0, 'H', 0, 0, 0, /* UTF-16 unit "A" before */
                                   0, 0, 'E', 0, 'C', 0, 'D', 0, 'H', 0, 0, 0};  /* whole: accepted */
    memcpy(p + n, tail, sizeof tail);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + sizeof tail, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    QS_CHECK_EQ_U64(a.n_whole_rejected, 3);
    QS_CHECK_EQ_U64(count_whole_rsa_api(&a.m), 0);
    const qs_hypothesis *ecdh = find_hyp(&a.m, QS_ALG_ECDH, QS_AC_API_DEPENDENCY);
    QS_CHECK(ecdh && ecdh->n_ev == 1);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* sec_basic.bin: entry 0 = [0x1600, 0x1615), padding to 0x1618 (sec_basic.security). A match
 * starting on 0x1614 (last byte of the entry) is code-signing context; one on 0x1615 is not. */
static void signing_edges(void) {
    QS_REQUIRE(setup());
    for (int k = 0; k < 2; k++) {
        size_t n;
        uint8_t *p = read_corpus("sec_basic.bin", &n);
        QS_REQUIRE(p && n >= 0x1628);
        uint64_t at = k == 0 ? 0x1614 : 0x1615;
        p[at - 1] = 0;
        memcpy(p + at, "RSA", 3);
        p[at + 3] = 0;
        qs_analysis a;
        char *js = NULL;
        size_t jl;
        QS_REQUIRE(run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
        uint32_t found = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++)
            if (a.m.ev[i].kind == QS_EV_STRING_ANSI && a.m.ev[i].loc.file_offset == at) {
                found++;
                QS_CHECK_EQ_U64(!!(a.m.ev[i].flags & QS_EVF_CODE_SIGNING_CONTEXT), k == 0);
            }
        QS_CHECK_EQ_U64(found, 1);
        QS_CHECK_EQ_U64(count_whole_rsa_api(&a.m), k == 0 ? 0 : 1);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    /* A pattern whose bytes are the WIN_CERTIFICATE header itself matches on 0x1600, the entry's
     * first byte: code-signing context, so no hypothesis. */
    size_t n;
    uint8_t *p = read_corpus("sec_basic.bin", &n);
    QS_REQUIRE(p);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    g_run_db = &g_db_hdr;
    int ok = run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl);
    g_run_db = &g_db;
    QS_REQUIRE(ok);
    uint32_t found = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_BYTE_PATTERN) {
            found++;
            QS_CHECK_EQ_U64(a.m.ev[i].loc.file_offset, 0x1600);
            QS_CHECK(a.m.ev[i].flags & QS_EVF_CODE_SIGNING_CONTEXT);
        }
    QS_CHECK_EQ_U64(found, 1);
    QS_CHECK_EQ_U64(a.m.n_hyp, 0);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* pk_plain.bin is 0x600 bytes with an empty security slot. Append k minimal WIN_CERTIFICATE
 * entries (dwLength 8 = header only) and point the slot at them. The parser keeps at most 64
 * (pe_security.c default): 64 -> SECURITY ANALYZED, 65 -> PARTIAL(BUDGET_EXHAUSTED). */
static void security_budget(void) {
    QS_REQUIRE(setup());
    static const uint8_t hdr[8] = {8, 0, 0, 0, 0x00, 0x02, 0x02, 0x00};
    for (uint32_t k = 64; k <= 65; k++) {
        size_t n;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p && n == 0x600);
        uint8_t *q = (uint8_t *)realloc(p, n + (size_t)k * 8);
        QS_REQUIRE(q);
        p = q;
        for (uint32_t i = 0; i < k; i++) memcpy(p + n + (size_t)i * 8, hdr, 8);
        uint32_t lfanew, off = (uint32_t)n, size = k * 8;
        memcpy(&lfanew, p + 0x3C, 4);
        memcpy(p + lfanew + 24 + 112 + 4 * 8, &off, 4); /* data directory 4 (SECURITY): file offset */
        memcpy(p + lfanew + 24 + 112 + 4 * 8 + 4, &size, 4);
        qs_analysis a;
        char *js = NULL;
        size_t jl;
        QS_REQUIRE(run(p, n + (size_t)k * 8, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
        const qs_coverage *c = find_cov(&a.m, QS_STAGE_SECURITY);
        QS_REQUIRE(c);
        fprintf(stdout, "    %u entries: security %u/%u, result %u\n", k, c->status, c->reason, a.result);
        if (k == 64) QS_CHECK(c->status == QS_COV_ANALYZED && c->reason == QS_CR_NONE);
        else {
            QS_CHECK(c->status == QS_COV_PARTIAL && c->reason == QS_CR_BUDGET_EXHAUSTED);
            QS_CHECK_EQ_U64(a.result, QS_FILE_PARTIAL);
        }
        qs_report_view v;
        const char *why = NULL;
        QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
        if (!why) qs_report_view_free(&v);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* pk_upx_like.bin: SUSPECTED, HIGH_ENTROPY_EXEC in section 1 (.s1, file 0x400..0x5FF), file
 * length 0x600 (qs-pedump --packing). A match inside .s1 is IN_PACKED_REGION; one in the
 * appended overlay is not. PACKING coverage reason follows the outcome. */
static void packed_region(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_upx_like.bin", &n);
    QS_REQUIRE(p && n == 0x600);
    memcpy(p + 0x500, "\0RSA\0", 5);
    memcpy(p + n, "\0RSA\0", 5);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + 5, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    int entropy_hit = 0, in_sec = 0, in_ovl = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++) {
        const qs_evidence *e = &a.m.ev[i];
        if (e->kind == QS_EV_PACKING_INDICATOR && e->subtype == QS_PI_HIGH_ENTROPY_EXEC) entropy_hit = 1;
        if (e->kind == QS_EV_STRING_ANSI && e->loc.file_offset == 0x501) {
            in_sec = 1;
            QS_CHECK(e->flags & QS_EVF_IN_PACKED_REGION);
        }
        if (e->kind == QS_EV_STRING_ANSI && e->loc.file_offset == 0x601) {
            in_ovl = 1;
            QS_CHECK(!(e->flags & QS_EVF_IN_PACKED_REGION));
        }
    }
    QS_REQUIRE(entropy_hit); /* the 5 written bytes did not lower .s1 below the threshold */
    QS_CHECK(in_sec && in_ovl);
    const qs_coverage *c = find_cov(&a.m, QS_STAGE_PACKING);
    QS_CHECK(c && c->status == QS_COV_PARTIAL && c->reason == QS_CR_PACKED_SUSPECTED);
    free(js);
    qs_analysis_free(&a);
    free(p);

    static const struct { const char *f; uint8_t status; uint16_t reason; } X[] = {
        {"pk_opaque.bin", QS_COV_PARTIAL, QS_CR_OPAQUE}, {"pk_plain.bin", QS_COV_ANALYZED, QS_CR_NONE}};
    for (int k = 0; k < 2; k++) {
        p = read_corpus(X[k].f, &n);
        QS_REQUIRE(p);
        QS_REQUIRE(run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
        c = find_cov(&a.m, QS_STAGE_PACKING);
        QS_CHECK(c && c->status == X[k].status && c->reason == X[k].reason);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* "\0RSA" repeated: every match is whole (0 on both sides), 4 bytes apart (<= 1024 per 4 KiB
 * segment, far below the 4096-match output chunk). */
static void match_budget(void) {
    QS_REQUIRE(setup());
    const qs_scan_impl *impl;
    QS_REQUIRE(qs_select_impl(QS_IMPL_SCALAR_ASM, &impl) == QS_DONE);
    for (uint32_t extra = 0; extra < 2; extra++) {
        size_t n;
        uint8_t *base = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(base);
        uint32_t k = QS_ANALYZE_MAX_MATCHES / 2 + extra;
        size_t total = n + (size_t)k * 4 + 1 + 12 * extra;
        uint8_t *p = (uint8_t *)malloc(total);
        QS_REQUIRE(p);
        memcpy(p, base, n);
        for (uint32_t i = 0; i < k; i++) memcpy(p + n + (size_t)i * 4, "\0RSA", 4);
        memset(p + n + (size_t)k * 4, 0, 1 + 12 * (size_t)extra);
        if (extra) memcpy(p + total - 11, P_ECDH, 8);
        qs_input in;
        QS_REQUIRE(qs_input_from_memory(p, total, 0, &in) == QS_RC_OK);
        qs_analysis a;
        QS_REQUIRE(qs_analyze(&in, NULL, &g_db, impl, &a) == QS_RC_OK);
        qs_input_free(&in);
        uint32_t ecdh = 0;
        for (uint32_t h = 0; h < a.m.n_hyp; h++) ecdh += a.m.hyp[h].algorithm == QS_ALG_ECDH;
        QS_CHECK_EQ_U64(ecdh, extra);
        const qs_coverage *bs = find_cov(&a.m, QS_STAGE_BYTE_SCAN), *ss = find_cov(&a.m, QS_STAGE_STRINGS);
        QS_REQUIRE(bs && ss);
        fprintf(stdout, "    %u matches: result %u, byte scan %u/%u, rsa evidence %u\n", k, a.result, bs->status,
                bs->reason, count_whole_rsa_api(&a.m));
        if (extra == 0) {
            QS_CHECK_EQ_U64(a.result, QS_FILE_COMPLETE);
            QS_CHECK(bs->status == QS_COV_ANALYZED && ss->status == QS_COV_ANALYZED);
            QS_CHECK_EQ_U64(count_whole_rsa_api(&a.m), k);
        } else {
            QS_CHECK_EQ_U64(a.result, QS_FILE_PARTIAL);
            QS_CHECK(bs->status == QS_COV_PARTIAL && bs->reason == QS_CR_BUDGET_EXHAUSTED);
            QS_CHECK(ss->status == QS_COV_PARTIAL && ss->reason == QS_CR_BUDGET_EXHAUSTED);
            QS_CHECK_EQ_U64(count_whole_rsa_api(&a.m), QS_ANALYZE_MAX_MATCHES / 2);
        }
        qs_analysis_free(&a);
        free(p);
        free(base);
    }
}

static void failed_input(void) {
    QS_REQUIRE(setup());
    const qs_scan_impl *impl;
    QS_REQUIRE(qs_select_impl(QS_IMPL_SCALAR_ASM, &impl) == QS_DONE);
    qs_analysis a;
    QS_REQUIRE(qs_analyze(NULL, "NOT_FOUND", &g_db, impl, &a) == QS_RC_OK);
    QS_CHECK_EQ_U64(a.result, QS_FILE_FAILED);
    QS_CHECK_STR_EQ(a.reason, "NOT_FOUND");
    QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 3);
    qs_analysis_free(&a);
    QS_REQUIRE(qs_analyze(NULL, NULL, &g_db, impl, &a) == QS_RC_OK);
    QS_CHECK_STR_EQ(a.reason, "IO_ERROR");
    qs_analysis_free(&a);
}

/* clr_defs.bin: the first method body (call, ret) becomes: 0 as it is; 1 a product of 64-bit values; 2 not decodable; 3 machine code by its flags */
static void il_body(uint8_t *p, size_t n, int how) {
    static const uint8_t was[] = {0x1A, 0x28, 2, 0, 0, 6, 0x2A}, mul[] = {0x1A, 0x02, 0x6E, 0x03, 0x5A, 0x26, 0x2A};
    size_t at = 0x400;
    while (at + sizeof was < n && memcmp(p + at, was, sizeof was) != 0) at++;
    QS_REQUIRE(at + sizeof was < n);
    if (how == 1) memcpy(p + at, mul, sizeof mul);
    if (how == 2) p[at + 1] = 0x24;
    if (how == 3) {
        uint32_t rva = 0x1000 + (uint32_t)at - 0x400, v = 0;
        for (at = 0x400; at + 6 < n && (memcpy(&v, p + at, 4), v != rva); at++) {}
        QS_REQUIRE(v == rva);
        p[at + 4] |= 1;
    }
}
/* SPEC D84: identifiers alone in a .NET file are a finding only when its IL could be public-key arithmetic, or in doubt */
static void ids_need_il_math(void) {
    static const uint8_t oid[] = {0x11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x22};
    QS_REQUIRE(setup());
    for (int how = 0; how < 4; how++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("clr_defs.bin", &n);
        QS_REQUIRE(p != NULL);
        il_body(p, n, how);
        memcpy(p + n, oid, sizeof oid);
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n + sizeof oid, QS_IMPL_AUTO, &a, &js, &jl));
        QS_CHECK_EQ_U64(find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION) != NULL, how != 0);
        QS_CHECK(strstr(js, "OID 2A 86 48 86 F7 0D 01 01 01") != NULL); /* the evidence stays */
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

static void oid_value(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("clr_defs.bin", &n);
    QS_REQUIRE(p);
    il_body(p, n, 1); /* a file that could have code of it (SPEC D84) */
    /* bare value; then 06 08 + value (length byte does not match the 9-byte value): still bare */
    static const uint8_t tail[] = {0x11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x22,
                                   0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x33};
    memcpy(p + n, tail, sizeof tail);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + sizeof tail, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    QS_CHECK_EQ_U64(a.n_oid_value_in_der, 0);
    const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
    QS_REQUIRE(h);
    QS_CHECK_EQ_U64(h->n_ev, 2);
    QS_CHECK_EQ_U64(h->outcome, QS_OUT_UNRESOLVED);
    QS_CHECK_EQ_U64(h->strength, QS_STR_WEAK);
    QS_CHECK(find_hyp(&a.m, QS_ALG_RSA, QS_AC_API_DEPENDENCY) == NULL);
    QS_CHECK(strstr(js, "OID 2A 86 48 86 F7 0D 01 01 01") != NULL);
    QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 0);
    qs_report_view v;
    const char *why = NULL;
    QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
    if (!why) qs_report_view_free(&v);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D18: a Curve25519 field constant gives an UNRESOLVED IMPLEMENTATION finding under the neutral
 * label (never X25519 or ED25519, one constant alone is never SUPPORTED, SPEC D88), with BYTES evidence text. */
static void curve25519_constant(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p);
    memcpy(p + n, P_C25D, sizeof P_C25D);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + sizeof P_C25D, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_CURVE25519_UNSPECIFIED, QS_AC_IMPLEMENTATION);
    QS_REQUIRE(h);
    QS_CHECK_EQ_U64(h->n_ev, 1);
    QS_CHECK_EQ_U64(h->outcome, QS_OUT_UNRESOLVED);
    QS_CHECK_EQ_U64(h->strength, QS_STR_MODERATE);
    QS_CHECK(find_hyp(&a.m, QS_ALG_X25519, QS_AC_IMPLEMENTATION) == NULL);
    QS_CHECK(find_hyp(&a.m, QS_ALG_ED25519, QS_AC_IMPLEMENTATION) == NULL);
    QS_CHECK(strstr(js, "\"CURVE25519_UNSPECIFIED\"") != NULL);
    QS_CHECK(strstr(js, "BYTES B6 78 59 FF") != NULL);
    QS_CHECK(strstr(js, "DER B6 78") == NULL);
    QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 0);
    qs_report_view v;
    const char *why = NULL;
    QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
    if (!why) qs_report_view_free(&v);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D23: a hand-built x64 PE (layout as in tests/unit/test_code.c).
 *   .text va 1000 (file 400): 1000 69 C1 42 DB 01 00  imul eax,ecx,121666   entry point
 *                              1006 C3                 ret
 *                              1040 BA 42 DB 01 00 C3  mov edx,121666; ret  no root reaches it
 *   .data va 2000 (file 600): 42 DB 01 00 00 00 00 00  the value as data
 * Only the decoded entry instruction is evidence: one X25519 IMPLEMENTATION finding, UNRESOLVED,
 * WEAK, POTENTIALLY_REACHABLE; nothing in the API group; data bytes and undecoded code ignored. */
static uint8_t *g_pef;
static void W16(uint32_t o, uint32_t v) { uint16_t x = (uint16_t)v; memcpy(g_pef + o, &x, 2); }
static void W32(uint32_t o, uint32_t v) { memcpy(g_pef + o, &v, 4); }
static void imm_pe(uint8_t *f) {
    memset(f, 0, 0x800);
    g_pef = f;
    f[0] = 'M', f[1] = 'Z';
    W32(0x3C, 0x80);
    memcpy(f + 0x80, "PE\0\0", 4);
    uint32_t coff = 0x84, opt = coff + 20;
    W16(coff, 0x8664), W16(coff + 2, 2), W16(coff + 16, 240), W16(coff + 18, 0x0022);
    W16(opt, 0x20B);
    W32(opt + 16, 0x1000);
    W32(opt + 24, 0x40000000u), W32(opt + 28, 1); /* ImageBase 0x140000000 */
    W32(opt + 32, 0x1000), W32(opt + 36, 0x200), W32(opt + 56, 0x3000), W32(opt + 60, 0x400), W32(opt + 108, 16);
    static const struct { const char *n; uint32_t va, raw, ch; } sec[2] = {{".text", 0x1000, 0x400, 0x60000020u},
                                                                          {".data", 0x2000, 0x600, 0xC0000040u}};
    for (int i = 0; i < 2; i++) {
        uint32_t t = opt + 240 + 40u * (uint32_t)i;
        memcpy(f + t, sec[i].n, strlen(sec[i].n));
        W32(t + 8, 0x200), W32(t + 12, sec[i].va), W32(t + 16, 0x200), W32(t + 20, sec[i].raw), W32(t + 36, sec[i].ch);
    }
    memset(f + 0x400, 0xCC, 0x200);
    static const uint8_t c1000[] = {0x69, 0xC1, 0x42, 0xDB, 0x01, 0x00, 0xC3}, c1040[] = {0xBA, 0x42, 0xDB, 0x01, 0x00, 0xC3};
    memcpy(f + 0x400, c1000, sizeof c1000);
    memcpy(f + 0x440, c1040, sizeof c1040);
    memcpy(f + 0x600, P_IMM, sizeof P_IMM);
}

static void immediate_operand(void) {
    QS_REQUIRE(setup());
    static uint8_t f[0x800];
    imm_pe(f);
    for (int impl = 0; impl < 2; impl++) {
        qs_analysis a;
        char *js = NULL;
        size_t jl;
        QS_REQUIRE(run(f, sizeof f, impl ? QS_IMPL_SCALAR_ASM : QS_IMPL_SCALAR_C, &a, &js, &jl));
        QS_CHECK_EQ_U64(a.result, QS_FILE_COMPLETE);
        QS_CHECK_EQ_U64(a.n_imm_watch, 1);
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_X25519, QS_AC_IMPLEMENTATION);
        QS_REQUIRE(h);
        QS_CHECK_EQ_U64(h->n_ev, 1);
        QS_CHECK_EQ_U64(h->outcome, QS_OUT_UNRESOLVED);
        QS_CHECK_EQ_U64(h->strength, QS_STR_WEAK);
        QS_CHECK_EQ_U64(h->reach, QS_REACH_POTENTIALLY_REACHABLE);
        QS_CHECK(find_hyp(&a.m, QS_ALG_X25519, QS_AC_API_DEPENDENCY) == NULL);
        uint32_t n_imm = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) {
            const qs_evidence *e = &a.m.ev[i];
            if (e->kind != QS_EV_CODE_IMMEDIATE) continue;
            n_imm++;
            QS_CHECK_EQ_U64(e->loc.rva, 0x1000);
            QS_CHECK_EQ_U64(e->loc.file_offset, 0x400);
            QS_CHECK_EQ_U64(e->length, 6);
            QS_CHECK_EQ_U64(e->rule_id, 70);
            QS_CHECK(e->flags & QS_EVF_DECODED_FROM_ENTRY);
        }
        QS_CHECK_EQ_U64(n_imm, 1);
        QS_CHECK(strstr(js, "\"CODE_IMMEDIATE\"") != NULL);
        QS_CHECK(strstr(js, "immediate 121666 (4-byte operand at instruction +2)") != NULL);
        QS_CHECK(strstr(js, "\"DECODED_FROM_ENTRY_ROOT\"") != NULL);
        QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 0);
        qs_report_view v;
        const char *why = NULL;
        QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
        if (!why) qs_report_view_free(&v);
        free(js);
        qs_analysis_free(&a);
    }
    /* the entry instruction made unreachable (entry = ret): no evidence, no finding */
    f[0x400] = 0xC3;
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(f, sizeof f, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    QS_CHECK(find_hyp(&a.m, QS_ALG_X25519, QS_AC_IMPLEMENTATION) == NULL);
    QS_CHECK(strstr(js, "CODE_IMMEDIATE") == NULL);
    free(js);
    qs_analysis_free(&a);
}

static void check_rejects(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p);
    /* an RSA-2048 key as a CNG blob: a SUPPORTED finding */
    static uint8_t tail[27 + 256] = {'R', 'S', 'A', '1', 0, 8, 0, 0, 3, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1};
    for (int i = 0; i < 256; i++) tail[27 + i] = (uint8_t)(0xC1 + i * 37) | (i == 0 ? 0x80 : 0) | (i == 255);
    memcpy(p + n, tail, sizeof tail);
    qs_analysis a;
    char *js = NULL;
    size_t jl;
    QS_REQUIRE(run(p, n + sizeof tail, QS_IMPL_SCALAR_ASM, &a, &js, &jl));
    qs_report_view v;
    const char *why = NULL;
    QS_REQUIRE(qs_report_check(js, jl, &v, &why) == 0);
    qs_report_view_free(&v);
    /* a worker that lies about its exit class, result or outcome is caught */
    QS_CHECK(tampered_rejected(js, jl, "\"exit_class\":1", "\"exit_class\":0"));
    QS_CHECK(tampered_rejected(js, jl, "\"SUPPORTED\"", "\"SUPPORTEX\""));
    QS_CHECK(tampered_rejected(js, jl, "\"COMPLETE\"", "\"COMPLETX\""));
    QS_CHECK(tampered_rejected(js, jl, "{\"schema\"", "[\"schema\""));
    /* truncations never pass */
    unsigned cut_ok = 0;
    for (size_t k = 0; k < jl; k++) {
        if (qs_report_check(js, k, &v, &why) == 0) {
            cut_ok++;
            qs_report_view_free(&v);
        }
    }
    QS_CHECK_EQ_U64(cut_ok, 0);
    fprintf(stdout, "    %zu truncations refused\n", jl);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D54: a function named in the Go function table is code of the program */
static void go_functions(void) {
    size_t n;
    uint8_t *p = read_corpus("pk_go.bin", &n);
    QS_REQUIRE(p);
    qs_analysis a;
    char *js;
    size_t jl;
    g_run_db = &g_db_sym;
    int ran = run(p, n, QS_IMPL_SCALAR_ASM, &a, &js, &jl);
    g_run_db = &g_db;
    QS_REQUIRE(ran);
    int rsa = 0, ecdh = 0, other = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_GO_FUNCTION) {
            rsa += a.m.ev[i].loc.rva == 0x1020 && a.m.ev[i].length == 1;
            ecdh += a.m.ev[i].loc.rva == 0x1040 && a.m.ev[i].length == 1;
            other++;
        }
    QS_CHECK(rsa == 1 && ecdh == 1 && other == 2);
    rsa = ecdh = 0;
    for (uint32_t i = 0; i < a.m.n_hyp; i++) {
        const qs_hypothesis *h = &a.m.hyp[i];
        QS_CHECK(h->asset_class == QS_AC_IMPLEMENTATION && h->outcome == QS_OUT_SUPPORTED && h->reach == QS_REACH_REFERENCED);
        rsa += h->algorithm == QS_ALG_RSA, ecdh += h->algorithm == QS_ALG_ECDH;
    }
    QS_CHECK(rsa == 1 && ecdh == 1 && a.m.n_hyp == 2);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D34: function names in the import and export tables. Exact and case-sensitive; exported data is not
 * a function; a forwarder is a dependency, an exported function an implementation. */
static void symbol_names(void) {
    static const struct { const char *file, *text; uint16_t alg; uint8_t ac; uint16_t kind; uint32_t rva, len; int reach; } X[] = {
        {"tbl_exp_basic.bin", "Alpha", QS_ALG_ECDSA, QS_AC_IMPLEMENTATION, QS_EV_EXPORT, 0x1010, 1, QS_REACH_POTENTIALLY_REACHABLE},
        {"tbl_exp_basic.bin", "Beta -> NTDLL.RtlFoo", QS_ALG_DSA, QS_AC_API_DEPENDENCY, QS_EV_FORWARDER, 0, 4, -1},
        {"tbl_imp32.bin", "CreateFileW from KERNEL32.dll", QS_ALG_ED25519, QS_AC_API_DEPENDENCY, QS_EV_IMPORT, 0x2200, 4, -1},
        {"tbl_imp32.bin", "BCryptSignHash from bcrypt.dll", QS_ALG_X25519, QS_AC_API_DEPENDENCY, QS_EV_DELAY_IMPORT, 0x2280, 4, -1},
    };
    QS_REQUIRE(setup());
    g_run_db = &g_db_sym;
    for (int i = 0; i < 4; i++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus(X[i].file, &n);
        QS_REQUIRE(p != NULL);
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        QS_CHECK_EQ_U64(a.m.n_hyp, 2);
        int seen = 0;
        for (uint32_t h = 0; h < a.m.n_hyp; h++) {
            if (a.m.hyp[h].algorithm != X[i].alg) continue;
            seen++;
            QS_CHECK(a.m.hyp[h].asset_class == X[i].ac && a.m.hyp[h].outcome == QS_OUT_SUPPORTED && a.m.hyp[h].n_ev == 1);
            if (X[i].reach >= 0) QS_CHECK(a.m.hyp[h].reach == X[i].reach);
            const qs_evidence *e = &a.m.ev[a.m.hyp_ev[a.m.hyp[h].first_ev]];
            QS_CHECK(e->kind == X[i].kind && e->length == X[i].len);
            if (X[i].rva) QS_CHECK_EQ_U64(e->loc.rva, X[i].rva);
        }
        QS_CHECK_EQ_U64(seen, 1);
        char want[96];
        snprintf(want, sizeof want, "\"%s\"", X[i].text);
        QS_CHECK(strstr(js, want) != NULL);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}

/* SPEC D35, D82: L"DH" alone is a finding only next to a CNG import (tbl_imp32 delay-loads bcrypt.dll) and the name
 * of a function that agrees on keys */
static void two_letter_name(void) {
    static const uint8_t tail[] = {0, 0, 'D', 0, 'H', 0, 0, 0};
    static const struct { const char *file, *fn; uint32_t hyp; } T[] = {
        {"clr_basic.bin", "BCryptSecretAgreement", 0}, {"tbl_imp32.bin", "x", 0}, {"tbl_imp32.bin", "BCryptSignHash", 0},
        {"tbl_imp32.bin", "BCryptSecretAgreement", 1}, {"tbl_imp32.bin", "BCryptSecretAgreementX", 0}, {"tbl_imp32.bin", "NCryptImportKey", 1}};
    QS_REQUIRE(setup());
    g_run_db = &g_db_dh;
    for (int k = 0; k < 6; k++) {
        size_t n = 0, jl = 0, l = strlen(T[k].fn) + 1;
        uint8_t *p = read_corpus(T[k].file, &n);
        QS_REQUIRE(p != NULL);
        memcpy(p + n, tail, sizeof tail);
        memcpy(p + n + sizeof tail, T[k].fn, l);
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n + sizeof tail + l, QS_IMPL_AUTO, &a, &js, &jl));
        uint32_t ev = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) ev += a.m.ev[i].kind == QS_EV_STRING_UTF16;
        QS_CHECK_EQ_U64(ev, 1);
        QS_CHECK_EQ_U64(a.m.n_hyp, T[k].hyp);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}

/* SPEC D82: a name is clear evidence only with a function that uses such keys (clr_defs.bin: .NET, no references) */
static void names_need_functions(void) {
    static const uint8_t name[] = {0, 0, 'E', 0, 'C', 0, 'D', 0, 'H', 0, 0, 0};
    static const struct { const char *fn; uint32_t outcome; } T[] = { /* the last: native code without a reference to the name */
        {"", QS_OUT_UNRESOLVED}, {"BCryptOpenAlgorithmProvider", QS_OUT_UNRESOLVED}, {"NCryptSignHash", QS_OUT_UNRESOLVED}, {"NCryptDecrypt", QS_OUT_UNRESOLVED},
        {"NCryptSecretAgreement", QS_OUT_SUPPORTED}, {"BCryptGenerateKeyPair", QS_OUT_SUPPORTED}, {"CryptGenKey", QS_OUT_SUPPORTED},
        {"GetSecretAgreementInterface", QS_OUT_SUPPORTED}, {"GetSignatureInterface", QS_OUT_UNRESOLVED}, {"NCryptSecretAgreement", QS_OUT_UNRESOLVED}};
    QS_REQUIRE(setup());
    for (int k = 0; k < 10; k++) {
        size_t n = 0, jl = 0, l = strlen(T[k].fn) + 1;
        uint8_t *p = read_corpus(k == 9 ? "pk_plain.bin" : "clr_defs.bin", &n);
        QS_REQUIRE(p != NULL);
        memcpy(p + n, name, sizeof name);
        memcpy(p + n + sizeof name, T[k].fn, l);
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n + sizeof name + l, QS_IMPL_AUTO, &a, &js, &jl));
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_ECDH, QS_AC_API_DEPENDENCY);
        QS_REQUIRE(h != NULL);
        QS_CHECK_EQ_U64(h->outcome, T[k].outcome);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* SPEC D82: identifiers in a certificate or in the signature of a file carried inside are not code of this program */
static void ids_in_objects(void) {
    static const uint8_t sig[] = {0x30, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x81, 0xF2,
                                  0x30, 0x81, 0xEF, 0x02, 0x01, 0x01, 0x31, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                                  0x04, 0x02, 0x01, 0x05, 0x00, 0x30, 0x20, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};
    QS_REQUIRE(setup());
    for (int k = 0; k < 4; k++) { /* 0: certificates; 1: and a bare OID; 2: a signature with an OID; 3: an OID right behind it */
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("clr_defs.bin", &n), *q = NULL;
        QS_REQUIRE(p != NULL);
        il_body(p, n, 1); /* a file that could have code of it (SPEC D84) */
        if (k < 2) { /* the certificates as data of the program */
            size_t kn = 0;
            uint8_t *c = read_corpus("key_rsa.bin", &kn);
            QS_REQUIRE(c != NULL && (q = (uint8_t *)realloc(p, n + kn + 4096)) != NULL);
            p = q, memcpy(p + n, c, kn), n += kn;
            free(c);
        }
        size_t len = n;
        memset(p + n, 0, 320); /* read_corpus leaves room */
        if (k == 1) memcpy(p + n + 8, P_OID, sizeof P_OID), len = n + 64;
        if (k >= 2) {
            memcpy(p + n, sig, sizeof sig);
            memcpy(p + n + (k == 2 ? 200 : 260), P_OID, sizeof P_OID);
            len = n + 320;
        }
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, len, QS_IMPL_AUTO, &a, &js, &jl));
        uint32_t oids = 0, sign = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++)
            if (a.m.ev[i].kind == QS_EV_BYTE_PATTERN) oids++, sign += (a.m.ev[i].flags & QS_EVF_CODE_SIGNING_CONTEXT) != 0;
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
        QS_CHECK(oids > 0); /* the evidence stays */
        QS_CHECK_EQ_U64(sign, k == 2);
        if (k == 1 || k == 3) QS_CHECK(h != NULL && h->n_ev == 1);
        else QS_CHECK(h == NULL);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* SPEC D83: an identifier alone, with or without a reference to it, code that multiplies big numbers, and a name */
static void ids_need_math(void) {
    static const uint8_t lea[] = {0x48, 0x8D, 0x05, 0xF9, 0, 0, 0}, loop[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6, 0xC3};
    static const struct { uint8_t ref, math, name, impl, api; } T[] = {
        {0, 0, 0, 0, 0}, {1, 0, 0, 1, 0}, {1, 0, 1, 0, 1}, {0, 1, 0, 1, 0}, {0, 0, 1, 0, 1}, {1, 1, 1, 1, 0}, {1, 1, 0, 1, 0},
        {2, 0, 0, 1, 0}}; /* 2: 8 KB of code of which almost nothing was decoded, no reference */
    QS_REQUIRE(setup());
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400; /* .text and the entry point, RVA 0x1000 */
        if (T[k].ref == 1) memcpy(c, lea, sizeof lea), c += sizeof lea;
        if (T[k].math) memcpy(c, loop, sizeof loop);
        else *c = 0xC3;
        memcpy(p + 0x500, P_OID, sizeof P_OID);
        if (T[k].ref == 2) {
            uint8_t *q = (uint8_t *)realloc(p, 0x2400 + 64);
            QS_REQUIRE(q != NULL);
            p = q, memset(p + n, 0, 0x2400 - n), n = 0x2400;
            uint32_t pe, size = 0x2000, image = 0x3000;
            memcpy(&pe, p + 60, 4);
            uint8_t *sec = p + pe + 24 + (p[pe + 20] | p[pe + 21] << 8);
            memcpy(sec + 8, &size, 4), memcpy(sec + 16, &size, 4), memcpy(p + pe + 24 + 56, &image, 4);
        }
        if (T[k].name) memcpy(p + n, "\0RSA", 5), n += 5;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        QS_CHECK_EQ_U64(find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION) != NULL, T[k].impl);
        QS_CHECK_EQ_U64(find_hyp(&a.m, QS_ALG_RSA, QS_AC_API_DEPENDENCY) != NULL, T[k].api);
        uint32_t ids = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) ids += a.m.ev[i].kind == QS_EV_BYTE_PATTERN && a.m.ev[i].loc.file_offset == 0x500;
        QS_CHECK_EQ_U64(ids, 1); /* the evidence stays */
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* SPEC D85: 01 FF FF.. alone is a finding only with the 01 as the second byte, next to big-number code, or with other evidence */
static void padding_alone(void) {
    static const uint8_t one[] = {0xC6, 0x03, 1}, head[] = {0xC6, 0x43, 1, 1}, fill[] = {0xBA, 0xFF, 0, 0, 0, 0xE8, 0x10, 0, 0, 0}, loop[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6, 0xC3};
    static const struct { uint8_t head, math, oid, found; } T[] = {{0, 0, 0, 0}, {1, 0, 0, 0}, {0, 1, 0, 0}, {1, 1, 0, 1}, {0, 1, 1, 1}, {1, 1, 1, 1}};
    QS_REQUIRE(setup());
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        if (T[k].head) memcpy(c, head, sizeof head), c += sizeof head;
        else memcpy(c, one, sizeof one), c += sizeof one;
        memcpy(c, fill, sizeof fill), c += sizeof fill;
        if (T[k].math) memcpy(c, loop, sizeof loop), c += sizeof loop;
        *c = 0xC3;
        if (T[k].oid) memcpy(p + 0x500, P_OID, sizeof P_OID);
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        uint32_t pads = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) pads += a.m.ev[i].rule_id == 1012;
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
        if (pads != T[k].math || (h != NULL) != T[k].found) printf("  case %u: padding %u, finding %d\n", (unsigned)k, pads, h != NULL);
        QS_CHECK_EQ_U64(pads, T[k].math); /* the evidence stays */
        QS_CHECK_EQ_U64(h != NULL, T[k].found);
        if (h) QS_CHECK_EQ_U64(h->outcome, QS_OUT_UNRESOLVED);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

/* SPEC D86: RSA block code counts only in a file with big-number code; two different shapes with it are clear evidence */
static void block_code(void) {
    static const uint8_t wr[] = {0xC6, 0, 0, 0xC6, 0x40, 1, 2, 0x48, 0x8D, 0x48, 2, 0x48, 0x83, 0xEF, 3}, pss[] = {0xC6, 0x44, 1, 0xFF, 0xBC, 0xB8, 0xFF, 0, 0, 0, 0xD3, 0xE8},
        oid[] = {0x3D, 0x8D, 0xBB, 1, 0, 0x83, 0x79, 4, 1, 0x83, 0x79, 8, 1}, loop[] = {0x48, 0xF7, 0xE3, 0x48, 0x83, 0xD3, 0, 0x48, 0x83, 0xD1, 0, 0x75, 0xF3},
        words[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6}; /* math 2: a loop, too little for a region */
    static const struct { uint8_t wr, pss, oid, math, ev, out; } T[] = {{1, 0, 0, 0, 0, 0}, {1, 1, 1, 0, 0, 0}, {0, 0, 0, 1, 0, 0}, {1, 0, 0, 1, 1, 1}, {0, 1, 0, 1, 1, 1}, {0, 0, 1, 1, 1, 1}, {1, 0, 1, 1, 2, 1}, {1, 1, 0, 1, 2, 2}, {0, 0, 1, 2, 0, 0}, {1, 1, 0, 2, 2, 2}};
    QS_REQUIRE(setup());
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        if (T[k].wr) memcpy(c, wr, sizeof wr), c += sizeof wr;
        if (T[k].pss) memcpy(c, pss, sizeof pss), c += sizeof pss;
        if (T[k].oid) memcpy(c, oid, sizeof oid), c += sizeof oid;
        if (T[k].math == 1) memcpy(c, loop, sizeof loop), c += sizeof loop;
        if (T[k].math == 2) memcpy(c, words, sizeof words), c += sizeof words;
        *c = 0xC3;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        uint32_t ev = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) {
            const qs_evidence *e = &a.m.ev[i];
            if (e->rule_id != 1012 || e->rule_version != 2) continue;
            ev++;
            QS_CHECK((e->flags & QS_EVF_DECODED_FROM_ENTRY) && e->length >= 4 && e->length <= 5); /* the instruction itself */
        }
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
        uint32_t out = !h ? 0 : h->outcome == QS_OUT_SUPPORTED ? 2 : 1;
        if (ev != T[k].ev || out != T[k].out) printf("  case %u: evidence %u, outcome %u\n", (unsigned)k, ev, out);
        QS_CHECK_EQ_U64(ev, T[k].ev);
        QS_CHECK_EQ_U64(out, T[k].out);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
}

static uint8_t *lea(uint8_t *c, const uint8_t *p, uint32_t to) { /* LEA RAX, [RIP + d] to the file offset */
    const int32_t d = (int32_t)(to - (uint32_t)(c - p) - 7);
    c[0] = 0x48, c[1] = 0x8D, c[2] = 0x05;
    memcpy(c + 3, &d, 4);
    return c + 7;
}

/* SPEC D88: numbers of one curve in a form that only calculating needs. Item: form (l words lowest first, b bytes highest first,
 * h text, m 51-bit limbs, p as is), capital when code refers to it, then the id. math as in block_code. table: a relocated pointer
 * to the first number; code refers to the byte table - 1 before it, 999 to nothing. */
static void curve_numbers(void) {
    static const uint8_t loop[] = {0x48, 0xF7, 0xE3, 0x48, 0x83, 0xD3, 0, 0x48, 0x83, 0xD1, 0, 0x75, 0xF3}, words[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6},
        imul[] = {0x69, 0xC1, 0x42, 0xDB, 1, 0};
    static const struct { const char *items; uint8_t math, imm; uint16_t alg; uint8_t out; uint16_t table; } T[] = {
#define EC QS_ALG_EC_UNSPECIFIED
#define ED QS_ALG_CURVE25519_UNSPECIFIED
        {"L2015 l2016", 1, 0, EC, 2}, {"l2015 L2016", 1, 0, EC, 2}, {"l2015 l2016", 1, 0, EC, 1}, {"L2015 l2016", 0, 0, EC, 1}, {"L2015 l2016", 2, 0, EC, 2}, /* used, and with multiplications */
        {"L2015", 1, 0, EC, 1}, {"L2015 L2015", 1, 0, EC, 1}, {"L2015 L2026", 1, 0, EC, 1}, {"L2015 L2011", 1, 0, EC, 2}, {"L2015 B2011", 1, 0, EC, 1}, /* two numbers of one curve */
        {"B2015 B2016", 1, 0, EC, 1}, {"H2015 H2016", 1, 0, EC, 1}, {"M2011 m2012", 1, 0, EC, 2}, {"L2011 L2012", 1, 0, EC, 1}, {"L2015 L2092", 1, 0, EC, 1},
        {"L2013 l2014 l2012", 1, 0, EC, 2}, {"L2013 l2014 l2011", 1, 0, EC, 2}, {"L2013 l2014", 1, 0, EC, 1}, {"L2013 l2012 l2011", 1, 0, EC, 1}, {"L2023 l2014 l2012", 1, 0, EC, 1},
        {"l2013 l2014 l2012", 1, 0, EC, 1}, {"L2013 l2014 l2012", 2, 0, EC, 1}, {"B2013 B2014 B2012", 1, 0, EC, 2}, {"B2013 B2014 b2012", 1, 0, EC, 1}, {"B2013 b2014 B2012", 1, 0, EC, 1}, {"B2013 B2014", 1, 0, EC, 1}, {"B2013 B2014 B2022", 1, 0, EC, 1}, {"B2013 B2014 B2012", 2, 0, EC, 1}, {"B2013 B2014 B2012", 0, 0, EC, 1},
        {"L2092 l2095", 1, 0, ED, 2}, {"P403 l2095", 1, 0, ED, 2}, {"P403 L2092", 1, 0, ED, 1}, {"P403 l2091", 2, 0, ED, 2}, {"L2091", 1, 0, ED, 1}, {"M2091", 1, 0, ED, 1},
        {"L2095 l2091", 1, 0, ED, 2}, {"B2092 B2095", 1, 0, ED, 1}, {"P403", 1, 1, ED, 2}, {"P403", 1, 0, ED, 1}, {"L2091", 1, 1, ED, 1}, {"P403", 0, 1, ED, 1},
        {"P403", 1, 1, QS_ALG_X25519, 2}, {"p403", 1, 1, QS_ALG_X25519, 2}, {"p403", 2, 1, QS_ALG_X25519, 1}, {"p403", 0, 1, QS_ALG_X25519, 1}, {"L2091", 1, 1, QS_ALG_X25519, 2}, {"L2015 l2016", 1, 1, QS_ALG_X25519, 2}, /* SPEC D90 */
        {"P403 l2095", 1, 0, QS_ALG_X25519, 0},
        {"L2151 P421", 1, 0, QS_ALG_ED448, 2}, {"L2151 p421", 1, 0, QS_ALG_ED448, 1}, {"l2151 P421", 1, 0, QS_ALG_ED448, 1}, {"L2151 P421", 2, 0, QS_ALG_ED448, 1}, {"L2151", 1, 0, QS_ALG_ED448, 1},
        {"L2092 l2094", 1, 0, ED, 2}, {"P403 P404", 1, 0, ED, 2}, {"M2091", 1, 1, ED, 1}, {"L2015", 1, 1, EC, 1}, {"L2015 L2092 l2095", 1, 0, EC, 1},
        {"l2015 l2016", 1, 0, EC, 2, 1}, {"l2015 l2016", 1, 0, EC, 2, 256}, {"l2015 l2016", 1, 0, EC, 1, 257}, {"l2015 l2016", 1, 0, EC, 1, 999}, {"l2015 l2016", 1, 0, EC, 2, 508}, {"l2015 l2016", 1, 0, EC, 2, 501}, {"l2015 l2016", 1, 0, EC, 1, 509}, /* code uses the start of a record, 8, 1, 9 bytes before (SPEC D90) */
        {"L2101", 1, 0, QS_ALG_FFDH, 1}};
#undef EC
#undef ED
    QS_REQUIRE(setup());
    g_run_db = &g_db_curve;
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        uint32_t at = 0x460;
        for (const char *s = T[k].items; *s; s += *s == ' ') {
            const char form = (char)(*s | 0x20);
            const int used = *s < 'a';
            char *end;
            uint32_t id = strtoul(s + 1, &end, 10), len = 32;
            uint8_t v[32], out[QS_NUM_MAX_PATTERN];
            s = end;
            cv_number(id, v);
            memcpy(out, v, 32);
            if (form == 'l') len = qs_num_layout(v, 32, 1, 0, QS_NUM_LE, out);
            if (form == 'h') len = qs_num_layout(v, 32, 1, 0, QS_NUM_HEX_UPPER, out);
            if (form == 'm') len = qs_num_layout(v, 32, 1, 8, 51, out);
            QS_REQUIRE(len >= 32 && at + len <= 0x600);
            memcpy(p + at, out, len);
            if (used) {
                const int32_t d = (int32_t)(at - (uint32_t)(c - p) - 7);
                c[0] = 0x48, c[1] = 0x8D, c[2] = 0x05;
                memcpy(c + 3, &d, 4), c += 7;
            }
            at += (len + 15) & ~15u;
        }
        if (T[k].table > 500 && T[k].table < 510) c = lea(c, p, 0x460 - (T[k].table - 500u));
        else if (T[k].table) {
            const uint64_t va = 0x140001060;
            const uint32_t slot = 0x5D0, dir[2] = {0x11E0, 12}, block[3] = {0x1000, 12, 0xA1D0}; /* DIR64 at 11D0 */
            QS_REQUIRE(at <= slot - 256);
            memcpy(p + slot, &va, 8), memcpy(p + 0x130, dir, 8), memcpy(p + 0x5E0, block, 12);
            if (T[k].table != 999) {
                const int32_t d = (int32_t)(slot + 1 - T[k].table - (uint32_t)(c - p) - 7);
                c[0] = 0x48, c[1] = 0x8D, c[2] = 0x05;
                memcpy(c + 3, &d, 4), c += 7;
            }
        }
        if (T[k].imm) memcpy(c, imul, sizeof imul), c += sizeof imul;
        if (T[k].math == 1) memcpy(c, loop, sizeof loop), c += sizeof loop;
        if (T[k].math == 2) memcpy(c, words, sizeof words), c += sizeof words;
        *c = 0xC3;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        const qs_hypothesis *h = find_hyp(&a.m, T[k].alg, QS_AC_IMPLEMENTATION);
        const uint32_t out = !h ? 0 : h->outcome == QS_OUT_SUPPORTED ? 2 : 1;
        if (out != T[k].out) printf("  case %u (%s): outcome %u\n", (unsigned)k, T[k].items, out);
        QS_CHECK_EQ_U64(out, T[k].out);
        if (out == 2) QS_CHECK(h->strength >= QS_STR_MODERATE);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}


/* SPEC D89: a prime that only DH uses. size: from its first byte to the last byte of the pattern; via: 1 code refers to it, 2 to a
 * table with a pointer to it, 3 to a table of pointers to such a table; back: how far before that place; be: highest byte first */
static void dh_prime_numbers(void) {
    static const uint8_t loop[] = {0x48, 0xF7, 0xE3, 0x48, 0x83, 0xD3, 0, 0x48, 0x83, 0xD1, 0, 0x75, 0xF3}, words[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6};
    static const struct { uint16_t size, back; uint8_t via, math, be, out; } T[] = {
        {256, 0, 1, 1, 0, 2}, {384, 0, 1, 1, 0, 2}, {256, 0, 0, 1, 0, 1}, {256, 0, 1, 0, 0, 1}, {256, 0, 1, 2, 0, 1}, {256, 0, 1, 1, 1, 1}, /* used, with big-number code, lowest first */
        {256, 1, 1, 1, 0, 1}, {255, 0, 1, 1, 0, 1}, {248, 0, 1, 1, 0, 1}, {264, 0, 1, 1, 0, 1}, {32, 0, 1, 1, 0, 1}, /* its very first byte */
        {256, 0, 2, 1, 0, 2}, {256, 255, 2, 1, 0, 2}, {256, 256, 2, 1, 0, 1}, {256, 0, 3, 1, 0, 2}, {256, 300, 3, 1, 0, 2}, {256, 0, 3, 0, 0, 1}, {256, 0, 4, 1, 0, 1}};
    QS_REQUIRE(setup());
    g_run_db = &g_db_use;
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n), v[32], out[QS_NUM_MAX_PATTERN];
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        const uint32_t end = 0x5C0, first = end - T[k].size, A = 0x5C8, B = 0x5D0;
        cv_number(2101, v);
        memcpy(out, v, 32);
        if (!T[k].be) QS_REQUIRE(qs_num_layout(v, 32, 1, 0, QS_NUM_LE, out) == 32);
        memcpy(p + end - 32, out, 32);
        if (T[k].via > 1) {
            const uint64_t to_number = 0x140001000 + first - 0x400, to_record = 0x140001000 + A - 0x400;
            const uint32_t dir[2] = {0x11E0, 12}, block[3] = {0x1000, 12, (0xA000u | (A - 0x400)) | (T[k].via > 2 ? (0xA000u | (B - 0x400)) << 16 : 0)};
            memcpy(p + A, &to_number, 8);
            if (T[k].via > 2) memcpy(p + B, &to_record, 8);
            memcpy(p + 0x130, dir, 8), memcpy(p + 0x5E0, block, 12);
        }
        if (T[k].via == 1) c = lea(c, p, first - T[k].back);
        if (T[k].via == 2) c = lea(c, p, A - T[k].back);
        if (T[k].via == 3) c = lea(c, p, B - T[k].back);
        if (T[k].math == 1) memcpy(c, loop, sizeof loop), c += sizeof loop;
        if (T[k].math == 2) memcpy(c, words, sizeof words), c += sizeof words;
        *c = 0xC3;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_FFDH, QS_AC_IMPLEMENTATION);
        const uint32_t o = !h ? 0 : h->outcome == QS_OUT_SUPPORTED ? 2 : 1;
        if (o != T[k].out) printf("  case %u: outcome %u\n", (unsigned)k, o);
        QS_CHECK_EQ_U64(o, T[k].out);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}

/* SPEC D89: one shape of RSA block code is clear evidence with a DigestInfo prefix or an OID of RSA that code uses. di, id: 0 not in the
 * file, 1 there, 2 used by code */
static void block_code_and_numbers(void) {
    static const uint8_t wr[] = {0xC6, 0, 0, 0xC6, 0x40, 1, 2, 0x48, 0x8D, 0x48, 2, 0x48, 0x83, 0xEF, 3}, pss[] = {0xC6, 0x44, 1, 0xFF, 0xBC, 0xB8, 0xFF, 0, 0, 0, 0xD3, 0xE8},
        fill[] = {0xC6, 0x43, 1, 1, 0xBA, 0xFF, 0, 0, 0, 0xE8, 0x10, 0, 0, 0}, loop[] = {0x48, 0xF7, 0xE3, 0x48, 0x83, 0xD3, 0, 0x48, 0x83, 0xD1, 0, 0x75, 0xF3}, words[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6};
    static const struct { char shape; uint8_t di, id, math, out; } T[] = {
        {'w', 2, 0, 1, 2}, {'w', 1, 0, 1, 1}, {'w', 0, 2, 1, 2}, {'w', 0, 1, 1, 1}, {'w', 0, 0, 1, 1}, {'w', 2, 0, 2, 2}, {'w', 2, 2, 0, 1}, {'w', 0, 2, 2, 2}, {'W', 0, 0, 1, 2}, {'W', 0, 0, 2, 2}, {'W', 0, 0, 0, 0}, {'D', 0, 0, 1, 1}, {'P', 0, 0, 1, 1}, {'f', 0, 0, 1, 1},
        {'p', 2, 0, 1, 2}, {'p', 0, 2, 1, 1}, {'p', 1, 1, 1, 1}, {'f', 2, 0, 1, 2}, {'f', 1, 0, 1, 1}, {'f', 0, 2, 1, 1}, {'f', 2, 0, 2, 1}, {'-', 2, 2, 1, 1}, {'-', 2, 0, 1, 1}};
    QS_REQUIRE(setup());
    g_run_db = &g_db_use;
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        uint8_t v[32], prime[QS_NUM_MAX_PATTERN];
        cv_number(2101, v);
        QS_REQUIRE(qs_num_layout(v, 32, 1, 0, QS_NUM_LE, prime) == 32);
        memcpy(p + 0x580, prime, 32); /* not used by code: stays possible, whatever RSA is */
        if (T[k].di) memcpy(p + 0x500, P_DI, sizeof P_DI);
        if (T[k].id) memcpy(p + 0x540, P_OID + 2, sizeof P_OID - 2);
        if (T[k].di == 2) c = lea(c, p, 0x500);
        if (T[k].id == 2) c = lea(c, p, 0x540);
        if (T[k].shape == 'w' || T[k].shape == 'W' || T[k].shape == 'D') memcpy(c, wr, sizeof wr), c += sizeof wr;
        if (T[k].shape == 'D') memset(c, 0x90, 80), c += 80; /* too far apart */
        if (T[k].shape == 'p' || T[k].shape == 'P') memcpy(c, pss, sizeof pss), c += sizeof pss;
        if (T[k].shape == 'f' || strchr("WDP", T[k].shape)) memcpy(c, fill, sizeof fill), c += sizeof fill;
        if (T[k].math == 1) memcpy(c, loop, sizeof loop), c += sizeof loop;
        if (T[k].math == 2) memcpy(c, words, sizeof words), c += sizeof words;
        *c = 0xC3;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
        const qs_hypothesis *dh = find_hyp(&a.m, QS_ALG_FFDH, QS_AC_IMPLEMENTATION);
        QS_CHECK(dh && dh->outcome == QS_OUT_UNRESOLVED);
        const uint32_t o = !h ? 0 : h->outcome == QS_OUT_SUPPORTED ? 2 : 1;
        if (o != T[k].out) printf("  case %u: outcome %u\n", (unsigned)k, o);
        QS_CHECK_EQ_U64(o, T[k].out);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}

/* SPEC D90: DigestInfo prefixes of three hashes, all used by code, unless the file has RSA from another library */
static void header_numbers(void) {
    static const uint8_t loop[] = {0x48, 0xF7, 0xE3, 0x48, 0x83, 0xD3, 0, 0x48, 0x83, 0xD1, 0, 0x75, 0xF3}, words[] = {0x48, 0x0F, 0xAF, 0xC1, 0x48, 0xC1, 0xE8, 0x20, 0x75, 0xF6},
        name[] = {0, 0, 'R', 0, 'S', 0, 'A', 0, 0, 0};
    static const struct { uint8_t there, used, math, api, out; } T[] = {{3, 3, 1, 0, 2}, {3, 2, 1, 0, 1}, {2, 2, 1, 0, 1}, {1, 1, 1, 0, 1}, {3, 0, 1, 0, 1}, {3, 3, 2, 0, 1}, {3, 3, 1, 1, 1}};
    QS_REQUIRE(setup());
    g_run_db = &g_db_use;
    for (size_t k = 0; k < sizeof T / sizeof T[0]; k++) {
        size_t n = 0, jl = 0;
        uint8_t *p = read_corpus("pk_plain.bin", &n);
        QS_REQUIRE(p != NULL && n == 0x600);
        uint8_t *c = p + 0x400;
        for (uint32_t i = 0; i < T[k].there; i++) {
            const uint32_t at = 0x500 + 0x20 * i;
            memcpy(p + at, P_DI, sizeof P_DI), p[at + 14] = (uint8_t)(1 + i);
            if (i < T[k].used) c = lea(c, p, at);
        }
        if (T[k].api) memcpy(p + 0x57E, name, sizeof name), c = lea(c, p, 0x580);
        if (T[k].math == 1) memcpy(c, loop, sizeof loop), c += sizeof loop;
        if (T[k].math == 2) memcpy(c, words, sizeof words), c += sizeof words;
        *c = 0xC3;
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
        const qs_hypothesis *h = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
        QS_CHECK_EQ_U64(find_hyp(&a.m, QS_ALG_RSA, QS_AC_API_DEPENDENCY) != NULL, T[k].api);
        const uint32_t o = !h ? 0 : h->outcome == QS_OUT_SUPPORTED ? 2 : 1;
        if (o != T[k].out) printf("  case %u: outcome %u\n", (unsigned)k, o);
        QS_CHECK_EQ_U64(o, T[k].out);
        free(js);
        qs_analysis_free(&a);
        free(p);
    }
    g_run_db = &g_db;
}

/* SPEC D36: key_rsa.bin holds two RSA-2048 certificates, an RSA-2048 CNG public blob, an RSA-2048 private key, an
 * RSA-1024 .NET strong-name key (code signing: evidence only) and an RSA-4096 public key as PEM text */
static void keys(void) {
    QS_REQUIRE(setup());
    size_t n = 0, jl = 0;
    uint8_t *p = read_corpus("key_rsa.bin", &n);
    QS_REQUIRE(p != NULL);
    qs_analysis a;
    char *js = NULL;
    QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
    static const struct { uint16_t ac; uint32_t bits, rule, n; } W[] = {
        {QS_AC_KEY_MATERIAL, 2048, QS_RULE_KEY, 1}, {QS_AC_KEY_MATERIAL, 2048, QS_RULE_PRIVATE_KEY, 1},
        {QS_AC_KEY_MATERIAL, 4096, QS_RULE_KEY, 1}, {QS_AC_CERTIFICATE, 2048, QS_RULE_KEY, 2}};
    uint32_t seen = 0, ev = 0, sig = 0;
    for (uint32_t i = 0; i < a.m.n_hyp; i++) {
        const qs_hypothesis *h = &a.m.hyp[i];
        if (h->asset_class != QS_AC_KEY_MATERIAL && h->asset_class != QS_AC_CERTIFICATE) continue;
        QS_REQUIRE(seen < 4);
        QS_CHECK(h->asset_class == W[seen].ac && h->param == W[seen].bits && h->rule_id == W[seen].rule && h->n_ev == W[seen].n);
        QS_CHECK(h->algorithm == QS_ALG_RSA && h->outcome == QS_OUT_SUPPORTED);
        seen++;
    }
    QS_CHECK_EQ_U64(seen, 4);
    for (uint32_t i = 0; i < a.m.n_ev; i++) {
        const qs_evidence *e = &a.m.ev[i];
        if (e->kind != QS_EV_KEY_MATERIAL) continue;
        ev++;
        QS_CHECK(e->has_sha256 && e->text == QS_NO_TEXT);
        if (e->flags & QS_EVF_CODE_SIGNING_CONTEXT) { sig++; QS_CHECK(e->param == 1024 && e->subtype == QS_KEY_CAPI_PUBLIC); }
    }
    QS_CHECK_EQ_U64(ev, 6);
    QS_CHECK_EQ_U64(sig, 1);
    QS_CHECK(strstr(js, "\"key_form\":\"SPKI\",\"key_encoding\":\"PEM\",\"key_bits\":4096") != NULL);
    QS_CHECK(strstr(js, "\"key_form\":\"CNG_PUBLIC\",\"key_encoding\":\"BLOB\",\"key_bits\":2048") != NULL);
    QS_CHECK(strstr(js, "\"key_form\":\"PKCS1_PRIVATE\",\"key_encoding\":\"DER\",\"key_bits\":2048") != NULL);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D48: the curve comes from the key; an encrypted key and a key store are evidence, never a finding */
static void locked_keys(void) {
    static const uint8_t spki[] = { /* secp256k1 base point (SEC 2 v2 Sec. 2.4.1) as a public key */
        0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A, 0x03, 0x42, 0x00, 0x04,
        0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
        0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98, 0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65, 0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8,
        0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19, 0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8};
    static const uint8_t enc[80] = {0x30, 0x4E, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x03, 0x30, 0x0D, 0x04, 0x08,
        1, 2, 3, 4, 5, 6, 7, 8, 0x02, 0x01, 0x05, 0x04, 0x30, 0x77, 0x77};
    static const char pem[] = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-CBC,0011223344556677\n\n"
        "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3\n-----END RSA PRIVATE KEY-----\n";
    QS_REQUIRE(setup());
    size_t n = 0, jl = 0;
    uint8_t *p = read_corpus("key_rsa.bin", &n);
    QS_REQUIRE(p != NULL && n > 0x800);
    memset(p + 0x400, 0, 0x400);
    memcpy(p + 0x400, spki, sizeof spki), memcpy(p + 0x480, enc, sizeof enc), memcpy(p + 0x500, pem, sizeof pem - 1);
    qs_analysis a;
    char *js = NULL;
    QS_REQUIRE(run(p, 0x700, QS_IMPL_AUTO, &a, &js, &jl));
    QS_CHECK_EQ_U64(a.m.n_hyp, 1);
    QS_CHECK(a.m.hyp[0].algorithm == QS_ALG_EC_UNSPECIFIED && a.m.hyp[0].param == 256 && a.m.hyp[0].n_ev == 1);
    uint32_t enc_n = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++) enc_n += a.m.ev[i].kind == QS_EV_KEY_MATERIAL && a.m.ev[i].rule_id == QS_RULE_ENCRYPTED_KEY &&
        (a.m.ev[i].subtype == QS_KEY_PKCS8_ENCRYPTED || a.m.ev[i].subtype == (QS_KEY_PEM_ENCRYPTED | QS_KEY_PEM));
    QS_CHECK_EQ_U64(enc_n, 2);
    QS_CHECK(strstr(js, "\"key_algorithm\":\"EC_UNSPECIFIED\",\"key_form\":\"SPKI\",\"key_encoding\":\"DER\",\"key_bits\":256,\"key_curve\":\"secp256k1\"") != NULL);
    QS_CHECK(strstr(js, "\"length\":80,\"key_form\":\"PKCS8_ENCRYPTED\",\"key_encoding\":\"DER\",\"sha256\"") != NULL);
    QS_CHECK(strstr(js, "\"key_algorithm\":\"RSA\",\"key_form\":\"PEM_ENCRYPTED\",\"key_encoding\":\"PEM\",\"sha256\"") != NULL);
    QS_CHECK(strstr(js, "d3d3d3d3") == NULL);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* QS_ANALYZE_MAX_KEYS keys: complete; one more: all kept so far, and the byte scan says PARTIAL */
static void key_budget(void) {
    QS_REQUIRE(setup());
    size_t hn = 0, jl = 0;
    uint8_t *hd = read_corpus("key_rsa.bin", &hn), blob[84] = {6, 2, 0, 0, 0, 0xA4, 0, 0, 'R', 'S', 'A', '1', 0, 2, 0, 0, 3};
    QS_REQUIRE(hd != NULL);
    memset(blob + 20, 0x11, 63);
    blob[83] = 0x91;
    uint8_t *b = (uint8_t *)malloc(0x400 + (QS_ANALYZE_MAX_KEYS + 1u) * sizeof blob);
    QS_REQUIRE(b != NULL);
    memcpy(b, hd, 0x400);
    for (uint32_t i = 0; i <= QS_ANALYZE_MAX_KEYS; i++) memcpy(b + 0x400 + i * sizeof blob, blob, sizeof blob);
    for (uint32_t extra = 0; extra < 2; extra++) {
        qs_analysis a;
        char *js = NULL;
        QS_REQUIRE(run(b, 0x400 + (QS_ANALYZE_MAX_KEYS + extra) * sizeof blob, QS_IMPL_AUTO, &a, &js, &jl));
        uint32_t n = 0;
        for (uint32_t i = 0; i < a.m.n_ev; i++) n += a.m.ev[i].kind == QS_EV_KEY_MATERIAL;
        QS_CHECK_EQ_U64(n, QS_ANALYZE_MAX_KEYS);
        QS_CHECK_EQ_U64(a.m.n_hyp, 1);
        QS_CHECK(a.m.hyp[0].n_ev == QS_ANALYZE_MAX_KEYS && a.m.hyp[0].param == 512);
        for (uint32_t i = 0; i < a.m.n_cov; i++)
            if (a.m.cov[i].stage == QS_STAGE_BYTE_SCAN) QS_CHECK((a.m.cov[i].status == QS_COV_PARTIAL) == (extra == 1));
        free(js);
        qs_analysis_free(&a);
    }
    free(b);
    free(hd);
}

/* a key inside the certificate table is code-signing evidence, however it is written */
static void key_in_cert_table(void) {
    QS_REQUIRE(setup());
    size_t n = 0, kn = 0, jl = 0;
    uint8_t *k = read_corpus("key_rsa.bin", &kn), *p = read_corpus("sec_basic.bin", &n);
    QS_REQUIRE(k && p && n >= 0x1618 && kn > 0x402 + 0x400);
    /* one entry of 0x408 bytes at 0x1600 (security directory: file offset, size) */
    static uint8_t b[0x1A20];
    memcpy(b, p, 0x1600);
    uint32_t pe = b[0x3C] | b[0x3D] << 8, len = 0x408;
    memcpy(b + pe + 24 + 112 + 4 * 8 + 4, &len, 4);
    memcpy(b + 0x1600, &len, 4);
    b[0x1604] = 0, b[0x1605] = 2, b[0x1606] = 2, b[0x1607] = 0;
    memcpy(b + 0x1608, k + 0x402, 0x400);
    qs_analysis a;
    char *js = NULL;
    QS_REQUIRE(run(b, 0x1A08, QS_IMPL_AUTO, &a, &js, &jl));
    uint32_t c = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_KEY_MATERIAL) { c++; QS_CHECK(a.m.ev[i].flags & QS_EVF_CODE_SIGNING_CONTEXT); }
    QS_CHECK(c >= 1);
    for (uint32_t i = 0; i < a.m.n_hyp; i++) QS_CHECK(a.m.hyp[i].param == 0);
    free(js), free(k), free(p);
    qs_analysis_free(&a);
}

/* SPEC D33: a TypeRef row naming a DB type is API evidence at that row; the same text as raw bytes is not */
static void clr_types(void) {
    QS_REQUIRE(setup());
    size_t n = 0;
    uint8_t *p = read_corpus("clr_basic.bin", &n);
    QS_REQUIRE(p && n == 0x600);
    memcpy(p + n, P_CLR, sizeof P_CLR); /* overlay text: no TypeRef, no evidence */
    n += sizeof P_CLR;
    qs_analysis a;
    char *js = NULL;
    size_t jl = 0;
    QS_REQUIRE(run(p, n, QS_IMPL_AUTO, &a, &js, &jl));
    uint32_t refs = 0;
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_CLR_TYPEREF) {
            refs++;
            QS_CHECK_EQ_U64(a.m.ev[i].loc.file_offset, 0x490 + 42 + 6);
            QS_CHECK_EQ_U64(a.m.ev[i].length, 6);
        }
    QS_CHECK_EQ_U64(refs, 1);
    uint32_t ecdh = 0; /* the #Strings heap also holds "RSA" as a whole ANSI string: a separate finding */
    for (uint32_t i = 0; i < a.m.n_hyp; i++)
        if (a.m.hyp[i].algorithm == QS_ALG_ECDH) {
            ecdh++;
            QS_CHECK(a.m.hyp[i].outcome == QS_OUT_SUPPORTED && a.m.hyp[i].n_ev == 1 &&
                     a.m.hyp[i].asset_class == QS_AC_API_DEPENDENCY && a.m.hyp[i].reach == QS_REACH_REFERENCED);
        }
    QS_CHECK_EQ_U64(ecdh, 1);
    QS_CHECK(strstr(js, "\"CLR_METADATA\",\"status\":\"ANALYZED\"") != NULL && strstr(js, "\"CLR_CODE\",\"status\":\"ANALYZED\"") != NULL && strstr(js, "4 type references read") != NULL);
    free(js);
    qs_analysis_free(&a);
    free(p);
}

/* SPEC D47: DB types the file defines itself: with code, also behind a namespace prefix; not System.*, not without a body */
static void clr_defs(void) {
    QS_REQUIRE(setup());
    size_t n = 0;
    uint8_t *p = read_corpus("clr_defs.bin", &n);
    QS_REQUIRE(p != NULL);
    qs_input in;
    qs_analysis a;
    const qs_scan_impl *impl;
    QS_REQUIRE(qs_select_impl(QS_IMPL_AUTO, &impl) == QS_DONE && qs_input_from_memory(p, n, 0, &in) == QS_RC_OK);
    QS_REQUIRE(qs_analyze(&in, NULL, &g_db_def, impl, &a) == QS_RC_OK);
    QS_CHECK_EQ_U64(a.m.n_hyp, 2);
    for (uint32_t i = 0; i < a.m.n_hyp; i++) {
        const qs_hypothesis *h = &a.m.hyp[i];
        QS_CHECK(h->asset_class == QS_AC_IMPLEMENTATION && h->outcome == QS_OUT_SUPPORTED && h->n_ev == 1);
        QS_CHECK(h->algorithm == QS_ALG_RSA ? h->reach == QS_REACH_REFERENCED : h->algorithm == QS_ALG_FFDH && h->reach == QS_REACH_NO_REFERENCE_FOUND);
    }
    uint32_t defs = 0;
    uint64_t at[2] = {0, 0};
    for (uint32_t i = 0; i < a.m.n_ev; i++)
        if (a.m.ev[i].kind == QS_EV_CLR_TYPEDEF) {
            QS_CHECK_EQ_U64(a.m.ev[i].length, 14);
            if (defs < 2) at[defs] = a.m.ev[i].loc.file_offset;
            defs++;
        }
    QS_CHECK_EQ_U64(defs, 2);
    QS_CHECK_EQ_U64(at[1] - at[0], 14); /* the second and third rows */
    qs_analysis_free(&a);
    free(p);
}

QS_TEST_MAIN(QS_T(clr_defs), QS_T(keys), QS_T(padding_alone), QS_T(block_code), QS_T(curve_numbers), QS_T(dh_prime_numbers), QS_T(block_code_and_numbers), QS_T(header_numbers), QS_T(locked_keys), QS_T(key_in_cert_table), QS_T(key_budget), QS_T(clr_types), QS_T(symbol_names), QS_T(go_functions), QS_T(two_letter_name), QS_T(names_need_functions), QS_T(ids_in_objects), QS_T(ids_need_math), QS_T(ids_need_il_math), QS_T(synthetic), QS_T(cert_context), QS_T(max_u64_fields), QS_T(corpus), QS_T(check_rejects),
             QS_T(coverage_from_expectations), QS_T(security_budget), QS_T(whole_string_edges), QS_T(signing_edges), QS_T(packed_region),
             QS_T(match_budget), QS_T(failed_input), QS_T(oid_value), QS_T(curve25519_constant),
             QS_T(immediate_operand))
