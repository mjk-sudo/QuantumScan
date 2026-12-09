/* T11: the per-file analysis pipeline (qs_analyze) and the controller-side report check.
 *
 *   synthetic       a valid PE with known strings in its overlay: exact findings
 *   cert_context    a match inside the Authenticode certificate table: CODE_SIGNING evidence,
 *                   no hypothesis (principle 8)
 *   corpus          every hand-made PE: never fails, MASM and C kernels give byte-identical
 *                   canonical JSON, and qs_report_check accepts it with the same exit class
 *   check_rejects   qs_report_check refuses tampered reports
 */
#include "qs_test.h"
#include "qs/analyze.h"
#include "qs/input.h"
#include "qs/report_check.h"
#include "qs/sigdb.h"

#include <string.h>

#ifndef QS_PE_TESTDATA_DIR
#error "QS_PE_TESTDATA_DIR must be defined by the build"
#endif

#define T_NOW 2000u
static uint8_t g_priv[QS_P384_PRIV_BLOB], g_pub[QS_P384_PUB_BLOB];
static qs_trusted_key g_key;
static qs_sigdb g_db;
static int g_ready;

static const uint8_t P_RSA[] = {'R', 'S', 'A'};
static const uint8_t P_ECDH[] = {'E', 0, 'C', 0, 'D', 0, 'H', 0};
static const uint8_t P_OID[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};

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
    int ok = qs_dbb_seal(&b) == QS_RC_OK;
    qs_dbb_sig_count(&b, 1);
    ok = ok && qs_dbb_sign_p384(&b, g_priv, "test-analyze") == QS_RC_OK;
    ok = ok && qs_sigdb_load(b.buf, b.len, &g_key, 1, T_NOW, 0, &g_db) == QS_DB_OK;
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
    qs_rc rc = qs_analyze(&in, NULL, &g_db, impl, a);
    qs_input_free(&in);
    if (rc != QS_RC_OK) return 0;
    qs_report_info info;
    qs_analysis_info(a, &g_db, &info);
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

    const qs_hypothesis *ecdh = find_hyp(&a.m, QS_ALG_ECDH, QS_AC_API_DEPENDENCY);
    const qs_hypothesis *rsa_api = find_hyp(&a.m, QS_ALG_RSA, QS_AC_API_DEPENDENCY);
    const qs_hypothesis *rsa_impl = find_hyp(&a.m, QS_ALG_RSA, QS_AC_IMPLEMENTATION);
    QS_REQUIRE(ecdh && rsa_api && rsa_impl);
    QS_CHECK_EQ_U64(a.m.n_hyp, 3);
    QS_CHECK_EQ_U64(ecdh->outcome, QS_OUT_SUPPORTED);   /* MODERATE */
    QS_CHECK_EQ_U64(rsa_api->outcome, QS_OUT_UNRESOLVED); /* WEAK only */
    QS_CHECK_EQ_U64(rsa_impl->outcome, QS_OUT_UNRESOLVED); /* OIDs: always UNRESOLVED in M1 */
    for (uint32_t i = 0; i < a.m.n_hyp; i++) {
        QS_CHECK_EQ_U64(a.m.hyp[i].reach, QS_REACH_NO_REFERENCE_FOUND);
        QS_CHECK_EQ_U64(a.m.hyp[i].runtime, QS_RT_NOT_TESTED);
        QS_CHECK_EQ_U64(a.m.hyp[i].n_ev, 1);
    }
    QS_CHECK_EQ_U64(qs_report_exit_class(&a.m, a.result), 1);

    /* the report the controller would receive passes its check with the same exit class */
    qs_report_view v;
    const char *why = NULL;
    QS_CHECK(qs_report_check(js, jl, &v, &why) == 0);
    if (why) fprintf(stdout, "    why: %s\n", why);
    QS_CHECK_EQ_U64(v.exit_class, 1);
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

static void check_rejects(void) {
    QS_REQUIRE(setup());
    size_t n;
    uint8_t *p = read_corpus("pk_plain.bin", &n);
    QS_REQUIRE(p);
    static const uint8_t tail[] = {0, 'E', 0, 'C', 0, 'D', 0, 'H', 0, 0, 0};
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

QS_TEST_MAIN(QS_T(synthetic), QS_T(cert_context), QS_T(max_u64_fields), QS_T(corpus), QS_T(check_rejects))
