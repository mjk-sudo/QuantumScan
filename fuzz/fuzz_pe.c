/* T10 fuzz harness: the whole per-file analysis pipeline on hostile bytes.
 *
 *   bytes -> qs_analyze (PE parse, tables, .pdata, security, packing, byte scan, evidence,
 *            classification, coverage) -> canonical JSON report
 *
 * Besides "no crash, no ASan report", every input checks three invariants and abort()s
 * (a libFuzzer crash) when one breaks:
 *   1. the MASM scanner and its C twin give byte-identical canonical reports (one input in four,
 *      chosen by its content so that a crash repeats: the second analysis doubles the time);
 *   2. our own report passes the controller's hostile-report check (qs_report_check);
 *   3. the check's recomputed exit class equals qs_report_exit_class of the model.
 * The DB is built and signed in memory once, with a fresh test key: no file, no dev key.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/analyze.h"
#include "qs/input.h"
#include "qs/report_check.h"
#include "qs/sigdb.h"

static qs_sigdb g_db;
static const qs_scan_impl *g_asm, *g_c;

static void die(const char *what) {
    fprintf(stderr, "fuzz_pe invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    static uint8_t priv[QS_P384_PRIV_BLOB], pub[QS_P384_PUB_BLOB];
    static qs_trusted_key key;
    if (qs_p384_generate(priv, pub) != QS_RC_OK) die("keygen");
    key.sig_alg = QS_SIGALG_ECDSA_P384_SHA384;
    key.signer = "fuzz";
    memcpy(key.pub, pub, QS_P384_PUB_BLOB);
    static const uint8_t rsa[] = {'R', 'S', 'A'};
    static const uint8_t ecdh[] = {'E', 0, 'C', 0, 'D', 0, 'H', 0};
    static const uint8_t oid[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
    static const uint8_t mz[] = {'M', 'Z'}; /* frequent: exercises many matches per segment */
    qs_db_builder b;
    qs_dbb_init(&b, 1, 1000, 5000);
    qs_dbb_pattern(&b, 10, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, QS_PATF_WHOLE_STRING, rsa, 3, "fuzz", 4);
    qs_dbb_pattern(&b, 20, QS_PK_UTF16LE, QS_STR_MODERATE, QS_ALG_ECDH, QS_PATF_WHOLE_STRING, ecdh, 8, "fuzz", 4);
    qs_dbb_pattern(&b, 30, QS_PK_OID_DER, QS_STR_STRONG, QS_ALG_RSA, 0, oid, sizeof oid, "fuzz", 4);
    qs_dbb_pattern(&b, 40, QS_PK_BYTES, QS_STR_WEAK, QS_ALG_RSA, 0, mz, 2, "fuzz", 4);
    /* SPEC D23: immediates matched on decoded code (121666, and the INT3 filler as a frequent value) */
    static const uint8_t imm1[8] = {0x42, 0xDB, 0x01, 0, 0, 0, 0, 0}, imm2[8] = {0xCC, 0xCC, 0xCC, 0xCC, 0, 0, 0, 0};
    qs_dbb_pattern(&b, 50, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, imm1, 8, "fuzz", 4);
    qs_dbb_pattern(&b, 60, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, imm2, 8, "fuzz", 4);
    static const uint8_t clr[] = "System.Security.Cryptography.RSA"; /* SPEC D33; seed clr_basic.bin */
    qs_dbb_pattern(&b, 70, QS_PK_CLR_TYPE, QS_STR_MODERATE, QS_ALG_RSA, 0, clr, sizeof clr - 1, "fuzz", 4);
    qs_dbb_pattern(&b, 80, QS_PK_SYMBOL, QS_STR_MODERATE, QS_ALG_RSA, 0, (const uint8_t *)"Alpha", 5, "fuzz", 4); /* tbl_exp_basic */
    qs_dbb_pattern(&b, 81, QS_PK_SYMBOL, QS_STR_MODERATE, QS_ALG_RSA, 0, (const uint8_t *)"CreateFileW", 11, "fuzz", 4);
    if (qs_dbb_seal(&b) != QS_RC_OK) die("seal");
    qs_dbb_sig_count(&b, 1);
    if (qs_dbb_sign_p384(&b, priv, "fuzz") != QS_RC_OK) die("sign");
    if (qs_sigdb_load(b.buf, b.len, &key, 1, 2000, 0, &g_db) != QS_DB_OK) die("load");
    qs_dbb_free(&b);
    if (qs_select_impl(QS_IMPL_SCALAR_ASM, &g_asm) != QS_DONE || qs_select_impl(QS_IMPL_SCALAR_C, &g_c) != QS_DONE)
        die("impl");
    return 0;
}

/* 0 on success; *json owned by the caller. Returns -1 only on out-of-memory. */
static int report(const qs_input *in, const qs_scan_impl *impl, char **json, size_t *len, int *cls) {
    qs_analysis *a = (qs_analysis *)calloc(1, sizeof *a);
    if (a == NULL) return -1;
    qs_analyze_opts opts = {1}; /* SPEC D24: the call graph is fuzzed too (MASM vs C, report_check) */
    if (qs_analyze_ex(in, NULL, &g_db, impl, &opts, a) != QS_RC_OK) {
        free(a);
        return -1;
    }
    qs_report_info info;
    qs_analysis_info(a, &g_db, &info);
    qs_json j;
    qs_json_init(&j, 0, 0);
    int rc = (qs_report_write(&j, &a->m, &info, 1) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK) ? 0 : -1;
    *cls = qs_report_exit_class(&a->m, a->result);
    if (rc == 0) {
        *json = j.buf; /* take ownership */
        *len = j.len;
    } else {
        qs_json_free(&j);
    }
    qs_analysis_free(a);
    free(a);
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    qs_input in;
    if (qs_input_from_memory(data, size, 0, &in) != QS_RC_OK) return 0;
    char *j1 = NULL, *j2 = NULL;
    size_t l1 = 0, l2 = 0;
    int c1 = -1, c2 = -1;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size; i++) h = (h ^ data[i]) * 16777619u;
    int twice = (h >> 24 & 3) == 0;
    int r1 = report(&in, g_asm, &j1, &l1, &c1);
    int r2 = twice ? report(&in, g_c, &j2, &l2, &c2) : 0;
    qs_input_free(&in);
    if (r1 == 0 && r2 == 0) {
        if (twice && (l1 != l2 || memcmp(j1, j2, l1) != 0)) die("masm and c canonical reports differ");
        qs_report_view v;
        const char *why = NULL;
        if (qs_report_check(j1, l1, &v, &why) != 0) {
            fprintf(stderr, "report_check: %s (report written to fuzz_pe_bad_report.json)\n", why ? why : "?");
            FILE *bad = NULL;
            if (fopen_s(&bad, "fuzz_pe_bad_report.json", "wb") == 0 && bad) fwrite(j1, 1, l1, bad), fclose(bad);
            die("own report refused by report_check");
        }
        if (v.exit_class != c1) die("exit class mismatch");
        qs_report_view_free(&v);
    }
    free(j1);
    free(j2);
    return 0;
}
