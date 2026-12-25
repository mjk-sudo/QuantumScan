/* Unit tests for the inventory of several computers (SPEC D41, inventory.h) on hand-written reports. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qs_test.h"
#include "qs/inventory.h"

#define S(c) c c c c c c c c c c c c c c c c /* 4 characters -> a SHA-256 */
#define A S("aaaa")
#define B S("bbbb")
#define K1 S("1111")
#define K2 S("2222")
#define REP(host, path, when, sha, result, evs, fis) "{\"schema\":\"quantumscan-report/1\",\"canonical\":{\"db\":{\"sha256\":\"" \
    S("dddd") "\"},\"input\":{\"sha256\":\"" sha "\",\"size\":7},\"result\":\"" result "\",\"result_reason\":null,\"evidence\":[" evs \
    "],\"findings\":[" fis "]},\"run_metadata\":{\"host\":\"" host "\",\"input_path\":\"" path "\",\"finished_utc\":\"" when "\"}}"
#define FAILREP(host, path, when) "{\"schema\":\"quantumscan-report/1\",\"canonical\":{\"db\":null,\"result\":\"FAILED\"," \
    "\"result_reason\":\"NOT_FOUND\",\"evidence\":[],\"findings\":[]},\"run_metadata\":{\"host\":\"" host "\",\"input_path\":\"" path \
    "\",\"finished_utc\":\"" when "\"}}"
#define FI(alg, param, out) "{\"algorithm\":\"" alg "\",\"asset_class\":\"API_DEPENDENCY\",\"param\":" #param ",\"outcome\":\"" out \
    "\",\"reachability\":\"REFERENCED\"}"
#define KEY(form, sha) "{\"kind\":\"KEY_MATERIAL\",\"key_form\":\"" form "\",\"key_bits\":2048,\"sha256\":\"" sha "\"}"
#define T1 "2026-01-01T00:00:00Z"
#define T2 "2026-02-01T00:00:00Z"

static int add(qs_inventory *v, const char *src, const char *t) {
    qs_jv d;
    int ok = qs_jv_parse(&d, t, strlen(t), 0) == 0;
    QS_CHECK(ok);
    int rc = ok ? qs_inv_add_doc(v, src, &d) : -2;
    qs_jv_free(&d);
    return rc;
}
/* merges n reports, forwards or backwards; returns the JSON (caller frees) */
static char *merge(qs_inventory *v, const char *const *t, int n, int back) {
    qs_json j;
    char src[8];
    qs_inv_init(v);
    for (int i = 0; i < n; i++) {
        int k = back ? n - 1 - i : i;
        snprintf(src, sizeof src, "r%02d", k);
        QS_CHECK(add(v, src, t[k]) == 1);
    }
    QS_CHECK(qs_inv_finish(v) == QS_RC_OK);
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_inv_write_json(v, "t", &j) == QS_RC_OK);
    char *s = _strdup(j.buf);
    qs_json_free(&j);
    return s;
}
static int has(const char *t, const char *what) {
    if (strstr(t, what)) return 1;
    printf("  missing: %s\n  in: %s\n", what, t);
    return 0;
}

/* SPEC D76 */
#define PREP(host, path, items) "{\"schema\":\"quantumscan-report/1\",\"canonical\":{\"db\":null,\"result\":\"COMPLETE\",\"evidence\":[],\"findings\":[]," \
    "\"protocols\":{\"items\":[" items "],\"tls_cipher_suites\":[],\"ssh_key_exchange\":[]}},\"run_metadata\":{\"host\":\"" host "\",\"input_path\":\"" path "\",\"finished_utc\":\"" T1 "\"}}"
#define PI(p, basis, rest) "{\"protocol\":\"" p "\",\"basis\":\"" basis "\"" rest "}"
#define OSSL ",\"through\":\"OpenSSL\""
static void protocols(void) {
    static const char *const t[] = {
        PREP("PC1", "C:\\\\a", PI("TLS", "CALLS", OSSL) "," PI("TLS", "CODE", ",\"version\":\"1.3\"")), PREP("PC1", "C:\\\\b", PI("TLS", "CALLS", OSSL)),
        PREP("PC2", "C:\\\\a", PI("TLS", "CALLS", OSSL)), PREP("PC2", "C:\\\\c", PI("TLS", "CONTAINS", OSSL)),
        PREP("PC2", "C:\\\\d", PI("TLS", "CALLS", ",\"through\":\"nobody\"") "," PI("SSH", "?", ",\"version\":\"2.0\""))}; /* unknown: left out */
    qs_inventory v;
    char *a = merge(&v, t, 5, 0);
    QS_CHECK(has(a, "\"protocols\":[{\"protocol\":\"TLS\",\"basis\":\"CALLS\",\"through\":\"OpenSSL\",\"update\":\"LIBRARY\",\"hosts\":2,\"files\":3},"
                    "{\"protocol\":\"TLS\",\"basis\":\"CONTAINS\",\"through\":\"OpenSSL\",\"update\":\"THIS_FILE\",\"hosts\":1,\"files\":1},"
                    "{\"protocol\":\"TLS\",\"version\":\"1.3\",\"basis\":\"CODE\",\"update\":\"THIS_FILE\",\"hosts\":1,\"files\":1}]"));
    FILE *f = NULL;
    char s[4096] = "";
    if (tmpfile_s(&f) == 0 && f) {
        qs_inv_print(&v, f);
        rewind(f);
        s[fread(s, 1, sizeof s - 1, f)] = 0;
        fclose(f);
        QS_CHECK(has(s, "in 4 file(s) on 2 computer(s): 3 through a library, 2 with code of their own"));
    }
    free(a);
    qs_inv_free(&v);
}

static void merging(void) {
    static const char *const t[] = {
        REP("PC1", "C:\\\\x\\\\a.dll", T1, A, "COMPLETE", "", FI("RSA", 0, "SUPPORTED") "," FI("DSA", 0, "UNRESOLVED")),
        REP("pc1", "c:\\\\X\\\\A.dll", T2, B, "COMPLETE", "", FI("RSA", 0, "UNRESOLVED")), /* newer scan of the same file */
        REP("PC1", "C:\\\\x\\\\b.dll", T1, A, "PARTIAL", "", FI("RSA", 0, "SUPPORTED") "," FI("RSA", 2048, "UNRESOLVED")),
        REP("PC2", "C:\\\\x\\\\a.dll", T2, A, "COMPLETE", "", FI("ECDH", 0, "CONFLICTED")),
        REP("PC2", "C:\\\\x\\\\n.dll", T1, S("cccc"), "COMPLETE", "", ""),
        FAILREP("PC2", "C:\\\\x\\\\gone.dll", T1),
    };
    qs_inventory v;
    char *a = merge(&v, t, 6, 0);
    QS_CHECK_EQ_U64(v.n_reports, 6);
    QS_CHECK_EQ_U64(v.n_superseded, 1);
    QS_CHECK_EQ_U64(v.n_rec, 5);
    QS_CHECK_EQ_U64(v.n_host, 2);
    QS_CHECK_EQ_U64(v.host[0].files, 2);
    QS_CHECK_EQ_U64(v.host[0].supported, 1);
    QS_CHECK_EQ_U64(v.host[0].with_findings, 2);
    QS_CHECK_EQ_U64(v.host[0].result[1], 1);
    QS_CHECK_EQ_U64(v.host[1].files, 3);
    QS_CHECK_EQ_U64(v.host[1].supported, 0);
    QS_CHECK_EQ_U64(v.host[1].with_findings, 1);
    QS_CHECK_EQ_U64(v.host[1].result[3], 1);
    QS_CHECK(has(a, "\"first_scan_utc\":\"" T1 "\",\"last_scan_utc\":\"" T2 "\",\"algorithms\":[{\"algorithm\":\"RSA\","
                    "\"files_supported\":1,\"files_not_established\":1}]"));
    QS_CHECK(has(a, "{\"algorithm\":\"RSA\",\"hosts_supported\":1,\"hosts_not_established\":0,\"files_supported\":1,\"files_not_established\":1}"));
    QS_CHECK(has(a, "{\"algorithm\":\"ECDH\",\"hosts_supported\":0,\"hosts_not_established\":1,\"files_supported\":0,\"files_not_established\":1}"));
    QS_CHECK(strstr(a, "\"DSA\"") == NULL); /* only in the older scan */
    /* program A: on both computers, the newest scan speaks for it, and the scans differ */
    QS_CHECK(has(a, "{\"sha256\":\"" A "\",\"size\":7,\"hosts\":2,\"scans_differ\":true,\"findings\":[{\"algorithm\":\"ECDH\""));
    QS_CHECK(has(a, "{\"sha256\":\"" B "\",\"size\":7,\"hosts\":1,\"scans_differ\":false,"));
    QS_CHECK(strstr(a, S("cccc")) == NULL); /* no finding: counted, not listed */
    QS_CHECK(has(a, "\"incomplete\":[{\"host\":0,\"path\":\"C:\\\\x\\\\b.dll\",\"result\":\"PARTIAL\"},"
                    "{\"host\":1,\"path\":\"C:\\\\x\\\\gone.dll\",\"result\":\"FAILED\",\"reason\":\"NOT_FOUND\"}]"));
    QS_CHECK(has(a, "\"signature_dbs\":[\"" S("dddd") "\"]"));
    qs_inv_free(&v);
    char *b = merge(&v, t, 6, 1); /* the order of the files does not matter */
    QS_CHECK_STR_EQ(a, b);
    qs_inv_free(&v);
    free(a), free(b);
}

static void relative_paths(void) {
    static const char *const t[] = {
        REP("PC1", "a.dll", T1, A, "COMPLETE", "", ""), REP("PC1", "a.dll", T2, B, "COMPLETE", "", ""),
        REP("PC1", "a.dll", T2, A, "COMPLETE", "", ""), REP("PC1", "\\\\\\\\srv\\\\a.dll", T1, A, "COMPLETE", "", ""),
        REP("PC1", "\\\\\\\\srv\\\\a.dll", T2, B, "COMPLETE", "", "")};
    qs_inventory v;
    free(merge(&v, t, 5, 0));
    QS_CHECK_EQ_U64(v.n_rec, 3); /* a.dll A (newest), a.dll B, the server file */
    QS_CHECK_EQ_U64(v.n_superseded, 2);
    qs_inv_free(&v);
}

/* the same program twice on one computer and once on another, with another program between them */
static void same_program(void) {
    static const char *const t[] = {
        REP("PC1", "C:\\\\a", T1, A, "COMPLETE", KEY("CNG_PRIVATE", K1), FI("RSA", 0, "SUPPORTED")),
        REP("PC1", "C:\\\\a.dll", T1, B, "COMPLETE", KEY("CNG_PRIVATE", K2), FI("DSA", 0, "SUPPORTED")), /* "a" is a prefix of its name */
        REP("PC1", "C:\\\\c", T1, A, "COMPLETE", KEY("CNG_PRIVATE", K1), FI("RSA", 0, "SUPPORTED")),
        REP("PC2", "C:\\\\a", T1, A, "COMPLETE", KEY("CNG_PRIVATE", K1), FI("RSA", 0, "SUPPORTED"))};
    qs_inventory v;
    char *a = merge(&v, t, 4, 0);
    QS_CHECK_EQ_U64(v.n_rec, 4);
    QS_CHECK(has(a, "\"programs\":[{\"sha256\":\"" A "\",\"size\":7,\"hosts\":2,\"scans_differ\":false,"));
    QS_CHECK(has(a, "\"seen\":[{\"host\":0,\"path\":\"C:\\\\a\",\"scanned_utc\":\"" T1 "\"},{\"host\":0,\"path\":\"C:\\\\c\",\"scanned_utc\":\"" T1
                    "\"},{\"host\":1,\"path\":\"C:\\\\a\",\"scanned_utc\":\"" T1 "\"}]},{\"sha256\":\"" B "\",\"size\":7,\"hosts\":1,"));
    QS_CHECK(has(a, "\"private_keys\":[{\"sha256\":\"" K1 "\",\"key_bits\":2048,\"hosts\":2,"));
    qs_inv_free(&v);
    free(a);
}

static void private_keys(void) {
    static const char *const t[] = {
        REP("PC1", "C:\\\\a", T1, A, "COMPLETE", KEY("PKCS8_PRIVATE", K1) "," KEY("PKCS1_PRIVATE", K1) "," KEY("X509_CERTIFICATE", S("9999")), ""),
        REP("PC2", "C:\\\\b", T1, B, "COMPLETE", KEY("CNG_PRIVATE", K1) "," KEY("CAPI_PRIVATE", K2), ""),
        REP("PC2", "C:\\\\c", T1, S("cccc"), "COMPLETE", KEY("CAPI_PRIVATE", K2), "")};
    qs_inventory v;
    char *a = merge(&v, t, 3, 0);
    QS_CHECK_EQ_U64(v.n_key, 4);
    QS_CHECK_EQ_U64(v.host[1].with_private_key, 2);
    QS_CHECK(has(a, "\"private_keys\":[{\"sha256\":\"" K1 "\",\"key_bits\":2048,\"hosts\":2,\"seen\":[{\"host\":0,\"path\":\"C:\\\\a\""));
    QS_CHECK(has(a, "{\"sha256\":\"" K2 "\",\"key_bits\":2048,\"hosts\":1,\"seen\":[{\"host\":1,\"path\":\"C:\\\\b\""));
    QS_CHECK(strstr(a, S("9999")) == NULL); /* a certificate is public */
    FILE *f = tmpfile();
    char buf[2048];
    QS_REQUIRE(f != NULL);
    qs_inv_print(&v, f);
    rewind(f);
    buf[fread(buf, 1, sizeof buf - 1, f)] = 0;
    fclose(f);
    QS_CHECK(has(buf, "private keys stored in files: 2, of which 1 on more than one computer"));
    qs_inv_free(&v);
    free(a);
}

static void refused(void) {
    static const char *const bad[] = {
        REP("", "C:\\\\a", T1, A, "COMPLETE", "", ""), REP("P", "", T1, A, "COMPLETE", "", ""),
        REP("P", "C:\\\\a", "2026-01-01 00:00:00Z", A, "COMPLETE", "", ""), REP("P", "C:\\\\a", "2026-01-01T00:00:0xZ", A, "COMPLETE", "", ""),
        REP("P", "C:\\\\a", T1, "AA", "COMPLETE", "", ""), REP("P", "C:\\\\a", T1, A "a", "COMPLETE", "", ""),
        REP("P", "C:\\\\a", T1, S("AAAA"), "COMPLETE", "", ""), REP("P", "C:\\\\a", T1, A, "CLEAN", "", ""),
        REP("P", "C:\\\\a", T1, A, "COMPLETE", "", FI("RSA", 0, "SUPPORTED") "," FI("ROT13", 0, "SUPPORTED")),
        REP("P", "C:\\\\a", T1, A, "COMPLETE", "", FI("RSA", 0, "MAYBE")),
        REP("P", "C:\\\\a", T1, A, "COMPLETE", "", FI("RSA", 4294967296, "SUPPORTED")), "{}", "[]"};
    qs_inventory v;
    qs_json j;
    qs_inv_init(&v);
    for (uint32_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        QS_CHECK(add(&v, "x", bad[i]) == -1);
        QS_CHECK_EQ_U64(v.n_bad, i + 1);
    }
    QS_CHECK_EQ_U64(v.n_rec + v.n_find + v.n_reports, 0);
    static const char cbom[] = "{\"bomFormat\":\"CycloneDX\"}", rep[] = REP("P", "C:\\\\a", T1, A, "COMPLETE", "", "");
    QS_CHECK(qs_inv_add(&v, "c", cbom, sizeof cbom - 1) == 0);
    QS_CHECK(qs_inv_add(&v, "e", "", 0) == -1);
    QS_CHECK(qs_inv_add(&v, "r", rep, sizeof rep - 1) == -1); /* report_check misses its summary */
    QS_CHECK_EQ_U64(v.n_other, 1);
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_inv_write_json(&v, "t", &j) == QS_RC_BAD_ARG); /* not finished */
    QS_CHECK(qs_inv_finish(&v) == QS_RC_OK);
    QS_CHECK(qs_inv_finish(&v) == QS_RC_BAD_ARG);
    QS_CHECK(qs_inv_write_json(&v, "t", &j) == QS_RC_OK);
    QS_CHECK(has(j.buf, "\"rejected\":[{\"file\":\"x\",\"reason\":\"run_metadata has no computer name, path or time\"}"));
    qs_json_free(&j);
    qs_inv_free(&v);
}

static void csv_and_screen(void) {
    /* a formula, a quote, a new line, an escape sequence, U+202E, e-acute, an emoji, half a surrogate pair */
    static const char *const t[] = {
        REP("=cmd", "C:\\\\a\\\"b\\nc\\u001b[2J\\u202e\\u00e9\\ud83d\\ude00\\ud83dx", T1, A, "COMPLETE", "", FI("RSA", 2048, "SUPPORTED"))};
    qs_inventory v;
    char buf[2048];
    free(merge(&v, t, 1, 0));
    FILE *f = tmpfile();
    QS_REQUIRE(f != NULL);
    QS_CHECK(qs_inv_write_csv(&v, f) == 0);
    rewind(f);
    buf[fread(buf, 1, sizeof buf - 1, f)] = 0;
    fclose(f);
    QS_CHECK_STR_EQ(buf, "\xEF\xBB\xBF" "computer,path,sha256,result,algorithm,key_bits,asset_class,outcome,reachability,scanned_utc\r\n"
        "\"'=cmd\",\"C:\\a\"\"b?c?[2J?\xC3\xA9\xF0\x9F\x98\x80\xEF\xBF\xBDx\"," A ",COMPLETE,RSA,2048,API_DEPENDENCY,SUPPORTED,REFERENCED," T1 "\r\n");
    qs_inv_free(&v);
}

QS_TEST_MAIN(QS_T(protocols), QS_T(merging), QS_T(relative_paths), QS_T(same_program), QS_T(private_keys), QS_T(refused), QS_T(csv_and_screen))
