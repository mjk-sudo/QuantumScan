/* Unit tests for the CI gate (SPEC D40, gate.h) on hand-written reports. */
#include <direct.h>
#include <stdio.h>
#include <string.h>
#include "qs_test.h"
#include "qs/gate.h"

#define REP(result, extra, evs, fis) "{\"schema\":\"quantumscan-report/1\",\"canonical\":{\"input\":{\"sha256\":\"" \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},\"result\":\"" result "\"," extra \
    "\"evidence\":[" evs "],\"findings\":[" fis "]}}"
#define EV(id, off) "{\"id\":" #id ",\"kind\":\"STRING_UTF16\",\"location\":{\"file_offset\":" #off "},\"length\":6,\"text\":\"[a](http://x)\"}"
#define KEY(id, sha) "{\"id\":" #id ",\"kind\":\"KEY_MATERIAL\",\"location\":{\"file_offset\":9},\"length\":4,\"sha256\":\"" sha "\"}"
#define FI(alg, cls, param, out, evs) "{\"id\":0,\"algorithm\":\"" alg "\",\"asset_class\":\"" cls "\",\"param\":" #param \
    ",\"outcome\":\"" out "\",\"reachability\":\"REFERENCED\",\"evidence\":[" evs "]}"
#define POL(on, oc, part, fail, allow) "{\"schema\":\"quantumscan-policy/1\",\"fail_on\":[" on "],\"outcome\":\"" oc \
    "\",\"on_partial\":\"" part "\",\"on_failed\":\"" fail "\"" allow "}"

static const char *RSA_S = REP("COMPLETE", "", EV(0, 100) "," EV(1, 200), FI("RSA", "API_DEPENDENCY", 0, "SUPPORTED", "0,1"));
static const char *RSA_U = REP("COMPLETE", "", EV(0, 100), FI("RSA", "API_DEPENDENCY", 0, "UNRESOLVED", "0"));
static const char *DSA_S = REP("COMPLETE", "", EV(0, 100), FI("DSA", "API_DEPENDENCY", 0, "SUPPORTED", "0"));

static int policy_rc(const char *t) {
    qs_gate g;
    const char *why = "";
    qs_gate_init(&g);
    int rc = qs_gate_policy(&g, t, strlen(t), &why);
    QS_CHECK((rc == 0) == (why == NULL) && (rc == 0) == (g.has_policy == 1));
    qs_gate_free(&g);
    return rc;
}

static void policy_file(void) {
    QS_CHECK(policy_rc(POL("\"RSA\",\"DSA\"", "SUPPORTED", "fail", "pass", "")) == 0);
    QS_CHECK(policy_rc("\xEF\xBB\xBF" POL("\"*\"", "ANY", "pass", "fail", ",\"allow\":[]")) == 0);
    QS_CHECK(policy_rc(POL("", "ANY", "pass", "fail", "")) == 0);
    QS_CHECK(policy_rc(POL("\"RAS\"", "SUPPORTED", "fail", "pass", "")) != 0); /* unknown algorithm */
    QS_CHECK(policy_rc(POL("1", "SUPPORTED", "fail", "pass", "")) != 0);
    QS_CHECK(policy_rc(POL("\"RSA\"", "supported", "fail", "pass", "")) != 0);
    QS_CHECK(policy_rc(POL("\"RSA\"", "ANY", "no", "pass", "")) != 0);
    QS_CHECK(policy_rc(POL("\"RSA\"", "ANY", "fail", "", "")) != 0);
    QS_CHECK(policy_rc(POL("\"RSA\"", "ANY", "fail", "pass", ",\"alow\":[]")) != 0);        /* typing mistake */
    QS_CHECK(policy_rc(POL("\"RSA\"", "ANY", "fail", "pass", ",\"outcome\":\"ANY\"")) != 0); /* twice */
    QS_CHECK(policy_rc(POL("\"RSA\"", "ANY", "fail", "pass", ",\"allow\":{}")) != 0);
    QS_CHECK(policy_rc("{\"schema\":\"quantumscan-policy/1\",\"fail_on\":[\"*\"],\"outcome\":\"ANY\",\"on_partial\":\"fail\"}") != 0);
    QS_CHECK(policy_rc("{\"schema\":\"quantumscan-policy/2\",\"fail_on\":[\"*\"],\"outcome\":\"ANY\",\"on_partial\":\"fail\",\"on_failed\":\"fail\"}") != 0);
    QS_CHECK(policy_rc("[]") != 0);
    QS_CHECK(policy_rc("") != 0);
#define ALLOW(x) POL("\"RSA\"", "ANY", "fail", "pass", ",\"allow\":[" x "]")
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"a/b.dll\",\"algorithm\":\"*\",\"reason\":\"x\"}")) == 0);
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"a\\\\b.dll\",\"algorithm\":\"*\",\"reason\":\"x\"}")) != 0);
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"a\",\"algorithm\":\"*\",\"reason\":\"\"}")) != 0);
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"a\",\"algorithm\":\"X\",\"reason\":\"x\"}")) != 0);
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"\",\"algorithm\":\"*\",\"reason\":\"x\"}")) != 0);
    QS_CHECK(policy_rc(ALLOW("{\"file\":\"a\",\"algorithm\":\"*\",\"reason\":\"x\",\"until\":1}")) != 0);
    QS_CHECK(policy_rc(ALLOW("7")) != 0);
}

/* one file against a policy and an optional baseline; the gate is left open for the caller */
static void run(qs_gate *g, const char *pol, const char *base, const char *file, const char *rep) {
    const char *why = NULL;
    qs_gate_init(g);
    if (pol) QS_CHECK(qs_gate_policy(g, pol, strlen(pol), &why) == 0);
    if (base) QS_CHECK(qs_gate_baseline(g, base, strlen(base), &why) == 0);
    qs_gate_add(g, file, rep, strlen(rep), NULL);
}
static int violated(const char *pol, const char *base, const char *file, const char *rep) {
    qs_gate g;
    run(&g, pol, base, file, rep);
    QS_CHECK(g.bad == 0);
    int v = qs_gate_violated(&g);
    qs_gate_free(&g);
    return v;
}

static void rules(void) {
    static const char *P = POL("\"RSA\"", "SUPPORTED", "fail", "pass", "");
    QS_CHECK(violated(P, NULL, "a.dll", RSA_S) == 1);
    QS_CHECK(violated(P, NULL, "a.dll", RSA_U) == 0);
    QS_CHECK(violated(P, NULL, "a.dll", DSA_S) == 0);
    QS_CHECK(violated(POL("\"RSA\"", "ANY", "fail", "pass", ""), NULL, "a.dll", RSA_U) == 1);
    QS_CHECK(violated(POL("\"*\"", "SUPPORTED", "fail", "pass", ""), NULL, "a.dll", DSA_S) == 1);
    QS_CHECK(violated(NULL, NULL, "a.dll", RSA_S) == 0);
    /* files that were not analysed completely */
    static const char *results[] = {REP("PARTIAL", "", "", ""), REP("FAILED", "", "", ""), REP("UNSUPPORTED", "", "", "")};
    for (int i = 0; i < 3; i++) {
        QS_CHECK(violated(P, NULL, "a.dll", results[i]) == (i == 0));
        QS_CHECK(violated(POL("\"RSA\"", "ANY", "pass", "fail", ""), NULL, "a.dll", results[i]) == (i != 0));
    }
    /* exceptions: exact relative path without case, or "*"; only for the named algorithm */
#define EXC(f, a) POL("\"*\"", "SUPPORTED", "fail", "pass", ",\"allow\":[{\"file\":\"" f "\",\"algorithm\":\"" a "\",\"reason\":\"r\"}]")
    QS_CHECK(violated(EXC("bin/A.dll", "RSA"), NULL, "bin/a.DLL", RSA_S) == 0);
    QS_CHECK(violated(EXC("A.dll", "RSA"), NULL, "bin/a.dll", RSA_S) == 1);
    QS_CHECK(violated(EXC("*", "RSA"), NULL, "bin/a.dll", RSA_S) == 0);
    QS_CHECK(violated(EXC("*", "RSA"), NULL, "bin/a.dll", DSA_S) == 1);
    QS_CHECK(violated(EXC("*", "*"), NULL, "bin/a.dll", DSA_S) == 0);
    QS_CHECK(violated(EXC("\xC3\xA9.dll", "*"), NULL, "\xC3\xA9.dll", DSA_S) == 0); /* UTF-8 as typed */
    QS_CHECK(violated(EXC("\\u00E9.dll", "*"), NULL, "\xC3\xA9.dll", DSA_S) == 0);
    QS_CHECK(violated(EXC("\xE2\x82\xAC\xF0\x9F\x98\x80.dll", "*"), NULL, "\xE2\x82\xAC\xF0\x9F\x98\x80.dll", DSA_S) == 0);
    static const char *const bad8[] = {"\xE9", "\xC3", "\xC0\x80", "\xE0\x80\x80", "\xED\xA0\x80", "\xF0\x80\x80\x80", "\xF4\x90\x80\x80", "\xFF"};
    for (int i = 0; i < 8; i++) {
        char t[400];
        snprintf(t, sizeof t, ALLOW("{\"file\":\"%s\",\"algorithm\":\"*\",\"reason\":\"x\"}"), bad8[i]);
        QS_CHECK(policy_rc(t) != 0);
    }
}

static char *baseline_of(const char *file, const char *rep, qs_json *j) {
    qs_gate g;
    run(&g, NULL, NULL, file, rep);
    qs_json_init(j, 0, 1);
    QS_CHECK(qs_gate_write_baseline(&g, j) == QS_RC_OK);
    qs_gate_free(&g);
    return j->buf;
}

static void baseline(void) {
    static const char *P = POL("\"*\"", "ANY", "fail", "pass", "");
    static const char *TWO = REP("COMPLETE", "", EV(0, 1), FI("RSA", "API_DEPENDENCY", 0, "SUPPORTED", "0") ","
                                 FI("RSA", "API_DEPENDENCY", 0, "SUPPORTED", "0"));
    static const char *K1 = REP("COMPLETE", "", KEY(0, "aa"), FI("RSA", "CERTIFICATE", 2048, "SUPPORTED", "0"));
    static const char *K12 = REP("COMPLETE", "", KEY(0, "aa") "," KEY(1, "bb"), FI("RSA", "CERTIFICATE", 2048, "SUPPORTED", "0,1"));
    static const char *K1024 = REP("COMPLETE", "", KEY(0, "aa"), FI("RSA", "CERTIFICATE", 1024, "SUPPORTED", "0"));
    qs_json s, u, k, k2, e;
    char *bs = baseline_of("bin/\xC3\xA9.dll", RSA_S, &s), *bu = baseline_of("a.dll", RSA_U, &u);
    char *bk = baseline_of("a.dll", K1, &k), *bk2 = baseline_of("a.dll", K12, &k2), *be = baseline_of("a.dll", REP("COMPLETE", "", "", ""), &e);
    QS_CHECK(violated(P, bs, "BIN/\xC3\xA9.dll", RSA_S) == 0);
    QS_CHECK(violated(P, bs, "\xC3\xA9.dll", RSA_S) == 1);        /* another file */
    QS_CHECK(violated(P, bs, "bin/\xC3\xA9.dll", DSA_S) == 1);    /* another algorithm */
    QS_CHECK(violated(P, bs, "bin/\xC3\xA9.dll", RSA_U) == 0);    /* weaker than accepted */
    QS_CHECK(violated(P, bs, "bin/\xC3\xA9.dll", TWO) == 1);      /* one entry covers one finding */
    QS_CHECK(violated(P, bu, "a.dll", RSA_U) == 0);
    QS_CHECK(violated(P, bu, "a.dll", RSA_S) == 1);               /* stronger than accepted */
    QS_CHECK(violated(P, bu, "f2104.dll", RSA_U) == 1);               /* same hash bucket as a.dll, another file */
    QS_CHECK(violated(P, bk, "a.dll", K1) == 0);
    QS_CHECK(violated(P, bk, "a.dll", K12) == 1);                 /* a new key of the same size */
    QS_CHECK(violated(P, bk2, "a.dll", K1) == 0);
    QS_CHECK(violated(P, bk2, "a.dll", K12) == 0);
    QS_CHECK(violated(P, bk, "a.dll", K1024) == 1);               /* another size */
    QS_CHECK(violated(P, bk, "a.dll", REP("COMPLETE", "", EV(0, 1), FI("RSA", "KEY_MATERIAL", 2048, "SUPPORTED", "0"))) == 1);
    QS_CHECK(violated(P, be, "a.dll", RSA_U) == 1);
    qs_json t;
    char *bt = baseline_of("a.dll", TWO, &t);
    QS_CHECK(violated(P, bt, "a.dll", TWO) == 0);                 /* several entries for one file */
    qs_json_free(&t);
    qs_json *all[] = {&s, &u, &k, &k2, &e};
    for (int i = 0; i < 5; i++) qs_json_free(all[i]);
    static const char *const damaged[] = {"{}", "{\"schema\":\"quantumscan-baseline/1\"}",
        "{\"schema\":\"quantumscan-baseline/2\",\"findings\":[]}", "{\"schema\":\"quantumscan-baseline/1\",\"findings\":[{}]}",
        "{\"schema\":\"quantumscan-baseline/1\",\"findings\":[{\"file\":\"a\",\"algorithm\":\"RSA\",\"asset_class\":\"X\",\"param\":0,\"outcome\":\"Y\",\"keys\":[]}]}",
        "{\"schema\":\"quantumscan-baseline/1\",\"findings\":[{\"file\":\"a\",\"algorithm\":\"RSA\",\"asset_class\":\"X\",\"param\":0,\"outcome\":\"SUPPORTED\"}]}"};
    for (int i = 0; i < 6; i++) {
        qs_gate g;
        const char *why = NULL;
        qs_gate_init(&g);
        QS_CHECK(qs_gate_baseline(&g, damaged[i], strlen(damaged[i]), &why) != 0 && why != NULL);
        qs_gate_free(&g);
    }
}

static void save(const char *name, const qs_json *j) {
    char p[512];
    (void)_mkdir(QS_TEST_OUT_DIR);
    snprintf(p, sizeof p, "%s/%s", QS_TEST_OUT_DIR, name);
    FILE *f = NULL;
    QS_CHECK(fopen_s(&f, p, "wb") == 0 && f);
    if (f) fwrite(j->buf, 1, j->len, f), fclose(f);
}

static void sarif(void) {
    qs_gate g;
    qs_json b, j;
    char *base = baseline_of("dir/a b.dll", RSA_S, &b);
    run(&g, EXC("*", "DSA"), base, "dir/a b.dll", RSA_S);
    qs_gate_add(&g, "c.dll", DSA_S, strlen(DSA_S), NULL);
    qs_gate_add(&g, "d#.dll", RSA_S, strlen(RSA_S), NULL);
    qs_gate_add(&g, "e.dll", RSA_U, strlen(RSA_U), NULL);
    static const char *UNP = REP("PARTIAL", "\"unpacked\":{\"size\":5},", EV(0, 77777), FI("X25519", "IMPLEMENTATION", 0, "UNRESOLVED", "0"));
    qs_gate_add(&g, "\xC3\xA9.dll", UNP, strlen(UNP), NULL);
    static const char *F = REP("FAILED", "", "", "");
    qs_gate_add(&g, "f.dll", F, strlen(F), NULL);
    qs_gate_unread(&g, 2, NULL);
    QS_CHECK(g.n_violations == 1 && g.n_allowed == 1 && g.n_known == 1 && g.n_file_violations == 2 && g.n_incomplete == 3);
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_gate_write_sarif(&g, "1.2.3", 4, &j) == QS_RC_OK);
    QS_CHECK(strstr(j.buf, "\"uri\":\"dir/a%20b.dll\",\"index\":0},\"region\":{\"byteOffset\":100,\"byteLength\":6}") != NULL);
    QS_CHECK(strstr(j.buf, "\"uri\":\"d%23.dll\"") && strstr(j.buf, "\"uri\":\"%C3%A9.dll\""));
    QS_CHECK(strstr(j.buf, "\"ruleId\":\"QS/RSA\",\"ruleIndex\":0,\"kind\":\"fail\",\"level\":\"warning\"") != NULL); /* baselined */
    QS_CHECK(strstr(j.buf, "\"ruleId\":\"QS/RSA\",\"ruleIndex\":0,\"kind\":\"fail\",\"level\":\"error\"") != NULL);   /* d#.dll */
    QS_CHECK(strstr(j.buf, "\"ruleId\":\"QS/RSA\",\"ruleIndex\":0,\"kind\":\"open\",\"level\":\"none\"") != NULL);    /* e.dll */
    QS_CHECK(strstr(j.buf, "\"baselineState\":\"unchanged\"") && strstr(j.buf, "\"baselineState\":\"new\""));
    QS_CHECK(strstr(j.buf, "\"suppressions\":[{\"kind\":\"external\",\"justification\":\"r\"}]") != NULL);
    QS_CHECK(strstr(j.buf, "77777") == NULL);         /* offsets of an unpacked image are not in the file */
    QS_CHECK(strstr(j.buf, "\"executionSuccessful\":false,\"exitCode\":4") != NULL);
    QS_CHECK(strstr(j.buf, "\"text\":\"[a](") == NULL && strstr(j.buf, "\"evidenceText\":\"[a](") != NULL);
    save("full.sarif", &j);
    qs_json_free(&j), qs_json_free(&b);
    qs_gate_free(&g);

    /* evidence that is not enough on its own is an error when the policy forbids it */
    run(&g, POL("\"RSA\"", "ANY", "fail", "pass", ""), NULL, "e.dll", RSA_U);
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_gate_write_sarif(&g, "1", 4, &j) == QS_RC_OK && strstr(j.buf, "\"kind\":\"fail\",\"level\":\"error\""));
    qs_json_free(&j);
    qs_gate_free(&g);

    qs_gate_init(&g); /* nothing scanned */
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_gate_write_sarif(&g, "1", 0, &j) == QS_RC_OK && strstr(j.buf, "\"executionSuccessful\":true"));
    save("empty.sarif", &j);
    qs_json_free(&j);
    qs_gate_free(&g);

    /* a report that cannot be used makes the outputs unusable, never silently shorter */
    static const char *const broken[] = {"{", REP("COMPLETE", "", EV(0, 1), FI("NEW", "CERTIFICATE", 0, "SUPPORTED", "0")),
                                         REP("COMPLETE", "", EV(0, 1), FI("*", "CERTIFICATE", 0, "SUPPORTED", "0")),
                                         REP("COMPLETE", "", EV(0, 1), FI("RSA", "X", 0, "SUPPORTED", "0"))};
    for (int i = 0; i < 4; i++) {
        run(&g, NULL, NULL, "a", broken[i]);
        qs_json_init(&j, 0, 0);
        QS_CHECK(g.bad == 1 && qs_gate_write_sarif(&g, "1", 0, &j) != QS_RC_OK && qs_gate_write_baseline(&g, &j) != QS_RC_OK);
        qs_json_free(&j);
        qs_gate_free(&g);
    }
}

static void utf8_names(void) {
    static const struct { const char *in, *out; } T[] = {
        {"a\"\\b\n\x7f", "\"a\\\"\\\\b\\u000a\\u007f\""}, {"", "\"\""}, {"\xC3\xA9", "\"\\u00e9\""}, {"\xDF\xBF", "\"\\u07ff\""},
        {"\xE0\xA0\x80", "\"\\u0800\""}, {"\xEF\xBF\xBF", "\"\\uffff\""}, {"\xF0\x90\x80\x80", "\"\\ud800\\udc00\""},
        {"\xF4\x8F\xBF\xBF", "\"\\udbff\\udfff\""}, {"\xC3\xA9\xFF", "\"\\u00c3\\u00a9\\u00ff\""} /* not UTF-8: bytes */};
    for (int i = 0; i < 9; i++) {
        qs_json j;
        qs_json_init(&j, 0, 0);
        qs_json_utf8(&j, T[i].in);
        QS_CHECK(qs_json_finish(&j) == QS_RC_OK && strcmp(j.buf, T[i].out) == 0);
        qs_json_free(&j);
    }
}

QS_TEST_MAIN(QS_T(utf8_names), QS_T(policy_file), QS_T(rules), QS_T(baseline), QS_T(sarif))
