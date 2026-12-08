/* T6: model finalize determinism, JSON writer, report split, key-material redaction.
 * Writes sample reports to QS_TEST_OUT_DIR for schema validation (test_report_schema). */
#include "qs_test.h"
#include "qs/hash.h"
#include "qs/json.h"
#include "qs/model.h"
#include "qs/report.h"

#ifndef QS_TEST_OUT_DIR
#error "QS_TEST_OUT_DIR must be defined by the build"
#endif

static uint32_t lcg(uint32_t *s) { *s = *s * 1664525u + 1013904223u; return *s >> 8; }

/* ---------- a synthetic analysis: N evidence items with duplicates, relations, hypotheses ---- */

#define NE 240
typedef struct ev_spec { qs_evidence e; char text[40]; int has_text; } ev_spec;
static ev_spec g_spec[NE];

static void make_specs(void) {
    uint32_t s = 7;
    for (int i = 0; i < NE; i++) {
        ev_spec *x = &g_spec[i];
        memset(x, 0, sizeof *x);
        int dup = i >= 200; /* the last 40 duplicate earlier ones exactly */
        if (dup) { *x = g_spec[i - 200]; continue; }
        x->e.kind = (uint16_t)(1 + lcg(&s) % (QS_EV_KIND_COUNT_ - 1));
        x->e.subtype = (uint16_t)(lcg(&s) % 3);
        x->e.strength = (uint8_t)(1 + lcg(&s) % 3);
        x->e.rule_id = 1000 + lcg(&s) % 5;
        x->e.rule_version = 1;
        x->e.length = 1 + lcg(&s) % 64;
        x->e.loc.file_offset = (lcg(&s) % 50) * 16; /* many equal offsets: tiebreaks matter */
        x->e.loc.validity = QS_LOC_HAS_FILE_OFFSET;
        if (x->e.kind == QS_EV_KEY_MATERIAL) {
            x->e.has_sha256 = 1;
            for (int k = 0; k < 32; k++) x->e.sha256[k] = (uint8_t)lcg(&s);
        } else if (lcg(&s) % 4) {
            x->has_text = 1;
            snprintf(x->text, sizeof x->text, "label-%u", lcg(&s) % 30);
        }
    }
}

/* Adds everything in the order given by perm; returns canonical JSON (caller frees). */
static char *build(const uint32_t *perm, qs_model *m) {
    qs_model_init(m, 0);
    uint32_t idx[NE];
    for (int k = 0; k < NE; k++) {
        const ev_spec *x = &g_spec[perm[k]];
        if (qs_model_add_evidence(m, &x->e, x->has_text ? x->text : NULL, &idx[perm[k]]) != QS_RC_OK) return NULL;
    }
    /* relations and hypotheses refer to spec numbers, mapped through idx (discovery order) */
    for (int k = 0; k < 60; k++) qs_model_add_relation(m, idx[k], idx[(k * 7 + 3) % NE], (qs_rel_kind)(1 + k % 6));
    for (int k = 0; k < 20; k++) {
        qs_hypothesis h;
        memset(&h, 0, sizeof h);
        h.algorithm = (uint16_t)(1 + k % 8);
        h.asset_class = (uint16_t)(1 + k % 5);
        h.outcome = (uint8_t)(1 + k % 3);
        h.strength = (uint8_t)(1 + k % 3);
        h.reach = QS_REACH_NO_REFERENCE_FOUND;
        h.runtime = QS_RT_NOT_TESTED;
        h.rule_id = 2000 + k % 4;
        h.rule_version = 1;
        uint32_t ev[4] = {idx[k], idx[k + 200 < NE ? k + 200 : k], idx[(k * 13) % NE], idx[k]};
        qs_model_add_hypothesis(m, &h, ev, 4, NULL);
    }
    for (int k = 0; k < 12; k++)
        qs_model_add_coverage(m, (qs_stage)(1 + k % 12), (qs_cov_status)(1 + k % 4), (qs_cov_reason)(k % 14),
                              (uint64_t)k * 100, 50, k % 2 ? ".text" : NULL);
    if (qs_model_finalize(m) != QS_RC_OK) return NULL;
    qs_report_info info;
    memset(&info, 0, sizeof info);
    info.result = QS_FILE_COMPLETE;
    qs_json j;
    qs_json_init(&j, 0, 0);
    if (qs_report_write(&j, m, &info, 1) != QS_RC_OK || qs_json_finish(&j) != QS_RC_OK) { qs_json_free(&j); return NULL; }
    char *out = j.buf;
    j.buf = NULL;
    qs_json_free(&j);
    return out;
}

static void determinism(void) {
    make_specs();
    uint32_t perm[NE];
    for (uint32_t i = 0; i < NE; i++) perm[i] = i;
    qs_model m;
    char *ref = build(perm, &m);
    QS_REQUIRE(ref != NULL);
    QS_CHECK_EQ_U64(m.n_ev, 200); /* 40 exact duplicates merged */
    QS_CHECK_EQ_U64(m.n_hyp, 20);
    for (uint32_t i = 1; i < m.n_ev; i++) QS_CHECK(m.ev[i - 1].loc.file_offset <= m.ev[i].loc.file_offset);
    qs_model_finalize(&m); /* idempotent */
    qs_model_free(&m);
    uint32_t s = 99, same = 0;
    for (int run = 0; run < 1000; run++) {
        for (uint32_t i = NE - 1; i > 0; i--) { /* Fisher-Yates shuffle of discovery order */
            uint32_t k = lcg(&s) % (i + 1), t = perm[i];
            perm[i] = perm[k];
            perm[k] = t;
        }
        char *got = build(perm, &m);
        same += got && strcmp(got, ref) == 0;
        free(got);
        qs_model_free(&m);
    }
    fprintf(stdout, "    1000 shuffled discovery orders: %u identical canonical outputs (%zu bytes)\n", same, strlen(ref));
    QS_CHECK_EQ_U64(same, 1000);
    free(ref);
}

static void json_writer(void) {
    qs_json j;
    qs_json_init(&j, 0, 0);
    char all[256];
    for (int i = 0; i < 255; i++) all[i] = (char)(i + 1);
    qs_json_obj_begin(&j);
    qs_json_kstr(&j, "a", "x\"y\\z");
    qs_json_key(&j, "b");
    qs_json_strn(&j, "\x01\x7F\x80\xFF", 4);
    qs_json_ku64(&j, "c", UINT64_MAX);
    qs_json_key(&j, "d");
    qs_json_i64(&j, INT64_MIN);
    qs_json_key(&j, "e");
    qs_json_arr_begin(&j);
    qs_json_arr_end(&j);
    qs_json_key(&j, "f");
    qs_json_strn(&j, all, 255);
    qs_json_obj_end(&j);
    QS_REQUIRE(qs_json_finish(&j) == QS_RC_OK);
    static const char want[] = "{\"a\":\"x\\\"y\\\\z\",\"b\":\"\\u0001\\u007f\\u0080\\u00ff\",\"c\":18446744073709551615,"
                               "\"d\":-9223372036854775808,\"e\":[],\"f\":\"\\u0001";
    QS_CHECK(strncmp(j.buf, want, sizeof want - 1) == 0);
    for (size_t i = 0; i < j.len; i++) QS_CHECK((unsigned char)j.buf[i] >= 0x20 && (unsigned char)j.buf[i] < 0x7F);
    qs_json_free(&j);

    /* misuse is sticky and reported */
    qs_json_init(&j, 0, 0);
    qs_json_obj_begin(&j);
    qs_json_arr_end(&j);
    QS_CHECK(qs_json_finish(&j) != QS_RC_OK);
    qs_json_free(&j);
    qs_json_init(&j, 0, 0);
    qs_json_obj_begin(&j);
    QS_CHECK_EQ_U64(qs_json_finish(&j), QS_RC_BAD_ARG); /* unclosed */
    qs_json_free(&j);
    qs_json_init(&j, 16, 0); /* size cap */
    qs_json_str(&j, "0123456789abcdefghij");
    QS_CHECK_EQ_U64(qs_json_finish(&j), QS_RC_TOO_LARGE);
    qs_json_free(&j);
    qs_json_init(&j, 0, 0);
    for (int d = 0; d < QS_JSON_MAX_DEPTH + 2; d++) qs_json_arr_begin(&j);
    QS_CHECK_EQ_U64(qs_json_finish(&j), QS_RC_TOO_LARGE);
    qs_json_free(&j);
}

static void model_rules(void) {
    qs_model m;
    qs_model_init(&m, 3);
    qs_evidence e;
    memset(&e, 0, sizeof e);
    e.kind = QS_EV_KEY_MATERIAL;
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "secret", NULL), QS_RC_BAD_ARG); /* principle 10 */
    e.kind = QS_EV_IMPORT;
    uint32_t a, b;
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "x", &a), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "y", &b), QS_RC_OK);
    qs_hypothesis h;
    memset(&h, 0, sizeof h);
    QS_CHECK_EQ_U64(qs_model_add_hypothesis(&m, &h, NULL, 0, NULL), QS_RC_BAD_ARG); /* needs evidence */
    QS_CHECK_EQ_U64(qs_model_add_relation(&m, a, 99, QS_REL_SIGNS), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "z", NULL), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "w", NULL), QS_RC_TOO_LARGE); /* max_items 3 */
    QS_CHECK_EQ_U64(m.truncated, 1);
    QS_CHECK_EQ_U64(qs_model_finalize(&m), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_model_add_evidence(&m, &e, "v", NULL), QS_RC_BAD_ARG); /* finalized */
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_COMPLETE), 2);           /* truncated => partial */
    qs_model_free(&m);

    qs_model_init(&m, 0);
    qs_model_add_evidence(&m, &e, "x", &a);
    h.algorithm = QS_ALG_RSA;
    h.asset_class = QS_AC_API_DEPENDENCY;
    h.outcome = QS_OUT_UNRESOLVED;
    qs_model_add_hypothesis(&m, &h, &a, 1, NULL);
    qs_model_add_coverage(&m, QS_STAGE_IMPORTS, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, NULL);
    qs_model_finalize(&m);
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_COMPLETE), 0); /* UNRESOLVED is not a finding for exit 1 */
    m.hyp[0].outcome = QS_OUT_SUPPORTED;
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_COMPLETE), 1);
    m.cov[0].status = QS_COV_PARTIAL;
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_COMPLETE), 2);
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_FAILED), 3);
    QS_CHECK_EQ_U64(qs_report_exit_class(&m, QS_FILE_UNSUPPORTED), 3);
    QS_CHECK_EQ_U64(qs_report_exit_class(NULL, QS_FILE_COMPLETE), 0);
    qs_model_free(&m);
}

static int write_file(const char *name, const char *text) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", QS_TEST_OUT_DIR, name);
    FILE *fp = NULL;
    if (fopen_s(&fp, path, "wb") != 0 || fp == NULL) return -1;
    size_t n = strlen(text);
    int ok = fwrite(text, 1, n, fp) == n;
    fclose(fp);
    return ok ? 0 : -1;
}

/* contains any window of >= 8 bytes of key, raw or as lower-case hex */
static int leaks(const char *out, const uint8_t *key, size_t klen) {
    size_t olen = strlen(out);
    char hex[17];
    for (size_t i = 0; i + 8 <= klen; i++) {
        for (size_t p = 0; p + 8 <= olen; p++)
            if (memcmp(out + p, key + i, 8) == 0) return 1;
        for (int k = 0; k < 8; k++) snprintf(hex + 2 * k, 3, "%02x", key[i + k]);
        if (strstr(out, hex)) return 1;
    }
    return 0;
}

static void reports_and_redaction(void) {
    /* synthetic key material: 256 printable bytes, so a text leak would be visible as-is */
    uint8_t key[256];
    uint32_t s = 4242;
    for (int i = 0; i < 256; i++) key[i] = (uint8_t)('A' + lcg(&s) % 26);

    qs_model m;
    qs_model_init(&m, 0);
    qs_evidence e;
    memset(&e, 0, sizeof e);
    e.kind = QS_EV_KEY_MATERIAL;
    e.subtype = 1;
    e.strength = QS_STR_STRONG;
    e.length = sizeof key;
    e.loc.file_offset = 0x1A2C0;
    e.loc.rva = 0x3000;
    e.loc.section_id = 1;
    e.loc.validity = QS_LOC_HAS_FILE_OFFSET | QS_LOC_HAS_RVA | QS_LOC_IN_SECTION;
    e.has_sha256 = 1;
    QS_REQUIRE(qs_hash(QS_HASH_SHA256, key, sizeof key, e.sha256, 32) == QS_RC_OK);
    uint32_t k1, i1, i2;
    QS_REQUIRE(qs_model_add_evidence(&m, &e, NULL, &k1) == QS_RC_OK);
    memset(&e, 0, sizeof e);
    e.kind = QS_EV_IMPORT;
    e.strength = QS_STR_MODERATE;
    e.rule_id = 7;
    e.rule_version = 1;
    e.loc.rva = 0x2200;
    e.loc.validity = QS_LOC_HAS_RVA;
    QS_REQUIRE(qs_model_add_evidence(&m, &e, "bcrypt.dll!BCryptSignHash", &i1) == QS_RC_OK);
    e.kind = QS_EV_STRING_UTF16;
    e.flags = QS_EVF_WHOLE_STRING;
    e.loc.file_offset = 0x900;
    e.loc.validity = QS_LOC_HAS_FILE_OFFSET | QS_LOC_IN_OVERLAY;
    QS_REQUIRE(qs_model_add_evidence(&m, &e, "RSA\x01\"\xC3\xA9", &i2) == QS_RC_OK); /* hostile bytes */
    qs_model_add_relation(&m, i2, i1, QS_REL_CO_LOCATED);
    qs_hypothesis h;
    memset(&h, 0, sizeof h);
    h.algorithm = QS_ALG_RSA;
    h.asset_class = QS_AC_KEY_MATERIAL;
    h.param = 2048;
    h.outcome = QS_OUT_SUPPORTED;
    h.strength = QS_STR_STRONG;
    h.reach = QS_REACH_NO_REFERENCE_FOUND;
    h.runtime = QS_RT_NOT_TESTED;
    uint32_t ev2[2] = {k1, i1};
    qs_model_add_hypothesis(&m, &h, ev2, 2, NULL);
    for (int st = 1; st < QS_STAGE_COUNT_; st++)
        qs_model_add_coverage(&m, (qs_stage)st, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, NULL);
    qs_model_add_coverage(&m, QS_STAGE_SECTION, QS_COV_PARTIAL, QS_CR_PACKED_SUSPECTED, 0x400, 0x200, ".tex\xFFt");
    QS_REQUIRE(qs_model_finalize(&m) == QS_RC_OK);

    static qs_pe pe;
    memset(&pe, 0, sizeof pe);
    pe.outcome = QS_PE_VALID;
    pe.machine = 0x8664;
    pe.magic = 0x20B;
    pe.num_sections = 1;
    memcpy(pe.sections[0].name, ".text\0\0\0", 9);

    qs_report_info a, b;
    memset(&a, 0, sizeof a);
    a.result = QS_FILE_PARTIAL;
    a.has_input = 1;
    a.input_size = 12345;
    a.pe = &pe;
    a.db.present = 1;
    a.db.version = 3;
    snprintf(a.db.signer_id, sizeof a.db.signer_id, "qs-dev-DEV-ONLY");
    a.options.min_string_chars = 4;
    a.options.max_input_size = (uint64_t)1 << 31;
    b = a;
    a.run.input_path_utf8 = "C:\\first\\path\\sample.exe";
    a.run.started_utc = "2026-12-08T10:00:00Z";
    a.run.host = "HOST-A";
    a.run.scanner_impl = "scalar";
    b.run.input_path_utf8 = "D:\\other\\copy.exe";
    b.run.started_utc = "2027-01-01T00:00:00Z";
    b.run.host = "HOST-B";
    b.run.duration_ms = 99;

    char *txt[4];
    for (int v = 0; v < 4; v++) {
        qs_json j;
        qs_json_init(&j, 0, v >= 2);
        QS_REQUIRE(qs_report_write(&j, &m, v % 2 ? &b : &a, v < 2) == QS_RC_OK);
        QS_REQUIRE(qs_json_finish(&j) == QS_RC_OK);
        txt[v] = j.buf;
    }
    QS_CHECK(strcmp(txt[0], txt[1]) == 0);           /* canonical identical across path / time / host */
    QS_CHECK(strcmp(txt[2], txt[3]) != 0);           /* full reports differ (run_metadata) */
    QS_CHECK(strstr(txt[0], "first") == NULL && strstr(txt[0], "HOST") == NULL && strstr(txt[0], "2026") == NULL &&
             strstr(txt[0], "scalar") == NULL);
    QS_CHECK(strstr(txt[2], "HOST-A") != NULL);
    for (int v = 0; v < 4; v++) QS_CHECK(!leaks(txt[v], key, sizeof key));
    QS_CHECK(strstr(txt[0], "\"RSA\\u0001\\\"\\u00c3\\u00a9\"") != NULL);
    QS_CHECK(write_file("t6_full_a.json", txt[2]) == 0);
    QS_CHECK(write_file("t6_full_b.json", txt[3]) == 0);
    QS_CHECK(write_file("t6_canonical.json", txt[0]) == 0);
    for (int v = 0; v < 4; v++) free(txt[v]);

    /* failed file: no input, no PE, empty model */
    qs_model empty;
    qs_model_init(&empty, 0);
    qs_model_add_coverage(&empty, QS_STAGE_HEADERS, QS_COV_UNANALYZED, QS_CR_IO_ERROR, 0, 0, NULL);
    qs_model_finalize(&empty);
    qs_report_info f;
    memset(&f, 0, sizeof f);
    f.result = QS_FILE_FAILED;
    f.result_reason = "IO_ERROR";
    f.run.has_worker_exit_code = 1;
    f.run.worker_exit_code = 3221225477u;
    qs_json j;
    qs_json_init(&j, 0, 1);
    QS_REQUIRE(qs_report_write(&j, &empty, &f, 0) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(strstr(j.buf, "\"exit_class\": 3") != NULL);
    QS_CHECK(write_file("t6_failed.json", j.buf) == 0);
    qs_json_free(&j);
    qs_model_free(&empty);
    qs_model_free(&m);
}

QS_TEST_MAIN(QS_T(determinism), QS_T(json_writer), QS_T(model_rules), QS_T(reports_and_redaction))
