/* Unit tests for the evidence coverage heatmap (SPEC D27, heatmap.h).
 * File of 2560 bytes -> 256 bins of 10 bytes. Layout (overlaps on purpose):
 *   headers [0,25); exec section [20,50); data section [40,70); certificate [60,75); rest other.
 * Priority certificate > header > code > data > other gives, per bin:
 *   0,1: header 10 | 2: header 5 code 5 | 3,4: code 10 | 5: data 10 | 6: cert 10 | 7: cert 5 other 5
 * Coverage not ANALYZED: [45,55) and [50,52) (overlap counted once), [2555,2655) (clipped);
 * ANALYZED region [100,150) is not counted.
 * Evidence: 33 (SUPPORTED finding), 35 (UNRESOLVED finding), 2559 (no finding), no offset, 5000 (outside). */
#include <stdlib.h>
#include <string.h>
#include "qs_test.h"
#include "qs/model.h"
#include "qs/heatmap.h"
#include "qs/jsonv.h"
#include "qs/report.h"
#include "qs/report_check.h"

#define LEN 2560u

static qs_pe g_pe;
static qs_model g_m;

static void setup(void) {
    memset(&g_pe, 0, sizeof g_pe);
    g_pe.outcome = QS_PE_VALID;
    g_pe.file_len = LEN;
    g_pe.size_of_headers = 25;
    g_pe.num_sections = 2;
    g_pe.sections[0].characteristics = 0x20000000u, g_pe.sections[0].file_lo = 20, g_pe.sections[0].backed = 30;
    g_pe.sections[1].characteristics = 0x40000000u, g_pe.sections[1].file_lo = 40, g_pe.sections[1].backed = 30;
    g_pe.dirs[QS_PE_DIR_SECURITY].va = 60, g_pe.dirs[QS_PE_DIR_SECURITY].size = 15;
    qs_model_init(&g_m, 0);
    qs_model_add_coverage(&g_m, QS_STAGE_HEADERS, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, NULL);
    qs_model_add_coverage(&g_m, QS_STAGE_SECTION, QS_COV_PARTIAL, QS_CR_BUDGET_EXHAUSTED, 45, 10, NULL);
    qs_model_add_coverage(&g_m, QS_STAGE_SECTION, QS_COV_PARTIAL, QS_CR_BUDGET_EXHAUSTED, 50, 2, NULL);
    qs_model_add_coverage(&g_m, QS_STAGE_OVERLAY, QS_COV_UNANALYZED, QS_CR_BUDGET_EXHAUSTED, 2555, 100, NULL);
    qs_model_add_coverage(&g_m, QS_STAGE_SECTION, QS_COV_ANALYZED, QS_CR_NONE, 100, 50, NULL);
    static const uint64_t offs[] = {33, 35, 2559, 0, 5000};
    uint32_t idx[5];
    for (int k = 0; k < 5; k++) {
        qs_evidence e;
        memset(&e, 0, sizeof e);
        e.kind = QS_EV_IMPORT, e.strength = QS_STR_WEAK;
        e.loc.file_offset = offs[k];
        e.loc.rva = (uint32_t)(0x1000 + k);
        e.loc.validity = k == 3 ? 0 : QS_LOC_HAS_FILE_OFFSET;
        e.loc.section_id = QS_SECTION_NONE;
        qs_model_add_evidence(&g_m, &e, "x", &idx[k]);
    }
    qs_hypothesis h;
    memset(&h, 0, sizeof h);
    h.algorithm = 1, h.asset_class = 1, h.strength = QS_STR_WEAK, h.reach = 1, h.runtime = 1;
    h.outcome = QS_OUT_SUPPORTED;
    qs_model_add_hypothesis(&g_m, &h, &idx[0], 1, NULL);
    h.algorithm = 2, h.outcome = QS_OUT_UNRESOLVED;
    qs_model_add_hypothesis(&g_m, &h, &idx[1], 1, NULL);
    QS_CHECK(qs_model_finalize(&g_m) == QS_RC_OK);
}

/* value of array `key` (in "classes" if cls) at bin b */
static uint64_t at(const qs_jv *d, int cls, const char *key, uint32_t b) {
    uint32_t o = cls ? qs_jv_get(d, 0, "classes") : 0;
    uint32_t a = qs_jv_get(d, o, key), n = a ? d->v[a].first : 0;
    for (uint32_t i = 0; i < b && n; i++) n = d->v[n].next;
    return n ? d->v[n].u : 0xDEADu;
}

static void bins_classes_counts(void) {
    setup();
    QS_CHECK(qs_heat_bin_size(LEN) == 10 && qs_heat_bin_count(LEN) == 256);
    QS_CHECK(qs_heat_bin_size(5333) == 21 && qs_heat_bin_count(5333) == 254);
    QS_CHECK(qs_heat_bin_size(1) == 1 && qs_heat_bin_count(1) == 1 && qs_heat_bin_count(0) == 0);
    uint64_t dec[256] = {0};
    dec[3] = 7;
    qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_heatmap_write(&j, LEN, &g_pe, dec, &g_m) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    qs_jv d;
    QS_CHECK(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    static const struct { uint32_t b; uint64_t cert, hdr, code, data, other; } want[] = {
        {0, 0, 10, 0, 0, 0}, {1, 0, 10, 0, 0, 0}, {2, 0, 5, 5, 0, 0}, {3, 0, 0, 10, 0, 0}, {4, 0, 0, 10, 0, 0},
        {5, 0, 0, 0, 10, 0}, {6, 10, 0, 0, 0, 0}, {7, 5, 0, 0, 0, 5}, {255, 0, 0, 0, 0, 10}};
    for (size_t k = 0; k < sizeof want / sizeof want[0]; k++) {
        uint32_t b = want[k].b;
        QS_CHECK(at(&d, 1, "certificate", b) == want[k].cert);
        QS_CHECK(at(&d, 1, "header", b) == want[k].hdr);
        QS_CHECK(at(&d, 1, "code", b) == want[k].code);
        QS_CHECK(at(&d, 1, "data", b) == want[k].data);
        QS_CHECK(at(&d, 1, "other", b) == want[k].other);
    }
    QS_CHECK(at(&d, 0, "unanalyzed", 4) == 5 && at(&d, 0, "unanalyzed", 5) == 5 && at(&d, 0, "unanalyzed", 10) == 0 &&
             at(&d, 0, "unanalyzed", 255) == 5);
    QS_CHECK(at(&d, 0, "evidence", 3) == 2 && at(&d, 0, "finding_evidence", 3) == 2 &&
             at(&d, 0, "supported_evidence", 3) == 1);
    QS_CHECK(at(&d, 0, "evidence", 255) == 1 && at(&d, 0, "finding_evidence", 255) == 0);
    QS_CHECK(at(&d, 0, "evidence", 0) == 0); /* the evidence without a file offset is not placed */
    QS_CHECK(at(&d, 0, "decoded", 3) == 7);
    QS_CHECK(strstr(j.buf, "\"file_size\":2560,\"bin_size\":10,\"bins\":256,\"code_decoded\":true") != NULL);
    qs_jv_free(&d);
    qs_json_free(&j);
    /* no PE (or not VALID): every byte is "other"; no code analysis: decoded all 0 */
    g_pe.outcome = QS_PE_MALFORMED;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_heatmap_write(&j, LEN, &g_pe, NULL, &g_m) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    QS_CHECK(at(&d, 1, "other", 0) == 10 && at(&d, 1, "header", 0) == 0 && at(&d, 0, "decoded", 3) == 0);
    QS_CHECK(strstr(j.buf, "\"code_decoded\":false") != NULL);
    qs_jv_free(&d);
    qs_json_free(&j);
    qs_model_free(&g_m);
}

static int check_report(const char *hm) {
    qs_report_info info;
    memset(&info, 0, sizeof info);
    info.result = QS_FILE_COMPLETE;
    info.has_input = 1;
    info.input_size = LEN;
    info.heatmap_json = hm;
    info.heatmap_len = strlen(hm);
    qs_json j;
    qs_json_init(&j, 0, 0);
    int ok = qs_report_write(&j, &g_m, &info, 1) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK;
    qs_report_view v;
    const char *why = NULL;
    int rc = ok ? qs_report_check(j.buf, j.len, &v, &why) : -2;
    if (rc == 0) qs_report_view_free(&v);
    qs_json_free(&j);
    return rc;
}

static char *replace_once(const char *s, const char *a, const char *b) {
    const char *p = strstr(s, a);
    if (!p) return NULL;
    size_t n = strlen(s) - strlen(a) + strlen(b) + 1;
    char *o = (char *)malloc(n);
    size_t pre = (size_t)(p - s), nb = strlen(b), post = strlen(p + strlen(a));
    memcpy(o, s, pre);
    memcpy(o + pre, b, nb);
    memcpy(o + pre + nb, p + strlen(a), post + 1);
    return o;
}

static void checker_rejects_tampering(void) {
    setup();
    uint64_t dec[256] = {0};
    dec[3] = 7;
    qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_heatmap_write(&j, LEN, &g_pe, dec, &g_m) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(check_report(j.buf) == 0);
    static const char *const bad[][2] = {
        {"\"bin_size\":10", "\"bin_size\":11"},                 /* geometry not from the input size */
        {"\"header\":[10,10,5,", "\"header\":[10,10,6,"},       /* classes no longer add up */
        {"\"header\":[10,10,5,", "\"header\":[10,11,5,"},       /* more than the bin holds */
        {"\"evidence\":[0,0,0,2,", "\"evidence\":[0,0,0,1,"},   /* evidence recount differs */
        {"\"supported_evidence\":[0,0,0,1,", "\"supported_evidence\":[0,0,0,0,"},
        {"\"code_decoded\":true", "\"code_decoded\":false"},    /* decoded bytes without code analysis */
        {"\"bins\":256,", "\"bins\":256,\"extra\":1,"},         /* unknown member */
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        char *t = replace_once(j.buf, bad[k][0], bad[k][1]);
        QS_CHECK(t != NULL);
        if (t) QS_CHECK(check_report(t) != 0);
        free(t);
    }
    qs_json_free(&j);
    qs_model_free(&g_m);
}

QS_TEST_MAIN(QS_T(bins_classes_counts), QS_T(checker_rejects_tampering))
