/* See report_check.h. */
#include "qs/report_check.h"
#include "qs/report.h"

#include <string.h>

static int one_of(const qs_jv *d, uint32_t n, const char *const *names, size_t k) {
    for (size_t i = 0; i < k; i++)
        if (qs_jv_str_is(d, n, names[i])) return 1;
    return 0;
}

#define FAIL(msg)        \
    do {                 \
        *why = msg;      \
        goto fail;       \
    } while (0)

int qs_report_check(const char *json, size_t len, qs_report_view *v, const char **why) {
    static const char *dummy;
    if (why == NULL) why = &dummy;
    *why = NULL;
    if (v == NULL) return -1;
    memset(v, 0, sizeof *v);
    static const char *const results[] = {"COMPLETE", "PARTIAL", "UNSUPPORTED", "FAILED"};
    static const char *const cov_st[] = {"ANALYZED", "PARTIAL", "UNANALYZED", "UNSUPPORTED"};
    static const char *const outcomes[] = {"SUPPORTED", "UNRESOLVED", "CONFLICTED"};
    if (qs_jv_parse(&v->doc, json, len, 0) != 0) FAIL("not strict JSON");
    const qs_jv *d = &v->doc;
    if (d->v[0].type != QS_JV_OBJ || d->v[0].count != 2) FAIL("root must be an object with exactly 2 members");
    if (!qs_jv_str_is(d, qs_jv_get(d, 0, "schema"), QS_REPORT_SCHEMA)) FAIL("schema id");
    uint32_t c = qs_jv_get(d, 0, "canonical");
    if (c == 0 || d->v[c].type != QS_JV_OBJ) FAIL("canonical missing");
    v->canonical = c;
    uint32_t r = qs_jv_get(d, c, "result");
    if (!one_of(d, r, results, 4)) FAIL("result value");
    qs_jv_str_copy(d, r, v->result, sizeof v->result);

    uint32_t cov = qs_jv_get(d, c, "coverage");
    if (cov == 0 || d->v[cov].type != QS_JV_ARR) FAIL("coverage missing");
    for (uint32_t s = d->v[cov].first; s; s = d->v[s].next) {
        uint32_t st = qs_jv_get(d, s, "status");
        if (!one_of(d, st, cov_st, 4)) FAIL("coverage status");
        if (!qs_jv_str_is(d, st, "ANALYZED")) v->n_coverage_not_analyzed++;
    }
    uint32_t ev = qs_jv_get(d, c, "evidence");
    if (ev == 0 || d->v[ev].type != QS_JV_ARR) FAIL("evidence missing");
    for (uint32_t s = d->v[ev].first; s; s = d->v[s].next) {
        if (d->v[s].type != QS_JV_OBJ) FAIL("evidence item");
        /* principle 10, defence in depth: key material never carries text */
        if (qs_jv_str_is(d, qs_jv_get(d, s, "kind"), "KEY_MATERIAL") && qs_jv_get(d, s, "text")) FAIL("key text");
        v->n_evidence++;
    }
    uint32_t fi = qs_jv_get(d, c, "findings");
    if (fi == 0 || d->v[fi].type != QS_JV_ARR) FAIL("findings missing");
    for (uint32_t s = d->v[fi].first; s; s = d->v[s].next) {
        uint32_t o = qs_jv_get(d, s, "outcome");
        if (!one_of(d, o, outcomes, 3)) FAIL("finding outcome");
        if (d->v[qs_jv_get(d, s, "algorithm")].type != QS_JV_STR || d->v[qs_jv_get(d, s, "asset_class")].type != QS_JV_STR)
            FAIL("finding fields");
        v->n_findings++;
        if (qs_jv_str_is(d, o, "SUPPORTED")) v->n_supported++;
    }
    /* recompute the exit class (SPEC §3.2; same rule as qs_report_exit_class) */
    if (qs_jv_str_is(d, r, "FAILED") || qs_jv_str_is(d, r, "UNSUPPORTED")) v->exit_class = 3;
    else if (!qs_jv_str_is(d, r, "COMPLETE") || v->n_coverage_not_analyzed) v->exit_class = 2;
    else v->exit_class = v->n_supported ? 1 : 0;
    uint32_t sum = qs_jv_get(d, c, "summary");
    uint32_t ec = qs_jv_get(d, sum, "exit_class");
    if (ec == 0 || d->v[ec].type != QS_JV_INT || d->v[ec].neg || d->v[ec].u != (uint64_t)v->exit_class)
        FAIL("exit_class disagrees with the report content");
    return 0;
fail:
    qs_report_view_free(v);
    return -1;
}

void qs_report_view_free(qs_report_view *v) {
    if (v == NULL) return;
    qs_jv_free(&v->doc);
    v->canonical = 0;
}
