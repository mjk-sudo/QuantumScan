/* See report_check.h. */
#include "qs/report_check.h"
#include "qs/report.h"
#include "qs/callgraph.h"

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

static int is_u(const qs_jv *d, uint32_t n, uint64_t max) {
    return n && d->v[n].type == QS_JV_INT && !d->v[n].neg && d->v[n].u <= max;
}
static int is_bool(const qs_jv *d, uint32_t n) { return n && (d->v[n].type == QS_JV_TRUE || d->v[n].type == QS_JV_FALSE); }

/* SPEC D24: the call graph is checked as strictly as the canonical part: every edge names a
   listed function (caller, and callee for internal edges) or a listed import. NULL if valid. */
static const char *check_call_graph(const qs_jv *d, uint32_t cg, qs_report_view *v) {
    static const char *const kinds[] = {"CALL", "TAIL_JMP", "IMPORT_CALL", "IMPORT_JMP"};
    static const char *const roots[] = {"ENTRY", "EXPORT", "TLS", "PDATA", "CALL_TARGET", "ADDRESS_TAKEN",
                                         "TAIL_CALL_TARGET", "UNWIND_HANDLER"};
    if (d->v[cg].type != QS_JV_OBJ) return "call_graph type";
    if (!is_bool(d, qs_jv_get(d, cg, "complete"))) return "call_graph.complete";
    uint32_t st = qs_jv_get(d, cg, "stats");
    if (!st || d->v[st].type != QS_JV_OBJ) return "call_graph.stats";
    for (uint32_t s = d->v[st].first; s; s = d->v[s].next)
        if (!(d->v[s].type == QS_JV_INT && !d->v[s].neg) && !is_bool(d, s)) return "call_graph.stats value";
    uint32_t omitted = qs_jv_get(d, st, "lists_omitted");
    if (!is_bool(d, omitted)) return "call_graph.stats.lists_omitted";
    uint32_t fn = qs_jv_get(d, cg, "functions"), im = qs_jv_get(d, cg, "imports"), ed = qs_jv_get(d, cg, "edges");
    if (d->v[omitted].type == QS_JV_TRUE) return (fn || im || ed) ? "call_graph lists present though omitted" : NULL;
    if (!fn || d->v[fn].type != QS_JV_ARR || !im || d->v[im].type != QS_JV_ARR || !ed || d->v[ed].type != QS_JV_ARR)
        return "call_graph lists";
    if (d->v[fn].count > QS_CG_MAX_FUNCS || d->v[ed].count > QS_CG_MAX_EDGES) return "call_graph too large";
    uint64_t prev = 0;
    int first = 1;
    for (uint32_t s = d->v[fn].first; s; s = d->v[s].next) {
        uint32_t r = qs_jv_get(d, s, "rva"), nm = qs_jv_get(d, s, "name"), ro = qs_jv_get(d, s, "roots");
        if (!is_u(d, r, 0xFFFFFFFFu) || (!first && d->v[r].u <= prev)) return "call_graph function rva (sorted, unique)";
        if (!nm || (d->v[nm].type != QS_JV_STR && d->v[nm].type != QS_JV_NULL)) return "call_graph function name";
        if (!ro || d->v[ro].type != QS_JV_ARR) return "call_graph function roots";
        for (uint32_t k = d->v[ro].first; k; k = d->v[k].next)
            if (!one_of(d, k, roots, 8)) return "call_graph function root";
        uint32_t re = qs_jv_get(d, s, "reachable");
        if (!is_bool(d, re)) return "call_graph function reachable";
        if (d->v[re].type == QS_JV_TRUE) v->cg_reachable++;
        prev = d->v[r].u, first = 0;
        v->cg_functions++;
    }
    uint32_t n_imp = 0;
    for (uint32_t s = d->v[im].first; s; s = d->v[s].next, n_imp++)
        if (!is_u(d, qs_jv_get(d, s, "id"), n_imp) || d->v[qs_jv_get(d, s, "id")].u != n_imp) return "call_graph import id";
    for (uint32_t s = d->v[ed].first; s; s = d->v[s].next) {
        uint32_t k = qs_jv_get(d, s, "kind");
        if (!one_of(d, k, kinds, 4)) return "call_graph edge kind";
        uint32_t ca = qs_jv_get(d, s, "caller");
        if (!is_u(d, ca, 0xFFFFFFFFu) || !is_u(d, qs_jv_get(d, s, "sites"), 0xFFFFFFFFu) ||
            d->v[qs_jv_get(d, s, "sites")].u == 0 || !is_u(d, qs_jv_get(d, s, "first_site"), 0xFFFFFFFFu))
            return "call_graph edge fields";
        int imp = qs_jv_str_is(d, k, "IMPORT_CALL") || qs_jv_str_is(d, k, "IMPORT_JMP");
        uint32_t ce = qs_jv_get(d, s, imp ? "import" : "callee");
        if (!is_u(d, ce, imp ? (n_imp ? n_imp - 1u : 0u) : 0xFFFFFFFFu) || (imp && n_imp == 0)) return "call_graph edge target";
        v->cg_edges++;
    }
    return NULL;
}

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
    uint32_t cgn = qs_jv_get(d, 0, "call_graph");
    if (d->v[0].type != QS_JV_OBJ || d->v[0].count != (cgn ? 3u : 2u))
        FAIL("root must hold schema, canonical and optionally call_graph");
    if (cgn) {
        const char *w = check_call_graph(d, cgn, v);
        if (w) FAIL(w);
        v->call_graph = cgn;
    }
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
