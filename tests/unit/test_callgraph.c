/* Unit tests for the interprocedural call graph (SPEC D24, callgraph.h).
 * The inputs are built by hand (sections, .pdata ranges, IAT slots, decoded call sites), so each
 * expected node and edge follows from the rules in callgraph.h alone. */
#include <stdlib.h>
#include <string.h>
#include "qs_test.h"
/* model.h before pe_tables.h: model.h has an enum constant QS_STR_NONE, pe_tables.h a macro */
#include "qs/model.h"
#include "qs/report.h"
#include "qs/report_check.h"
#include "qs/callgraph.h"
#include "qs/jsonv.h"

static qs_pe g_pe;
static qs_rf_entry g_rf[4];
static qs_pe_pdata g_pd;
static qs_imp_module g_mod;
static qs_imp_entry g_imp[2];
static qs_pe_tables g_t;
static char g_pool[] = "kernel32.dll\0BCryptOpenAlgorithmProvider\0";

/* .text = [0x1000, 0x3000) executable; .rdata = [0x3000, 0x4000) holds the IAT */
static void setup(void) {
    memset(&g_pe, 0, sizeof g_pe);
    g_pe.num_sections = 2;
    g_pe.sections[0].va = 0x1000, g_pe.sections[0].backed = 0x2000, g_pe.sections[0].characteristics = 0x60000020u;
    g_pe.sections[1].va = 0x3000, g_pe.sections[1].backed = 0x1000, g_pe.sections[1].characteristics = 0x40000040u;
    memset(g_rf, 0, sizeof g_rf);
    g_rf[0].begin = 0x1000, g_rf[0].end = 0x1100;                          /* A */
    g_rf[1].begin = 0x1200, g_rf[1].end = 0x1300;                          /* B */
    g_rf[2].begin = 0x1300, g_rf[2].end = 0x1380;                          /* C */
    g_rf[3].begin = 0x2800, g_rf[3].end = 0x2840;                          /* B's cold chunk (chained) */
    g_rf[3].flags = QS_RF_CHAINED, g_rf[3].uw_status = QS_TBL_ANALYZED, g_rf[3].primary_begin = 0x1200;
    memset(&g_pd, 0, sizeof g_pd);
    g_pd.v = g_rf, g_pd.n = 4;
    memset(&g_t, 0, sizeof g_t);
    memset(g_imp, 0, sizeof g_imp);
    g_mod.name.off = 0, g_mod.name.len = 12;
    g_imp[0].module = 0, g_imp[0].name.off = 13, g_imp[0].name.len = 27;
    g_imp[0].slot_loc.rva = 0x3010, g_imp[0].slot_loc.validity = QS_LOC_HAS_RVA;
    g_imp[1].module = 0, g_imp[1].name.off = QS_STR_NONE, g_imp[1].flags = QS_EF_BY_ORDINAL, g_imp[1].ordinal = 7;
    g_imp[1].slot_loc.rva = 0x3018, g_imp[1].slot_loc.validity = QS_LOC_HAS_RVA;
    g_t.modules = &g_mod, g_t.num_modules = 1;
    g_t.entries = g_imp, g_t.num_entries = 2;
    g_t.pool = g_pool, g_t.pool_len = sizeof g_pool;
}

static qs_code_call C(uint32_t from, uint32_t target, uint8_t kind) { return (qs_code_call){from, target, kind, 0, {0, 0}}; }

static const qs_cg_func *fn(const qs_callgraph *g, uint32_t rva) {
    for (uint32_t i = 0; i < g->n_funcs; i++)
        if (g->funcs[i].rva == rva) return &g->funcs[i];
    return NULL;
}
static const qs_cg_edge *edge(const qs_callgraph *g, uint32_t caller, uint8_t kind, uint32_t callee) {
    for (uint32_t i = 0; i < g->n_edges; i++)
        if (g->edges[i].caller == caller && g->edges[i].kind == kind && g->edges[i].callee == callee) return &g->edges[i];
    return NULL;
}

static void build(qs_code_call *calls, uint32_t n, qs_code_root *roots, uint32_t nr, qs_code_ref *refs, uint32_t nrefs,
                  qs_callgraph *g) {
    qs_code_result r;
    memset(&r, 0, sizeof r);
    r.calls = calls, r.n_calls = n;
    r.roots = roots, r.n_roots = nr;
    r.refs = refs, r.n_refs = nrefs;
    QS_CHECK(qs_callgraph_build(&r, &g_pe, &g_t, &g_pd, g) == QS_RC_OK);
}

static void direct_calls_and_attribution(void) {
    setup();
    qs_code_call c[] = {
        C(0x1010, 0x1200, QS_CCALL_CALL), /* A -> B */
        C(0x1050, 0x1200, QS_CCALL_CALL), /* A -> B again: one edge, 2 sites */
        C(0x2810, 0x1300, QS_CCALL_CALL), /* in B's chained cold chunk: caller is B */
        C(0x1210, 0x2000, QS_CCALL_CALL), /* B -> leaf at 0x2000 (no .pdata) */
        C(0x2004, 0x1000, QS_CCALL_CALL), /* leaf 0x2000 -> A: attributed by nearest start */
        C(0x1220, 0x3500, QS_CCALL_CALL), /* target outside code: not an edge */
    };
    qs_code_root roots[] = {{0x1000, QS_CROOT_ENTRY, {0}}};
    qs_callgraph g;
    build(c, 6, roots, 1, NULL, 0, &g);
    const qs_cg_edge *e = edge(&g, 0x1000, QS_CGE_CALL, 0x1200);
    QS_CHECK(e && e->sites == 2 && e->first_site == 0x1010);
    QS_CHECK(edge(&g, 0x1200, QS_CGE_CALL, 0x1300) != NULL);
    QS_CHECK(edge(&g, 0x1200, QS_CGE_CALL, 0x2000) != NULL);
    QS_CHECK(edge(&g, 0x2000, QS_CGE_CALL, 0x1000) != NULL);
    QS_CHECK_EQ_U64(g.bad_targets, 1);
    QS_CHECK_EQ_U64(g.n_edges, 4);
    QS_CHECK(fn(&g, 0x2800) == NULL); /* a chained chunk is not a function */
    QS_CHECK(fn(&g, 0x2000) && (fn(&g, 0x2000)->flags & QS_CGF_CALLED) && !(fn(&g, 0x2000)->flags & QS_CGF_PDATA));
    QS_CHECK(fn(&g, 0x1000)->flags & QS_CGF_ENTRY);
    qs_callgraph_free(&g);
}

static void tail_jumps(void) {
    setup();
    qs_code_call c[] = {
        C(0x1020, 0x1040, QS_CCALL_JMP), /* inside A: a loop, not an edge */
        C(0x1030, 0x1000, QS_CCALL_JMP), /* to A's own start: not an edge */
        C(0x1060, 0x1300, QS_CCALL_JMP), /* A -> C start: tail call */
        C(0x1070, 0x1250, QS_CCALL_JMP), /* into the middle of B: not an edge, not a start */
        C(0x1080, 0x1800, QS_CCALL_JMP), /* A -> code outside every range: new start (tail target) */
        C(0x1804, 0x1900, QS_CCALL_JMP), /* leaf 0x1800 -> after the next start (0x1900 is called): edge */
        C(0x1240, 0x1900, QS_CCALL_CALL),
        C(0x1904, 0x1700, QS_CCALL_JMP), /* leaf 0x1900 -> before its own start: new start */
        C(0x1210, 0x2810, QS_CCALL_JMP), /* B -> its own cold chunk: not an edge */
    };
    qs_callgraph g;
    build(c, 9, NULL, 0, NULL, 0, &g);
    QS_CHECK(edge(&g, 0x1000, QS_CGE_TAIL_JMP, 0x1300) != NULL);
    QS_CHECK(edge(&g, 0x1000, QS_CGE_TAIL_JMP, 0x1800) != NULL);
    QS_CHECK(edge(&g, 0x1800, QS_CGE_TAIL_JMP, 0x1900) != NULL);
    QS_CHECK(edge(&g, 0x1900, QS_CGE_TAIL_JMP, 0x1700) != NULL);
    QS_CHECK(fn(&g, 0x1250) == NULL && fn(&g, 0x1040) == NULL && fn(&g, 0x2810) == NULL);
    QS_CHECK(fn(&g, 0x1800) && (fn(&g, 0x1800)->flags & QS_CGF_TAIL_TARGET));
    QS_CHECK(fn(&g, 0x1700) && (fn(&g, 0x1700)->flags & QS_CGF_TAIL_TARGET));
    QS_CHECK_EQ_U64(g.n_edges, 5); /* + B -> 0x1900 CALL */
    QS_CHECK_EQ_U64(g.intra_jumps, 4);
    qs_callgraph_free(&g);
}

static void imports_and_unresolved(void) {
    setup();
    qs_code_call c[] = {
        C(0x1010, 0x3010, QS_CCALL_CALL_MEM), /* A calls BCryptOpenAlgorithmProvider through its IAT slot */
        C(0x1020, 0x3018, QS_CCALL_JMP_MEM),  /* A tail-jumps to the ordinal import */
        C(0x1030, 0x3020, QS_CCALL_CALL_MEM), /* not an IAT slot: unresolved, never guessed */
    };
    qs_callgraph g;
    build(c, 3, NULL, 0, NULL, 0, &g);
    QS_CHECK(edge(&g, 0x1000, QS_CGE_IMPORT_CALL, 0) != NULL);
    QS_CHECK(edge(&g, 0x1000, QS_CGE_IMPORT_JMP, 1) != NULL);
    QS_CHECK_EQ_U64(g.unresolved_mem, 1);
    QS_CHECK_EQ_U64(g.n_edges, 2);
    /* the JSON names the import and module, and parses as strict JSON */
    qs_json j;
    qs_json_init(&j, 0, 0);
    qs_callgraph_write(&j, &g, &g_pe, &g_t, 5, NULL, 0, NULL, 0);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(strstr(j.buf, "\"name\":\"BCryptOpenAlgorithmProvider\"") != NULL);
    QS_CHECK(strstr(j.buf, "\"module\":\"kernel32.dll\"") != NULL);
    QS_CHECK(strstr(j.buf, "\"ordinal\":7") != NULL);
    QS_CHECK(strstr(j.buf, "\"indirect_calls_and_jumps\":5") != NULL);
    qs_jv d;
    QS_CHECK(qs_jv_parse(&d, j.buf, j.len, 0) == 0);
    qs_jv_free(&d);
    qs_json_free(&j);
    qs_callgraph_free(&g);
}

static void address_taken_and_handlers(void) {
    setup();
    g_rf[0].flags = QS_RF_HAS_HANDLER, g_rf[0].handler_rva = 0x2400; /* A's exception handler */
    qs_code_ref refs[] = {
        {0x1250, 0x1000, QS_CREF_CODE_RIP, 0, 7, 0}, /* into the middle of B: a label, not a function */
        {0x1300, 0x1004, QS_CREF_CODE_RIP, 0, 7, 0}, /* C's start */
        {0x2100, 0x3008, QS_CREF_DATA_PTR, 0, 0, 0}, /* pointer to code outside every range */
        {0x3010, 0x1008, QS_CREF_CODE_RIP, 0, 7, 0}, /* data: ignored */
    };
    qs_callgraph g;
    build(NULL, 0, NULL, 0, refs, 4, &g);
    QS_CHECK(fn(&g, 0x1250) == NULL);
    QS_CHECK(fn(&g, 0x1300) && (fn(&g, 0x1300)->flags & QS_CGF_ADDRESS_TAKEN));
    QS_CHECK(fn(&g, 0x2100) && (fn(&g, 0x2100)->flags & QS_CGF_ADDRESS_TAKEN));
    QS_CHECK(fn(&g, 0x2400) && (fn(&g, 0x2400)->flags & QS_CGF_UNWIND_HANDLER));
    QS_CHECK(fn(&g, 0x3010) == NULL);
    qs_callgraph_free(&g);
}

static void reachability(void) {
    setup();
    qs_code_call c[] = {
        C(0x1010, 0x1200, QS_CCALL_CALL),     /* entry A -> B */
        C(0x1210, 0x1800, QS_CCALL_JMP),      /* B -> 0x1800 by tail call */
        C(0x1310, 0x1000, QS_CCALL_CALL),     /* C -> A: C itself is not reached */
        C(0x1020, 0x3010, QS_CCALL_CALL_MEM), /* imports do not add functions */
    };
    qs_code_root roots[] = {{0x1000, QS_CROOT_ENTRY, {0}}, {0x1000, QS_CROOT_EXPORT, {0}}};
    qs_callgraph g;
    build(c, 4, roots, 2, NULL, 0, &g);
    QS_CHECK(fn(&g, 0x1000)->reachable && fn(&g, 0x1200)->reachable && fn(&g, 0x1800)->reachable);
    QS_CHECK(!fn(&g, 0x1300)->reachable);
    QS_CHECK_EQ_U64(g.reachable_funcs, 3);
    QS_CHECK((fn(&g, 0x1000)->flags & (QS_CGF_ENTRY | QS_CGF_EXPORT)) == (QS_CGF_ENTRY | QS_CGF_EXPORT));
    qs_callgraph_free(&g);
}

static void budget_marks_incomplete(void) {
    setup();
    qs_code_result r;
    memset(&r, 0, sizeof r);
    r.calls_budget_hit = 1;
    qs_callgraph g;
    QS_CHECK(qs_callgraph_build(&r, &g_pe, &g_t, &g_pd, &g) == QS_RC_OK);
    QS_CHECK(!g.complete);
    qs_callgraph_free(&g);
    r.calls_budget_hit = 0;
    QS_CHECK(qs_callgraph_build(&r, &g_pe, NULL, NULL, &g) == QS_RC_OK);
    QS_CHECK(g.complete && g.n_funcs == 0 && g.n_edges == 0);
    qs_callgraph_free(&g);
}

static void leaf_edges_and_sections(void) {
    setup();
    g_pe.num_sections = 3; /* a second executable section, [0x4000, 0x4100) */
    g_pe.sections[2].va = 0x4000, g_pe.sections[2].backed = 0x100, g_pe.sections[2].characteristics = 0x60000020u;
    qs_code_call c[] = {
        C(0x1010, 0x1800, QS_CCALL_CALL), C(0x1020, 0x1900, QS_CCALL_CALL),
        C(0x1804, 0x1A00, QS_CCALL_JMP), /* leaf 0x1800 -> past the next start, to code nothing else names */
        C(0x1904, 0x1900, QS_CCALL_JMP), /* leaf 0x1900 -> its own start: a loop, not an edge */
        C(0x4010, 0x1000, QS_CCALL_CALL), /* no function start in this section: unattributed */
    };
    qs_callgraph g;
    build(c, 5, NULL, 0, NULL, 0, &g);
    QS_CHECK(fn(&g, 0x1A00) && (fn(&g, 0x1A00)->flags & QS_CGF_TAIL_TARGET));
    QS_CHECK(edge(&g, 0x1800, QS_CGE_TAIL_JMP, 0x1A00) != NULL);
    QS_CHECK(edge(&g, 0x1900, QS_CGE_TAIL_JMP, 0x1900) == NULL);
    QS_CHECK_EQ_U64(g.unattributed_sites, 1);
    QS_CHECK_EQ_U64(g.n_edges, 3);
    qs_callgraph_free(&g);
}

/* the controller's checker accepts the graph as written and rejects tampered ones */
static int check_with_graph_n(const char *cg, int n_findings) {
    qs_model m;
    qs_model_init(&m, 0);
    for (int k = 0; k < n_findings; k++) { /* findings for exposure paths to name */
        qs_evidence e;
        memset(&e, 0, sizeof e);
        e.kind = QS_EV_IMPORT, e.strength = QS_STR_WEAK, e.loc.rva = (uint32_t)(0x1800 + k);
        uint32_t ei;
        qs_model_add_evidence(&m, &e, "x", &ei);
        qs_hypothesis h;
        memset(&h, 0, sizeof h);
        h.algorithm = 1, h.asset_class = 1, h.outcome = QS_OUT_UNRESOLVED, h.strength = QS_STR_WEAK;
        h.reach = 1, h.runtime = 1;
        qs_model_add_hypothesis(&m, &h, &ei, 1, NULL);
    }
    qs_model_finalize(&m);
    qs_report_info info;
    memset(&info, 0, sizeof info);
    info.result = QS_FILE_COMPLETE;
    info.call_graph_json = cg;
    info.call_graph_len = strlen(cg);
    qs_json j;
    qs_json_init(&j, 0, 0);
    int ok = qs_report_write(&j, &m, &info, 1) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK;
    qs_report_view v;
    const char *why = NULL;
    int rc = ok ? qs_report_check(j.buf, j.len, &v, &why) : -2;
    if (rc == 0) qs_report_view_free(&v);
    qs_json_free(&j);
    qs_model_free(&m);
    return rc;
}
static int check_with_graph(const char *cg) { return check_with_graph_n(cg, 0); }

static void checker_rejects_tampering(void) {
    setup();
    qs_code_call c[] = {C(0x1010, 0x1200, QS_CCALL_CALL), C(0x1020, 0x3010, QS_CCALL_CALL_MEM)};
    qs_callgraph g;
    build(c, 2, NULL, 0, NULL, 0, &g);
    qs_json j;
    qs_json_init(&j, 0, 0);
    qs_callgraph_write(&j, &g, &g_pe, &g_t, 0, NULL, 0, NULL, 0);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(check_with_graph(j.buf) == 0);
    static const char *const bad[][2] = {
        {"\"kind\":\"CALL\"", "\"kind\":\"JUMP\""},                 /* unknown edge kind */
        {"\"import\":0", "\"import\":1"},                             /* import id not listed */
        {"\"complete\":true", "\"complete\":1"},                      /* wrong type */
        {"\"sites\":1", "\"sites\":0"},                               /* an edge has at least one site */
        {"\"roots\":[\"PDATA\"", "\"roots\":[\"MAGIC\""},            /* unknown root */
        {"\"lists_omitted\":false", "\"lists_omitted\":true"},        /* lists present though omitted */
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        const char *at = strstr(j.buf, bad[k][0]);
        QS_CHECK(at != NULL);
        if (!at) continue;
        char t[4096];
        size_t pre = (size_t)(at - j.buf);
        QS_CHECK(j.len + 16 < sizeof t);
        snprintf(t, sizeof t, "%.*s%s%s", (int)pre, j.buf, bad[k][1], at + strlen(bad[k][0]));
        QS_CHECK(check_with_graph(t) == -1);
    }
    qs_json_free(&j);
    qs_callgraph_free(&g);
}

/* SPEC D25: exposure paths. entry A -> B (CALL) -> 0x1800 (TAIL_JMP); C is not reached. */
static void exposure_paths(void) {
    setup();
    qs_code_call c[] = {C(0x1010, 0x1200, QS_CCALL_CALL), C(0x1210, 0x1800, QS_CCALL_JMP),
                        C(0x1310, 0x1000, QS_CCALL_CALL)};
    qs_code_root roots[] = {{0x1000, QS_CROOT_ENTRY, {0}}};
    qs_callgraph g;
    build(c, 3, roots, 1, NULL, 0, &g);
    qs_cg_sink sk[] = {
        {0, 0, 0x1810, QS_SINK_IMMEDIATE, {0}},      /* in the leaf 0x1800: reached in 2 steps */
        {0, 0, 0x1320, QS_SINK_CODE_REFERENCE, {0}}, /* in C: not reached, no path */
        {0, 0, 0x3008, QS_SINK_DATA_POINTER, {0}},   /* a data pointer: no function */
    };
    qs_cg_finding_info fi[] = {{0, "X25519"}, {1, "RSA"}};
    QS_CHECK_EQ_U64(qs_callgraph_func_of(&g, &g_pe, 0x1810), 3); /* funcs: 0x1000, 0x1200, 0x1300, 0x1800 */
    qs_json j;
    qs_json_init(&j, 0, 0);
    qs_callgraph_write(&j, &g, &g_pe, &g_t, 0, sk, 3, fi, 2);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(strstr(j.buf, "\"finding\":0,\"algorithm\":\"X25519\",\"sinks_total\":3,\"reachable_sinks\":1,\"sink_functions\":[4864,6144],"
             "\"reached_from_total\":1,\"reached_from\":[\"<entry>\"]") != NULL);
    QS_CHECK(strstr(j.buf, "\"kind\":\"IMMEDIATE\",\"site\":6160,\"function\":6144,\"path\":[{\"rva\":4096,"
                           "\"name\":null,\"via\":\"ROOT\"},{\"rva\":4608,\"name\":null,\"via\":\"CALL\"},{\"rva\":6144,"
                           "\"name\":null,\"via\":\"TAIL_JMP\"}],\"path_truncated\":false") != NULL);
    QS_CHECK(strstr(j.buf, "\"kind\":\"CODE_REFERENCE\",\"site\":4896,\"function\":4864,\"path\":null") != NULL);
    QS_CHECK(strstr(j.buf, "\"kind\":\"DATA_POINTER\",\"site\":12296,\"function\":null,\"path\":null") != NULL);
    QS_CHECK(strstr(j.buf, "\"finding\":1,\"algorithm\":\"RSA\",\"sinks_total\":0,\"reachable_sinks\":0,\"sink_functions\":[],\"reached_from_total\":0,\"reached_from\":[],\"sinks\":[]") != NULL);
    /* the controller's checker: valid as written; tampered paths are refused */
    QS_CHECK(check_with_graph_n(j.buf, 2) == 0);
    QS_CHECK(check_with_graph_n(j.buf, 1) == -1); /* finding 1 does not exist */
    static const char *const bad[][2] = {
        {"\"via\":\"ROOT\"}", "\"via\":\"CALL\"}"},                    /* the first step must be the root */
        {"{\"rva\":4608,\"name\":null,\"via\":\"CALL\"}", "{\"rva\":4608,\"name\":null,\"via\":\"ROOT\"}"},
        {"\"function\":6144,\"path\"", "\"function\":4864,\"path\""},    /* path does not end at the function */
        {"{\"rva\":4608,", "{\"rva\":4609,"},                              /* step is not a listed function */
        {"\"reachable_sinks\":1", "\"reachable_sinks\":4"},                /* more than sinks_total */
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        const char *at = strstr(j.buf, bad[k][0]);
        QS_CHECK(at != NULL);
        if (!at) continue;
        char t[8192];
        QS_CHECK(j.len + 16 < sizeof t);
        snprintf(t, sizeof t, "%.*s%s%s", (int)(at - j.buf), j.buf, bad[k][1], at + strlen(bad[k][0]));
        QS_CHECK(check_with_graph_n(t, 2) == -1);
    }
    qs_json_free(&j);
    /* order: reached code sinks, then unreached code, then data pointers, whatever their addresses */
    g_pe.num_sections = 3;
    g_pe.sections[2].va = 0x800, g_pe.sections[2].backed = 0x100, g_pe.sections[2].characteristics = 0x40000040u;
    qs_cg_sink sk2[] = {{0, 0, 0x808, QS_SINK_DATA_POINTER, {0}}, {0, 0, 0x1320, QS_SINK_CODE_REFERENCE, {0}}};
    qs_json_init(&j, 0, 0);
    qs_callgraph_write(&j, &g, &g_pe, &g_t, 0, sk2, 2, fi, 1);
    QS_CHECK(qs_json_finish(&j) == QS_RC_OK);
    const char *pc = strstr(j.buf, "CODE_REFERENCE"), *pd = strstr(j.buf, "DATA_POINTER");
    QS_CHECK(pc && pd && pc < pd);
    qs_json_free(&j);
    qs_callgraph_free(&g);
}

QS_TEST_MAIN(QS_T(direct_calls_and_attribution), QS_T(tail_jumps), QS_T(imports_and_unresolved),
             QS_T(address_taken_and_handlers), QS_T(reachability), QS_T(budget_marks_incomplete),
             QS_T(checker_rejects_tampering), QS_T(leaf_edges_and_sections),
             QS_T(exposure_paths))
