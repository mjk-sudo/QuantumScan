/* Interprocedural call graph (SPEC D24): see callgraph.h for what each part means. */
#include "qs/callgraph.h"

#include <stdlib.h>
#include <string.h>

#define SCN_EXEC 0x20000000u

typedef struct frag { uint32_t b, e, prim; } frag;      /* .pdata range -> its primary function */
typedef struct slot { uint32_t rva, entry; } slot;      /* IAT slot -> import entry index */

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static int u64_cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}
static int frag_cmp(const void *a, const void *b) {
    const frag *x = (const frag *)a, *y = (const frag *)b;
    return x->b < y->b ? -1 : x->b > y->b;
}
static int slot_cmp(const void *a, const void *b) {
    const slot *x = (const slot *)a, *y = (const slot *)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}
static int func_cmp(const void *a, const void *b) {
    const qs_cg_func *x = (const qs_cg_func *)a, *y = (const qs_cg_func *)b;
    return x->rva < y->rva ? -1 : x->rva > y->rva;
}
static int edge_cmp(const void *a, const void *b) {
    const qs_cg_edge *x = (const qs_cg_edge *)a, *y = (const qs_cg_edge *)b;
    if (x->caller != y->caller) return x->caller < y->caller ? -1 : 1;
    if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
    if (x->callee != y->callee) return x->callee < y->callee ? -1 : 1;
    return x->first_site < y->first_site ? -1 : x->first_site > y->first_site;
}

static int sec_index(const qs_pe *pe, uint32_t rva) { /* executable, file-backed section holding rva, or -1 */
    for (uint32_t i = 0; i < pe->num_sections && i < QS_PE_MAX_SECTIONS; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if ((s->characteristics & SCN_EXEC) && rva >= s->va && rva - s->va < s->backed) return (int)i;
    }
    return -1;
}

/* index of the function starting at rva, or UINT32_MAX */
static uint32_t func_at(const qs_callgraph *g, uint32_t rva) {
    uint32_t lo = 0, hi = g->n_funcs;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (g->funcs[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < g->n_funcs && g->funcs[lo].rva == rva ? lo : UINT32_MAX;
}

/* function holding the instruction at rva: its .pdata range, else the nearest start at or before
   it in the same executable section. Returns 0 and sets *f, or -1. */
static int func_of(const qs_callgraph *g, const qs_pe *pe, const frag *fr, uint32_t nf, uint32_t rva, uint32_t *f) {
    uint32_t lo = 0, hi = nf;
    while (lo < hi) { /* last fragment with b <= rva */
        uint32_t mid = lo + (hi - lo) / 2;
        if (fr[mid].b <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo > 0 && rva < fr[lo - 1].e) { *f = fr[lo - 1].prim; return 0; }
    lo = 0, hi = g->n_funcs;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (g->funcs[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return -1;
    uint32_t s = g->funcs[lo - 1].rva;
    int si = sec_index(pe, rva);
    if (si < 0 || sec_index(pe, s) != si) return -1;
    *f = s;
    return 0;
}

/* index of the .pdata range holding rva, or -1 */
static int64_t frag_find(const frag *fr, uint32_t nf, uint32_t rva) {
    uint32_t lo = 0, hi = nf;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (fr[mid].b <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo > 0 && rva < fr[lo - 1].e ? (int64_t)(lo - 1) : -1;
}

/* a direct JMP from inside a .pdata function to code outside that function which no other
   .pdata range holds (or that starts one) is a tail call: its target is a function start */
static int tail_target(const qs_pe *pe, const frag *fr, uint32_t nf, const qs_code_call *c) {
    if (c->kind != QS_CCALL_JMP || sec_index(pe, c->target) < 0) return 0;
    int64_t a = frag_find(fr, nf, c->from), b = frag_find(fr, nf, c->target);
    if (a < 0) return 0;
    if (b < 0) return 1;
    return fr[b].prim != fr[a].prim && c->target == fr[b].b && fr[b].prim == fr[b].b;
}

static uint32_t slot_entry(const slot *sl, uint32_t ns, uint32_t rva) {
    uint32_t lo = 0, hi = ns;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (sl[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < ns && sl[lo].rva == rva ? sl[lo].entry : UINT32_MAX;
}

qs_rc qs_callgraph_build(const qs_code_result *code, const qs_pe *pe, const qs_pe_tables *t, const qs_pe_pdata *pd,
                         qs_callgraph *out) {
    if (!code || !pe || !out) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    out->complete = !code->budget_hit && !code->calls_budget_hit;
    uint32_t npd = pd ? pd->n : 0;
    frag *fr = (frag *)malloc(((size_t)npd + 1) * sizeof *fr);
    uint32_t *starts =
        (uint32_t *)malloc(((size_t)code->n_roots + 2u * npd + code->n_calls + code->n_refs + code->n_code_ptrs + 1) * sizeof *starts);
    uint32_t nimp = t ? t->num_entries : 0;
    slot *sl = (slot *)malloc(((size_t)nimp + 1) * sizeof *sl);
    qs_cg_edge *ed = (qs_cg_edge *)malloc(((size_t)code->n_calls + 1) * sizeof *ed);
    uint32_t *queue = NULL;
    qs_rc rc = QS_RC_NO_MEMORY;
    if (!fr || !starts || !sl || !ed) goto done;

    /* 1. .pdata ranges (chained ranges resolve to their primary function) */
    uint32_t nf = 0, ns = 0;
    for (uint32_t i = 0; i < npd; i++) {
        const qs_rf_entry *r = &pd->v[i];
        if ((r->flags & QS_RF_NOT_EXEC) || r->end <= r->begin) continue;
        uint32_t prim = r->begin;
        if ((r->flags & QS_RF_CHAINED) && r->uw_status == QS_TBL_ANALYZED) prim = r->primary_begin;
        fr[nf++] = (frag){r->begin, r->end, prim};
        if (sec_index(pe, prim) >= 0) starts[ns++] = prim;
        if ((r->flags & QS_RF_HAS_HANDLER) && sec_index(pe, r->handler_rva) >= 0) starts[ns++] = r->handler_rva;
    }
    if (nf > 1) qsort(fr, nf, sizeof *fr, frag_cmp);

    /* 2. function starts: roots, .pdata primaries, direct CALL targets */
    for (uint32_t i = 0; i < code->n_roots; i++)
        if (sec_index(pe, code->roots[i].rva) >= 0) starts[ns++] = code->roots[i].rva;
    for (uint32_t i = 0; i < code->n_calls; i++) {
        const qs_code_call *c = &code->calls[i];
        if (c->kind != QS_CCALL_CALL) continue;
        if (sec_index(pe, c->target) >= 0) starts[ns++] = c->target;
        else out->bad_targets++;
    }
    for (uint32_t i = 0; i < code->n_calls; i++)
        if (tail_target(pe, fr, nf, &code->calls[i])) starts[ns++] = code->calls[i].target;
    /* address-taken code: a pointer to executable bytes that are not inside a .pdata function
       (a pointer into the middle of one is a label, not a function) */
    uint32_t n_before_at = ns;
    if (code->is32) /* no .pdata to tell functions from labels and constants: code.c chose them (D32) */
        for (uint32_t i = 0; i < code->n_code_ptrs; i++) starts[ns++] = code->code_ptrs[i];
    for (uint32_t i = 0; i < (code->is32 ? 0 : code->n_refs); i++) {
        uint32_t r = code->refs[i].target_rva;
        if (sec_index(pe, r) < 0) continue;
        uint32_t lo = 0, hi = nf;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (fr[mid].b <= r) lo = mid + 1;
            else hi = mid;
        }
        if (lo > 0 && r < fr[lo - 1].e && r != fr[lo - 1].b) continue;
        if (ns == n_before_at || starts[ns - 1] != r) starts[ns++] = r; /* refs are sorted by target */
    }
    if (ns > 1) qsort(starts, ns, sizeof *starts, u32_cmp);
    uint32_t nu = 0;
    for (uint32_t i = 0; i < ns; i++)
        if (nu == 0 || starts[nu - 1] != starts[i]) starts[nu++] = starts[i];
    /* a direct JMP from code outside every .pdata range (a leaf function) that lands before its
       own function's start, or at/after the next function's start, also leaves its function */
    uint32_t n_pre = nu, n_leaf_tail = 0;
    for (uint32_t i = 0; i < code->n_calls; i++) {
        const qs_code_call *c = &code->calls[i];
        if (c->kind != QS_CCALL_JMP || frag_find(fr, nf, c->from) >= 0 || sec_index(pe, c->target) < 0 ||
            sec_index(pe, c->target) != sec_index(pe, c->from))
            continue;
        int64_t tb = frag_find(fr, nf, c->target);
        if (tb >= 0 && !(c->target == fr[tb].b && fr[tb].prim == fr[tb].b)) continue;
        uint32_t lo = 0, hi = n_pre; /* last start <= from */
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (starts[mid] <= c->from) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) continue;
        uint32_t own = starts[lo - 1];
        if (c->target < own || (lo < n_pre && c->target >= starts[lo])) starts[nu++] = c->target, n_leaf_tail++;
    }
    if (n_leaf_tail) {
        qsort(starts, nu, sizeof *starts, u32_cmp);
        uint32_t m = 0;
        for (uint32_t i = 0; i < nu; i++)
            if (m == 0 || starts[m - 1] != starts[i]) starts[m++] = starts[i];
        nu = m;
    }
    out->funcs = (qs_cg_func *)calloc((size_t)nu + 1, sizeof *out->funcs);
    if (!out->funcs) goto done;
    for (uint32_t i = 0; i < nu; i++) out->funcs[i] = (qs_cg_func){starts[i], UINT32_MAX, 0, 0, 0};
    out->n_funcs = nu;
    for (uint32_t i = 0; i < nf; i++) {
        uint32_t k = func_at(out, fr[i].prim);
        if (k != UINT32_MAX) out->funcs[k].flags |= QS_CGF_PDATA;
    }
    for (uint32_t i = 0; i < npd; i++)
        if (pd->v[i].flags & QS_RF_HAS_HANDLER) {
            uint32_t k = func_at(out, pd->v[i].handler_rva);
            if (k != UINT32_MAX) out->funcs[k].flags |= QS_CGF_UNWIND_HANDLER;
        }
    for (uint32_t i = 0; i < code->n_roots; i++) {
        uint32_t k = func_at(out, code->roots[i].rva);
        if (k == UINT32_MAX) continue;
        uint8_t kd = code->roots[i].kind;
        out->funcs[k].flags |= kd == QS_CROOT_ENTRY ? QS_CGF_ENTRY : kd == QS_CROOT_EXPORT ? QS_CGF_EXPORT : QS_CGF_TLS;
    }
    for (uint32_t i = 0; i < code->n_calls; i++)
        if (tail_target(pe, fr, nf, &code->calls[i])) {
            uint32_t k = func_at(out, code->calls[i].target);
            if (k != UINT32_MAX) out->funcs[k].flags |= QS_CGF_TAIL_TARGET;
        }
    for (uint32_t i = 0; i < code->n_refs; i++) {
        uint32_t k = func_at(out, code->refs[i].target_rva);
        if (k != UINT32_MAX && sec_index(pe, code->refs[i].target_rva) >= 0) out->funcs[k].flags |= QS_CGF_ADDRESS_TAKEN;
    }
    for (uint32_t i = 0; t && i < t->num_exports; i++) { /* first named export at each code start */
        const qs_exp_entry *x = &t->exports_v[i];
        if (x->kind != QS_EXPK_CODE || x->name.off == QS_STR_NONE) continue;
        uint32_t k = func_at(out, x->rva);
        if (k != UINT32_MAX && out->funcs[k].export_index == UINT32_MAX) out->funcs[k].export_index = i;
    }

    /* 3. IAT slots */
    uint32_t nsl = 0;
    for (uint32_t i = 0; i < nimp; i++)
        if (t->entries[i].slot_loc.validity & QS_LOC_HAS_RVA) sl[nsl++] = (slot){t->entries[i].slot_loc.rva, i};
    if (nsl > 1) qsort(sl, nsl, sizeof *sl, slot_cmp);

    /* 4. sites -> edges */
    uint32_t ne = 0;
    for (uint32_t i = 0; i < code->n_calls; i++) {
        const qs_code_call *c = &code->calls[i];
        uint32_t callee = 0;
        uint8_t kind = 0;
        if (c->kind == QS_CCALL_CALL) {
            if (sec_index(pe, c->target) < 0) continue; /* counted as bad_targets */
            kind = QS_CGE_CALL, callee = c->target;
        } else if (c->kind == QS_CCALL_JMP) {
            uint32_t k = func_at(out, c->target);
            if (k == UINT32_MAX) { out->intra_jumps++; continue; }
            kind = QS_CGE_TAIL_JMP, callee = c->target;
        } else {
            uint32_t e = slot_entry(sl, nsl, c->target);
            if (e == UINT32_MAX) { out->unresolved_mem++; continue; }
            kind = c->kind == QS_CCALL_CALL_MEM ? QS_CGE_IMPORT_CALL : QS_CGE_IMPORT_JMP, callee = e;
        }
        uint32_t caller;
        if (func_of(out, pe, fr, nf, c->from, &caller) != 0) { out->unattributed_sites++; continue; }
        if (kind == QS_CGE_TAIL_JMP && callee == caller) { out->intra_jumps++; continue; }
        if (func_at(out, caller) != UINT32_MAX && out->funcs[func_at(out, caller)].flags & QS_CGF_PDATA &&
            kind == QS_CGE_TAIL_JMP) {
            /* a jump to a start that lies inside the caller's own .pdata range is a loop, not a call */
            uint32_t inner;
            if (func_of(out, pe, fr, nf, callee, &inner) == 0 && inner == caller) { out->intra_jumps++; continue; }
        }
        if (kind == QS_CGE_TAIL_JMP) out->funcs[func_at(out, callee)].flags |= QS_CGF_TAIL_TARGET;
        ed[ne++] = (qs_cg_edge){caller, callee, 1, c->from, kind, {0, 0, 0}};
        out->call_sites++;
    }
    if (ne > 1) qsort(ed, ne, sizeof *ed, edge_cmp);
    uint32_t nm = 0;
    for (uint32_t i = 0; i < ne; i++) {
        if (nm && ed[nm - 1].caller == ed[i].caller && ed[nm - 1].kind == ed[i].kind && ed[nm - 1].callee == ed[i].callee) {
            ed[nm - 1].sites++; /* first_site stays the lowest (sorted) */
            continue;
        }
        ed[nm++] = ed[i];
    }
    out->edges = ed, out->n_edges = nm, ed = NULL;

    /* 5. reachability: breadth-first from entry/export/TLS functions over CALL and TAIL_JMP */
    queue = (uint32_t *)malloc(((size_t)out->n_funcs + 1) * sizeof *queue);
    out->parent = (uint32_t *)malloc(((size_t)out->n_funcs + 1) * sizeof *out->parent);
    out->via = (uint8_t *)calloc((size_t)out->n_funcs + 1, 1);
    if (!queue || !out->parent || !out->via) goto done;
    for (uint32_t i = 0; i < out->n_funcs; i++) out->parent[i] = UINT32_MAX;
    uint32_t qh = 0, qt = 0;
    for (uint32_t i = 0; i < out->n_funcs; i++)
        if (out->funcs[i].flags & (QS_CGF_ENTRY | QS_CGF_EXPORT | QS_CGF_TLS)) out->funcs[i].reachable = 1, queue[qt++] = i;
    while (qh < qt) {
        uint32_t f = out->funcs[queue[qh++]].rva;
        uint32_t lo = 0, hi = out->n_edges; /* first edge with caller == f */
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (out->edges[mid].caller < f) lo = mid + 1;
            else hi = mid;
        }
        for (uint32_t k = lo; k < out->n_edges && out->edges[k].caller == f; k++) {
            if (out->edges[k].kind != QS_CGE_CALL && out->edges[k].kind != QS_CGE_TAIL_JMP) continue;
            uint32_t x = func_at(out, out->edges[k].callee);
            if (x != UINT32_MAX && !out->funcs[x].reachable) {
                out->funcs[x].reachable = 1, queue[qt++] = x;
                out->parent[x] = queue[qh - 1], out->via[x] = out->edges[k].kind;
            }
        }
    }
    out->reachable_funcs = qt;
    for (uint32_t i = 0; i < code->n_calls; i++)
        if (code->calls[i].kind == QS_CCALL_CALL) {
            uint32_t k = func_at(out, code->calls[i].target);
            if (k != UINT32_MAX) out->funcs[k].flags |= QS_CGF_CALLED;
        }
    if (out->n_funcs > QS_CG_MAX_FUNCS || out->n_edges > QS_CG_MAX_EDGES) out->lists_omitted = 1, out->complete = 0;
    out->frag_ = fr, out->n_frag_ = nf, fr = NULL;
    rc = QS_RC_OK;
done:
    free(fr);
    free(starts);
    free(sl);
    free(ed);
    free(queue);
    if (rc != QS_RC_OK) qs_callgraph_free(out);
    return rc;
}

void qs_callgraph_free(qs_callgraph *g) {
    if (!g) return;
    free(g->funcs);
    free(g->edges);
    free(g->parent);
    free(g->via);
    free(g->frag_);
    memset(g, 0, sizeof *g);
}

uint32_t qs_callgraph_func_of(const qs_callgraph *g, const qs_pe *pe, uint32_t rva) {
    uint32_t f;
    if (!g || !pe || func_of(g, pe, (const frag *)g->frag_, g->n_frag_, rva, &f) != 0) return UINT32_MAX;
    return func_at(g, f);
}

static const char *kind_name(uint8_t k) {
    switch (k) {
    case QS_CGE_CALL: return "CALL";
    case QS_CGE_TAIL_JMP: return "TAIL_JMP";
    case QS_CGE_IMPORT_CALL: return "IMPORT_CALL";
    default: return "IMPORT_JMP";
    }
}

static void pool_str(qs_json *j, const qs_pe_tables *t, qs_str s) {
    if (s.off == QS_STR_NONE || (uint64_t)s.off + s.len > t->pool_len) qs_json_null(j);
    else qs_json_strn(j, t->pool + s.off, s.len);
}

typedef struct sink_row { uint32_t s, f, depth; uint8_t cls; } sink_row; /* cls: 0 reached, 1 code unreached, 2 data */

static int sink_row_cmp(const void *a, const void *b) {
    const sink_row *x = (const sink_row *)a, *y = (const sink_row *)b;
    if (x->cls != y->cls) return x->cls < y->cls ? -1 : 1;
    if (x->depth != y->depth) return x->depth < y->depth ? -1 : 1;
    return x->s < y->s ? -1 : x->s > y->s;
}

static void func_name(qs_json *j, const qs_callgraph *g, const qs_pe_tables *t, uint32_t f) {
    if (t && g->funcs[f].export_index != UINT32_MAX) pool_str(j, t, t->exports_v[g->funcs[f].export_index].name);
    else qs_json_null(j);
}

/* SPEC D28: the root functions (ENTRY / EXPORT / TLS) from which a call chain of CALL and TAIL_JMP
   edges reaches one of the given functions. Reverse breadth-first search over rev (CSR by callee). */
typedef struct rname { const char *p; uint32_t n; } rname;
static int rname_cmp(const void *a, const void *b) {
    const rname *x = (const rname *)a, *y = (const rname *)b;
    uint32_t k = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->p, y->p, k);
    return c ? c : (x->n < y->n ? -1 : x->n > y->n);
}
static void write_reached_from(qs_json *j, const qs_callgraph *g, const qs_pe_tables *t, const uint32_t *rstart,
                               const uint32_t *radj, const uint32_t *start, uint32_t n_start, uint32_t *stamp,
                               uint32_t mark, uint32_t *queue, rname *names) {
    uint32_t qh = 0, qt = 0, nn = 0;
    for (uint32_t i = 0; i < n_start; i++)
        if (start[i] != UINT32_MAX && stamp[start[i]] != mark) stamp[start[i]] = mark, queue[qt++] = start[i];
    while (qh < qt) {
        uint32_t f = queue[qh++];
        const qs_cg_func *fn = &g->funcs[f];
        if (fn->flags & (QS_CGF_ENTRY | QS_CGF_EXPORT | QS_CGF_TLS)) {
            rname r = {NULL, 0};
            if ((fn->flags & QS_CGF_EXPORT) && t && fn->export_index != UINT32_MAX) {
                qs_str sn = t->exports_v[fn->export_index].name;
                if (sn.off != QS_STR_NONE && (uint64_t)sn.off + sn.len <= t->pool_len) r.p = t->pool + sn.off, r.n = sn.len;
            }
            if (!r.p && (fn->flags & QS_CGF_ENTRY)) r.p = "<entry>", r.n = 7;
            if (!r.p && (fn->flags & QS_CGF_TLS)) r.p = "<tls>", r.n = 5;
            if (!r.p) r.p = "<export by ordinal>", r.n = 19;
            names[nn++] = r;
        }
        for (uint32_t k = rstart[f]; k < rstart[f + 1]; k++)
            if (stamp[radj[k]] != mark) stamp[radj[k]] = mark, queue[qt++] = radj[k];
    }
    if (nn > 1) qsort(names, nn, sizeof *names, rname_cmp);
    uint32_t u = 0;
    for (uint32_t i = 0; i < nn; i++)
        if (u == 0 || rname_cmp(&names[i], &names[u - 1]) != 0) names[u++] = names[i];
    qs_json_ku64(j, "reached_from_total", u);
    qs_json_key(j, "reached_from");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < u && i < QS_CG_MAX_REACHED_FROM; i++) qs_json_strn(j, names[i].p, names[i].n);
    qs_json_arr_end(j);
}

static void write_exposure(qs_json *j, const qs_callgraph *g, const qs_pe *pe, const qs_pe_tables *t,
                           const qs_cg_sink *sinks, uint32_t n_sinks, const qs_cg_finding_info *fi, uint32_t n_fi) {
    static const char *const sk[] = {"", "CODE_REFERENCE", "IMMEDIATE", "DATA_POINTER"};
    sink_row *rows = (sink_row *)malloc(((size_t)n_sinks + 1) * sizeof *rows);
    uint32_t *path = (uint32_t *)malloc(QS_CG_MAX_PATH * sizeof *path);
    /* reverse adjacency (callee -> callers) over CALL and TAIL_JMP edges, for reached_from */
    uint32_t nf = g->n_funcs;
    uint32_t *rstart = (uint32_t *)calloc((size_t)nf + 2, sizeof *rstart);
    uint32_t *radj = (uint32_t *)malloc(((size_t)g->n_edges + 1) * sizeof *radj);
    uint32_t *stamp = (uint32_t *)calloc((size_t)nf + 1, sizeof *stamp);
    uint32_t *queue = (uint32_t *)malloc(((size_t)nf + 1) * sizeof *queue);
    uint32_t *starts = (uint32_t *)malloc(((size_t)n_sinks + 1) * sizeof *starts);
    rname *names = (rname *)malloc(((size_t)nf + 1) * sizeof *names);
    int ok = rstart && radj && stamp && queue && starts && names;
    for (uint32_t e = 0; ok && e < g->n_edges; e++) {
        const qs_cg_edge *x = &g->edges[e];
        if (x->kind != QS_CGE_CALL && x->kind != QS_CGE_TAIL_JMP) continue;
        uint32_t ce = func_at(g, x->callee), cr = func_at(g, x->caller);
        if (ce != UINT32_MAX && cr != UINT32_MAX) rstart[ce + 1]++;
    }
    for (uint32_t i = 0; ok && i < nf; i++) rstart[i + 1] += rstart[i];
    {
        uint32_t *fill = ok ? (uint32_t *)malloc(((size_t)nf + 1) * sizeof *fill) : NULL;
        if (!fill) ok = 0;
        for (uint32_t i = 0; ok && i < nf; i++) fill[i] = rstart[i];
        for (uint32_t e = 0; ok && e < g->n_edges; e++) {
            const qs_cg_edge *x = &g->edges[e];
            if (x->kind != QS_CGE_CALL && x->kind != QS_CGE_TAIL_JMP) continue;
            uint32_t ce = func_at(g, x->callee), cr = func_at(g, x->caller);
            if (ce != UINT32_MAX && cr != UINT32_MAX) radj[fill[ce]++] = cr;
        }
        free(fill);
    }
    qs_json_key(j, "exposure_paths");
    qs_json_arr_begin(j);
    uint32_t si = 0;
    for (uint32_t k = 0; ok && rows && path && k < n_fi; k++) {
        while (si < n_sinks && sinks[si].finding < fi[k].id) si++;
        uint32_t nr = 0, reached = 0;
        for (uint32_t s = si; s < n_sinks && sinks[s].finding == fi[k].id; s++) {
            sink_row r = {s, UINT32_MAX, UINT32_MAX, 2};
            if (sinks[s].kind != QS_SINK_DATA_POINTER) {
                r.f = qs_callgraph_func_of(g, pe, sinks[s].site);
                r.cls = 1;
                if (r.f != UINT32_MAX && g->funcs[r.f].reachable) {
                    r.cls = 0, r.depth = 0;
                    for (uint32_t x = r.f; g->parent[x] != UINT32_MAX && r.depth < g->n_funcs; x = g->parent[x]) r.depth++;
                    reached++;
                }
            }
            rows[nr++] = r;
        }
        if (nr > 1) qsort(rows, nr, sizeof *rows, sink_row_cmp);
        qs_json_obj_begin(j);
        qs_json_ku64(j, "finding", fi[k].id);
        qs_json_kstr(j, "algorithm", fi[k].algorithm);
        qs_json_ku64(j, "sinks_total", nr);
        qs_json_ku64(j, "reachable_sinks", reached);
        /* every function holding a code sink, ascending (used by cross-module mapping, SPEC D26) */
        qs_json_key(j, "sink_functions");
        qs_json_arr_begin(j);
        {
            uint32_t nfn = 0;
            for (uint32_t r = 0; r < nr; r++)
                if (rows[r].f != UINT32_MAX) nfn++;
            uint32_t *fs = (uint32_t *)malloc(((size_t)nfn + 1) * sizeof *fs);
            uint32_t m = 0;
            for (uint32_t r = 0; fs && r < nr; r++)
                if (rows[r].f != UINT32_MAX) fs[m++] = g->funcs[rows[r].f].rva;
            if (m > 1) qsort(fs, m, sizeof *fs, u32_cmp);
            for (uint32_t r = 0; r < m; r++)
                if (r == 0 || fs[r] != fs[r - 1]) qs_json_u64(j, fs[r]);
            free(fs);
        }
        qs_json_arr_end(j);
        {
            uint32_t ns = 0;
            for (uint32_t r = 0; r < nr; r++)
                if (rows[r].f != UINT32_MAX) starts[ns++] = rows[r].f;
            write_reached_from(j, g, t, rstart, radj, starts, ns, stamp, k + 1, queue, names);
        }
        qs_json_key(j, "sinks");
        qs_json_arr_begin(j);
        for (uint32_t r = 0; r < nr && r < QS_CG_MAX_SINKS_PER_FINDING; r++) {
            const qs_cg_sink *s = &sinks[rows[r].s];
            qs_json_obj_begin(j);
            qs_json_ku64(j, "evidence", s->evidence);
            qs_json_kstr(j, "kind", sk[s->kind <= 3 ? s->kind : 0]);
            qs_json_ku64(j, "site", s->site);
            qs_json_key(j, "function");
            if (rows[r].f != UINT32_MAX) qs_json_u64(j, g->funcs[rows[r].f].rva);
            else qs_json_null(j);
            qs_json_key(j, "path");
            if (rows[r].cls != 0) {
                qs_json_null(j);
                qs_json_kbool(j, "path_truncated", 0);
            } else {
                /* root .. function: walk the parent links back, then write them in call order */
                uint32_t n = 0, x = rows[r].f;
                for (;;) {
                    if (n == QS_CG_MAX_PATH) break;
                    path[n++] = x;
                    if (g->parent[x] == UINT32_MAX) break;
                    x = g->parent[x];
                }
                int cut = g->parent[path[n - 1]] != UINT32_MAX;
                qs_json_arr_begin(j);
                for (uint32_t p = n; p-- > 0;) {
                    uint32_t f = path[p];
                    qs_json_obj_begin(j);
                    qs_json_ku64(j, "rva", g->funcs[f].rva);
                    qs_json_key(j, "name");
                    func_name(j, g, t, f);
                    qs_json_kstr(j, "via", g->parent[f] == UINT32_MAX ? "ROOT" : kind_name(g->via[f]));
                    qs_json_obj_end(j);
                }
                qs_json_arr_end(j);
                qs_json_kbool(j, "path_truncated", cut);
            }
            qs_json_obj_end(j);
        }
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    if (!ok) j->err = QS_RC_NO_MEMORY;
    free(rows);
    free(path);
    free(rstart);
    free(radj);
    free(stamp);
    free(queue);
    free(starts);
    free(names);
}

void qs_callgraph_write(qs_json *j, const qs_callgraph *g, const qs_pe *pe, const qs_pe_tables *t,
                        uint32_t indirect_total, const qs_cg_sink *sinks, uint32_t n_sinks,
                        const qs_cg_finding_info *findings, uint32_t n_findings) {
    qs_json_obj_begin(j);
    qs_json_kbool(j, "complete", g->complete);
    qs_json_kstr(j, "resolves", "direct CALL/JMP and CALL/JMP through IAT slots; calls through registers or data are "
                                "not resolved; reachable = reached from entry/export/TLS functions (POTENTIALLY)");
    qs_json_key(j, "stats");
    qs_json_obj_begin(j);
    uint32_t n_imp_edges = 0;
    for (uint32_t i = 0; i < g->n_edges; i++) n_imp_edges += g->edges[i].kind >= QS_CGE_IMPORT_CALL;
    qs_json_ku64(j, "functions", g->n_funcs);
    qs_json_ku64(j, "reachable_functions", g->reachable_funcs);
    qs_json_ku64(j, "edges", g->n_edges);
    qs_json_ku64(j, "import_edges", n_imp_edges);
    qs_json_ku64(j, "call_sites", g->call_sites);
    qs_json_ku64(j, "intra_function_jumps", g->intra_jumps);
    qs_json_ku64(j, "unattributed_sites", g->unattributed_sites);
    qs_json_ku64(j, "unresolved_memory_calls", g->unresolved_mem);
    qs_json_ku64(j, "indirect_calls_and_jumps", indirect_total);
    qs_json_ku64(j, "call_targets_outside_code", g->bad_targets);
    qs_json_kbool(j, "lists_omitted", g->lists_omitted);
    qs_json_obj_end(j);
    if (g->lists_omitted) {
        qs_json_obj_end(j);
        return;
    }
    /* imports that some edge uses, numbered in entry order */
    uint32_t nimp = t ? t->num_entries : 0;
    uint32_t *id = (uint32_t *)malloc(((size_t)nimp + 1) * sizeof *id);
    uint32_t nid = 0;
    if (id) {
        for (uint32_t i = 0; i < nimp; i++) id[i] = UINT32_MAX;
        for (uint32_t i = 0; i < g->n_edges; i++)
            if (g->edges[i].kind >= QS_CGE_IMPORT_CALL && g->edges[i].callee < nimp) id[g->edges[i].callee] = 0;
        for (uint32_t i = 0; i < nimp; i++)
            if (id[i] == 0) id[i] = nid++;
    }
    /* every named code export, by RVA: a function may carry several names (aliases) */
    uint32_t nex = t ? t->num_exports : 0, nx = 0;
    uint64_t *xs = (uint64_t *)malloc(((size_t)nex + 1) * sizeof *xs); /* (rva << 32) | export index */
    for (uint32_t i = 0; xs && i < nex; i++)
        if (t->exports_v[i].kind == QS_EXPK_CODE && t->exports_v[i].name.off != QS_STR_NONE)
            xs[nx++] = ((uint64_t)t->exports_v[i].rva << 32) | i;
    if (xs && nx > 1) qsort(xs, nx, sizeof *xs, u64_cmp);
    uint32_t xi = 0;
    qs_json_key(j, "functions");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < g->n_funcs; i++) {
        const qs_cg_func *f = &g->funcs[i];
        qs_json_obj_begin(j);
        qs_json_ku64(j, "rva", f->rva);
        qs_json_key(j, "name");
        if (t && f->export_index != UINT32_MAX) pool_str(j, t, t->exports_v[f->export_index].name);
        else qs_json_null(j);
        qs_json_key(j, "roots");
        qs_json_arr_begin(j);
        if (f->flags & QS_CGF_ENTRY) qs_json_str(j, "ENTRY");
        if (f->flags & QS_CGF_EXPORT) qs_json_str(j, "EXPORT");
        if (f->flags & QS_CGF_TLS) qs_json_str(j, "TLS");
        if (f->flags & QS_CGF_PDATA) qs_json_str(j, "PDATA");
        if (f->flags & QS_CGF_CALLED) qs_json_str(j, "CALL_TARGET");
        if (f->flags & QS_CGF_ADDRESS_TAKEN) qs_json_str(j, "ADDRESS_TAKEN");
        if (f->flags & QS_CGF_TAIL_TARGET) qs_json_str(j, "TAIL_CALL_TARGET");
        if (f->flags & QS_CGF_UNWIND_HANDLER) qs_json_str(j, "UNWIND_HANDLER");
        qs_json_arr_end(j);
        qs_json_kbool(j, "reachable", f->reachable);
        qs_json_key(j, "export_names");
        qs_json_arr_begin(j);
        while (xs && xi < nx && (uint32_t)(xs[xi] >> 32) < f->rva) xi++;
        for (uint32_t k = xi; xs && k < nx && (uint32_t)(xs[k] >> 32) == f->rva; k++)
            pool_str(j, t, t->exports_v[(uint32_t)xs[k]].name);
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    free(xs);
    /* named exports forwarded to another module ("module.name" or "module.#ordinal"), verbatim */
    qs_json_key(j, "forwarders");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < nex; i++) {
        const qs_exp_entry *x = &t->exports_v[i];
        if (x->kind != QS_EXPK_FORWARDER || x->name.off == QS_STR_NONE || x->forwarder.off == QS_STR_NONE) continue;
        qs_json_obj_begin(j);
        qs_json_key(j, "name");
        pool_str(j, t, x->name);
        qs_json_key(j, "target");
        pool_str(j, t, x->forwarder);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_key(j, "imports");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; id && i < nimp; i++) {
        if (id[i] == UINT32_MAX) continue;
        const qs_imp_entry *e = &t->entries[i];
        qs_json_obj_begin(j);
        qs_json_ku64(j, "id", id[i]);
        qs_json_key(j, "module");
        if (e->module < t->num_modules) pool_str(j, t, t->modules[e->module].name);
        else qs_json_null(j);
        qs_json_key(j, "name");
        if (e->flags & QS_EF_BY_ORDINAL) qs_json_null(j);
        else pool_str(j, t, e->name);
        qs_json_key(j, "ordinal");
        if (e->flags & QS_EF_BY_ORDINAL) qs_json_u64(j, e->ordinal);
        else qs_json_null(j);
        qs_json_ku64(j, "slot_rva", e->slot_loc.rva);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_key(j, "edges");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < g->n_edges; i++) {
        const qs_cg_edge *e = &g->edges[i];
        int imp = e->kind >= QS_CGE_IMPORT_CALL;
        if (imp && (!id || e->callee >= nimp)) continue;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "caller", e->caller);
        qs_json_kstr(j, "kind", kind_name(e->kind));
        if (imp) qs_json_ku64(j, "import", id[e->callee]);
        else qs_json_ku64(j, "callee", e->callee);
        qs_json_ku64(j, "sites", e->sites);
        qs_json_ku64(j, "first_site", e->first_site);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    free(id);
    write_exposure(j, g, pe, t, sinks, n_sinks, findings, n_findings);
    qs_json_obj_end(j);
}
