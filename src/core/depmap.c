/* Cross-module cryptographic dependency map (SPEC D26): see depmap.h. */
#include "qs/depmap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/jsonv.h"

typedef struct span { const char *p; uint32_t n; } span;              /* raw (escaped) JSON string content */
typedef struct xexp { span name; uint32_t rva; } xexp;                /* named export function */
typedef struct pair { uint32_t a, b; } pair;
typedef struct fwd { span name, target; } fwd;                         /* export forwarded elsewhere */                          /* (caller, callee) or (sink function, finding) */

typedef struct mod {
    qs_jv d;
    int parsed, has_cg;
    const char *name;
    uint32_t canon, cg, fn, im, ed, xp, findings;
    uint32_t *funcs; uint32_t n_funcs;  /* sorted RVAs */
    xexp *ex; uint32_t n_ex;            /* sorted by name */
    fwd *fw; uint32_t n_fw;             /* sorted by name */
    pair *edges; uint32_t n_edges;      /* internal CALL/TAIL_JMP, sorted by caller */
    pair *sinks; uint32_t n_sinks;      /* (sink function, finding id) */
    pair *iedges; uint32_t n_iedges;    /* (caller, import id): calls to imported functions, sorted by caller */
    uint32_t *impnode; uint32_t n_imp;  /* import id -> its JSON node (0 = none) */
    uint32_t *imptgt;                   /* import id -> module_named() of its module (cache) */
    uint32_t *impsites;                 /* import id -> call sites over all its edges */
} mod;

static span str_of(const qs_jv *d, uint32_t n) {
    span s = {NULL, 0};
    if (n && d->v[n].type == QS_JV_STR) s.p = d->text + d->v[n].off, s.n = d->v[n].len;
    return s;
}
static int span_cmp(span a, span b) {
    uint32_t k = a.n < b.n ? a.n : b.n;
    int c = memcmp(a.p, b.p, k);
    return c ? c : (a.n < b.n ? -1 : a.n > b.n);
}
static int span_ieq(span a, const char *b) { /* ASCII case-insensitive equality with a C string */
    size_t bn = strlen(b);
    if (a.n != bn) return 0;
    for (uint32_t i = 0; i < a.n; i++) {
        char x = a.p[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return 0;
    }
    return 1;
}
static int span_ieq2(span a, span b) { /* ASCII case-insensitive equality of two spans */
    if (!a.p || !b.p || a.n != b.n) return 0;
    for (uint32_t i = 0; i < a.n; i++) {
        char x = a.p[i], y = b.p[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return 0;
    }
    return 1;
}
static void raw_str(qs_json *j, span s) { /* re-emit a raw string exactly as it was written */
    if (!s.p) { qs_json_null(j); return; }
    qs_json_raw(j, s.p - 1, (size_t)s.n + 2);
}
static uint64_t u_of(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_INT ? d->v[n].u : 0; }

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
static int pair_cmp(const void *a, const void *b) {
    const pair *x = (const pair *)a, *y = (const pair *)b;
    if (x->a != y->a) return x->a < y->a ? -1 : 1;
    return x->b < y->b ? -1 : x->b > y->b;
}
static int fwd_cmp(const void *a, const void *b) { return span_cmp(((const fwd *)a)->name, ((const fwd *)b)->name); }
static int xexp_cmp(const void *a, const void *b) { return span_cmp(((const xexp *)a)->name, ((const xexp *)b)->name); }

static uint32_t fidx(const mod *m, uint32_t rva) {
    uint32_t lo = 0, hi = m->n_funcs;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (m->funcs[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m->n_funcs && m->funcs[lo] == rva ? lo : UINT32_MAX;
}

static int load(mod *m, const char *text, size_t len) {
    if (qs_jv_parse(&m->d, text, len, 0) != 0) return 0;
    m->parsed = 1;
    const qs_jv *d = &m->d;
    m->canon = qs_jv_get(d, 0, "canonical");
    m->findings = qs_jv_get(d, m->canon, "findings");
    m->cg = qs_jv_get(d, 0, "call_graph");
    m->fn = qs_jv_get(d, m->cg, "functions");
    m->im = qs_jv_get(d, m->cg, "imports");
    m->ed = qs_jv_get(d, m->cg, "edges");
    m->xp = qs_jv_get(d, m->cg, "exposure_paths");
    m->has_cg = m->fn && m->im && m->ed && m->xp;
    if (!m->has_cg) return 1;
    uint32_t nf = d->v[m->fn].count, ne = d->v[m->ed].count, ns = 0;
    for (uint32_t x = d->v[m->xp].first; x; x = d->v[x].next) ns += d->v[qs_jv_get(d, x, "sink_functions")].count;
    m->funcs = (uint32_t *)malloc(((size_t)nf + 1) * sizeof *m->funcs);
    uint32_t nn = 0;
    for (uint32_t s = d->v[m->fn].first; s; s = d->v[s].next) nn += d->v[qs_jv_get(d, s, "export_names")].count;
    m->ex = (xexp *)malloc(((size_t)nn + 1) * sizeof *m->ex);
    m->edges = (pair *)malloc(((size_t)ne + 1) * sizeof *m->edges);
    m->sinks = (pair *)malloc(((size_t)ns + 1) * sizeof *m->sinks);
    if (!m->funcs || !m->ex || !m->edges || !m->sinks) return -1;
    for (uint32_t s = d->v[m->fn].first; s; s = d->v[s].next) {
        uint32_t rva = (uint32_t)u_of(d, qs_jv_get(d, s, "rva"));
        m->funcs[m->n_funcs++] = rva;
        uint32_t xn = qs_jv_get(d, s, "export_names"); /* every alias */
        for (uint32_t k = d->v[xn].first; k; k = d->v[k].next) m->ex[m->n_ex++] = (xexp){str_of(d, k), rva};
    }
    qsort(m->funcs, m->n_funcs, sizeof *m->funcs, u32_cmp);
    if (m->n_ex > 1) qsort(m->ex, m->n_ex, sizeof *m->ex, xexp_cmp);
    uint32_t fwn = qs_jv_get(d, m->cg, "forwarders");
    m->fw = (fwd *)malloc(((size_t)(fwn ? d->v[fwn].count : 0) + 1) * sizeof *m->fw);
    if (!m->fw) return -1;
    for (uint32_t s = fwn ? d->v[fwn].first : 0; s; s = d->v[s].next)
        m->fw[m->n_fw++] = (fwd){str_of(d, qs_jv_get(d, s, "name")), str_of(d, qs_jv_get(d, s, "target"))};
    if (m->n_fw > 1) qsort(m->fw, m->n_fw, sizeof *m->fw, fwd_cmp);
    for (uint32_t s = d->v[m->ed].first; s; s = d->v[s].next) {
        uint32_t ce = qs_jv_get(d, s, "callee");
        if (!ce) continue; /* import edge */
        m->edges[m->n_edges++] = (pair){(uint32_t)u_of(d, qs_jv_get(d, s, "caller")), (uint32_t)u_of(d, ce)};
    }
    if (m->n_edges > 1) qsort(m->edges, m->n_edges, sizeof *m->edges, pair_cmp);
    m->n_imp = d->v[m->im].count;
    m->impnode = (uint32_t *)calloc((size_t)m->n_imp + 1, sizeof *m->impnode);
    m->iedges = (pair *)malloc(((size_t)ne + 1) * sizeof *m->iedges);
    m->imptgt = (uint32_t *)malloc(((size_t)m->n_imp + 1) * sizeof *m->imptgt);
    m->impsites = (uint32_t *)calloc((size_t)m->n_imp + 1, sizeof *m->impsites);
    if (!m->impnode || !m->iedges || !m->imptgt || !m->impsites) return -1;
    for (uint32_t s = d->v[m->im].first; s; s = d->v[s].next) {
        uint64_t id = u_of(d, qs_jv_get(d, s, "id"));
        if (id < m->n_imp) m->impnode[id] = s;
    }
    for (uint32_t s = d->v[m->ed].first; s; s = d->v[s].next) {
        uint32_t ie = qs_jv_get(d, s, "import");
        if (ie && d->v[ie].type == QS_JV_INT && d->v[ie].u < m->n_imp) {
            m->iedges[m->n_iedges++] = (pair){(uint32_t)u_of(d, qs_jv_get(d, s, "caller")), (uint32_t)d->v[ie].u};
            m->impsites[d->v[ie].u] += (uint32_t)u_of(d, qs_jv_get(d, s, "sites"));
        }
    }
    if (m->n_iedges > 1) qsort(m->iedges, m->n_iedges, sizeof *m->iedges, pair_cmp);
    for (uint32_t x = d->v[m->xp].first; x; x = d->v[x].next) {
        uint32_t fid = (uint32_t)u_of(d, qs_jv_get(d, x, "finding")), sf = qs_jv_get(d, x, "sink_functions");
        for (uint32_t q = d->v[sf].first; q; q = d->v[q].next) m->sinks[m->n_sinks++] = (pair){(uint32_t)d->v[q].u, fid};
    }
    return 1;
}

static void unload(mod *m) {
    if (m->parsed) qs_jv_free(&m->d);
    free(m->funcs);
    free(m->ex);
    free(m->fw);
    free(m->edges);
    free(m->sinks);
    free(m->iedges);
    free(m->impnode);
    free(m->imptgt);
    free(m->impsites);
    memset(m, 0, sizeof *m);
}

static int find_export(const mod *m, span name, uint32_t *rva) {
    uint32_t lo = 0, hi = m->n_ex;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = span_cmp(m->ex[mid].name, name);
        if (c < 0) lo = mid + 1;
        else if (c > 0) hi = mid;
        else { *rva = m->ex[mid].rva; return 1; }
    }
    return 0;
}

static int find_fwd(const mod *m, span name, span *target) {
    uint32_t lo = 0, hi = m->n_fw;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = span_cmp(m->fw[mid].name, name);
        if (c < 0) lo = mid + 1;
        else if (c > 0) hi = mid;
        else { *target = m->fw[mid].target; return 1; }
    }
    return 0;
}

static uint32_t module_named(const mod *ms, uint32_t n, span name);

#define MAX_FORWARD_HOPS 4u
/* name imported from module b: the module and function that implement it, following export
   forwarders ("module.name"; "module.#ordinal" does not resolve). *hops = forwarders followed. */
static int resolve(const mod *ms, uint32_t n, uint32_t b, span name, uint32_t *mod_out, uint32_t *rva, uint32_t *hops) {
    *hops = 0;
    for (;;) {
        if (!ms[b].has_cg) return 0;
        if (find_export(&ms[b], name, rva)) { *mod_out = b; return 1; }
        span tgt;
        if (*hops == MAX_FORWARD_HOPS || !find_fwd(&ms[b], name, &tgt)) return 0;
        uint32_t dot = tgt.n;
        while (dot > 0 && tgt.p[dot - 1] != '.') dot--;
        if (dot < 2 || dot == tgt.n || tgt.p[dot] == '#' || dot - 1 + 4 > 260) return 0;
        char mn[264];
        memcpy(mn, tgt.p, dot - 1);
        memcpy(mn + dot - 1, ".dll", 5);
        span ms_name = {mn, dot - 1 + 4};
        uint32_t nb = module_named(ms, n, ms_name);
        if (nb >= n) return 0;
        span nn = {tgt.p + dot, tgt.n - dot};
        b = nb, name = nn, (*hops)++;
    }
}

/* breadth-first from `start` in module m; dist[i] = calls to reach funcs[i] (UINT32_MAX = no) */
static uint32_t bfs(const mod *m, uint32_t start, uint32_t *dist, uint32_t *queue) {
    for (uint32_t i = 0; i < m->n_funcs; i++) dist[i] = UINT32_MAX;
    uint32_t s = fidx(m, start), qh = 0, qt = 0;
    if (s == UINT32_MAX) return 0;
    dist[s] = 0, queue[qt++] = s;
    while (qh < qt) {
        uint32_t f = queue[qh++], rva = m->funcs[f];
        uint32_t lo = 0, hi = m->n_edges;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (m->edges[mid].a < rva) lo = mid + 1;
            else hi = mid;
        }
        for (uint32_t k = lo; k < m->n_edges && m->edges[k].a == rva; k++) {
            uint32_t x = fidx(m, m->edges[k].b);
            if (x != UINT32_MAX && dist[x] == UINT32_MAX) dist[x] = dist[f] + 1, queue[qt++] = x;
        }
    }
    return qt; /* queue[0..qt) = the functions reached, in BFS order */
}

/* index of the scanned module whose file name equals the import's module name; UINT32_MAX none,
   UINT32_MAX - 1 ambiguous (two scanned files share the name) */
static uint32_t module_named(const mod *ms, uint32_t n, span name) {
    uint32_t hit = UINT32_MAX;
    for (uint32_t i = 0; i < n; i++)
        if (span_ieq(name, ms[i].name)) {
            if (hit != UINT32_MAX) return UINT32_MAX - 1;
            hit = i;
        }
    return hit;
}

/* module_named for import node s of module a. Import ids are unique and dense in a checked report
   (report_check.h); a node that breaks that is simply looked up again. */
static uint32_t import_target(const mod *ms, uint32_t n, uint32_t a, uint32_t s) {
    const qs_jv *d = &ms[a].d;
    uint64_t id = u_of(d, qs_jv_get(d, s, "id"));
    if (id < ms[a].n_imp && ms[a].impnode[id] == s) return ms[a].imptgt[id];
    return module_named(ms, n, str_of(d, qs_jv_get(d, s, "module")));
}

static span finding_alg(const mod *m, uint32_t id) {
    uint32_t k = 0;
    for (uint32_t f = m->findings ? m->d.v[m->findings].first : 0; f; f = m->d.v[f].next, k++)
        if (k == id) return str_of(&m->d, qs_jv_get(&m->d, f, "algorithm"));
    span none = {NULL, 0};
    return none;
}

/* ---- dependency chains across modules (SPEC D26 addendum) ----
   A node is an exported function (module, rva) that some scanned module imports. Expanding a node
   follows CALL/TAIL_JMP inside its module (bfs) and records (1) the findings whose code uses lie in a
   function reached and (2) the imported functions those reached functions call, resolved to their
   own (module, rva) node. A chain is the shortest node path from an import of module `from` to a
   node with findings, at least two modules deep (one module deep is crypto_reach). */
#define CH_MAX_NODES 65536u
#define CH_HASH (1u << 18)
typedef struct cnode { uint32_t m, rva; span name; uint32_t s0, ns, f0, nf; int done; } cnode;
typedef struct cgraph {
    cnode *v; uint32_t n, cap;
    uint32_t *succ; uint32_t ns, scap;
    uint32_t *fl; uint32_t nfl, fcap;
    uint32_t *hash;
    int full, oom;
} cgraph;

static int grow(void **p, uint32_t *cap, uint32_t need, size_t el) {
    if (need <= *cap) return 1;
    uint32_t nc = *cap ? *cap : 256;
    while (nc < need) nc *= 2;
    void *q = realloc(*p, (size_t)nc * el);
    if (!q) return 0;
    *p = q, *cap = nc;
    return 1;
}

static uint32_t node_get(cgraph *g, uint32_t m, uint32_t rva, span name) {
    uint32_t h = ((m * 2654435761u) ^ (rva * 40503u)) & (CH_HASH - 1);
    for (uint32_t k; (k = g->hash[h]) != 0; h = (h + 1) & (CH_HASH - 1))
        if (g->v[k - 1].m == m && g->v[k - 1].rva == rva) return k - 1;
    if (g->n >= CH_MAX_NODES) { g->full = 1; return UINT32_MAX; }
    if (!grow((void **)&g->v, &g->cap, g->n + 1, sizeof *g->v)) { g->oom = 1; return UINT32_MAX; }
    cnode c = {m, rva, name, 0, 0, 0, 0, 0};
    g->v[g->n] = c;
    g->hash[h] = ++g->n;
    return g->n - 1;
}

static void expand(cgraph *g, const mod *ms, uint32_t n, uint32_t id, uint32_t *dist, uint32_t *queue) {
    if (g->v[id].done) return;
    const mod *m = &ms[g->v[id].m];
    uint32_t qt = bfs(m, g->v[id].rva, dist, queue), f0 = g->nfl, s0 = g->ns;
    for (uint32_t k = 0; k < m->n_sinks; k++) {
        uint32_t x = fidx(m, m->sinks[k].a), dup = 0;
        if (x == UINT32_MAX || dist[x] == UINT32_MAX) continue;
        for (uint32_t q = f0; q < g->nfl && !dup; q++) dup = g->fl[q] == m->sinks[k].b;
        if (dup) continue;
        if (!grow((void **)&g->fl, &g->fcap, g->nfl + 1, sizeof *g->fl)) { g->oom = 1; break; }
        g->fl[g->nfl++] = m->sinks[k].b;
    }
    for (uint32_t q = 0; q < qt && !g->oom; q++) {
        uint32_t rva = m->funcs[queue[q]], lo = 0, hi = m->n_iedges;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (m->iedges[mid].a < rva) lo = mid + 1;
            else hi = mid;
        }
        for (uint32_t k = lo; k < m->n_iedges && m->iedges[k].a == rva; k++) {
            uint32_t s = m->impnode[m->iedges[k].b], cb, r2, hops, dup = 0;
            if (!s) continue;
            span nm = str_of(&m->d, qs_jv_get(&m->d, s, "name"));
            uint32_t b0 = m->imptgt[m->iedges[k].b];
            if (b0 >= n || !nm.p || !resolve(ms, n, b0, nm, &cb, &r2, &hops)) continue;
            uint32_t t = node_get(g, cb, r2, nm);
            if (t == UINT32_MAX) continue;
            for (uint32_t z = s0; z < g->ns && !dup; z++) dup = g->succ[z] == t;
            if (dup) continue;
            if (!grow((void **)&g->succ, &g->scap, g->ns + 1, sizeof *g->succ)) { g->oom = 1; break; }
            g->succ[g->ns++] = t;
        }
    }
    cnode *c = &g->v[id];
    c->f0 = f0, c->nf = g->nfl - f0, c->s0 = s0, c->ns = g->ns - s0, c->done = 1;
}

qs_rc qs_depmap_write(qs_json *j, const char *const *reports, const size_t *lens, const char *const *names,
                      uint32_t n) {
    if (!j || (n && (!reports || !lens || !names)) || n > QS_DEPMAP_MAX_MODULES) return QS_RC_BAD_ARG;
    mod *ms = (mod *)calloc((size_t)n + 1, sizeof *ms);
    if (!ms) return QS_RC_NO_MEMORY;
    qs_rc rc = QS_RC_OK;
    uint32_t maxf = 0;
    for (uint32_t i = 0; i < n && rc == QS_RC_OK; i++) {
        ms[i].name = names[i];
        int l = load(&ms[i], reports[i], lens[i]);
        if (l < 0) rc = QS_RC_NO_MEMORY;
        if (ms[i].n_funcs > maxf) maxf = ms[i].n_funcs;
    }
    for (uint32_t i = 0; i < n && rc == QS_RC_OK; i++)
        for (uint32_t k = 0; ms[i].has_cg && k < ms[i].n_imp; k++)
            ms[i].imptgt[k] = module_named(ms, n, str_of(&ms[i].d, qs_jv_get(&ms[i].d, ms[i].impnode[k], "module")));
    typedef struct dep_sum { uint32_t imported, resolved, forwarded, sites; } dep_sum;
    dep_sum *sum = (dep_sum *)malloc(((size_t)n + 1) * sizeof *sum); /* one importing module's totals per target */
    uint32_t *dist = (uint32_t *)malloc(((size_t)maxf + 1) * sizeof *dist);
    uint32_t *queue = (uint32_t *)malloc(((size_t)maxf + 1) * sizeof *queue);
    if (!dist || !queue || !sum) rc = QS_RC_NO_MEMORY;
    if (rc != QS_RC_OK) goto out;

    qs_json_obj_begin(j);
    qs_json_kstr(j, "schema", QS_DEPMAP_SCHEMA);
    qs_json_kstr(j, "resolves", "imports that code calls, by scanned file name (case-insensitive) and export name; "
                                "reach inside the imported module follows CALL and TAIL_JMP edges to functions "
                                "holding code uses of a finding (POTENTIALLY reachable); crypto_chains continue "
                                "through the imports those functions call, shortest chain per target module");
    /* modules */
    qs_json_key(j, "modules");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < n; i++) {
        const qs_jv *d = &ms[i].d;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "index", i);
        qs_json_key(j, "file"), qs_json_utf8(j, ms[i].name);
        qs_json_key(j, "sha256");
        raw_str(j, str_of(d, qs_jv_get(d, qs_jv_get(d, ms[i].canon, "input"), "sha256")));
        qs_json_kbool(j, "call_graph", ms[i].has_cg);
        qs_json_key(j, "findings");
        qs_json_arr_begin(j);
        for (uint32_t f = ms[i].findings ? d->v[ms[i].findings].first : 0; f; f = d->v[f].next) {
            qs_json_obj_begin(j);
            qs_json_ku64(j, "id", u_of(d, qs_jv_get(d, f, "id")));
            qs_json_key(j, "algorithm");
            raw_str(j, str_of(d, qs_jv_get(d, f, "algorithm")));
            qs_json_key(j, "outcome");
            raw_str(j, str_of(d, qs_jv_get(d, f, "outcome")));
            qs_json_obj_end(j);
        }
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    /* per importing module: group its called imports by target module */
    qs_json_key(j, "dependencies");
    qs_json_arr_begin(j);
    for (uint32_t a = 0; a < n; a++) {
        if (!ms[a].has_cg) continue;
        const qs_jv *d = &ms[a].d;
        memset(sum, 0, (size_t)n * sizeof *sum);
        for (uint32_t s = d->v[ms[a].im].first; s; s = d->v[s].next) {
            uint32_t b = import_target(ms, n, a, s), r, rb, hops;
            if (b >= n) continue;
            sum[b].imported++;
            span nm = str_of(d, qs_jv_get(d, s, "name"));
            if (nm.p && resolve(ms, n, b, nm, &rb, &r, &hops)) sum[b].resolved++, sum[b].forwarded += hops > 0;
            uint64_t id = u_of(d, qs_jv_get(d, s, "id"));
            if (id < ms[a].n_imp) sum[b].sites += ms[a].impsites[id];
        }
        for (uint32_t b = 0; b < n; b++) {
            uint32_t imported = sum[b].imported, resolved = sum[b].resolved, forwarded = sum[b].forwarded, sites = sum[b].sites;
            if (!imported) continue;
            qs_json_obj_begin(j);
            qs_json_ku64(j, "from", a);
            qs_json_ku64(j, "to", b);
            qs_json_ku64(j, "imported_functions", imported);
            qs_json_ku64(j, "resolved_exports", resolved);
            qs_json_ku64(j, "resolved_through_forwarders", forwarded);
            qs_json_ku64(j, "call_sites", sites);
            qs_json_kbool(j, "to_has_findings", ms[b].findings && ms[b].d.v[ms[b].findings].count > 0);
            qs_json_obj_end(j);
        }
    }
    qs_json_arr_end(j);

    /* modules imported but not scanned (or ambiguous) */
    qs_json_key(j, "unscanned_modules");
    qs_json_arr_begin(j);
    for (uint32_t a = 0; a < n; a++) {
        if (!ms[a].has_cg) continue;
        const qs_jv *d = &ms[a].d;
        for (uint32_t s = d->v[ms[a].im].first; s; s = d->v[s].next) {
            span mn = str_of(d, qs_jv_get(d, s, "module"));
            uint32_t b = import_target(ms, n, a, s);
            if (b < n) continue;
            int seen = 0; /* first import of this module name in this report only */
            for (uint32_t t = d->v[ms[a].im].first; t != s; t = d->v[t].next) {
                span o = str_of(d, qs_jv_get(d, t, "module"));
                if (span_ieq2(o, mn)) { seen = 1; break; }
            }
            if (seen) continue;
            uint32_t cnt = 0;
            for (uint32_t t = s; t; t = d->v[t].next) {
                span o = str_of(d, qs_jv_get(d, t, "module"));
                if (span_ieq2(o, mn)) cnt++;
            }
            qs_json_obj_begin(j);
            qs_json_ku64(j, "from", a);
            qs_json_key(j, "module");
            raw_str(j, mn);
            qs_json_ku64(j, "imported_functions", cnt);
            qs_json_kbool(j, "ambiguous", b == UINT32_MAX - 1);
            qs_json_obj_end(j);
        }
    }
    qs_json_arr_end(j);

    /* imports of a scanned module that do not resolve, and crypto reach for those that do */
    qs_json_key(j, "unresolved_imports");
    qs_json_arr_begin(j);
    for (uint32_t a = 0; a < n; a++) {
        if (!ms[a].has_cg) continue;
        const qs_jv *d = &ms[a].d;
        for (uint32_t s = d->v[ms[a].im].first; s; s = d->v[s].next) {
            uint32_t b = import_target(ms, n, a, s), r, rb, hops;
            if (b >= n) continue;
            span nm = str_of(d, qs_jv_get(d, s, "name")), tg;
            if (nm.p && resolve(ms, n, b, nm, &rb, &r, &hops)) continue;
            qs_json_obj_begin(j);
            qs_json_ku64(j, "from", a);
            qs_json_ku64(j, "to", b);
            qs_json_key(j, "name");
            raw_str(j, nm);
            uint32_t o = qs_jv_get(d, s, "ordinal");
            qs_json_key(j, "ordinal");
            if (o && d->v[o].type == QS_JV_INT) qs_json_u64(j, d->v[o].u);
            else qs_json_null(j);
            qs_json_kstr(j, "reason", !nm.p                       ? "BY_ORDINAL"
                                      : !ms[b].has_cg              ? "NO_CALL_GRAPH"
                                      : find_fwd(&ms[b], nm, &tg)  ? "FORWARDER_NOT_RESOLVED"
                                                                   : "NO_NAMED_EXPORT_FUNCTION");
            qs_json_obj_end(j);
        }
    }
    qs_json_arr_end(j);

    qs_json_key(j, "crypto_reach");
    qs_json_arr_begin(j);
    for (uint32_t a = 0; a < n; a++) {
        if (!ms[a].has_cg) continue;
        const qs_jv *d = &ms[a].d;
        for (uint32_t s = d->v[ms[a].im].first; s; s = d->v[s].next) {
            uint32_t b0 = import_target(ms, n, a, s), r, b, hops;
            span nm = str_of(d, qs_jv_get(d, s, "name"));
            if (b0 >= n || !nm.p || !resolve(ms, n, b0, nm, &b, &r, &hops) || ms[b].n_sinks == 0) continue;
            bfs(&ms[b], r, dist, queue);
            int any = 0;
            for (uint32_t k = 0; k < ms[b].n_sinks && !any; k++) {
                uint32_t x = fidx(&ms[b], ms[b].sinks[k].a);
                any = x != UINT32_MAX && dist[x] != UINT32_MAX;
            }
            if (!any) continue;
            uint64_t id = u_of(d, qs_jv_get(d, s, "id"));
            qs_json_obj_begin(j);
            qs_json_ku64(j, "from", a);
            qs_json_key(j, "import");
            raw_str(j, nm);
            qs_json_ku64(j, "to", b);
            qs_json_ku64(j, "imported_from", b0);
            qs_json_ku64(j, "forwarder_hops", hops);
            qs_json_ku64(j, "export_rva", r);
            qs_json_key(j, "callers");
            qs_json_arr_begin(j);
            for (uint32_t e = d->v[ms[a].ed].first; e; e = d->v[e].next) {
                uint32_t ie = qs_jv_get(d, e, "import");
                if (ie && d->v[ie].u == id) qs_json_u64(j, u_of(d, qs_jv_get(d, e, "caller")));
            }
            qs_json_arr_end(j);
            /* per finding: the sink function reached in the fewest calls (lowest RVA on ties) */
            qs_json_key(j, "findings");
            qs_json_arr_begin(j);
            uint32_t nfind = ms[b].findings ? ms[b].d.v[ms[b].findings].count : 0;
            for (uint32_t fid = 0; fid < nfind; fid++) {
                uint32_t best = UINT32_MAX, best_rva = 0;
                for (uint32_t k = 0; k < ms[b].n_sinks; k++) {
                    if (ms[b].sinks[k].b != fid) continue;
                    uint32_t x = fidx(&ms[b], ms[b].sinks[k].a);
                    if (x == UINT32_MAX || dist[x] == UINT32_MAX) continue;
                    if (dist[x] < best || (dist[x] == best && ms[b].sinks[k].a < best_rva))
                        best = dist[x], best_rva = ms[b].sinks[k].a;
                }
                if (best == UINT32_MAX) continue;
                qs_json_obj_begin(j);
                qs_json_ku64(j, "id", fid);
                qs_json_key(j, "algorithm");
                raw_str(j, finding_alg(&ms[b], fid));
                qs_json_ku64(j, "sink_function", best_rva);
                qs_json_ku64(j, "calls_inside", best);
                qs_json_obj_end(j);
            }
            qs_json_arr_end(j);
            qs_json_obj_end(j);
        }
    }
    qs_json_arr_end(j);

    /* crypto_chains: imports that reach crypto through further modules */
    {
        cgraph g;
        memset(&g, 0, sizeof g);
        g.hash = (uint32_t *)calloc(CH_HASH, sizeof *g.hash);
        uint32_t *par = (uint32_t *)malloc((size_t)CH_MAX_NODES * sizeof *par);
        uint32_t *stamp = (uint32_t *)calloc(CH_MAX_NODES, sizeof *stamp);
        uint32_t *dep = (uint32_t *)malloc((size_t)CH_MAX_NODES * sizeof *dep);
        uint32_t *bq = (uint32_t *)malloc((size_t)CH_MAX_NODES * sizeof *bq);
        uint32_t *mst = (uint32_t *)calloc((size_t)n + 1, sizeof *mst);
        uint64_t total = 0;
        uint32_t sv = 0;
        if (!g.hash || !par || !stamp || !dep || !bq || !mst) g.oom = 1;
        qs_json_key(j, "crypto_chains");
        qs_json_arr_begin(j);
        for (uint32_t a = 0; a < n && !g.oom; a++) {
            if (!ms[a].has_cg) continue;
            const qs_jv *d = &ms[a].d;
            for (uint32_t s = d->v[ms[a].im].first; s && !g.oom; s = d->v[s].next) {
                uint32_t b0 = import_target(ms, n, a, s), r, b, hops;
                span nm = str_of(d, qs_jv_get(d, s, "name"));
                if (b0 >= n || !nm.p || !resolve(ms, n, b0, nm, &b, &r, &hops)) continue;
                uint32_t n0 = node_get(&g, b, r, nm);
                if (n0 == UINT32_MAX) continue;
                sv++;
                uint32_t qh = 0, qt = 0;
                bq[qt++] = n0, stamp[n0] = sv, par[n0] = UINT32_MAX, dep[n0] = 1;
                while (qh < qt && !g.oom) {
                    uint32_t v = bq[qh++];
                    expand(&g, ms, n, v, dist, queue);
                    const cnode *c = &g.v[v];
                    /* a module whose crypto is reached directly (crypto_reach) or by a shorter chain is done */
                    if (c->nf && mst[c->m] != sv && (mst[c->m] = sv, dep[v] >= 2)) {
                        if (total++ < QS_DEPMAP_MAX_CHAINS) {
                            uint32_t path[QS_DEPMAP_MAX_CHAIN_LINKS + 1], np = 0;
                            for (uint32_t w = v; w != UINT32_MAX && np <= QS_DEPMAP_MAX_CHAIN_LINKS; w = par[w]) path[np++] = w;
                            qs_json_obj_begin(j);
                            qs_json_ku64(j, "from", a);
                            qs_json_key(j, "import");
                            raw_str(j, nm);
                            qs_json_key(j, "links");
                            qs_json_arr_begin(j);
                            while (np) {
                                const cnode *l = &g.v[path[--np]];
                                qs_json_obj_begin(j);
                                qs_json_ku64(j, "module", l->m);
                                qs_json_key(j, "function");
                                raw_str(j, l->name);
                                qs_json_ku64(j, "export_rva", l->rva);
                                qs_json_obj_end(j);
                            }
                            qs_json_arr_end(j);
                            qs_json_ku64(j, "to", c->m);
                            qs_json_key(j, "algorithms");
                            qs_json_arr_begin(j);
                            for (uint32_t q = 0; q < c->nf; q++) {
                                span al = finding_alg(&ms[c->m], g.fl[c->f0 + q]);
                                int dup = 0;
                                for (uint32_t z = 0; z < q && !dup; z++)
                                    dup = span_cmp(al, finding_alg(&ms[c->m], g.fl[c->f0 + z])) == 0;
                                if (!dup) raw_str(j, al);
                            }
                            qs_json_arr_end(j);
                            qs_json_obj_end(j);
                        }
                    }
                    if (dep[v] >= QS_DEPMAP_MAX_CHAIN_LINKS) continue;
                    for (uint32_t q = 0; q < g.v[v].ns; q++) {
                        uint32_t w = g.succ[g.v[v].s0 + q];
                        if (stamp[w] == sv) continue;
                        stamp[w] = sv, par[w] = v, dep[w] = dep[v] + 1, bq[qt++] = w;
                    }
                }
            }
        }
        qs_json_arr_end(j);
        qs_json_ku64(j, "crypto_chains_total", total);
        qs_json_kbool(j, "chain_search_truncated", g.full);
        if (g.oom) rc = QS_RC_NO_MEMORY;
        free(g.v), free(g.succ), free(g.fl), free(g.hash), free(par), free(stamp), free(dep), free(bq), free(mst);
    }
    qs_json_obj_end(j);
    if (rc == QS_RC_OK) rc = j->err;
out:
    for (uint32_t i = 0; i < n; i++) unload(&ms[i]);
    free(ms);
    free(dist);
    free(sum);
    free(queue);
    return rc;
}

/* ---- human-readable lines ---- */
static span mod_file(const qs_jv *d, uint32_t mods, uint64_t idx) {
    uint64_t k = 0;
    for (uint32_t m = mods ? d->v[mods].first : 0; m; m = d->v[m].next, k++)
        if (k == idx) return str_of(d, qs_jv_get(d, m, "file"));
    span none = {"?", 1};
    return none;
}

static void print_algs(FILE *f, const qs_jv *d, uint32_t arr, const char *key) {
    uint32_t k = 0;
    for (uint32_t x = arr ? d->v[arr].first : 0; x; x = d->v[x].next, k++) {
        span al = str_of(d, key ? qs_jv_get(d, x, key) : x);
        int dup = 0, z = 0;
        for (uint32_t y = d->v[arr].first; y != x && !dup; y = d->v[y].next, z++)
            dup = span_cmp(al, str_of(d, key ? qs_jv_get(d, y, key) : y)) == 0;
        if (!dup) fprintf(f, " %.*s", (int)al.n, al.p);
    }
}

void qs_depmap_print(FILE *f, const char *json, size_t len, uint32_t max_lines) {
    qs_jv d;
    if (!f || !json || qs_jv_parse(&d, json, len, 0) != 0) return;
    uint32_t mods = qs_jv_get(&d, 0, "modules"), cr = qs_jv_get(&d, 0, "crypto_reach"),
             ch = qs_jv_get(&d, 0, "crypto_chains");
    uint32_t ncr = cr ? d.v[cr].count : 0, nch = ch ? d.v[ch].count : 0, k = 0;
    fprintf(f, "imports that lead to crypto code in the imported module (%u):\n", ncr);
    for (uint32_t x = ncr ? d.v[cr].first : 0; x && k < max_lines; x = d.v[x].next, k++) {
        span a = mod_file(&d, mods, u_of(&d, qs_jv_get(&d, x, "from"))),
             b = mod_file(&d, mods, u_of(&d, qs_jv_get(&d, x, "imported_from"))),
             t = mod_file(&d, mods, u_of(&d, qs_jv_get(&d, x, "to"))), nm = str_of(&d, qs_jv_get(&d, x, "import"));
        fprintf(f, "  %.*s -> %.*s!%.*s", (int)a.n, a.p, (int)b.n, b.p, (int)nm.n, nm.p);
        if (u_of(&d, qs_jv_get(&d, x, "forwarder_hops"))) fprintf(f, " (forwarded to %.*s)", (int)t.n, t.p);
        fputs(" :", f);
        print_algs(f, &d, qs_jv_get(&d, x, "findings"), "algorithm");
        fputc('\n', f);
    }
    if (ncr > k) fprintf(f, "  ... %u more in the --dep-map file\n", ncr - k);
    uint64_t total = u_of(&d, qs_jv_get(&d, 0, "crypto_chains_total"));
    fprintf(f, "dependency chains through further modules (%llu):\n", (unsigned long long)total);
    k = 0;
    for (uint32_t x = nch ? d.v[ch].first : 0; x && k < max_lines; x = d.v[x].next, k++) {
        span a = mod_file(&d, mods, u_of(&d, qs_jv_get(&d, x, "from")));
        fprintf(f, "  %.*s", (int)a.n, a.p);
        uint32_t ln = qs_jv_get(&d, x, "links");
        for (uint32_t l = ln ? d.v[ln].first : 0; l; l = d.v[l].next) {
            span m = mod_file(&d, mods, u_of(&d, qs_jv_get(&d, l, "module"))),
                 fn = str_of(&d, qs_jv_get(&d, l, "function"));
            fprintf(f, " -> %.*s!%.*s", (int)m.n, m.p, (int)fn.n, fn.p);
        }
        fputs(" :", f);
        print_algs(f, &d, qs_jv_get(&d, x, "algorithms"), NULL);
        fputc('\n', f);
    }
    if (total > k) fprintf(f, "  ... %llu more in the --dep-map file\n", (unsigned long long)(total - k));
    if (total == 0 && ncr == 0) fputs("  (none found: a call through a function pointer is not followed)\n", f);
    qs_jv_free(&d);
}
