/* Cryptographic change impact analysis (SPEC D28): see impact.h. */
#include "qs/impact.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct span { const char *p; uint32_t n; } span;

static span str_of(const qs_jv *d, uint32_t n) {
    span s = {"", 0};
    if (n && d->v[n].type == QS_JV_STR) s.p = d->text + d->v[n].off, s.n = d->v[n].len;
    return s;
}
static int span_eq(span a, span b) { return a.n == b.n && memcmp(a.p, b.p, a.n) == 0; }
static uint64_t u_of(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_INT ? d->v[n].u : 0; }
static void raw_str(qs_json *j, span s) { qs_json_raw(j, s.p - 1, (size_t)s.n + 2); }
typedef struct place { uint32_t node; uint64_t k; } place; /* where the last search ended: ids mostly ascend */
static uint32_t nth(const qs_jv *d, uint32_t arr, uint64_t k, place *p) {
    if (p->node == 0 || k < p->k) p->node = arr && d->v[arr].type == QS_JV_ARR ? d->v[arr].first : 0, p->k = 0;
    for (; p->node && p->k < k; p->k++) p->node = d->v[p->node].next;
    return p->node;
}

/* evidence identity: kind, rule id and text with every "0x<hex>" address blanked (they move
   between builds); compared as normalized strings */
typedef struct ident { char *s; uint32_t n; } ident;

static ident make_ident(const qs_jv *d, uint32_t ev) {
    span k = str_of(d, qs_jv_get(d, ev, "kind")), t = str_of(d, qs_jv_get(d, ev, "text"));
    if (span_eq(k, (span){"KEY_MATERIAL", 12})) t = str_of(d, qs_jv_get(d, ev, "sha256")); /* it has no text; the hash names the key */
    uint64_t rule = u_of(d, qs_jv_get(d, qs_jv_get(d, ev, "rule"), "id"));
    ident r = {NULL, 0};
    r.s = (char *)malloc((size_t)k.n + t.n + 32);
    if (!r.s) return r;
    memcpy(r.s, k.p, k.n);
    uint32_t o = k.n;
    o += (uint32_t)snprintf(r.s + o, 32, "|%llu|", (unsigned long long)rule);
    for (uint32_t i = 0; i < t.n; i++) {
        if (t.p[i] == '0' && i + 1 < t.n && t.p[i + 1] == 'x') {
            uint32_t k2 = i + 2;
            while (k2 < t.n && ((t.p[k2] >= '0' && t.p[k2] <= '9') || (t.p[k2] >= 'A' && t.p[k2] <= 'F') ||
                                (t.p[k2] >= 'a' && t.p[k2] <= 'f')))
                k2++;
            if (k2 > i + 2) { memcpy(r.s + o, "0x?", 3); o += 3; i = k2 - 1; continue; }
        }
        r.s[o++] = t.p[i];
    }
    r.n = o;
    return r;
}
static int ident_cmp(const void *a, const void *b) {
    const ident *x = (const ident *)a, *y = (const ident *)b;
    uint32_t k = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->s, y->s, k);
    return c ? c : (x->n < y->n ? -1 : x->n > y->n);
}

/* the sorted evidence identities of a finding */
static ident *finding_idents(const qs_jv *d, uint32_t finding, uint32_t *n_out) {
    uint32_t el = qs_jv_get(d, finding, "evidence"), evs = qs_jv_get(d, qs_jv_get(d, 0, "canonical"), "evidence");
    uint32_t n = el ? d->v[el].count : 0, k = 0;
    ident *v = (ident *)calloc((size_t)n + 1, sizeof *v);
    if (!v) return NULL;
    place at = {0, 0};
    for (uint32_t e = el ? d->v[el].first : 0; e; e = d->v[e].next) {
        uint32_t ev = nth(d, evs, u_of(d, e), &at);
        if (!ev) continue;
        v[k] = make_ident(d, ev);
        if (!v[k].s) { *n_out = k; return v; }
        k++;
    }
    qsort(v, k, sizeof *v, ident_cmp);
    *n_out = k;
    return v;
}
static void free_idents(ident *v, uint32_t n) {
    for (uint32_t i = 0; v && i < n; i++) free(v[i].s);
    free(v);
}

/* identities in a but not in b (multiset difference of sorted lists); writes up to the cap */
static uint32_t write_diff(qs_json *j, const char *key, const ident *a, uint32_t na, const ident *b, uint32_t nb) {
    uint32_t i = 0, k = 0, cnt = 0;
    qs_json_key(j, key);
    qs_json_arr_begin(j);
    while (i < na) {
        int c = k < nb ? ident_cmp(&a[i], &b[k]) : -1;
        if (c == 0) { i++, k++; continue; }
        if (c > 0) { k++; continue; }
        if (cnt < QS_IMPACT_MAX_LISTED) { /* the identity holds raw (already escaped) JSON string content */
            char *q = (char *)malloc((size_t)a[i].n + 2);
            if (q) {
                q[0] = '"', memcpy(q + 1, a[i].s, a[i].n), q[a[i].n + 1] = '"';
                qs_json_raw(j, q, (size_t)a[i].n + 2);
                free(q);
            } else {
                j->err = QS_RC_NO_MEMORY;
            }
        }
        cnt++, i++;
    }
    qs_json_arr_end(j);
    return cnt;
}

/* exposure entry of finding id in a report's call graph, or 0 */
static uint32_t exposure_of(const qs_jv *d, uint64_t fid) {
    uint32_t xp = qs_jv_get(d, qs_jv_get(d, 0, "call_graph"), "exposure_paths");
    for (uint32_t x = xp ? d->v[xp].first : 0; x; x = d->v[x].next)
        if (u_of(d, qs_jv_get(d, x, "finding")) == fid) return x;
    return 0;
}

typedef struct expo { uint64_t total, reachable, fewest, rf_total; int has; const qs_jv *d; uint32_t rf; } expo;

static void read_expo(const qs_jv *d, uint32_t x, expo *e) {
    memset(e, 0, sizeof *e);
    e->fewest = UINT64_MAX;
    e->d = d;
    if (!x) return;
    e->has = 1;
    e->total = u_of(d, qs_jv_get(d, x, "sinks_total"));
    e->reachable = u_of(d, qs_jv_get(d, x, "reachable_sinks"));
    e->rf_total = u_of(d, qs_jv_get(d, x, "reached_from_total"));
    e->rf = qs_jv_get(d, x, "reached_from");
    /* sinks are listed reached first, fewest calls first: the shortest listed path is the shortest */
    uint32_t sk = qs_jv_get(d, x, "sinks");
    for (uint32_t s = sk ? d->v[sk].first : 0; s; s = d->v[s].next) {
        uint32_t p = qs_jv_get(d, s, "path");
        if (p && d->v[p].type == QS_JV_ARR && d->v[p].count && d->v[p].count - 1u < e->fewest) e->fewest = d->v[p].count - 1u;
    }
}

static void write_expo(qs_json *j, const expo *e) {
    if (!e->has) { qs_json_null(j); return; }
    qs_json_obj_begin(j);
    qs_json_ku64(j, "sinks_total", e->total);
    qs_json_ku64(j, "reachable_sinks", e->reachable);
    qs_json_key(j, "fewest_calls_to_sink");
    if (e->fewest == UINT64_MAX) qs_json_null(j);
    else qs_json_u64(j, e->fewest);
    qs_json_ku64(j, "reached_from_total", e->rf_total);
    qs_json_obj_end(j);
}

static int span_cmp(span a, span b) {
    uint32_t k = a.n < b.n ? a.n : b.n;
    int c = memcmp(a.p, b.p, k);
    return c ? c : (a.n < b.n ? -1 : a.n > b.n);
}

/* names in a's reached_from not in b's (both sorted, unique, as the call graph writes them);
   lists up to the cap, returns the count. j may be NULL (count only). */
static uint32_t roots_diff(qs_json *j, const char *key, const expo *a, const expo *b) {
    uint32_t cnt = 0;
    if (j) qs_json_key(j, key), qs_json_arr_begin(j);
    uint32_t x = a->rf ? a->d->v[a->rf].first : 0, y = b->rf ? b->d->v[b->rf].first : 0;
    while (x) {
        span sx = str_of(a->d, x);
        int c = y ? span_cmp(sx, str_of(b->d, y)) : -1;
        if (c == 0) { x = a->d->v[x].next, y = b->d->v[y].next; continue; }
        if (c > 0) { y = b->d->v[y].next; continue; }
        if (j && cnt < QS_IMPACT_MAX_LISTED) raw_str(j, sx);
        cnt++;
        x = a->d->v[x].next;
    }
    if (j) qs_json_arr_end(j);
    return cnt;
}

static void side(qs_json *j, const qs_jv *d, const char *name) {
    uint32_t c = qs_jv_get(d, 0, "canonical"), in = qs_jv_get(d, c, "input"), db = qs_jv_get(d, c, "db");
    qs_json_obj_begin(j);
    qs_json_key(j, "report"), qs_json_utf8(j, name);
    qs_json_key(j, "sha256");
    if (qs_jv_get(d, in, "sha256")) raw_str(j, str_of(d, qs_jv_get(d, in, "sha256")));
    else qs_json_null(j);
    qs_json_key(j, "result");
    raw_str(j, str_of(d, qs_jv_get(d, c, "result")));
    qs_json_key(j, "tool_version");
    raw_str(j, str_of(d, qs_jv_get(d, qs_jv_get(d, c, "tool"), "version")));
    qs_json_ku64(j, "db_version", u_of(d, qs_jv_get(d, db, "version")));
    qs_json_key(j, "db_sha256");
    raw_str(j, str_of(d, qs_jv_get(d, db, "sha256")));
    qs_json_kbool(j, "call_graph", qs_jv_get(d, 0, "call_graph") != 0);
    qs_json_obj_end(j);
}

static int same(const qs_jv *a, const qs_jv *b, const char *o1, const char *o2) {
    uint32_t ca = qs_jv_get(a, 0, "canonical"), cb = qs_jv_get(b, 0, "canonical");
    return span_eq(str_of(a, qs_jv_get(a, qs_jv_get(a, ca, o1), o2)), str_of(b, qs_jv_get(b, qs_jv_get(b, cb, o1), o2)));
}

static int key_eq(const qs_jv *a, uint32_t fa, const qs_jv *b, uint32_t fb) {
    return span_eq(str_of(a, qs_jv_get(a, fa, "algorithm")), str_of(b, qs_jv_get(b, fb, "algorithm"))) &&
           span_eq(str_of(a, qs_jv_get(a, fa, "asset_class")), str_of(b, qs_jv_get(b, fb, "asset_class"))) &&
           u_of(a, qs_jv_get(a, fa, "param")) == u_of(b, qs_jv_get(b, fb, "param"));
}

static void finding_obj(qs_json *j, const qs_jv *d, uint32_t f) {
    static const char *const fields[] = {"outcome", "strength", "reachability", "runtime"};
    qs_json_obj_begin(j);
    qs_json_ku64(j, "id", u_of(d, qs_jv_get(d, f, "id")));
    for (int k = 0; k < 4; k++) {
        qs_json_key(j, fields[k]);
        raw_str(j, str_of(d, qs_jv_get(d, f, fields[k])));
    }
    qs_json_ku64(j, "evidence", d->v[qs_jv_get(d, f, "evidence")].count);
    qs_json_obj_end(j);
}

qs_rc qs_impact_write(qs_json *j, const qs_jv *a, const char *name_a, const qs_jv *b, const char *name_b,
                      qs_impact_summary *sum) {
    if (!j || !a || !b || !name_a || !name_b) return QS_RC_BAD_ARG;
    qs_impact_summary s;
    memset(&s, 0, sizeof s);
    uint32_t fa = qs_jv_get(a, qs_jv_get(a, 0, "canonical"), "findings");
    uint32_t fb = qs_jv_get(b, qs_jv_get(b, 0, "canonical"), "findings");
    uint32_t na = fa ? a->v[fa].count : 0, nb = fb ? b->v[fb].count : 0;
    uint32_t *pair_a = (uint32_t *)malloc(((size_t)na + 1) * sizeof *pair_a); /* node in b, or 0 */
    uint8_t *used_b = (uint8_t *)calloc((size_t)nb + 1, 1);
    if (!pair_a || !used_b) { free(pair_a); free(used_b); return QS_RC_NO_MEMORY; }
    int both_cg = qs_jv_get(a, 0, "call_graph") && qs_jv_get(b, 0, "call_graph");
    qs_rc rc = QS_RC_OK;

    /* pair findings: same key, in report order */
    uint32_t ia = 0;
    for (uint32_t x = fa ? a->v[fa].first : 0; x; x = a->v[x].next, ia++) {
        pair_a[ia] = 0;
        uint32_t ib = 0;
        for (uint32_t y = fb ? b->v[fb].first : 0; y; y = b->v[y].next, ib++)
            if (!used_b[ib] && key_eq(a, x, b, y)) { pair_a[ia] = y, used_b[ib] = 1; break; }
        if (qs_jv_str_is(a, qs_jv_get(a, x, "outcome"), "SUPPORTED")) s.supported_before++;
    }
    for (uint32_t y = fb ? b->v[fb].first : 0; y; y = b->v[y].next)
        if (qs_jv_str_is(b, qs_jv_get(b, y, "outcome"), "SUPPORTED")) s.supported_after++;

    qs_json_obj_begin(j);
    qs_json_kstr(j, "schema", QS_IMPACT_SCHEMA);
    qs_json_kstr(j, "matching", "findings paired by (algorithm, asset_class, param) in report order; evidence "
                                "compared by (kind, rule id, text with 0x addresses blanked); exposure by counts "
                                "and the names of exported functions that reach the finding");
    qs_json_key(j, "old");
    side(j, a, name_a);
    qs_json_key(j, "new");
    side(j, b, name_b);
    qs_json_kbool(j, "same_input", same(a, b, "input", "sha256"));
    qs_json_kbool(j, "same_db", same(a, b, "db", "sha256"));
    qs_json_kbool(j, "same_tool", same(a, b, "tool", "version"));
    qs_json_kbool(j, "exposure_compared", both_cg);
    qs_json_key(j, "changes");
    qs_json_arr_begin(j);
    ia = 0;
    for (uint32_t x = fa ? a->v[fa].first : 0; x && rc == QS_RC_OK; x = a->v[x].next, ia++) {
        uint32_t y = pair_a[ia];
        static const char *const fields[] = {"outcome", "strength", "reachability", "runtime"};
        int diff[4] = {0}, any = 0, evd = 0, ex_diff = 0;
        ident *ea = NULL, *eb = NULL;
        uint32_t nea = 0, neb = 0;
        expo xa, xb;
        if (y) {
            for (int k = 0; k < 4; k++)
                any |= diff[k] = !span_eq(str_of(a, qs_jv_get(a, x, fields[k])), str_of(b, qs_jv_get(b, y, fields[k])));
            ea = finding_idents(a, x, &nea);
            eb = finding_idents(b, y, &neb);
            if (!ea || !eb) { rc = QS_RC_NO_MEMORY; free_idents(ea, nea); free_idents(eb, neb); break; }
            int ev_diff = nea != neb;
            for (uint32_t k = 0; k < nea && !ev_diff; k++) ev_diff = ident_cmp(&ea[k], &eb[k]) != 0;
            any |= ev_diff;
            evd = ev_diff;
            if (both_cg) {
                read_expo(a, exposure_of(a, u_of(a, qs_jv_get(a, x, "id"))), &xa);
                read_expo(b, exposure_of(b, u_of(b, qs_jv_get(b, y, "id"))), &xb);
                int rd = roots_diff(NULL, NULL, &xa, &xb) || roots_diff(NULL, NULL, &xb, &xa) || xa.rf_total != xb.rf_total;
                ex_diff = xa.has != xb.has || xa.total != xb.total || xa.reachable != xb.reachable || xa.fewest != xb.fewest || rd;
                any |= ex_diff;
            }
            if (!any) { s.unchanged++; free_idents(ea, nea); free_idents(eb, neb); continue; }
        }
        qs_json_obj_begin(j);
        qs_json_kstr(j, "change", y ? "CHANGED" : "REMOVED");
        qs_json_key(j, "algorithm");
        raw_str(j, str_of(a, qs_jv_get(a, x, "algorithm")));
        qs_json_key(j, "asset_class");
        raw_str(j, str_of(a, qs_jv_get(a, x, "asset_class")));
        qs_json_ku64(j, "param", u_of(a, qs_jv_get(a, x, "param")));
        qs_json_key(j, "old");
        finding_obj(j, a, x);
        qs_json_key(j, "new");
        if (y) finding_obj(j, b, y);
        else qs_json_null(j);
        if (y) {
            s.changed++;
            qs_json_key(j, "differences");
            qs_json_arr_begin(j);
            for (int k = 0; k < 4; k++)
                if (diff[k]) qs_json_str(j, fields[k]);
            if (evd) qs_json_str(j, "evidence");
            if (ex_diff) qs_json_str(j, "exposure");
            qs_json_arr_end(j);
            uint32_t na2 = write_diff(j, "evidence_added", eb, neb, ea, nea);
            uint32_t nr2 = write_diff(j, "evidence_removed", ea, nea, eb, neb);
            qs_json_ku64(j, "evidence_added_total", na2);
            qs_json_ku64(j, "evidence_removed_total", nr2);
            if (both_cg) {
                qs_json_key(j, "exposure_old");
                write_expo(j, &xa);
                qs_json_key(j, "exposure_new");
                write_expo(j, &xb);
                qs_json_ku64(j, "reached_from_added_total", roots_diff(j, "reached_from_added", &xb, &xa));
                qs_json_ku64(j, "reached_from_removed_total", roots_diff(j, "reached_from_removed", &xa, &xb));
            }
        } else {
            s.removed++;
        }
        qs_json_obj_end(j);
        free_idents(ea, nea);
        free_idents(eb, neb);
    }
    uint32_t ib = 0;
    for (uint32_t y = fb ? b->v[fb].first : 0; y && rc == QS_RC_OK; y = b->v[y].next, ib++) {
        if (used_b[ib]) continue;
        s.added++;
        qs_json_obj_begin(j);
        qs_json_kstr(j, "change", "ADDED");
        qs_json_key(j, "algorithm");
        raw_str(j, str_of(b, qs_jv_get(b, y, "algorithm")));
        qs_json_key(j, "asset_class");
        raw_str(j, str_of(b, qs_jv_get(b, y, "asset_class")));
        qs_json_ku64(j, "param", u_of(b, qs_jv_get(b, y, "param")));
        qs_json_key(j, "old");
        qs_json_null(j);
        qs_json_key(j, "new");
        finding_obj(j, b, y);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_key(j, "summary");
    qs_json_obj_begin(j);
    qs_json_ku64(j, "added", s.added);
    qs_json_ku64(j, "removed", s.removed);
    qs_json_ku64(j, "changed", s.changed);
    qs_json_ku64(j, "unchanged", s.unchanged);
    qs_json_ku64(j, "supported_before", s.supported_before);
    qs_json_ku64(j, "supported_after", s.supported_after);
    qs_json_obj_end(j);
    qs_json_obj_end(j);
    free(pair_a);
    free(used_b);
    if (rc == QS_RC_OK) rc = j->err;
    if (sum) *sum = s;
    return rc;
}
