/* Inventory of several computers (SPEC D41): see inventory.h. Reports come from other computers, so
 * they are untrusted: every string is kept JSON-escaped and is decoded only for the CSV and the screen,
 * without control characters. */
#include "qs/inventory.h"

#include <stdlib.h>
#include <string.h>

#include "qs/model.h"
#include "qs/report_check.h"
#include "qs/rsakey.h"
#include "qs/protocol.h"

#define PRINT_MAX 40u

static const char *const RESULT[4] = {"COMPLETE", "PARTIAL", "UNSUPPORTED", "FAILED"};

typedef struct ref { const char *p; uint32_t n; } ref;
static ref at(const qs_inventory *v, qs_inv_str s) { return (ref){v->pool + s.off, s.len}; }
static int lc(char c) { return c >= 'A' && c <= 'Z' ? c + 32 : (unsigned char)c; }
static int cmp(ref a, ref b, int nocase) {
    for (uint32_t i = 0; i < a.n && i < b.n; i++) {
        int x = nocase ? lc(a.p[i]) : (unsigned char)a.p[i], y = nocase ? lc(b.p[i]) : (unsigned char)b.p[i];
        if (x != y) return x < y ? -1 : 1;
    }
    return a.n < b.n ? -1 : a.n > b.n;
}

/* room for one more element; 0 on success */
static int grow(qs_inventory *v, void **a, uint32_t n, uint32_t *cap, size_t each) {
    if (n < *cap) return 0;
    uint32_t c = *cap ? *cap * 2 : 64;
    void *p = c > *cap ? realloc(*a, (size_t)c * each) : NULL;
    if (!p) { v->oom = 1; return -1; }
    *a = p, *cap = c;
    return 0;
}

static qs_inv_str keep(qs_inventory *v, const char *p, size_t n) {
    qs_inv_str s = {0, 0};
    if (n == 0) return s;
    if (n > UINT32_MAX - v->pool_n) { v->oom = 1; return s; }
    if (v->pool_n + n > v->pool_cap) {
        size_t c = v->pool_cap ? v->pool_cap * 2 : 1u << 16;
        while (c < v->pool_n + n) c *= 2;
        char *q = (char *)realloc(v->pool, c);
        if (!q) { v->oom = 1; return s; }
        v->pool = q, v->pool_cap = c;
    }
    memcpy(v->pool + v->pool_n, p, n);
    s.off = (uint32_t)v->pool_n, s.len = (uint32_t)n;
    v->pool_n += n;
    return s;
}
static qs_inv_str keep_utf8(qs_inventory *v, const char *t) {
    qs_json j;
    qs_inv_str s = {0, 0};
    qs_json_init(&j, 0, 0);
    qs_json_utf8(&j, t);
    if (qs_json_finish(&j) == QS_RC_OK && j.len >= 2) {
        size_t n = strlen(j.buf); /* a finished document may end in a newline */
        while (n && j.buf[n - 1] != '"') n--;
        if (n >= 2) s = keep(v, j.buf + 1, n - 2);
    } else {
        v->oom = 1;
    }
    qs_json_free(&j);
    return s;
}
static qs_inv_str keep_node(qs_inventory *v, const qs_jv *d, uint32_t n) {
    return n && d->v[n].type == QS_JV_STR ? keep(v, d->text + d->v[n].off, d->v[n].len) : (qs_inv_str){0, 0};
}

void qs_inv_init(qs_inventory *v) { memset(v, 0, sizeof *v); }
void qs_inv_free(qs_inventory *v) {
    free(v->pool), free(v->rec), free(v->find), free(v->key), free(v->host), free(v->bad), free(v->bad_why);
    memset(v, 0, sizeof *v);
}

void qs_inv_reject(qs_inventory *v, const char *src, const char *why) {
    uint32_t cap = v->cap_bad;
    if (grow(v, (void **)&v->bad, v->n_bad, &cap, sizeof *v->bad) != 0) return;
    if (grow(v, (void **)&v->bad_why, v->n_bad, &v->cap_bad, sizeof *v->bad_why) != 0) return;
    v->bad[v->n_bad] = keep_utf8(v, src);
    v->bad_why[v->n_bad++] = keep_utf8(v, why);
}

typedef const char *(*name_fn)(uint32_t);
static uint8_t enum_of(const qs_jv *d, uint32_t n, name_fn name, uint32_t count) {
    for (uint32_t i = 1; i < count; i++)
        if (qs_jv_str_is(d, n, name(i))) return (uint8_t)i;
    return 0;
}
static int is_hex64(const qs_jv *d, uint32_t n) {
    if (!n || d->v[n].type != QS_JV_STR || d->v[n].len != 64) return 0;
    for (uint32_t i = 0; i < 64; i++) {
        char c = d->text[d->v[n].off + i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}
/* "2026-12-23T09:54:43Z": fixed width, so text order is time order */
static int is_time(const qs_jv *d, uint32_t n) {
    static const char form[] = "0000-00-00T00:00:00Z";
    if (!n || d->v[n].type != QS_JV_STR || d->v[n].len != sizeof form - 1) return 0;
    for (uint32_t i = 0; i < sizeof form - 1; i++) {
        char c = d->text[d->v[n].off + i];
        if (form[i] == '0' ? c < '0' || c > '9' : c != form[i]) return 0;
    }
    return 1;
}
static int is_text(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_STR && d->v[n].len; }
static uint32_t kid(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_ARR ? d->v[n].first : 0; }
static uint64_t num(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_INT && !d->v[n].neg ? d->v[n].u : 0; }

int qs_inv_add_doc(qs_inventory *v, const char *src, const qs_jv *d) {
    uint32_t c = qs_jv_get(d, 0, "canonical"), md = qs_jv_get(d, 0, "run_metadata"), in = qs_jv_get(d, c, "input");
    uint32_t h = qs_jv_get(d, md, "host"), p = qs_jv_get(d, md, "input_path"), w = qs_jv_get(d, md, "finished_utc");
    uint32_t sha = qs_jv_get(d, in, "sha256"), rs = qs_jv_get(d, c, "result");
    if (!is_text(d, h) || !is_text(d, p) || !is_time(d, w)) {
        qs_inv_reject(v, src, "run_metadata has no computer name, path or time");
        return -1;
    }
    qs_inv_rec r;
    memset(&r, 0, sizeof r);
    while (r.result < 4 && !qs_jv_str_is(d, rs, RESULT[r.result])) r.result++;
    if (r.result == 4 || (sha && !is_hex64(d, sha))) {
        qs_inv_reject(v, src, "unknown result or damaged hash");
        return -1;
    }
    r.f0 = v->n_find, r.k0 = v->n_key;
    for (uint32_t f = kid(d, qs_jv_get(d, c, "findings")); f; f = d->v[f].next) {
        qs_inv_find x;
        uint64_t param = num(d, qs_jv_get(d, f, "param"));
        x.alg = enum_of(d, qs_jv_get(d, f, "algorithm"), qs_algorithm_name, QS_ALG_COUNT_);
        x.cls = enum_of(d, qs_jv_get(d, f, "asset_class"), qs_asset_class_name, QS_AC_COUNT_);
        x.outcome = enum_of(d, qs_jv_get(d, f, "outcome"), qs_outcome_name, QS_OUT_COUNT_);
        x.reach = enum_of(d, qs_jv_get(d, f, "reachability"), qs_reach_name, QS_REACH_COUNT_);
        x.param = (uint32_t)param;
        if (!x.alg || !x.cls || !x.outcome || !x.reach || param > UINT32_MAX) {
            v->n_find = r.f0;
            qs_inv_reject(v, src, "unknown value in a finding");
            return -1;
        }
        if (grow(v, (void **)&v->find, v->n_find, &v->cap_find, sizeof *v->find) != 0) return -1;
        v->find[v->n_find++] = x;
    }
    for (uint32_t e = kid(d, qs_jv_get(d, c, "evidence")); e; e = d->v[e].next) {
        uint32_t ks = qs_jv_get(d, e, "sha256");
        if (!qs_jv_str_is(d, qs_jv_get(d, e, "kind"), qs_ev_kind_name(QS_EV_KEY_MATERIAL)) || !is_hex64(d, ks) ||
            !qs_key_is_private(enum_of(d, qs_jv_get(d, e, "key_form"), qs_key_form_name, QS_KEY_FORM_COUNT_)))
            continue;
        qs_inv_key k = {keep_node(v, d, ks), (uint32_t)num(d, qs_jv_get(d, e, "key_bits")), 0};
        int seen = 0; /* the same key twice in one file is one key */
        for (uint32_t i = r.k0; i < v->n_key && !seen; i++) seen = cmp(at(v, v->key[i].sha), at(v, k.sha), 0) == 0;
        if (seen) continue;
        if (grow(v, (void **)&v->key, v->n_key, &v->cap_key, sizeof *v->key) != 0) return -1;
        v->key[v->n_key++] = k;
    }
    for (uint32_t s = kid(d, qs_jv_get(d, qs_jv_get(d, c, "protocols"), "items")); s; s = d->v[s].next) {
        uint32_t pr = qs_jv_get(d, s, "protocol"), ve = qs_jv_get(d, s, "version"), th = qs_jv_get(d, s, "through"), ba = qs_jv_get(d, s, "basis");
        const qs_pr_item *t;
        for (uint32_t i = 0; (t = qs_pr_item_at(i)) != NULL; i++) {
            if (!qs_jv_str_is(d, pr, t->protocol) || (t->version ? !ve || !qs_jv_str_is(d, ve, t->version) : ve != 0) || (t->through ? !th || !qs_jv_str_is(d, th, t->through) : th != 0)) continue;
            for (uint32_t b = QS_PR_CALLS; b <= QS_PR_CODE; b++)
                if (qs_jv_str_is(d, ba, qs_pr_basis_name(b))) r.prot[b] |= 1ull << i;
        }
    }
    r.nf = v->n_find - r.f0, r.nk = v->n_key - r.k0;
    r.host = keep_node(v, d, h), r.path = keep_node(v, d, p), r.when = keep_node(v, d, w);
    r.sha = keep_node(v, d, sha), r.reason = keep_node(v, d, qs_jv_get(d, c, "result_reason"));
    r.db = keep_node(v, d, qs_jv_get(d, qs_jv_get(d, c, "db"), "sha256"));
    r.src = keep_utf8(v, src);
    r.size = num(d, qs_jv_get(d, in, "size"));
    if (grow(v, (void **)&v->rec, v->n_rec, &v->cap_rec, sizeof *v->rec) != 0 || v->oom) return -1;
    v->rec[v->n_rec++] = r;
    v->n_reports++;
    return 1;
}

int qs_inv_add(qs_inventory *v, const char *src, const char *text, size_t len) {
    qs_report_view rv;
    qs_jv d;
    const char *why = NULL;
    memset(&d, 0, sizeof d);
    if (qs_jv_parse(&d, text, len, 0) != 0) {
        qs_jv_free(&d);
        qs_inv_reject(v, src, "not valid JSON, or too large");
        return -1;
    }
    int report = qs_jv_str_is(&d, qs_jv_get(&d, 0, "schema"), "quantumscan-report/1");
    qs_jv_free(&d);
    if (!report) { v->n_other++; return 0; }
    memset(&rv, 0, sizeof rv);
    int rc = -1;
    if (qs_report_check_saved(text, len, &rv, &why) != 0) qs_inv_reject(v, src, why ? why : "invalid report");
    else rc = qs_inv_add_doc(v, src, &rv.doc);
    if (rv.doc.v) qs_report_view_free(&rv);
    return rc;
}

/* raw text: "C:\\x" or "\\\\server\\x" (each backslash is written twice) */
static int is_absolute(ref p) {
    return (p.n >= 3 && p.p[1] == ':' && (p.p[2] == '\\' || p.p[2] == '/')) || (p.n >= 4 && memcmp(p.p, "\\\\\\\\", 4) == 0);
}

static const qs_inventory *g_sort; /* qsort has no context argument; qs_inv_finish runs on one thread */
static int by_place(const qs_inv_rec *a, const qs_inv_rec *b) {
    const qs_inventory *v = g_sort;
    int c = cmp(at(v, a->host), at(v, b->host), 1);
    if (!c) c = cmp(at(v, a->path), at(v, b->path), 1);
    if (!c && !is_absolute(at(v, a->path))) c = cmp(at(v, a->sha), at(v, b->sha), 0);
    return c;
}
static int by_place_time(const void *x, const void *y) {
    const qs_inv_rec *a = (const qs_inv_rec *)x, *b = (const qs_inv_rec *)y;
    int c = by_place(a, b);
    if (!c) c = -cmp(at(g_sort, a->when), at(g_sort, b->when), 0); /* newest first */
    if (!c) c = cmp(at(g_sort, a->src), at(g_sort, b->src), 0);
    return c;
}
static int by_key(const void *x, const void *y) {
    const qs_inv_key *a = (const qs_inv_key *)x, *b = (const qs_inv_key *)y;
    int c = cmp(at(g_sort, a->sha), at(g_sort, b->sha), 0);
    return c ? c : a->rec < b->rec ? -1 : a->rec > b->rec;
}

/* strongest outcome of record r for algorithm a (0: any): 2 SUPPORTED, 1 weaker, 0 none */
static int strongest(const qs_inventory *v, const qs_inv_rec *r, uint32_t a) {
    int best = 0;
    for (uint32_t i = r->f0; i < r->f0 + r->nf; i++)
        if (a == 0 || v->find[i].alg == a) {
            int s = v->find[i].outcome == QS_OUT_SUPPORTED ? 2 : 1;
            if (s > best) best = s;
        }
    return best;
}

qs_rc qs_inv_finish(qs_inventory *v) {
    if (v->oom) return QS_RC_NO_MEMORY;
    if (v->finished) return QS_RC_BAD_ARG;
    g_sort = v;
    if (v->n_rec) qsort(v->rec, v->n_rec, sizeof *v->rec, by_place_time);
    uint32_t n = 0;
    for (uint32_t i = 0; i < v->n_rec; i++) {
        if (n && by_place(&v->rec[n - 1], &v->rec[i]) == 0) v->n_superseded++;
        else v->rec[n++] = v->rec[i];
    }
    v->n_rec = n;
    v->host = (qs_inv_host *)calloc((size_t)n + 1, sizeof *v->host);
    qs_inv_key *keys = (qs_inv_key *)calloc((size_t)v->n_key + 1, sizeof *keys);
    if (!v->host || !keys) { free(keys); v->oom = 1; return QS_RC_NO_MEMORY; }
    uint32_t nk = 0;
    for (uint32_t i = 0; i < n; i++) {
        qs_inv_rec *r = &v->rec[i];
        if (i == 0 || cmp(at(v, v->rec[i - 1].host), at(v, r->host), 1) != 0) {
            v->host[v->n_host].name = r->host;
            v->host[v->n_host].first = v->host[v->n_host].last = r->when;
            v->n_host++;
        }
        qs_inv_host *h = &v->host[v->n_host - 1];
        r->host_i = v->n_host - 1;
        h->files++, h->result[r->result]++;
        h->with_findings += r->nf != 0;
        h->supported += strongest(v, r, 0) == 2;
        h->with_private_key += r->nk != 0;
        if (cmp(at(v, r->when), at(v, h->first), 0) < 0) h->first = r->when;
        if (cmp(at(v, r->when), at(v, h->last), 0) > 0) h->last = r->when;
        for (uint32_t k = r->k0; k < r->k0 + r->nk; k++) keys[nk] = v->key[k], keys[nk++].rec = i;
    }
    free(v->key);
    v->key = keys, v->n_key = nk;
    if (nk) qsort(v->key, nk, sizeof *v->key, by_key);
    v->finished = 1;
    return QS_RC_OK;
}

/* ---- JSON ---- */
static void raw(const qs_inventory *v, qs_json *j, const char *key, qs_inv_str s) {
    static const char q = '"';
    char *t = (char *)malloc((size_t)s.len + 2);
    if (!t) { j->err = QS_RC_NO_MEMORY; return; }
    t[0] = q;
    if (s.len) memcpy(t + 1, v->pool + s.off, s.len);
    t[s.len + 1] = q;
    if (key) qs_json_key(j, key);
    qs_json_raw(j, t, (size_t)s.len + 2);
    free(t);
}

static void findings(const qs_inventory *v, qs_json *j, const qs_inv_rec *r) {
    qs_json_key(j, "findings");
    qs_json_arr_begin(j);
    for (uint32_t i = r->f0; i < r->f0 + r->nf; i++) {
        const qs_inv_find *f = &v->find[i];
        qs_json_obj_begin(j);
        qs_json_kstr(j, "algorithm", qs_algorithm_name(f->alg));
        qs_json_kstr(j, "asset_class", qs_asset_class_name(f->cls));
        qs_json_ku64(j, "param", f->param);
        qs_json_kstr(j, "outcome", qs_outcome_name(f->outcome));
        qs_json_kstr(j, "reachability", qs_reach_name(f->reach));
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
}
static int same_findings(const qs_inventory *v, const qs_inv_rec *a, const qs_inv_rec *b) {
    if (a->nf != b->nf) return 0;
    for (uint32_t i = 0; i < a->nf; i++) {
        const qs_inv_find *x = &v->find[a->f0 + i], *y = &v->find[b->f0 + i];
        if (x->alg != y->alg || x->cls != y->cls || x->outcome != y->outcome || x->reach != y->reach || x->param != y->param) return 0;
    }
    return 1;
}
static void place(const qs_inventory *v, qs_json *j, const qs_inv_rec *r) {
    qs_json_obj_begin(j);
    qs_json_ku64(j, "host", r->host_i);
    raw(v, j, "path", r->path);
    raw(v, j, "scanned_utc", r->when);
    qs_json_obj_end(j);
}

/* order of record numbers: by program (SHA-256), then as in rec */
static int by_program(const void *x, const void *y) {
    uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
    int c = cmp(at(g_sort, g_sort->rec[a].sha), at(g_sort, g_sort->rec[b].sha), 0);
    return c ? c : a < b ? -1 : a > b;
}

typedef struct alg_sum { uint32_t hosts_sup, hosts_weak, files_sup, files_weak; } alg_sum;
static void sum_algorithms(const qs_inventory *v, alg_sum s[QS_ALG_COUNT_]) {
    memset(s, 0, sizeof *s * QS_ALG_COUNT_);
    for (uint32_t a = 1; a < QS_ALG_COUNT_; a++) {
        int best = 0;
        for (uint32_t i = 0; i < v->n_rec; i++) {
            int o = strongest(v, &v->rec[i], a);
            s[a].files_sup += o == 2, s[a].files_weak += o == 1;
            if (o > best) best = o;
            if (i + 1 == v->n_rec || v->rec[i + 1].host_i != v->rec[i].host_i) {
                s[a].hosts_sup += best == 2, s[a].hosts_weak += best == 1;
                best = 0;
            }
        }
    }
}

/* files and computers whose reports have one of these protocols, shown by one of these bases */
static uint32_t count_protocol(const qs_inventory *v, uint64_t items, uint32_t bases, uint32_t *hosts) {
    uint32_t files = 0, last = QS_INV_NONE;
    *hosts = 0;
    for (uint32_t i = 0; i < v->n_rec; i++) {
        uint64_t have = 0;
        for (uint32_t b = QS_PR_CALLS; b <= QS_PR_CODE; b++)
            if (bases >> b & 1) have |= v->rec[i].prot[b];
        if (!(have & items)) continue;
        files++;
        if (v->rec[i].host_i != last) last = v->rec[i].host_i, ++*hosts; /* sorted by computer */
    }
    return files;
}

qs_rc qs_inv_write_json(const qs_inventory *v, const char *tool_version, qs_json *j) {
    if (!v->finished) return QS_RC_BAD_ARG;
    g_sort = v;
    uint32_t *order = (uint32_t *)malloc(((size_t)v->n_rec + 1) * sizeof *order);
    if (!order) return QS_RC_NO_MEMORY;
    alg_sum s[QS_ALG_COUNT_];
    sum_algorithms(v, s);
    qs_json_obj_begin(j);
    qs_json_kstr(j, "schema", QS_INVENTORY_SCHEMA);
    qs_json_kstr(j, "tool_version", tool_version);
    qs_json_kstr(j, "statement",
                 "Merged from saved QuantumScan reports; no file was analysed again. A computer is the one that ran the scan. "
                 "A file without a finding is not proof that it has no cryptography.");
    qs_json_key(j, "inputs");
    qs_json_obj_begin(j);
    qs_json_ku64(j, "reports", v->n_reports);
    qs_json_ku64(j, "superseded", v->n_superseded);
    qs_json_ku64(j, "other_json_files", v->n_other);
    qs_json_key(j, "rejected");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < v->n_bad; i++) {
        qs_json_obj_begin(j);
        raw(v, j, "file", v->bad[i]);
        raw(v, j, "reason", v->bad_why[i]);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_key(j, "signature_dbs"); /* reports made with different DBs can differ for the same file */
    qs_json_arr_begin(j);
    for (uint32_t i = 0, seen; i < v->n_rec; i++) {
        if (v->rec[i].db.len == 0 || (i && cmp(at(v, v->rec[i].db), at(v, v->rec[i - 1].db), 0) == 0)) continue;
        for (seen = 0; seen < i && cmp(at(v, v->rec[i].db), at(v, v->rec[seen].db), 0) != 0; seen++) {}
        if (seen == i) raw(v, j, NULL, v->rec[i].db);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);

    qs_json_key(j, "hosts");
    qs_json_arr_begin(j);
    for (uint32_t h = 0, i = 0; h < v->n_host; h++) {
        const qs_inv_host *x = &v->host[h];
        uint32_t from = i;
        qs_json_obj_begin(j);
        raw(v, j, "host", x->name);
        qs_json_ku64(j, "files", x->files);
        qs_json_ku64(j, "complete", x->result[0]);
        qs_json_ku64(j, "partial", x->result[1]);
        qs_json_ku64(j, "unsupported", x->result[2]);
        qs_json_ku64(j, "failed", x->result[3]);
        qs_json_ku64(j, "files_with_findings", x->with_findings);
        qs_json_ku64(j, "files_supported", x->supported);
        qs_json_ku64(j, "files_with_private_key", x->with_private_key);
        raw(v, j, "first_scan_utc", x->first);
        raw(v, j, "last_scan_utc", x->last);
        qs_json_key(j, "algorithms");
        qs_json_arr_begin(j);
        for (uint32_t a = 1; a < QS_ALG_COUNT_; a++) {
            uint32_t n[3] = {0, 0, 0};
            for (i = from; i < v->n_rec && v->rec[i].host_i == h; i++) n[strongest(v, &v->rec[i], a)]++;
            if (n[1] + n[2] == 0) continue;
            qs_json_obj_begin(j);
            qs_json_kstr(j, "algorithm", qs_algorithm_name(a));
            qs_json_ku64(j, "files_supported", n[2]);
            qs_json_ku64(j, "files_not_established", n[1]);
            qs_json_obj_end(j);
        }
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    qs_json_key(j, "algorithms");
    qs_json_arr_begin(j);
    for (uint32_t a = 1; a < QS_ALG_COUNT_; a++) {
        if (s[a].files_sup + s[a].files_weak == 0) continue;
        qs_json_obj_begin(j);
        qs_json_kstr(j, "algorithm", qs_algorithm_name(a));
        qs_json_ku64(j, "hosts_supported", s[a].hosts_sup);
        qs_json_ku64(j, "hosts_not_established", s[a].hosts_weak);
        qs_json_ku64(j, "files_supported", s[a].files_sup);
        qs_json_ku64(j, "files_not_established", s[a].files_weak);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    qs_json_key(j, "protocols"); /* SPEC D76 */
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < qs_pr_n_items(); i++)
        for (uint32_t b = QS_PR_CALLS; b <= QS_PR_CODE; b++) {
            const qs_pr_item *t = qs_pr_item_at(i);
            uint32_t hosts, files = count_protocol(v, 1ull << i, 1u << b, &hosts);
            if (!files) continue;
            qs_json_obj_begin(j);
            qs_json_kstr(j, "protocol", t->protocol);
            if (t->version) qs_json_kstr(j, "version", t->version);
            qs_json_kstr(j, "basis", qs_pr_basis_name(b));
            if (t->through) qs_json_kstr(j, "through", t->through);
            qs_json_kstr(j, "update", b == QS_PR_CONTAINS || !t->update ? "THIS_FILE" : t->update);
            if (t->https_only) qs_json_kbool(j, "https_only", 1);
            qs_json_ku64(j, "hosts", hosts);
            qs_json_ku64(j, "files", files);
            qs_json_obj_end(j);
        }
    qs_json_arr_end(j);

    qs_json_key(j, "private_keys");
    qs_json_arr_begin(j);
    for (uint32_t i = 0, e; i < v->n_key; i = e) {
        uint32_t hosts = 0;
        for (e = i; e < v->n_key && cmp(at(v, v->key[e].sha), at(v, v->key[i].sha), 0) == 0; e++)
            hosts += e == i || v->rec[v->key[e].rec].host_i != v->rec[v->key[e - 1].rec].host_i;
        qs_json_obj_begin(j);
        raw(v, j, "sha256", v->key[i].sha);
        qs_json_ku64(j, "key_bits", v->key[i].bits);
        qs_json_ku64(j, "hosts", hosts);
        qs_json_key(j, "seen");
        qs_json_arr_begin(j);
        for (uint32_t k = i; k < e; k++) place(v, j, &v->rec[v->key[k].rec]);
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    uint32_t n = 0;
    for (uint32_t i = 0; i < v->n_rec; i++)
        if (v->rec[i].sha.len) order[n++] = i;
    if (n) qsort(order, n, sizeof *order, by_program);
    qs_json_key(j, "programs"); /* each distinct file with a finding, and every place it was seen */
    qs_json_arr_begin(j);
    for (uint32_t i = 0, e; i < n; i = e) {
        const qs_inv_rec *best = &v->rec[order[i]];
        uint32_t hosts = 0, any = 0;
        int differ = 0;
        for (e = i; e < n && cmp(at(v, v->rec[order[e]].sha), at(v, best->sha), 0) == 0; e++) {
            const qs_inv_rec *r = &v->rec[order[e]];
            hosts += e == i || r->host_i != v->rec[order[e - 1]].host_i;
            any |= r->nf;
        }
        if (!any) continue;
        for (uint32_t k = i; k < e; k++) /* the newest scan speaks for the program */
            if (cmp(at(v, v->rec[order[k]].when), at(v, best->when), 0) > 0) best = &v->rec[order[k]];
        for (uint32_t k = i; k < e; k++) differ |= !same_findings(v, best, &v->rec[order[k]]);
        qs_json_obj_begin(j);
        raw(v, j, "sha256", best->sha);
        qs_json_ku64(j, "size", best->size);
        qs_json_ku64(j, "hosts", hosts);
        qs_json_kbool(j, "scans_differ", differ);
        findings(v, j, best);
        qs_json_key(j, "seen");
        qs_json_arr_begin(j);
        for (uint32_t k = i; k < e; k++) place(v, j, &v->rec[order[k]]);
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    free(order);

    qs_json_key(j, "incomplete");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < v->n_rec; i++) {
        const qs_inv_rec *r = &v->rec[i];
        if (r->result == 0) continue;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "host", r->host_i);
        raw(v, j, "path", r->path);
        qs_json_kstr(j, "result", RESULT[r->result]);
        if (r->reason.len) raw(v, j, "reason", r->reason);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return qs_json_finish(j);
}

/* ---- text ---- */
static uint32_t hex4(const char *p) {
    uint32_t x = 0;
    for (int i = 0; i < 4; i++) {
        int c = lc(p[i]);
        x = x << 4 | (uint32_t)(c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 0);
    }
    return x;
}
/* Decodes JSON-escaped text to UTF-8. Control characters become '?', so a forged name can neither drive
   the terminal nor break a line. For the CSV, quotes are doubled and a first character that a
   spreadsheet would read as a formula gets a leading apostrophe. */
static void show(const qs_inventory *v, qs_inv_str s, FILE *f, int csv) {
    ref r = at(v, s);
    for (uint32_t i = 0; i < r.n;) {
        uint32_t c = (unsigned char)r.p[i++];
        if (c == '\\' && i < r.n) {
            char e = r.p[i++];
            c = e == 'n' || e == 'r' || e == 't' || e == 'b' || e == 'f' ? 1 : (unsigned char)e;
            if (e == 'u' && r.n - i >= 4) {
                c = hex4(r.p + i), i += 4;
                if (c >= 0xD800 && c < 0xE000) {
                    uint32_t lo = c < 0xDC00 && r.n - i >= 6 && r.p[i] == '\\' && r.p[i + 1] == 'u' ? hex4(r.p + i + 2) : 0;
                    if (lo >= 0xDC00 && lo < 0xE000) c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00), i += 6;
                    else c = 0xFFFD;
                }
            }
        }
        /* C0, DEL, C1, and the marks that reorder or hide text */
        if (c < 0x20 || (c >= 0x7F && c < 0xA0) || (c >= 0x200B && c <= 0x200F) || (c >= 0x2028 && c <= 0x202E) ||
            (c >= 0x2060 && c <= 0x206F) || c == 0xFEFF)
            c = '?';
        if (csv && c == '"') fputc('"', f);
        if (c < 0x80) fputc((int)c, f);
        else if (c < 0x800) fputc((int)(0xC0 | c >> 6), f), fputc((int)(0x80 | (c & 63)), f);
        else if (c < 0x10000) fputc((int)(0xE0 | c >> 12), f), fputc((int)(0x80 | (c >> 6 & 63)), f), fputc((int)(0x80 | (c & 63)), f);
        else fputc((int)(0xF0 | c >> 18), f), fputc((int)(0x80 | (c >> 12 & 63)), f), fputc((int)(0x80 | (c >> 6 & 63)), f), fputc((int)(0x80 | (c & 63)), f);
    }
}
static void cell(const qs_inventory *v, qs_inv_str s, FILE *f) {
    fputc('"', f);
    if (s.len && strchr("=+-@", v->pool[s.off])) fputc('\'', f);
    show(v, s, f, 1);
    fputs("\",", f);
}

int qs_inv_write_csv(const qs_inventory *v, FILE *f) {
    if (!v->finished) return -1;
    fputs("\xEF\xBB\xBF" "computer,path,sha256,result,algorithm,key_bits,asset_class,outcome,reachability,scanned_utc\r\n", f);
    for (uint32_t i = 0; i < v->n_rec; i++) {
        const qs_inv_rec *r = &v->rec[i];
        for (uint32_t k = r->f0; k < r->f0 + r->nf; k++) {
            const qs_inv_find *x = &v->find[k];
            cell(v, r->host, f), cell(v, r->path, f);
            fprintf(f, "%.*s,%s,%s,", (int)r->sha.len, r->sha.len ? v->pool + r->sha.off : "", RESULT[r->result], qs_algorithm_name(x->alg));
            if (x->param) fprintf(f, "%u", x->param);
            fprintf(f, ",%s,%s,%s,%.*s\r\n", qs_asset_class_name(x->cls), qs_outcome_name(x->outcome), qs_reach_name(x->reach),
                    (int)r->when.len, v->pool + r->when.off);
        }
    }
    return ferror(f) ? -1 : 0;
}

void qs_inv_print(const qs_inventory *v, FILE *f) {
    if (!v->finished) return;
    alg_sum s[QS_ALG_COUNT_];
    sum_algorithms(v, s);
    fprintf(f, "inventory: %u computer(s), %u file(s) from %u report(s); %u older scan(s) of the same file left out\n",
            v->n_host, v->n_rec, v->n_reports, v->n_superseded);
    for (uint32_t h = 0; h < v->n_host && h < PRINT_MAX; h++) {
        const qs_inv_host *x = &v->host[h];
        fputs("  ", f);
        show(v, x->name, f, 0);
        fprintf(f, ": %u files, %u with SUPPORTED findings, %u with weaker ones only, %u not fully analysed; last scan %.*s\n",
                x->files, x->supported, x->with_findings - x->supported, x->files - x->result[0], (int)x->last.len, v->pool + x->last.off);
    }
    if (v->n_host > PRINT_MAX) fprintf(f, "  ... %u more\n", v->n_host - PRINT_MAX);
    for (uint32_t a = 1; a < QS_ALG_COUNT_; a++)
        if (s[a].files_sup + s[a].files_weak)
            fprintf(f, "  %-24s SUPPORTED on %u computer(s) in %u file(s); weaker evidence in %u more file(s)\n", qs_algorithm_name(a),
                    s[a].hosts_sup, s[a].files_sup, s[a].files_weak);
    for (uint32_t i = 0; i < qs_pr_n_items(); i++) { /* one line for each protocol: what has to be updated for how many files */
        static const char *const UP[] = {"OPERATING_SYSTEM", "RUNTIME", "LIBRARY"}, *const SAY[] = {"through the operating system", "through a runtime", "through a library", "with code of their own"};
        const char *p = qs_pr_item_at(i)->protocol;
        uint64_t all = 0, by[4] = {0, 0, 0, 0};
        uint32_t first = i, hosts = 0, n = 0;
        for (uint32_t k = 0; k < qs_pr_n_items(); k++) {
            const qs_pr_item *t = qs_pr_item_at(k);
            if (strcmp(t->protocol, p) != 0) continue;
            if (k < first) first = k;
            all |= 1ull << k;
            for (uint32_t u = 0; u < 3; u++)
                if (t->update && strcmp(t->update, UP[u]) == 0) by[u] |= 1ull << k;
        }
        uint32_t files = first == i ? count_protocol(v, all, 1u << QS_PR_CALLS | 1u << QS_PR_CONTAINS | 1u << QS_PR_NAME | 1u << QS_PR_CODE, &hosts) : 0;
        if (!files) continue;
        fprintf(f, "  %-24s in %u file(s) on %u computer(s):", strcmp(p, "SIGNATURE_CHECK") == 0 ? "checks of signatures" : p, files, hosts);
        for (uint32_t u = 0; u < 4; u++) {
            uint32_t h2, m = u < 3 ? count_protocol(v, by[u], 1u << QS_PR_CALLS | 1u << QS_PR_NAME, &h2) : count_protocol(v, all, 1u << QS_PR_CONTAINS | 1u << QS_PR_CODE, &h2);
            if (m) fprintf(f, "%s %u %s", n++ ? "," : "", m, SAY[u]);
        }
        fputc('\n', f);
    }
    uint32_t shared = 0, keys = 0;
    for (uint32_t i = 0, e; i < v->n_key; i = e, keys++) {
        int many = 0;
        for (e = i; e < v->n_key && cmp(at(v, v->key[e].sha), at(v, v->key[i].sha), 0) == 0; e++)
            many |= v->rec[v->key[e].rec].host_i != v->rec[v->key[i].rec].host_i;
        shared += (uint32_t)many;
    }
    if (keys) fprintf(f, "  private keys stored in files: %u, of which %u on more than one computer\n", keys, shared);
    for (uint32_t i = 0; i < v->n_bad && i < PRINT_MAX; i++) {
        fputs("  NOT USED ", f);
        show(v, v->bad[i], f, 0);
        fputs(": ", f);
        show(v, v->bad_why[i], f, 0);
        fputc('\n', f);
    }
    if (v->n_bad > PRINT_MAX) fprintf(f, "  ... %u more files not used\n", v->n_bad - PRINT_MAX);
}
