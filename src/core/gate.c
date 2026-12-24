/* CI gate (SPEC D40): see gate.h. SARIF property names and rules: docs/sources.md section 15. */
#include "qs/gate.h"

#include <stdlib.h>
#include <string.h>

#include "qs/hash.h"
#include "qs/model.h"

#define HEADS 4096u

typedef struct span { const char *p; uint32_t n; } span;

static span str_of(const qs_jv *d, uint32_t n) {
    span s = {"", 0};
    if (n && d->v[n].type == QS_JV_STR) s.p = d->text + d->v[n].off, s.n = d->v[n].len;
    return s;
}
static uint64_t u_of(const qs_jv *d, uint32_t n) { return n && d->v[n].type == QS_JV_INT && !d->v[n].neg ? d->v[n].u : 0; }
static int is_t(const qs_jv *d, uint32_t n, int t) { return n && d->v[n].type == t; }
static uint32_t kid(const qs_jv *d, uint32_t n) { return is_t(d, n, QS_JV_ARR) || is_t(d, n, QS_JV_OBJ) ? d->v[n].first : 0; }
static void raw_str(qs_json *j, span s) { /* s lies inside quotes in its document */
    if (s.n) qs_json_raw(j, s.p - 1, (size_t)s.n + 2);
    else qs_json_str(j, "");
}
static int lc(char c) { return c >= 'A' && c <= 'Z' ? c + 32 : (unsigned char)c; }
static int eq_nocase(span a, span b) {
    if (a.n != b.n) return 0;
    for (uint32_t i = 0; i < a.n; i++)
        if (lc(a.p[i]) != lc(b.p[i])) return 0;
    return 1;
}
static int eq(span a, span b) { return a.n == b.n && memcmp(a.p, b.p, a.n) == 0; }
static uint32_t name_hash(span s) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < s.n; i++) h = (h ^ (uint32_t)lc(s.p[i])) * 16777619u;
    return h % HEADS;
}

/* bit of an algorithm name; all bits for "*"; 0 if unknown */
static uint32_t alg_bits(const qs_jv *d, uint32_t n) {
    uint32_t all = 0;
    for (uint32_t a = 1; a < QS_ALG_COUNT_; a++) {
        all |= 1u << a;
        if (qs_jv_str_is(d, n, qs_algorithm_name((qs_algorithm)a))) return 1u << a;
    }
    return qs_jv_str_is(d, n, "*") ? all : 0;
}

static int known_class(const qs_jv *d, uint32_t n) {
    for (uint32_t c = 1; c < QS_AC_COUNT_; c++)
        if (qs_jv_str_is(d, n, qs_asset_class_name((qs_asset_class)c))) return 1;
    return 0;
}

/* every member of obj is one of names[] (the parser refuses repeated members) */
static int known_members(const qs_jv *d, uint32_t obj, const char *const *names, uint32_t n) {
    for (uint32_t m = d->v[obj].type == QS_JV_OBJ ? d->v[obj].first : 0; m; m = d->v[m].next) {
        uint32_t i = 0;
        span k = {d->text + d->v[m].key_off, d->v[m].key_len};
        while (i < n && !eq(k, (span){names[i], (uint32_t)strlen(names[i])})) i++;
        if (i == n) return 0;
    }
    return 1;
}

void qs_gate_init(qs_gate *g) {
    memset(g, 0, sizeof *g);
    qs_json *all[] = {&g->results, &g->artifacts, &g->notes, &g->base_out};
    for (int i = 0; i < 4; i++) qs_json_init(all[i], 0, i == 3), qs_json_arr_begin(all[i]);
}

void qs_gate_free(qs_gate *g) {
    qs_json_free(&g->results), qs_json_free(&g->artifacts), qs_json_free(&g->notes), qs_json_free(&g->base_out);
    qs_jv_free(&g->policy), qs_jv_free(&g->base);
    free(g->policy_text), free(g->head), free(g->next), free(g->node), free(g->used);
    memset(g, 0, sizeof *g);
}

static int parse(qs_jv *d, const char *t, size_t n, const char **why) {
    if (qs_jv_parse(d, t, n, 0) == 0 && d->v[0].type == QS_JV_OBJ) return 0;
    *why = "not valid JSON";
    return -1;
}

/* UTF-8 text with every non-ASCII character spelled \uXXXX, as the report writer spells it (the JSON
   reader takes ASCII only); a leading byte-order mark is dropped. NULL: not UTF-8, or no memory. */
static char *ascii_json(const char *t, size_t n, size_t *out_len) {
    const uint8_t *s = (const uint8_t *)t;
    size_t i = n >= 3 && memcmp(t, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0, o = 0;
    char *r = n < SIZE_MAX / 8 ? (char *)malloc(n * 6 + 16) : NULL;
    while (r && i < n) {
        uint32_t c, k = qs_utf8_next(s + i, n - i, &c);
        if (k == 0) { free(r); return NULL; }
        if (k == 1) r[o++] = (char)c;
        else o += qs_utf16_escape(c, r + o);
        i += k;
    }
    *out_len = o;
    return r;
}

/* a path as reports spell it: \uXXXX is fine, any other backslash is a Windows separator */
static int path_ok(span f) {
    for (uint32_t i = 0; i < f.n; i++)
        if (f.p[i] == '\\' && !(i + 1 < f.n && f.p[i + 1] == 'u')) return 0;
    return f.n != 0;
}

static int pass_or_fail(const qs_jv *d, const char *key, int *fails) {
    uint32_t n = qs_jv_get(d, 0, key);
    *fails = qs_jv_str_is(d, n, "fail");
    return *fails || qs_jv_str_is(d, n, "pass");
}

int qs_gate_policy(qs_gate *g, const char *text, size_t len, const char **why) {
    static const char *const top[] = {"schema", "fail_on", "outcome", "on_partial", "on_failed", "allow"};
    static const char *const item[] = {"file", "algorithm", "reason"};
    qs_jv *d = &g->policy;
    size_t n = 0;
    *why = "not UTF-8 text";
    g->policy_text = ascii_json(text, len, &n);
    if (!g->policy_text || parse(d, g->policy_text, n, why) != 0) return -1;
    *why = "unknown member";
    if (!known_members(d, 0, top, 6)) return -1;
    *why = "schema must be \"" QS_POLICY_SCHEMA "\"";
    if (!qs_jv_str_is(d, qs_jv_get(d, 0, "schema"), QS_POLICY_SCHEMA)) return -1;
    uint32_t f = qs_jv_get(d, 0, "fail_on"), o = qs_jv_get(d, 0, "outcome");
    *why = "fail_on must be a list of algorithm names or [\"*\"]";
    if (!is_t(d, f, QS_JV_ARR)) return -1;
    for (uint32_t x = kid(d, f); x; x = d->v[x].next) {
        uint32_t b = alg_bits(d, x);
        if (b == 0) return -1;
        g->alg_mask |= b;
    }
    *why = "outcome must be \"SUPPORTED\" or \"ANY\"";
    g->any_outcome = qs_jv_str_is(d, o, "ANY");
    if (!g->any_outcome && !qs_jv_str_is(d, o, "SUPPORTED")) return -1;
    *why = "on_partial and on_failed must each be \"fail\" or \"pass\"";
    if (!pass_or_fail(d, "on_partial", &g->partial_fails) || !pass_or_fail(d, "on_failed", &g->failed_fails)) return -1;
    g->allow = qs_jv_get(d, 0, "allow");
    *why = "allow must be a list of {\"file\", \"algorithm\", \"reason\"}; reason must not be empty; write paths with '/'";
    if (g->allow && !is_t(d, g->allow, QS_JV_ARR)) return -1;
    for (uint32_t x = kid(d, g->allow); x; x = d->v[x].next) {
        span fs = str_of(d, qs_jv_get(d, x, "file"));
        if (!is_t(d, x, QS_JV_OBJ) || !known_members(d, x, item, 3) || !path_ok(fs) ||
            alg_bits(d, qs_jv_get(d, x, "algorithm")) == 0 || str_of(d, qs_jv_get(d, x, "reason")).n == 0)
            return -1;
    }
    g->has_policy = 1;
    *why = NULL;
    return 0;
}

static int outcome_rank(const qs_jv *d, uint32_t n) {
    return qs_jv_str_is(d, n, "SUPPORTED") ? 2 : qs_jv_str_is(d, n, "UNRESOLVED") || qs_jv_str_is(d, n, "CONFLICTED") ? 1 : 0;
}

int qs_gate_baseline(qs_gate *g, const char *text, size_t len, const char **why) {
    qs_jv *d = &g->base;
    if (parse(d, text, len, why) != 0) return -1;
    uint32_t fs = qs_jv_get(d, 0, "findings");
    *why = "not a \"" QS_BASELINE_SCHEMA "\" file";
    if (!qs_jv_str_is(d, qs_jv_get(d, 0, "schema"), QS_BASELINE_SCHEMA) || !is_t(d, fs, QS_JV_ARR)) return -1;
    size_t n = d->v[fs].count;
    g->head = (uint32_t *)calloc(HEADS, sizeof *g->head); /* index + 1 */
    g->next = (uint32_t *)calloc(n + 1, sizeof *g->next);
    g->node = (uint32_t *)calloc(n + 1, sizeof *g->node);
    g->used = (uint8_t *)calloc(n + 1, 1);
    *why = "out of memory";
    if (!g->head || !g->next || !g->node || !g->used) return -1;
    *why = "a baseline entry is damaged";
    for (uint32_t x = kid(d, fs); x; x = d->v[x].next) {
        span f = str_of(d, qs_jv_get(d, x, "file"));
        uint32_t keys = qs_jv_get(d, x, "keys");
        if (f.n == 0 || !is_t(d, qs_jv_get(d, x, "algorithm"), QS_JV_STR) || !is_t(d, qs_jv_get(d, x, "asset_class"), QS_JV_STR) ||
            !is_t(d, qs_jv_get(d, x, "param"), QS_JV_INT) || outcome_rank(d, qs_jv_get(d, x, "outcome")) == 0 ||
            !is_t(d, keys, QS_JV_ARR))
            return -1;
        uint32_t i = g->n_base++, h = name_hash(f);
        g->node[i] = x, g->next[i] = g->head[h], g->head[h] = i + 1;
    }
    g->has_baseline = 1;
    *why = NULL;
    return 0;
}

/* evidence node with the id that finding reference e names; ids are positions, checked by report_check */
typedef struct ev_index { uint32_t *v, n; } ev_index;

static uint32_t ev_of(const qs_jv *d, const ev_index *ix, uint32_t e) {
    return is_t(d, e, QS_JV_INT) && !d->v[e].neg && d->v[e].u < ix->n ? ix->v[d->v[e].u] : 0;
}
static span key_of(const qs_jv *d, uint32_t ev) {
    return qs_jv_str_is(d, qs_jv_get(d, ev, "kind"), "KEY_MATERIAL") ? str_of(d, qs_jv_get(d, ev, "sha256")) : (span){"", 0};
}

/* the baseline entry that covers finding f of d, marked used */
static int baselined(qs_gate *g, span file, const qs_jv *d, uint32_t f, const ev_index *ix) {
    const qs_jv *b = &g->base;
    for (uint32_t i = g->has_baseline ? g->head[name_hash(file)] : 0; i; i = g->next[i - 1]) {
        uint32_t x = g->node[i - 1];
        if (g->used[i - 1] || !eq_nocase(file, str_of(b, qs_jv_get(b, x, "file"))) ||
            !eq(str_of(d, qs_jv_get(d, f, "algorithm")), str_of(b, qs_jv_get(b, x, "algorithm"))) ||
            !eq(str_of(d, qs_jv_get(d, f, "asset_class")), str_of(b, qs_jv_get(b, x, "asset_class"))) ||
            u_of(d, qs_jv_get(d, f, "param")) != u_of(b, qs_jv_get(b, x, "param")) ||
            outcome_rank(d, qs_jv_get(d, f, "outcome")) > outcome_rank(b, qs_jv_get(b, x, "outcome")))
            continue;
        int all = 1;
        for (uint32_t e = kid(d, qs_jv_get(d, f, "evidence")); e && all; e = d->v[e].next) {
            span k = key_of(d, ev_of(d, ix, e));
            if (k.n == 0) continue;
            all = 0;
            for (uint32_t y = kid(b, qs_jv_get(b, x, "keys")); y && !all; y = b->v[y].next) all = eq(k, str_of(b, y));
        }
        if (!all) continue;
        g->used[i - 1] = 1;
        return 1;
    }
    return 0;
}

/* the policy's reason for allowing this finding, or an empty span */
static span allowed(const qs_gate *g, span esc, uint32_t bits) {
    const qs_jv *p = &g->policy;
    for (uint32_t x = kid(p, g->allow); x; x = p->v[x].next) {
        uint32_t fn = qs_jv_get(p, x, "file");
        span f = str_of(p, fn);
        if ((alg_bits(p, qs_jv_get(p, x, "algorithm")) & bits) &&
            (qs_jv_str_is(p, fn, "*") || eq_nocase(f, esc)))
            return str_of(p, qs_jv_get(p, x, "reason"));
    }
    return (span){"", 0};
}

/* RFC 3986 relative reference: everything but unreserved characters and '/' is percent-encoded */
static void uri_of(const char *file, char *out, size_t cap) {
    size_t o = 0;
    for (; *file && o + 4 < cap; file++) {
        unsigned char c = (unsigned char)*file;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("-._~/", c)) out[o++] = (char)c;
        else o += (size_t)snprintf(out + o, cap - o, "%%%02X", c);
    }
    out[o] = 0;
}

/* {"physicalLocation": {...}} ; ev 0: the file only. Offsets are left out when they are not in the file
   on disk (unpacked image). */
static void location(qs_json *j, const char *uri, uint32_t index, const qs_jv *d, uint32_t ev, int offsets) {
    qs_json_obj_begin(j);
    qs_json_key(j, "physicalLocation");
    qs_json_obj_begin(j);
    qs_json_key(j, "artifactLocation");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "uri", uri);
    qs_json_ku64(j, "index", index);
    qs_json_obj_end(j);
    uint32_t off = ev ? qs_jv_get(d, qs_jv_get(d, ev, "location"), "file_offset") : 0, ln = ev ? qs_jv_get(d, ev, "length") : 0;
    if (offsets && is_t(d, off, QS_JV_INT) && !d->v[off].neg) {
        qs_json_key(j, "region");
        qs_json_obj_begin(j);
        qs_json_ku64(j, "byteOffset", d->v[off].u);
        if (is_t(d, ln, QS_JV_INT) && !d->v[ln].neg) qs_json_ku64(j, "byteLength", d->v[ln].u);
        qs_json_obj_end(j);
    }
    qs_json_obj_end(j);
    if (ev) { /* text taken from the scanned file stays out of "message", where viewers render links */
        qs_json_key(j, "properties");
        qs_json_obj_begin(j);
        qs_json_key(j, "evidenceKind");
        raw_str(j, str_of(d, qs_jv_get(d, ev, "kind")));
        if (qs_jv_get(d, ev, "text")) {
            qs_json_key(j, "evidenceText");
            raw_str(j, str_of(d, qs_jv_get(d, ev, "text")));
        }
        qs_json_obj_end(j);
    }
    qs_json_obj_end(j);
}

static void text_msg(qs_json *j, const char *t) {
    qs_json_key(j, "message");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "text", t);
    qs_json_obj_end(j);
}

static void finding(qs_gate *g, const char *file, span esc, const char *uri, uint32_t index, const qs_jv *d, uint32_t f,
                    const ev_index *ix, int offsets, FILE *out) {
    uint32_t an = qs_jv_get(d, f, "algorithm"), on = qs_jv_get(d, f, "outcome"), evs = qs_jv_get(d, f, "evidence");
    uint32_t bits = alg_bits(d, an);
    int rank = outcome_rank(d, on), known = baselined(g, esc, d, f, ix);
    uint64_t param = u_of(d, qs_jv_get(d, f, "param"));
    char alg[40], cls[40], oc[16], size[32] = "", msg[400];
    if (bits == 0 || (bits & (bits - 1)) || rank == 0 || !known_class(d, qs_jv_get(d, f, "asset_class"))) { g->bad = 1; return; }
    qs_jv_str_copy(d, an, alg, sizeof alg);
    qs_jv_str_copy(d, qs_jv_get(d, f, "asset_class"), cls, sizeof cls);
    qs_jv_str_copy(d, on, oc, sizeof oc);
    if (param) snprintf(size, sizeof size, "-%llu", (unsigned long long)param);
    g->n_findings++;

    int in_scope = g->has_policy && (g->alg_mask & bits) && (g->any_outcome || rank == 2);
    span why = in_scope ? allowed(g, esc, bits) : (span){"", 0};
    int violation = in_scope && why.n == 0 && !known;
    if (in_scope && why.n) g->n_allowed++;
    else if (in_scope && known) g->n_known++;
    if (violation && g->n_violations++ < QS_GATE_MAX_LINES && out)
        fprintf(out, "  POLICY %s: %s%s %s (%s)%s\n", file, alg, size, cls, oc, g->has_baseline ? " not in the baseline" : "");

    qs_json *j = &g->results;
    qs_json_obj_begin(j);
    snprintf(msg, sizeof msg, "QS/%s", alg);
    qs_json_kstr(j, "ruleId", msg);
    uint32_t ri = 0;
    while (!(bits >> (ri + 1) & 1)) ri++; /* rules are written in enum order, from 1 */
    qs_json_ku64(j, "ruleIndex", ri);
    /* SARIF 3.27.9/10: "open" = not enough information to decide; its level must be "none" */
    qs_json_kstr(j, "kind", violation || rank == 2 ? "fail" : "open");
    qs_json_kstr(j, "level", violation ? "error" : rank == 2 ? "warning" : "none");
    snprintf(msg, sizeof msg, "%s%s (%s): %s%s", alg, size, cls,
             rank == 2 ? "static evidence supports that this file contains or uses it."
                       : "evidence was found, but it does not establish that this file uses it.",
             violation ? " Not allowed by the policy." : "");
    text_msg(j, msg);
    uint32_t e = kid(d, evs), first = ev_of(d, ix, e);
    qs_json_key(j, "locations");
    qs_json_arr_begin(j);
    location(j, uri, index, d, first, offsets);
    qs_json_arr_end(j);
    if (e && d->v[e].next) {
        uint32_t n = 0;
        qs_json_key(j, "relatedLocations");
        qs_json_arr_begin(j);
        for (e = d->v[e].next; e && n < QS_GATE_MAX_RELATED; e = d->v[e].next, n++) location(j, uri, index, d, ev_of(d, ix, e), offsets);
        qs_json_arr_end(j);
    }
    uint8_t h[32];
    int m = snprintf(msg, sizeof msg, "|%s|%s|%llu", alg, cls, (unsigned long long)param);
    char *id = (char *)malloc((size_t)esc.n + (size_t)m);
    if (id) {
        for (uint32_t i = 0; i < esc.n; i++) id[i] = (char)lc(esc.p[i]);
        memcpy(id + esc.n, msg, (size_t)m);
        if (qs_hash(QS_HASH_SHA256, (const uint8_t *)id, (uint64_t)esc.n + (uint64_t)m, h, sizeof h) == QS_RC_OK) {
            qs_json_key(j, "partialFingerprints");
            qs_json_obj_begin(j);
            qs_json_khex(j, "quantumscanFinding/v1", h, sizeof h);
            qs_json_obj_end(j);
        }
        free(id);
    } else {
        j->err = QS_RC_NO_MEMORY;
    }
    if (g->has_baseline) qs_json_kstr(j, "baselineState", known ? "unchanged" : "new");
    if (why.n) {
        qs_json_key(j, "suppressions");
        qs_json_arr_begin(j);
        qs_json_obj_begin(j);
        qs_json_kstr(j, "kind", "external");
        qs_json_key(j, "justification");
        raw_str(j, why);
        qs_json_obj_end(j);
        qs_json_arr_end(j);
    }
    qs_json_key(j, "properties");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "outcome", oc);
    qs_json_kstr(j, "assetClass", cls);
    if (param) qs_json_ku64(j, "keyBits", param);
    qs_json_key(j, "reachability");
    raw_str(j, str_of(d, qs_jv_get(d, f, "reachability")));
    qs_json_ku64(j, "evidenceCount", is_t(d, evs, QS_JV_ARR) ? d->v[evs].count : 0);
    qs_json_obj_end(j);
    qs_json_obj_end(j);

    j = &g->base_out;
    qs_json_obj_begin(j);
    qs_json_key(j, "file");
    qs_json_utf8(j, file);
    qs_json_kstr(j, "algorithm", alg);
    qs_json_kstr(j, "asset_class", cls);
    qs_json_ku64(j, "param", param);
    qs_json_kstr(j, "outcome", oc);
    qs_json_key(j, "keys");
    qs_json_arr_begin(j);
    for (e = kid(d, evs); e; e = d->v[e].next) {
        span k = key_of(d, ev_of(d, ix, e));
        if (k.n) raw_str(j, k);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
}

static void note(qs_gate *g, const char *text, const char *level, const char *uri, uint32_t index) {
    qs_json *j = &g->notes;
    qs_json_obj_begin(j);
    text_msg(j, text);
    qs_json_kstr(j, "level", level);
    if (uri) {
        qs_json_key(j, "locations");
        qs_json_arr_begin(j);
        location(j, uri, index, NULL, 0, 0);
        qs_json_arr_end(j);
    }
    qs_json_obj_end(j);
}

static void incomplete(qs_gate *g, const char *file, const char *what, int fails, FILE *out) {
    g->n_incomplete++;
    if (g->has_policy && fails && g->n_file_violations++ < QS_GATE_MAX_LINES && out)
        fprintf(out, "  POLICY %s: %s, so the policy could not be checked completely\n", file, what);
}

void qs_gate_add(qs_gate *g, const char *file, const char *report, size_t len, FILE *out) {
    qs_jv d;
    qs_json nm;
    char uri[3 * 1024];
    uint32_t index = g->n_files++;
    uri_of(file, uri, sizeof uri);
    qs_json_init(&nm, 0, 0);
    qs_json_utf8(&nm, file); /* the escaped spelling, as baselines store it */
    memset(&d, 0, sizeof d);
    if (qs_json_finish(&nm) != QS_RC_OK || nm.len < 2 || qs_jv_parse(&d, report, len, 0) != 0) {
        g->bad = 1;
        qs_jv_free(&d); /* a failed parse keeps its nodes */
        qs_json_free(&nm);
        return;
    }
    span esc = {nm.buf + 1, (uint32_t)strlen(nm.buf) - 2};
    uint32_t c = qs_jv_get(&d, 0, "canonical"), in = qs_jv_get(&d, c, "input"), rs = qs_jv_get(&d, c, "result");

    qs_json *a = &g->artifacts;
    qs_json_obj_begin(a);
    qs_json_key(a, "location");
    qs_json_obj_begin(a);
    qs_json_kstr(a, "uri", uri);
    qs_json_obj_end(a);
    span sha = str_of(&d, qs_jv_get(&d, in, "sha256"));
    if (sha.n) {
        qs_json_key(a, "hashes");
        qs_json_obj_begin(a);
        qs_json_key(a, "sha-256");
        raw_str(a, sha);
        qs_json_obj_end(a);
    }
    qs_json_obj_end(a);

    uint32_t es = qs_jv_get(&d, c, "evidence");
    ev_index ix = {NULL, is_t(&d, es, QS_JV_ARR) ? d.v[es].count : 0};
    ix.v = (uint32_t *)calloc((size_t)ix.n + 1, sizeof *ix.v);
    if (ix.v) {
        for (uint32_t x = kid(&d, es); x; x = d.v[x].next) {
            uint32_t id = qs_jv_get(&d, x, "id");
            if (is_t(&d, id, QS_JV_INT) && !d.v[id].neg && d.v[id].u < ix.n) ix.v[d.v[id].u] = x;
        }
        int offsets = !is_t(&d, qs_jv_get(&d, c, "unpacked"), QS_JV_OBJ);
        for (uint32_t f = kid(&d, qs_jv_get(&d, c, "findings")); f; f = d.v[f].next)
            finding(g, file, esc, uri, index, &d, f, &ix, offsets, out);
    } else {
        g->bad = 1;
    }
    free(ix.v);

    if (qs_jv_str_is(&d, rs, "PARTIAL")) {
        note(g, "This file was only partly analysed; findings may be missing.", "warning", uri, index);
        incomplete(g, file, "only partly analysed", g->partial_fails, out);
    } else if (!qs_jv_str_is(&d, rs, "COMPLETE")) {
        int un = qs_jv_str_is(&d, rs, "UNSUPPORTED");
        g->n_failed += !un;
        note(g, un ? "This file is not a supported program and was not analysed." : "The analysis of this file failed.",
             un ? "warning" : "error", uri, index);
        incomplete(g, file, un ? "not supported" : "analysis failed", g->failed_fails, out);
    }
    qs_jv_free(&d);
    qs_json_free(&nm);
}

void qs_gate_unread(qs_gate *g, uint32_t n, FILE *out) {
    if (n == 0) return;
    char t[96];
    snprintf(t, sizeof t, "%u folder(s) or archive(s) could not be listed completely; the files in them were not analysed.", n);
    note(g, t, "warning", NULL, 0);
    incomplete(g, "(folders)", "some folders or archives could not be listed", g->partial_fails, out);
}

int qs_gate_violated(const qs_gate *g) { return g->n_violations || g->n_file_violations; }

void qs_gate_print(const qs_gate *g, FILE *out) {
    if (!g->has_policy) return;
    uint32_t hidden = (g->n_violations > QS_GATE_MAX_LINES ? g->n_violations - QS_GATE_MAX_LINES : 0) +
                      (g->n_file_violations > QS_GATE_MAX_LINES ? g->n_file_violations - QS_GATE_MAX_LINES : 0);
    if (hidden) fprintf(out, "  POLICY ... %u more\n", hidden);
    fprintf(out, "policy: %s   %u finding(s) not allowed, %u allowed by the policy, %u in the baseline; "
                 "%u input(s) incomplete, %u of them not accepted\n",
            qs_gate_violated(g) ? "FAILED" : "PASSED", g->n_violations, g->n_allowed, g->n_known, g->n_incomplete,
            g->n_file_violations);
}

static qs_rc put(qs_json *j, const char *key, qs_json *part) {
    qs_json_arr_end(part);
    qs_rc rc = qs_json_finish(part);
    if (rc != QS_RC_OK) return rc;
    qs_json_key(j, key);
    qs_json_raw(j, part->buf, part->len);
    return QS_RC_OK;
}

qs_rc qs_gate_write_sarif(qs_gate *g, const char *tool_version, int exit_code, qs_json *j) {
    char t[256];
    if (g->bad) return QS_RC_BAD_ARG;
    qs_json_obj_begin(j);
    qs_json_kstr(j, "$schema", "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json");
    qs_json_kstr(j, "version", "2.1.0");
    qs_json_key(j, "runs");
    qs_json_arr_begin(j);
    qs_json_obj_begin(j);
    qs_json_key(j, "tool");
    qs_json_obj_begin(j);
    qs_json_key(j, "driver");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "name", "QuantumScan");
    qs_json_kstr(j, "version", tool_version);
    qs_json_key(j, "rules");
    qs_json_arr_begin(j);
    for (uint32_t a = 1; a < QS_ALG_COUNT_; a++) {
        const char *n = qs_algorithm_name((qs_algorithm)a);
        qs_json_obj_begin(j);
        snprintf(t, sizeof t, "QS/%s", n);
        qs_json_kstr(j, "id", t);
        qs_json_key(j, "shortDescription");
        qs_json_obj_begin(j);
        snprintf(t, sizeof t, "Quantum-vulnerable public-key cryptography: %s", n);
        qs_json_kstr(j, "text", t);
        qs_json_obj_end(j);
        qs_json_key(j, "fullDescription");
        qs_json_obj_begin(j);
        qs_json_kstr(j, "text", "Static evidence of a public-key algorithm that Shor's algorithm breaks on a large quantum "
                                "computer. The file was not run. No result for a file does not mean that it has no cryptography.");
        qs_json_obj_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    qs_json_obj_end(j);
    qs_rc rc = put(j, "artifacts", &g->artifacts);
    if (rc == QS_RC_OK) rc = put(j, "results", &g->results);
    if (rc != QS_RC_OK) return rc;
    qs_json_key(j, "invocations");
    qs_json_arr_begin(j);
    qs_json_obj_begin(j);
    qs_json_kbool(j, "executionSuccessful", g->n_failed == 0);
    qs_json_ku64(j, "exitCode", (uint64_t)exit_code);
    if ((rc = put(j, "toolExecutionNotifications", &g->notes)) != QS_RC_OK) return rc;
    qs_json_obj_end(j);
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return qs_json_finish(j);
}

qs_rc qs_gate_write_baseline(qs_gate *g, qs_json *j) {
    if (g->bad) return QS_RC_BAD_ARG;
    qs_json_obj_begin(j);
    qs_json_kstr(j, "schema", QS_BASELINE_SCHEMA);
    qs_rc rc = put(j, "findings", &g->base_out);
    if (rc != QS_RC_OK) return rc;
    qs_json_obj_end(j);
    return qs_json_finish(j);
}
