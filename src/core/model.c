/* T6: model storage, canonical finalize (SPEC §4.1). */
#include "qs/model.h"

#include <stdlib.h>
#include <string.h>

#define DEFAULT_MAX (1u << 20)

void qs_model_init(qs_model *m, uint32_t max_items) {
    memset(m, 0, sizeof *m);
    m->max_items = max_items ? max_items : DEFAULT_MAX;
}

void qs_model_free(qs_model *m) {
    if (m == NULL) return;
    free(m->ev);
    free(m->rel);
    free(m->hyp);
    free(m->hyp_ev);
    free(m->cov);
    free(m->pool);
    memset(m, 0, sizeof *m);
}

/* grow *v (elem size sz) so that n+add fit; respects max (items) */
static qs_rc grow(void **v, uint32_t *cap, uint32_t n, uint32_t add, size_t sz, uint32_t max) {
    uint64_t need = (uint64_t)n + add;
    if (need > max) return QS_RC_TOO_LARGE;
    if (need <= *cap) return QS_RC_OK;
    uint64_t nc = *cap ? (uint64_t)*cap * 2 : 64;
    while (nc < need) nc *= 2;
    if (nc > max) nc = max;
    void *q = realloc(*v, (size_t)nc * sz);
    if (q == NULL) return QS_RC_NO_MEMORY;
    *v = q;
    *cap = (uint32_t)nc;
    return QS_RC_OK;
}

static qs_rc add_text(qs_model *m, const char *s, uint32_t *off) {
    *off = QS_NO_TEXT;
    if (s == NULL) return QS_RC_OK;
    size_t l = strlen(s);
    if (l > 4096) l = 4096; /* labels are short; never let one grow the pool unboundedly */
    if ((uint64_t)m->pool_len + l + 1 > (uint64_t)m->max_items * 64u) return QS_RC_TOO_LARGE;
    if (m->pool_len + l + 1 > m->pool_cap) {
        uint64_t nc = m->pool_cap ? (uint64_t)m->pool_cap * 2 : 4096;
        while (nc < (uint64_t)m->pool_len + l + 1) nc *= 2;
        if (nc > UINT32_MAX) return QS_RC_TOO_LARGE;
        char *q = (char *)realloc(m->pool, (size_t)nc);
        if (q == NULL) return QS_RC_NO_MEMORY;
        m->pool = q;
        m->pool_cap = (uint32_t)nc;
    }
    memcpy(m->pool + m->pool_len, s, l);
    m->pool[m->pool_len + l] = '\0';
    *off = m->pool_len;
    m->pool_len += (uint32_t)l + 1;
    return QS_RC_OK;
}

static qs_rc note(qs_model *m, qs_rc rc) {
    if (rc == QS_RC_TOO_LARGE) m->truncated = 1;
    return rc;
}

qs_rc qs_model_add_evidence(qs_model *m, const qs_evidence *e, const char *text, uint32_t *idx) {
    if (m == NULL || e == NULL || m->finalized) return QS_RC_BAD_ARG;
    if (e->kind == QS_EV_KEY_MATERIAL && text != NULL) return QS_RC_BAD_ARG; /* principle 10 */
    if (e->kind == 0 || e->kind >= QS_EV_KIND_COUNT_ || e->strength > QS_STR_STRONG) return QS_RC_BAD_ARG;
    qs_rc rc = grow((void **)&m->ev, &m->cap_ev, m->n_ev, 1, sizeof *m->ev, m->max_items);
    if (rc != QS_RC_OK) return note(m, rc);
    qs_evidence x = *e;
    rc = add_text(m, text, &x.text);
    if (rc != QS_RC_OK) return note(m, rc);
    x.id = m->n_ev;
    if (idx) *idx = m->n_ev;
    m->ev[m->n_ev++] = x;
    return QS_RC_OK;
}

qs_rc qs_model_add_relation(qs_model *m, uint32_t from, uint32_t to, qs_rel_kind kind) {
    if (m == NULL || m->finalized || from >= m->n_ev || to >= m->n_ev || kind == 0 || kind >= QS_REL_KIND_COUNT_)
        return QS_RC_BAD_ARG;
    qs_rc rc = grow((void **)&m->rel, &m->cap_rel, m->n_rel, 1, sizeof *m->rel, m->max_items);
    if (rc != QS_RC_OK) return note(m, rc);
    m->rel[m->n_rel].from = from;
    m->rel[m->n_rel].to = to;
    m->rel[m->n_rel].kind = (uint16_t)kind;
    m->n_rel++;
    return QS_RC_OK;
}

qs_rc qs_model_add_hypothesis(qs_model *m, const qs_hypothesis *h, const uint32_t *ev, uint32_t n_ev, uint32_t *idx) {
    /* a hypothesis without evidence cannot exist (principle 1) */
    if (m == NULL || h == NULL || m->finalized || n_ev == 0 || ev == NULL) return QS_RC_BAD_ARG;
    for (uint32_t i = 0; i < n_ev; i++)
        if (ev[i] >= m->n_ev) return QS_RC_BAD_ARG;
    qs_rc rc = grow((void **)&m->hyp, &m->cap_hyp, m->n_hyp, 1, sizeof *m->hyp, m->max_items);
    if (rc == QS_RC_OK) rc = grow((void **)&m->hyp_ev, &m->cap_hyp_ev, m->n_hyp_ev, n_ev, sizeof *m->hyp_ev, m->max_items);
    if (rc != QS_RC_OK) return note(m, rc);
    qs_hypothesis x = *h;
    x.id = m->n_hyp;
    x.first_ev = m->n_hyp_ev;
    x.n_ev = n_ev;
    if (n_ev) memcpy(m->hyp_ev + m->n_hyp_ev, ev, n_ev * sizeof *ev);
    m->n_hyp_ev += n_ev;
    if (idx) *idx = m->n_hyp;
    m->hyp[m->n_hyp++] = x;
    return QS_RC_OK;
}

qs_rc qs_model_add_coverage(qs_model *m, qs_stage stage, qs_cov_status st, qs_cov_reason reason, uint64_t off,
                            uint64_t len, const char *text) {
    if (m == NULL || m->finalized || stage == 0 || stage >= QS_STAGE_COUNT_ || st == 0 || st >= QS_COV_COUNT_ ||
        reason >= QS_CR_COUNT_)
        return QS_RC_BAD_ARG;
    qs_rc rc = grow((void **)&m->cov, &m->cap_cov, m->n_cov, 1, sizeof *m->cov, m->max_items);
    if (rc != QS_RC_OK) return note(m, rc);
    qs_coverage c;
    memset(&c, 0, sizeof c);
    c.stage = (uint16_t)stage;
    c.status = (uint8_t)st;
    c.reason = (uint16_t)reason;
    c.file_offset = off;
    c.length = len;
    rc = add_text(m, text, &c.text);
    if (rc != QS_RC_OK) return note(m, rc);
    c.id = m->n_cov;
    m->cov[m->n_cov++] = c;
    return QS_RC_OK;
}

/* ---------- canonical ordering ---------------------------------------------------------- */

typedef int (*cmp_fn)(const qs_model *m, uint32_t a, uint32_t b);

/* stable merge sort of an index array with a context comparator (no global state) */
static int msort(uint32_t *v, uint32_t n, const qs_model *m, cmp_fn cmp) {
    if (n < 2) return 0;
    uint32_t *tmp = (uint32_t *)malloc((size_t)n * sizeof *tmp);
    if (tmp == NULL) return -1;
    for (uint32_t w = 1; w < n; w *= 2) {
        for (uint32_t lo = 0; lo < n; lo += 2 * w) {
            uint32_t mid = lo + w < n ? lo + w : n, hi = lo + 2 * w < n ? lo + 2 * w : n;
            uint32_t i = lo, j = mid, k = lo;
            while (i < mid && j < hi) tmp[k++] = cmp(m, v[j], v[i]) < 0 ? v[j++] : v[i++];
            while (i < mid) tmp[k++] = v[i++];
            while (j < hi) tmp[k++] = v[j++];
        }
        memcpy(v, tmp, (size_t)n * sizeof *v);
        if (w > UINT32_MAX / 2) break;
    }
    free(tmp);
    return 0;
}

#define CMPU(x, y) do { if ((x) != (y)) return (x) < (y) ? -1 : 1; } while (0)

static int cmp_text(const qs_model *m, uint32_t a, uint32_t b) {
    if (a == b) return 0;
    if (a == QS_NO_TEXT) return -1;
    if (b == QS_NO_TEXT) return 1;
    int c = strcmp(m->pool + a, m->pool + b);
    return c < 0 ? -1 : c > 0;
}

/* SPEC §4.1 evidence order: (file_offset, kind, subtype, rule_id, length, content tiebreak) */
static int ev_cmp(const qs_model *m, uint32_t ia, uint32_t ib) {
    const qs_evidence *a = &m->ev[ia], *b = &m->ev[ib];
    CMPU(a->loc.file_offset, b->loc.file_offset);
    CMPU(a->kind, b->kind);
    CMPU(a->subtype, b->subtype);
    CMPU(a->rule_id, b->rule_id);
    CMPU(a->length, b->length);
    int c = cmp_text(m, a->text, b->text);
    if (c) return c;
    CMPU(a->has_sha256, b->has_sha256);
    if (a->has_sha256) {
        int d = memcmp(a->sha256, b->sha256, 32);
        if (d) return d < 0 ? -1 : 1;
    }
    CMPU(a->loc.validity, b->loc.validity);
    CMPU(a->loc.rva, b->loc.rva);
    CMPU(a->loc.section_id, b->loc.section_id);
    CMPU(a->rule_version, b->rule_version);
    CMPU(a->strength, b->strength);
    CMPU(a->flags, b->flags);
    CMPU(a->param, b->param);
    return 0;
}

static int rel_cmp(const qs_model *m, uint32_t ia, uint32_t ib) {
    const qs_relation *a = &m->rel[ia], *b = &m->rel[ib];
    CMPU(a->from, b->from);
    CMPU(a->to, b->to);
    CMPU(a->kind, b->kind);
    return 0;
}

static int hyp_cmp(const qs_model *m, uint32_t ia, uint32_t ib) {
    const qs_hypothesis *a = &m->hyp[ia], *b = &m->hyp[ib];
    CMPU(a->algorithm, b->algorithm);
    CMPU(a->asset_class, b->asset_class);
    CMPU(a->param, b->param);
    CMPU(a->n_ev, b->n_ev);
    for (uint32_t k = 0; k < a->n_ev; k++) CMPU(m->hyp_ev[a->first_ev + k], m->hyp_ev[b->first_ev + k]);
    CMPU(a->outcome, b->outcome);
    CMPU(a->strength, b->strength);
    CMPU(a->reach, b->reach);
    CMPU(a->runtime, b->runtime);
    CMPU(a->rule_id, b->rule_id);
    CMPU(a->rule_version, b->rule_version);
    return 0;
}

static int cov_cmp(const qs_model *m, uint32_t ia, uint32_t ib) {
    const qs_coverage *a = &m->cov[ia], *b = &m->cov[ib];
    CMPU(a->stage, b->stage);
    CMPU(a->file_offset, b->file_offset);
    CMPU(a->length, b->length);
    CMPU(a->status, b->status);
    CMPU(a->reason, b->reason);
    return cmp_text(m, a->text, b->text);
}

static uint32_t *iota(uint32_t n) {
    uint32_t *v = (uint32_t *)malloc((size_t)(n ? n : 1) * sizeof *v);
    if (v)
        for (uint32_t i = 0; i < n; i++) v[i] = i;
    return v;
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

qs_rc qs_model_finalize(qs_model *m) {
    if (m == NULL) return QS_RC_BAD_ARG;
    if (m->finalized) return QS_RC_OK;
    qs_rc rc = QS_RC_NO_MEMORY;
    uint32_t *perm = NULL, *map = NULL;
    void *nv = NULL;

    /* 1. evidence: sort, merge exact duplicates, map discovery index -> final id */
    perm = iota(m->n_ev);
    map = (uint32_t *)malloc((size_t)(m->n_ev ? m->n_ev : 1) * sizeof *map);
    nv = malloc((size_t)(m->n_ev ? m->n_ev : 1) * sizeof *m->ev);
    if (!perm || !map || !nv || msort(perm, m->n_ev, m, ev_cmp)) goto out;
    uint32_t n = 0;
    for (uint32_t i = 0; i < m->n_ev; i++) {
        if (n && ev_cmp(m, perm[i], perm[i - 1]) == 0) {
            map[perm[i]] = n - 1;
            continue;
        }
        ((qs_evidence *)nv)[n] = m->ev[perm[i]];
        ((qs_evidence *)nv)[n].id = n;
        map[perm[i]] = n++;
    }
    free(m->ev);
    m->ev = (qs_evidence *)nv;
    nv = NULL;
    m->n_ev = n;
    m->cap_ev = n;

    /* 2. relations: remap, drop self-relations created by merging, sort, dedupe */
    {
        uint32_t k = 0;
        for (uint32_t i = 0; i < m->n_rel; i++) {
            qs_relation r = m->rel[i];
            r.from = map[r.from];
            r.to = map[r.to];
            if (r.from != r.to) m->rel[k++] = r;
        }
        m->n_rel = k;
        free(perm);
        perm = iota(m->n_rel);
        nv = malloc((size_t)(m->n_rel ? m->n_rel : 1) * sizeof *m->rel);
        if (!perm || !nv || msort(perm, m->n_rel, m, rel_cmp)) goto out;
        uint32_t w = 0;
        for (uint32_t i = 0; i < m->n_rel; i++)
            if (!w || rel_cmp(m, perm[i], perm[i - 1]) != 0) ((qs_relation *)nv)[w++] = m->rel[perm[i]];
        free(m->rel);
        m->rel = (qs_relation *)nv;
        nv = NULL;
        m->n_rel = w;
        m->cap_rel = w;
    }

    /* 3. hypotheses: remap evidence lists (sorted, unique), sort, dedupe, assign ids */
    {
        for (uint32_t i = 0; i < m->n_hyp; i++) {
            uint32_t *e = m->hyp_ev + m->hyp[i].first_ev, c = m->hyp[i].n_ev;
            for (uint32_t k = 0; k < c; k++) e[k] = map[e[k]];
            if (c > 1) qsort(e, c, sizeof *e, u32_cmp);
            uint32_t w = 0;
            for (uint32_t k = 0; k < c; k++)
                if (!w || e[k] != e[w - 1]) e[w++] = e[k];
            m->hyp[i].n_ev = w;
        }
        free(perm);
        perm = iota(m->n_hyp);
        nv = malloc((size_t)(m->n_hyp ? m->n_hyp : 1) * sizeof *m->hyp);
        uint32_t *nhe = (uint32_t *)malloc((size_t)(m->n_hyp_ev ? m->n_hyp_ev : 1) * sizeof *nhe);
        if (!perm || !nv || !nhe || msort(perm, m->n_hyp, m, hyp_cmp)) { free(nhe); goto out; }
        uint32_t w = 0, we = 0;
        for (uint32_t i = 0; i < m->n_hyp; i++) {
            if (w && hyp_cmp(m, perm[i], perm[i - 1]) == 0) continue;
            qs_hypothesis h = m->hyp[perm[i]];
            memcpy(nhe + we, m->hyp_ev + h.first_ev, (size_t)h.n_ev * sizeof *nhe);
            h.first_ev = we;
            we += h.n_ev;
            h.id = w;
            ((qs_hypothesis *)nv)[w++] = h;
        }
        free(m->hyp);
        free(m->hyp_ev);
        m->hyp = (qs_hypothesis *)nv;
        nv = NULL;
        m->hyp_ev = nhe;
        m->n_hyp = w;
        m->cap_hyp = w;
        m->n_hyp_ev = we;
        m->cap_hyp_ev = we ? we : 0;
    }

    /* 4. coverage: sort, dedupe, assign ids */
    {
        free(perm);
        perm = iota(m->n_cov);
        nv = malloc((size_t)(m->n_cov ? m->n_cov : 1) * sizeof *m->cov);
        if (!perm || !nv || msort(perm, m->n_cov, m, cov_cmp)) goto out;
        uint32_t w = 0;
        for (uint32_t i = 0; i < m->n_cov; i++) {
            if (w && cov_cmp(m, perm[i], perm[i - 1]) == 0) continue;
            qs_coverage c = m->cov[perm[i]];
            c.id = w;
            ((qs_coverage *)nv)[w++] = c;
        }
        free(m->cov);
        m->cov = (qs_coverage *)nv;
        nv = NULL;
        m->n_cov = w;
        m->cap_cov = w;
    }
    m->finalized = 1;
    rc = QS_RC_OK;
out:
    free(perm);
    free(map);
    free(nv);
    return rc;
}

/* ---------- names ------------------------------------------------------------------------ */

#define NAME_FN(fn, ...)                                                                \
    const char *fn(uint32_t v) {                                                        \
        static const char *const t[] = {__VA_ARGS__};                                   \
        return v < sizeof t / sizeof t[0] && t[v] ? t[v] : "UNKNOWN";                   \
    }

NAME_FN(qs_ev_kind_name, NULL, "IMPORT", "DELAY_IMPORT", "BOUND_IMPORT", "EXPORT", "FORWARDER", "STRING_ANSI",
        "STRING_UTF16", "BYTE_PATTERN", "DER_OBJECT", "AUTHENTICODE", "PDATA_FUNCTION", "KEY_MATERIAL",
        "PACKING_INDICATOR", "CODE_REFERENCE", "CODE_IMMEDIATE", "CLR_TYPEREF", "CALL_ARGUMENT", "CLR_CALL", "CLR_TYPEDEF", "BUILT_STRING", "GO_FUNCTION", "SYMBOL", "JAVA_CALL", "CODE_PATTERN")
NAME_FN(qs_strength_name, "NONE", "WEAK", "MODERATE", "STRONG")
NAME_FN(qs_rel_kind_name, NULL, "CONTAINED_IN", "REFERENCES", "CO_LOCATED", "PART_OF_FUNCTION", "CONTRADICTS", "SIGNS")
NAME_FN(qs_algorithm_name, NULL, "RSA", "FFDH", "ECDH", "ECDSA", "EC_UNSPECIFIED", "X25519", "ED25519", "DSA",
        "CURVE25519_UNSPECIFIED", "X448", "ED448")
NAME_FN(qs_asset_class_name, NULL, "IMPLEMENTATION", "API_DEPENDENCY", "KEY_MATERIAL", "CERTIFICATE",
        "PROTOCOL_CONFIG")
NAME_FN(qs_outcome_name, NULL, "SUPPORTED", "UNRESOLVED", "CONFLICTED")
NAME_FN(qs_reach_name, NULL, "NO_REFERENCE_FOUND", "REFERENCED", "POTENTIALLY_REACHABLE", "PROVEN_UNREACHABLE")
NAME_FN(qs_runtime_name, NULL, "NOT_TESTED", "NOT_OBSERVED", "OBSERVED")
NAME_FN(qs_cov_status_name, NULL, "ANALYZED", "PARTIAL", "UNANALYZED", "UNSUPPORTED")
NAME_FN(qs_cov_reason_name, "NONE", "PACKED_CONFIRMED", "PACKED_SUSPECTED", "OPAQUE", "UNKNOWN_INSTR",
        "UNRESOLVED_INDIRECT", "ARCH_UNSUPPORTED", "MALFORMED", "BUDGET_EXHAUSTED", "TOO_LARGE", "IO_ERROR",
        "NOT_IMPLEMENTED", "ABSENT", "WORKER_PROTOCOL", "WORKER_FAILED")
NAME_FN(qs_stage_name, NULL, "HEADERS", "IMPORTS", "DELAY_IMPORTS", "BOUND_IMPORTS", "EXPORTS", "PDATA", "SECURITY",
        "OVERLAY", "STRINGS", "BYTE_SCAN", "PACKING", "SECTION", "INSTRUCTIONS", "CLR_METADATA", "CLR_CODE")
