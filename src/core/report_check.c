/* See report_check.h. */
#include "qs/report_check.h"
#include "qs/report.h"
#include "qs/bignum.h"
#include "qs/callgraph.h"
#include "qs/model.h" /* before pe_tables.h: both define QS_STR_NONE */
#include "qs/dataflow.h"
#include "qs/heatmap.h"
#include "qs/upx.h"
#include "qs/pqc.h"
#include "qs/pqscan.h"
#include "qs/pe_il.h"
#include "qs/java.h"

#include <stdlib.h>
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
static const char *check_functions_edges(const qs_jv *d, uint32_t fn, uint32_t im, uint32_t ed, uint32_t xp,
                                         qs_report_view *v, uint32_t *rvas);

/* SPEC D37: counts agree with the list; regions sorted and not overlapping */
static const char *check_bignum(const qs_jv *d, uint32_t b, qs_report_view *v) {
    uint32_t n = qs_jv_get(d, b, "regions"), r = qs_jv_get(d, b, "reachable"), l = qs_jv_get(d, b, "listed");
    if (d->v[b].type != QS_JV_OBJ || d->v[b].count != 4 || !is_bool(d, qs_jv_get(d, b, "truncated"))) return "bignum_code members";
    if (!is_u(d, n, QS_BN_MAX_REGIONS) || !is_u(d, r, d->v[n].u)) return "bignum_code counts";
    if (!l || d->v[l].type != QS_JV_ARR || d->v[l].count != (d->v[n].u < QS_BN_MAX_LISTED ? d->v[n].u : QS_BN_MAX_LISTED))
        return "bignum_code list length";
    uint64_t end = 0, reach = 0;
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next) {
        uint32_t a = qs_jv_get(d, s, "rva"), len = qs_jv_get(d, s, "length"), k = qs_jv_get(d, s, "kind"), q = qs_jv_get(d, s, "reachable");
        int known = 0;
        for (uint32_t i = 1; i < QS_BN_K_COUNT_; i++) known |= k && qs_jv_str_is(d, k, qs_bn_kind_name(i));
        if (d->v[s].type != QS_JV_OBJ || d->v[s].count != 4 || !known || !is_bool(d, q)) return "bignum_code item";
        if (!is_u(d, a, 0xFFFFFFFFu) || !is_u(d, len, 0xFFFFFFFFu) || d->v[len].u == 0 || d->v[a].u < end) return "bignum_code range";
        end = d->v[a].u + d->v[len].u;
        reach += d->v[q].type == QS_JV_TRUE;
    }
    if (reach > d->v[r].u || (d->v[l].count == d->v[n].u && reach != d->v[r].u)) return "bignum_code reachable count";
    v->bn_regions = (uint32_t)d->v[n].u, v->bn_reachable = (uint32_t)d->v[r].u;
    return NULL;
}

/* SPEC D76: known items in table order, each with what the table says about it; names that belong to the item */
static const char *check_protocols(const qs_jv *d, uint32_t b, qs_report_view *v) {
    uint32_t l = qs_jv_get(d, b, "items"), ts = qs_jv_get(d, b, "tls_cipher_suites"), kx = qs_jv_get(d, b, "ssh_key_exchange"), i = 0;
    if (d->v[b].type != QS_JV_OBJ || d->v[b].count != 3 || !l || !ts || !kx || d->v[l].type != QS_JV_ARR || d->v[ts].type != QS_JV_ARR || d->v[kx].type != QS_JV_ARR) return "protocols members";
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next, i++) {
        uint32_t p = qs_jv_get(d, s, "protocol"), ve = qs_jv_get(d, s, "version"), ba = qs_jv_get(d, s, "basis"), th = qs_jv_get(d, s, "through"), up = qs_jv_get(d, s, "update"), ho = qs_jv_get(d, s, "https_only");
        uint32_t nm = qs_jv_get(d, s, "names"), at = qs_jv_get(d, s, "first_file_offset"), basis = 0;
        const qs_pr_item *t;
        if (d->v[s].type != QS_JV_OBJ || !p || !ba || !up) return "protocols item";
        while ((t = qs_pr_item_at(i)) != NULL && !(qs_jv_str_is(d, p, t->protocol) && (t->version ? ve && qs_jv_str_is(d, ve, t->version) : !ve) && (t->through ? th && qs_jv_str_is(d, th, t->through) : !th))) i++;
        for (uint32_t k = 1; k <= QS_PR_CODE; k++)
            if (qs_jv_str_is(d, ba, qs_pr_basis_name(k))) basis = k;
        if (!t || !basis || (basis == QS_PR_CODE) != !t->through) return "protocols item";
        if (!qs_jv_str_is(d, up, basis == QS_PR_CONTAINS || !t->update ? "THIS_FILE" : t->update) || (t->https_only ? !ho || d->v[ho].type != QS_JV_TRUE : ho != 0)) return "protocols item";
        if (basis == QS_PR_CODE ? nm || !is_u(d, at, UINT64_MAX) : at || !nm || d->v[nm].type != QS_JV_ARR || !d->v[nm].count) return "protocols evidence";
        if (d->v[s].count != 4u + (ve != 0) + (th != 0) + (ho != 0)) return "protocols item members";
        char prev[64] = "";
        for (uint32_t n = nm ? d->v[nm].first : 0; n; n = d->v[n].next) {
            char x[64];
            if (d->v[n].type != QS_JV_STR || d->v[n].len >= sizeof x) return "protocols name";
            qs_jv_str_copy(d, n, x, sizeof x);
            if (!qs_pr_name_of(x, i) || strcmp(x, prev) == 0) return "protocols name";
            memcpy(prev, x, sizeof x);
        }
    }
    uint32_t k = 0;
    for (uint32_t s = d->v[ts].first; s; s = d->v[s].next, k++) {
        const char *n;
        while ((n = qs_pr_suite(k, NULL, NULL)) != NULL && !qs_jv_str_is(d, s, n)) k++;
        if (!n) return "protocols cipher suite";
    }
    k = 0;
    for (uint32_t s = d->v[kx].first; s; s = d->v[s].next, k++) {
        const char *n;
        while ((n = qs_pr_kex(k, NULL)) != NULL && !qs_jv_str_is(d, s, n)) k++;
        if (!n) return "protocols key exchange";
    }
    v->prot = b;
    return NULL;
}

/* SPEC D42: the counts add up and agree with the list; each listed call with an algorithm has its evidence */
/* SPEC D44: known items in table order, and the status that follows from them and the findings */
static const char *check_pq(const qs_jv *d, uint32_t b, uint32_t findings, qs_report_view *v) {
    uint32_t l = qs_jv_get(d, b, "items"), i = 0;
    if (d->v[b].type != QS_JV_OBJ || d->v[b].count != 2 || !l || d->v[l].type != QS_JV_ARR) return "post_quantum members";
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next, i++) {
        uint32_t a = qs_jv_get(d, s, "algorithm"), e = qs_jv_get(d, s, "evidence"), p = qs_jv_get(d, s, "parameter_set"), n = qs_jv_get(d, s, "count");
        const qs_pq_item *t;
        while ((t = qs_pq_item_at(i)) != NULL &&
               !(a && e && qs_jv_str_is(d, a, t->algorithm) && qs_jv_str_is(d, e, t->evidence) && (t->set ? p && qs_jv_str_is(d, p, t->set) : !p)))
            i++;
        if (!t || d->v[s].count != 4u + (p != 0)) return "post_quantum item";
        if (!is_u(d, n, UINT64_MAX) || d->v[n].u == 0 || !is_u(d, qs_jv_get(d, s, "first_file_offset"), UINT64_MAX)) return "post_quantum value";
    }
    uint32_t st = qs_jv_get(d, b, "status");
    if (!st || !qs_jv_str_is(d, st, qs_pq_status(d->v[findings].count != 0, d->v[l].count != 0))) return "post_quantum status";
    v->pq = b;
    return NULL;
}

/* SPEC D59: the counts, and one evidence item for each row, with exactly its text */
static const char *check_java(const qs_jv *d, uint32_t b, uint32_t ev, qs_report_view *v) {
    static const char *const names[] = {"classes", "undecodable", "calls", "algorithm_not_constant"};
    uint64_t n[4], sum = 0;
    uint32_t t = qs_jv_get(d, b, "truncated"), l = qs_jv_get(d, b, "listed");
    if (d->v[b].type != QS_JV_OBJ || d->v[b].count != 6 || !is_bool(d, t)) return "java_code members";
    for (int i = 0; i < 4; i++) {
        uint32_t x = qs_jv_get(d, b, names[i]);
        if (!is_u(d, x, UINT32_MAX)) return "java_code counts";
        n[i] = d->v[x].u;
    }
    if (!n[0] || n[1] > n[0] || !l || d->v[l].type != QS_JV_ARR || d->v[l].count > QS_JAVA_MAX_ROWS || d->v[l].count != d->v[ev].count) return "java_code counts and list";
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next) {
        uint32_t p = qs_jv_get(d, s, "calls"), g = qs_jv_get(d, s, "algorithm"), k = qs_jv_get(d, s, "key_bits"), w = qs_jv_get(d, s, "first_in"), q = qs_jv_get(d, s, "count");
        char name[QS_JAVA_CALL], text[180];
        uint32_t alg = 0;
        if (d->v[s].type != QS_JV_OBJ || d->v[s].count != 4u + (k != 0) || !p || d->v[p].type != QS_JV_STR || !w || d->v[w].type != QS_JV_STR || !is_u(d, q, UINT32_MAX) ||
            !d->v[q].u || (k && (!is_u(d, k, 65535) || d->v[k].u < 112)))
            return "java_code item";
        for (uint32_t i = 1; i < QS_ALG_COUNT_; i++)
            if (g && qs_jv_str_is(d, g, qs_algorithm_name(i))) alg = i;
        if (!alg) return "java_code algorithm";
        qs_jv_str_copy(d, p, name, sizeof name);
        if (!qs_java_is_name(name)) sum += d->v[q].u;
        qs_java_text(name, alg, k ? (uint32_t)d->v[k].u : 0, text, sizeof text);
        int found = 0;
        for (uint32_t x = d->v[ev].first; x && !found; x = d->v[x].next)
            found = qs_jv_str_is(d, qs_jv_get(d, x, "kind"), "JAVA_CALL") && qs_jv_str_is(d, qs_jv_get(d, x, "text"), text);
        if (!found) return "java_code without evidence";
    }
    if (sum > n[2] || (sum != n[2] && d->v[t].type != QS_JV_TRUE)) return "java_code call count";
    v->java = b;
    return NULL;
}

/* SPEC D46: the counts, and for each listed call evidence with exactly the text that belongs to it */
static const char *check_il(const qs_jv *d, uint32_t b, uint32_t ev, qs_report_view *v) {
    static const char *const names[] = {"bodies", "native", "undecodable", "il_bytes", "calls"};
    uint64_t n[5];
    if (d->v[b].type != QS_JV_OBJ || d->v[b].count != 7 || !is_bool(d, qs_jv_get(d, b, "truncated"))) return "managed_code members";
    for (int i = 0; i < 5; i++) {
        uint32_t x = qs_jv_get(d, b, names[i]);
        if (!is_u(d, x, i == 4 ? QS_IL_MAX_CALLS : 0xFFFFFFFFFFull)) return "managed_code counts";
        n[i] = d->v[x].u;
    }
    uint32_t l = qs_jv_get(d, b, "listed");
    if (!l || d->v[l].type != QS_JV_ARR || d->v[l].count != (n[4] < QS_IL_MAX_LISTED ? n[4] : QS_IL_MAX_LISTED) || n[2] > n[0] || (n[4] && !n[0]))
        return "managed_code counts and list";
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next) {
        uint32_t a = qs_jv_get(d, s, "rva"), p = qs_jv_get(d, s, "calls"), g = qs_jv_get(d, s, "algorithm"), k = qs_jv_get(d, s, "key_bits"), w = qs_jv_get(d, s, "method");
        char name[QS_IL_NAME], text[180];
        uint32_t alg = 0;
        if (d->v[s].type != QS_JV_OBJ || d->v[s].count != 3u + (k != 0) + (w != 0) || !is_u(d, a, 0xFFFFFFFFu) || !p || d->v[p].type != QS_JV_STR ||
            (w && d->v[w].type != QS_JV_STR) || (k && (!is_u(d, k, 65535) || d->v[k].u < 128)))
            return "managed_code item";
        for (uint32_t i = 1; i < QS_ALG_COUNT_; i++)
            if (g && qs_jv_str_is(d, g, qs_algorithm_name(i))) alg = i;
        if (!alg) return "managed_code algorithm";
        qs_jv_str_copy(d, p, name, sizeof name);
        qs_il_text(name, alg, k ? (uint32_t)d->v[k].u : 0, text, sizeof text);
        int found = 0;
        for (uint32_t x = d->v[ev].first; x && !found; x = d->v[x].next)
            found = qs_jv_str_is(d, qs_jv_get(d, x, "kind"), "CLR_CALL") && qs_jv_str_is(d, qs_jv_get(d, x, "text"), text);
        if (!found) return "managed_code without evidence";
    }
    v->il = b;
    return NULL;
}

static const char *check_calls(const qs_jv *d, uint32_t b, uint32_t ev, qs_report_view *v) {
    static const char *const names[] = {"calls", "public_key", "key_size_only", "other_algorithm", "undetermined"};
    uint64_t n[5], got[3] = {0};
    if (d->v[b].type != QS_JV_OBJ || !is_bool(d, qs_jv_get(d, b, "truncated"))) return "crypto_calls members";
    const uint32_t any = qs_jv_get(d, b, "any_format"); /* not in reports before D81 */
    if (d->v[b].count != 7u + (any != 0)) return "crypto_calls members";
    for (int i = 0; i < 5; i++) {
        uint32_t x = qs_jv_get(d, b, names[i]);
        if (!is_u(d, x, QS_DF_MAX_CALLS)) return "crypto_calls counts";
        n[i] = d->v[x].u;
    }
    if (n[0] != n[1] + n[2] + n[3] + n[4] || (any && (!is_u(d, any, QS_DF_MAX_CALLS) || d->v[any].u > n[4]))) return "crypto_calls sum";
    uint32_t l = qs_jv_get(d, b, "listed");
    uint64_t want = n[0] - n[3];
    if (!l || d->v[l].type != QS_JV_ARR || d->v[l].count > QS_DF_MAX_LISTED) return "crypto_calls list length";
    int64_t last = -1;
    uint32_t prev = 0;
    uint32_t e = d->v[ev].first; /* evidence is not in address order: searched from the start for each call */
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next) {
        uint32_t a = qs_jv_get(d, s, "rva"), p = qs_jv_get(d, s, "api"), g = qs_jv_get(d, s, "algorithm"), k = qs_jv_get(d, s, "key_bits"), w = qs_jv_get(d, s, "followed");
        int known = 0;
        for (uint32_t i = 0; qs_df_api_name(i); i++) known |= p && qs_jv_str_is(d, p, qs_df_api_name(i));
        if (d->v[s].type != QS_JV_OBJ || d->v[s].count != 3u + (g != 0) + (k != 0) + (w != 0) || (w && (d->v[w].type != QS_JV_TRUE || !(g || k))) || !known || !is_bool(d, qs_jv_get(d, s, "reachable")))
            return "crypto_calls item";
        if (!is_u(d, a, 0xFFFFFFFFu) || (int64_t)d->v[a].u < last || (k && (!is_u(d, k, 65535) || d->v[k].u < 128))) return "crypto_calls value";
        if ((int64_t)d->v[a].u == last) { /* another value for the same call: only algorithms, each once */
            uint32_t pg = qs_jv_get(d, prev, "algorithm"), pk = qs_jv_get(d, prev, "key_bits");
            if (!w || !g || !pg || !qs_jv_get(d, prev, "followed")) return "crypto_calls alternative";
            char x[32];
            qs_jv_str_copy(d, g, x, sizeof x);
            if (qs_jv_str_is(d, pg, x) && (pk ? d->v[pk].u : 0) == (k ? d->v[k].u : 0)) return "crypto_calls alternative";
        } else got[g ? 0 : k ? 1 : 2]++;
        last = (int64_t)d->v[a].u, prev = s;
        if (!g) continue;
        int alg = 0, found = 0;
        for (uint32_t i = 1; i < QS_ALG_COUNT_; i++) alg |= qs_jv_str_is(d, g, qs_algorithm_name(i));
        if (!alg) return "crypto_calls algorithm";
        for (uint32_t x = e; x && !found; x = d->v[x].next) {
            uint32_t loc = qs_jv_get(d, x, "location"), r = loc ? qs_jv_get(d, loc, "rva") : 0;
            found = r && d->v[r].type == QS_JV_INT && d->v[r].u == d->v[a].u && qs_jv_str_is(d, qs_jv_get(d, x, "kind"), "CALL_ARGUMENT");
        }
        if (!found) return "crypto_calls without evidence";
    }
    if (got[0] > n[1] || got[1] > n[2] || got[2] > n[4] || (d->v[l].count < QS_DF_MAX_LISTED && (got[0] != n[1] || got[1] != n[2] || got[0] + got[1] + got[2] != want)))
        return "crypto_calls counts and list";
    v->calls = b;
    return NULL;
}

/* SPEC D38 */
static const char *check_unpacked(const qs_jv *d, uint32_t u, uint32_t canon) {
    static const char *const methods[] = {"NRV2B", "NRV2D", "NRV2E", "LZMA"};
    static const char *const stops[] = {"UNKNOWN_API", "EXIT", "LIMIT", "UNSUPPORTED_INSTRUCTION", "BAD_MEMORY", "TRAP"};
    int emu = d->v[u].type == QS_JV_OBJ && qs_jv_str_is(d, qs_jv_get(d, u, "method"), "EMULATION"); /* SPEC D39 */
    if (d->v[u].type != QS_JV_OBJ || d->v[u].count != (emu ? 8u : 6u) || !qs_jv_str_is(d, qs_jv_get(d, u, "packer"), emu ? "UNKNOWN" : "UPX"))
        return "unpacked members";
    uint32_t fv = qs_jv_get(d, u, "format_version"), sz = qs_jv_get(d, u, "size"), h = qs_jv_get(d, u, "sha256");
    if (emu) {
        uint32_t la = qs_jv_get(d, u, "layers"), er = qs_jv_get(d, u, "entry_rva"), cv = qs_jv_get(d, canon, "coverage"), part = 0;
        if (!is_u(d, la, UINT32_MAX) || !is_u(d, er, UINT32_MAX) || (d->v[la].u == 0) != (d->v[er].u == 0) || /* 0 and 0: the program was never reached */
            !is_u(d, qs_jv_get(d, u, "instructions"), UINT64_MAX) || !one_of(d, qs_jv_get(d, u, "stop"), stops, 6))
            return "unpacked emulation";
        for (uint32_t x = cv && d->v[cv].type == QS_JV_ARR ? d->v[cv].first : 0; x; x = d->v[x].next)
            part |= qs_jv_str_is(d, qs_jv_get(d, x, "stage"), "PACKING") && qs_jv_str_is(d, qs_jv_get(d, x, "status"), "PARTIAL");
        if (!part) return "emulated image not reported as partial"; /* completeness cannot be shown */
    } else if (!is_u(d, fv, 14) || d->v[fv].u < 12 || !one_of(d, qs_jv_get(d, u, "method"), methods, 4) ||
               !is_bool(d, qs_jv_get(d, u, "signature_dropped"))) {
        return "unpacked format";
    }
    if (!is_u(d, sz, QS_UPX_MAX_IMAGE) || d->v[sz].u == 0) return "unpacked size";
    char hex[80];
    if (!h || d->v[h].type != QS_JV_STR) return "unpacked sha256";
    qs_jv_str_copy(d, h, hex, sizeof hex);
    if (strlen(hex) != 64 || strspn(hex, "0123456789abcdef") != 64) return "unpacked sha256";
    uint32_t in = qs_jv_get(d, canon, "input");
    return in && d->v[in].type == QS_JV_OBJ ? NULL : "unpacked without input";
}

/* SPEC D27: geometry from the input size; per bin, classes add up to the bin length, other counts
   fit in it; evidence counts are recomputed from the canonical evidence and findings */
static const char *check_heatmap(const qs_jv *d, uint32_t hm, uint32_t canon) {
    static const char *const cls[5] = {"certificate", "header", "code", "data", "other"};
    static const char *const cnts[5] = {"decoded", "unanalyzed", "evidence", "finding_evidence", "supported_evidence"};
    if (d->v[hm].type != QS_JV_OBJ || d->v[hm].count != 10) return "heatmap members";
    uint32_t un = qs_jv_get(d, canon, "unpacked"); /* SPEC D38: then the map is of the unpacked image */
    uint32_t sz = qs_jv_get(d, un ? un : qs_jv_get(d, canon, "input"), "size");
    if (!sz || d->v[sz].type != QS_JV_INT || d->v[sz].neg) return "heatmap needs input.size";
    uint64_t size = d->v[sz].u, bs = qs_heat_bin_size(size);
    uint32_t nb = qs_heat_bin_count(size);
    uint32_t fs = qs_jv_get(d, hm, "file_size"), bz = qs_jv_get(d, hm, "bin_size"), bn = qs_jv_get(d, hm, "bins");
    if (!is_u(d, fs, UINT64_MAX) || d->v[fs].u != size || !is_u(d, bz, UINT64_MAX) || d->v[bz].u != bs ||
        !is_u(d, bn, UINT32_MAX) || d->v[bn].u != nb)
        return "heatmap geometry";
    uint32_t cd = qs_jv_get(d, hm, "code_decoded");
    if (!is_bool(d, cd)) return "heatmap.code_decoded";
    uint32_t cl = qs_jv_get(d, hm, "classes");
    if (!cl || d->v[cl].type != QS_JV_OBJ || d->v[cl].count != 5) return "heatmap.classes";
    uint32_t a[10];
    for (int k = 0; k < 10; k++) {
        a[k] = k < 5 ? qs_jv_get(d, cl, cls[k]) : qs_jv_get(d, hm, cnts[k - 5]);
        if (!a[k] || d->v[a[k]].type != QS_JV_ARR || d->v[a[k]].count != nb) return "heatmap array length";
        a[k] = d->v[a[k]].first;
    }
    uint64_t *want = (uint64_t *)calloc((size_t)nb * 3 + 1, sizeof *want); /* evidence, finding, supported */
    uint32_t nev = 0, evs = qs_jv_get(d, canon, "evidence"), fds = qs_jv_get(d, canon, "findings");
    nev = evs ? d->v[evs].count : 0;
    uint8_t *cited = (uint8_t *)calloc((size_t)nev + 1, 1);
    const char *err = NULL;
    if (!want || !cited) { err = "heatmap: out of memory"; goto out; }
    for (uint32_t f = fds ? d->v[fds].first : 0; f; f = d->v[f].next) {
        int sup = qs_jv_str_is(d, qs_jv_get(d, f, "outcome"), "SUPPORTED");
        uint32_t el = qs_jv_get(d, f, "evidence");
        for (uint32_t e = el ? d->v[el].first : 0; e; e = d->v[e].next)
            if (d->v[e].type == QS_JV_INT && d->v[e].u < nev) cited[d->v[e].u] = (uint8_t)(sup ? 2 : cited[d->v[e].u] ? cited[d->v[e].u] : 1);
    }
    uint32_t idx = 0;
    for (uint32_t e = evs ? d->v[evs].first : 0; e; e = d->v[e].next, idx++) {
        uint32_t fo = qs_jv_get(d, qs_jv_get(d, e, "location"), "file_offset");
        if (!fo || d->v[fo].type != QS_JV_INT || d->v[fo].u >= size) continue;
        uint64_t b = d->v[fo].u / bs;
        want[b]++;
        if (cited[idx]) want[nb + b]++;
        if (cited[idx] == 2) want[2 * (size_t)nb + b]++;
    }
    for (uint32_t b = 0; b < nb && !err; b++) {
        uint64_t len = size - (uint64_t)b * bs < bs ? size - (uint64_t)b * bs : bs, sum = 0;
        for (int k = 0; k < 10; k++) {
            uint32_t n = a[k];
            /* k >= 7 counts evidence: several items may start at one byte */
            if (d->v[n].type != QS_JV_INT || d->v[n].neg || (k < 7 && d->v[n].u > len)) { err = "heatmap value"; break; }
            if (k < 5) sum += d->v[n].u;
            if (k == 5 && d->v[n].u && d->v[cd].type != QS_JV_TRUE) { err = "heatmap decoded without code analysis"; break; }
            if (k >= 7 && d->v[n].u != want[(size_t)(k - 7) * nb + b]) { err = "heatmap evidence count"; break; }
            a[k] = d->v[n].next;
        }
        if (!err && sum != len) err = "heatmap classes do not add up to the bin length";
    }
out:
    free(want);
    free(cited);
    return err;
}

static const char *check_call_graph(const qs_jv *d, uint32_t cg, qs_report_view *v) {
    if (d->v[cg].type != QS_JV_OBJ) return "call_graph type";
    if (!is_bool(d, qs_jv_get(d, cg, "complete"))) return "call_graph.complete";
    uint32_t st = qs_jv_get(d, cg, "stats");
    if (!st || d->v[st].type != QS_JV_OBJ) return "call_graph.stats";
    for (uint32_t s = d->v[st].first; s; s = d->v[s].next)
        if (!(d->v[s].type == QS_JV_INT && !d->v[s].neg) && !is_bool(d, s)) return "call_graph.stats value";
    uint32_t omitted = qs_jv_get(d, st, "lists_omitted");
    if (!is_bool(d, omitted)) return "call_graph.stats.lists_omitted";
    uint32_t fn = qs_jv_get(d, cg, "functions"), im = qs_jv_get(d, cg, "imports"), ed = qs_jv_get(d, cg, "edges");
    uint32_t xp = qs_jv_get(d, cg, "exposure_paths");
    if (d->v[omitted].type == QS_JV_TRUE)
        return (fn || im || ed || xp) ? "call_graph lists present though omitted" : NULL;
    if (!fn || d->v[fn].type != QS_JV_ARR || !im || d->v[im].type != QS_JV_ARR || !ed || d->v[ed].type != QS_JV_ARR)
        return "call_graph lists";
    if (d->v[fn].count > QS_CG_MAX_FUNCS || d->v[ed].count > QS_CG_MAX_EDGES) return "call_graph too large";
    uint32_t *rvas = (uint32_t *)malloc(((size_t)d->v[fn].count + 1) * sizeof *rvas);
    if (!rvas) return "call_graph: out of memory";
    const char *w = check_functions_edges(d, fn, im, ed, xp, v, rvas);
    free(rvas);
    return w;
}

static int has_func(const uint32_t *rvas, uint32_t n, uint64_t x) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (rvas[mid] < x) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && rvas[lo] == x;
}

static const char *check_functions_edges(const qs_jv *d, uint32_t fn, uint32_t im, uint32_t ed, uint32_t xp,
                                         qs_report_view *v, uint32_t *rvas) {
    static const char *const kinds[] = {"CALL", "TAIL_JMP", "IMPORT_CALL", "IMPORT_JMP"};
    static const char *const roots[] = {"ENTRY",         "EXPORT",           "TLS",           "PDATA", "CALL_TARGET",
                                        "ADDRESS_TAKEN", "TAIL_CALL_TARGET", "UNWIND_HANDLER"};
    uint64_t prev = 0;
    int first = 1;
    for (uint32_t s = d->v[fn].first; s; s = d->v[s].next) {
        uint32_t r = qs_jv_get(d, s, "rva"), nm = qs_jv_get(d, s, "name"), ro = qs_jv_get(d, s, "roots");
        if (!is_u(d, r, 0xFFFFFFFFu) || (!first && d->v[r].u <= prev)) return "call_graph function rva (sorted, unique)";
        if (!nm || (d->v[nm].type != QS_JV_STR && d->v[nm].type != QS_JV_NULL)) return "call_graph function name";
        if (!ro || d->v[ro].type != QS_JV_ARR) return "call_graph function roots";
        for (uint32_t k = d->v[ro].first; k; k = d->v[k].next)
            if (!one_of(d, k, roots, 8)) return "call_graph function root";
        uint32_t xn = qs_jv_get(d, s, "export_names");
        if (!xn || d->v[xn].type != QS_JV_ARR) return "call_graph function export_names";
        for (uint32_t k = d->v[xn].first; k; k = d->v[k].next)
            if (d->v[k].type != QS_JV_STR) return "call_graph function export name";
        uint32_t re = qs_jv_get(d, s, "reachable");
        if (!is_bool(d, re)) return "call_graph function reachable";
        if (d->v[re].type == QS_JV_TRUE) v->cg_reachable++;
        prev = d->v[r].u, first = 0;
        rvas[v->cg_functions++] = (uint32_t)d->v[r].u;
    }
    uint32_t fw = qs_jv_get(d, qs_jv_get(d, 0, "call_graph"), "forwarders");
    if (!fw || d->v[fw].type != QS_JV_ARR) return "call_graph.forwarders";
    for (uint32_t s = d->v[fw].first; s; s = d->v[s].next)
        if (d->v[qs_jv_get(d, s, "name")].type != QS_JV_STR || d->v[qs_jv_get(d, s, "target")].type != QS_JV_STR ||
            !qs_jv_get(d, s, "name") || !qs_jv_get(d, s, "target"))
            return "call_graph forwarder";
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
        if (!has_func(rvas, v->cg_functions, d->v[ca].u) || (!imp && !has_func(rvas, v->cg_functions, d->v[ce].u)))
            return "call_graph edge names an unlisted function";
        v->cg_edges++;
    }
    /* SPEC D25: exposure paths name findings, listed functions and path steps from a root */
    static const char *const sk[] = {"CODE_REFERENCE", "IMMEDIATE", "DATA_POINTER"};
    static const char *const via[] = {"ROOT", "CALL", "TAIL_JMP"};
    if (!xp || d->v[xp].type != QS_JV_ARR) return "call_graph.exposure_paths";
    for (uint32_t x = d->v[xp].first; x; x = d->v[x].next) {
        if (!is_u(d, qs_jv_get(d, x, "finding"), v->n_findings ? v->n_findings - 1u : 0u) || v->n_findings == 0)
            return "exposure finding";
        uint32_t al = qs_jv_get(d, x, "algorithm"), tot = qs_jv_get(d, x, "sinks_total"),
                 rs = qs_jv_get(d, x, "reachable_sinks"), sl = qs_jv_get(d, x, "sinks");
        if (!al || d->v[al].type != QS_JV_STR || !is_u(d, tot, 0xFFFFFFFFu) || !is_u(d, rs, d->v[tot].u) || !sl ||
            d->v[sl].type != QS_JV_ARR || d->v[sl].count > QS_CG_MAX_SINKS_PER_FINDING || d->v[sl].count > d->v[tot].u)
            return "exposure fields";
        uint32_t sf = qs_jv_get(d, x, "sink_functions");
        if (!sf || d->v[sf].type != QS_JV_ARR || d->v[sf].count > d->v[tot].u) return "exposure sink_functions";
        uint64_t pv = 0;
        int f0 = 1;
        for (uint32_t q = d->v[sf].first; q; q = d->v[q].next) {
            if (!is_u(d, q, 0xFFFFFFFFu) || !has_func(rvas, v->cg_functions, d->v[q].u) || (!f0 && d->v[q].u <= pv))
                return "exposure sink_functions entry";
            pv = d->v[q].u, f0 = 0;
        }
        /* SPEC D28: roots that reach a sink function; a root reaching one makes a sink reachable */
        uint32_t rft = qs_jv_get(d, x, "reached_from_total"), rf = qs_jv_get(d, x, "reached_from");
        if (!is_u(d, rft, 0xFFFFFFFFu) || !rf || d->v[rf].type != QS_JV_ARR ||
            d->v[rf].count != (d->v[rft].u < QS_CG_MAX_REACHED_FROM ? d->v[rft].u : QS_CG_MAX_REACHED_FROM))
            return "exposure reached_from";
        if ((d->v[rft].u == 0) != (d->v[rs].u == 0)) return "exposure reached_from disagrees with reachable_sinks";
        for (uint32_t q = d->v[rf].first; q; q = d->v[q].next)
            if (d->v[q].type != QS_JV_STR) return "exposure reached_from name";
        for (uint32_t s = d->v[sl].first; s; s = d->v[s].next) {
            uint32_t f = qs_jv_get(d, s, "function"), p = qs_jv_get(d, s, "path"), pt = qs_jv_get(d, s, "path_truncated");
            if (!is_u(d, qs_jv_get(d, s, "evidence"), 0xFFFFFFFFu) || !one_of(d, qs_jv_get(d, s, "kind"), sk, 3) ||
                !is_u(d, qs_jv_get(d, s, "site"), 0xFFFFFFFFu) || !is_bool(d, pt) || !f || !p)
                return "exposure sink fields";
            if (d->v[f].type != QS_JV_NULL && !(is_u(d, f, 0xFFFFFFFFu) && has_func(rvas, v->cg_functions, d->v[f].u)))
                return "exposure sink function";
            if (d->v[p].type == QS_JV_NULL) continue;
            if (d->v[p].type != QS_JV_ARR || d->v[p].count == 0 || d->v[p].count > QS_CG_MAX_PATH ||
                d->v[f].type == QS_JV_NULL)
                return "exposure path";
            uint32_t step = 0, last = 0;
            for (uint32_t q = d->v[p].first; q; q = d->v[q].next, step++) {
                uint32_t r = qs_jv_get(d, q, "rva"), vv = qs_jv_get(d, q, "via"), nm = qs_jv_get(d, q, "name");
                if (!is_u(d, r, 0xFFFFFFFFu) || !has_func(rvas, v->cg_functions, d->v[r].u) || !one_of(d, vv, via, 3) ||
                    !nm || (d->v[nm].type != QS_JV_STR && d->v[nm].type != QS_JV_NULL))
                    return "exposure path step";
                /* only the first step may be the ROOT (unless the path was cut before reaching it) */
                if ((step == 0) != qs_jv_str_is(d, vv, "ROOT") && !(step == 0 && d->v[pt].type == QS_JV_TRUE))
                    return "exposure path ROOT step";
                last = r;
            }
            if (d->v[last].u != d->v[f].u) return "exposure path does not end at the sink's function";
        }
    }
    return NULL;
}

int qs_report_check(const char *json, size_t len, qs_report_view *v, const char **why);

static int check_impl(const char *json, size_t len, qs_report_view *v, const char **why, int saved) {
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
    uint32_t cgn = qs_jv_get(d, 0, "call_graph"), hmn = qs_jv_get(d, 0, "heatmap");
    uint32_t rmn = saved ? qs_jv_get(d, 0, "run_metadata") : 0;
    uint32_t pqn = saved ? qs_jv_get(d, 0, "pqc_assessment") : 0; /* SPEC D30: optional, saved reports only */
    if (saved && (!rmn || d->v[rmn].type != QS_JV_OBJ)) FAIL("saved report without run_metadata");
    if (d->v[0].type != QS_JV_OBJ || d->v[0].count != 2u + (cgn != 0) + (hmn != 0) + (rmn != 0) + (pqn != 0))
        FAIL("root must hold schema, canonical and optionally call_graph and heatmap");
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
    uint32_t unn = qs_jv_get(d, c, "unpacked");
    if (unn) {
        const char *w = check_unpacked(d, unn, c);
        if (w) FAIL(w);
        v->unpacked = unn;
    }
    uint32_t pqs = qs_jv_get(d, c, "post_quantum");
    if (pqs) {
        const char *w = check_pq(d, pqs, qs_jv_get(d, c, "findings"), v);
        if (w) FAIL(w);
    }
    uint32_t prn = qs_jv_get(d, c, "protocols");
    if (prn) {
        const char *w = check_protocols(d, prn, v);
        if (w) FAIL(w);
    }
    uint32_t dcn = qs_jv_get(d, c, "crypto_calls");
    if (dcn) {
        const char *w = check_calls(d, dcn, ev, v);
        if (w) FAIL(w);
    }
    uint32_t iln = qs_jv_get(d, c, "managed_code");
    if (iln) {
        const char *w = check_il(d, iln, ev, v);
        if (w) FAIL(w);
    }
    uint32_t lib = qs_jv_get(d, c, "crypto_libraries"); /* SPEC D57 */
    if (lib) {
        if (d->v[lib].type != QS_JV_ARR || !d->v[lib].count || d->v[lib].count > QS_LIBVER_MAX) FAIL("crypto_libraries");
        for (uint32_t s = d->v[lib].first; s; s = d->v[s].next) {
            uint32_t nm = qs_jv_get(d, s, "library"), ve = qs_jv_get(d, s, "version"), pb = qs_jv_get(d, s, "post_quantum"), ps = qs_jv_get(d, s, "post_quantum_since");
            qs_libver x = {0};
            for (uint8_t k = 1; k < QS_LIB_COUNT_; k++)
                if (qs_jv_str_is(d, nm, qs_libver_name(k))) x.lib = k;
            if (!x.lib || !ve || d->v[ve].type != QS_JV_STR || !d->v[ve].len || d->v[ve].len >= sizeof x.version || !is_u(d, qs_jv_get(d, s, "file_offset"), UINT64_MAX)) FAIL("crypto_libraries item");
            qs_jv_str_copy(d, ve, x.version, sizeof x.version);
            for (const char *q = x.version; *q; q++)
                if (!(*q == '.' || (*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'z'))) FAIL("crypto_libraries version");
            int has;
            const char *since = qs_libver_pq_since(&x, &has);
            if (since ? !qs_jv_str_is(d, ps, since) || !is_bool(d, pb) || (d->v[pb].type == QS_JV_TRUE) != has : ps || pb) FAIL("crypto_libraries post_quantum");
        }
        v->libs = lib;
    }
    uint32_t ff = qs_jv_get(d, c, "file_format"); /* SPEC D56 */
    if (!ff && qs_jv_get(d, c, "java_code")) FAIL("java_code outside an archive");
    if (ff) {
        static const char *const fmt[] = {"KEY_FILE", "ELF", "ARCHIVE", "MACHO"};
        uint32_t pe = qs_jv_get(d, c, "pe");
        if (!one_of(d, ff, fmt, 4) || !pe || d->v[pe].type != QS_JV_NULL || (qs_jv_get(d, c, "bignum_code") && !qs_jv_str_is(d, ff, "ELF") && !qs_jv_str_is(d, ff, "MACHO")) || unn) FAIL("file_format");
        uint32_t jv = qs_jv_get(d, c, "java_code");
        if (jv ? !qs_jv_str_is(d, ff, "ARCHIVE") : qs_jv_str_is(d, ff, "ARCHIVE") && (v->n_evidence || v->n_findings)) FAIL("java_code and file_format");
        if (jv) {
            const char *w = check_java(d, jv, qs_jv_get(d, c, "evidence"), v);
            if (w) FAIL(w);
        }
    }
    uint32_t bnn = qs_jv_get(d, c, "bignum_code");
    if (bnn) {
        const char *w = check_bignum(d, bnn, v);
        if (w) FAIL(w);
    }
    if (hmn) { /* SPEC D27 */
        const char *w = check_heatmap(d, hmn, c);
        if (w) FAIL(w);
        v->heatmap = hmn;
    }
    if (cgn) { /* after the findings: exposure paths name them */
        const char *w = check_call_graph(d, cgn, v);
        if (w) FAIL(w);
        v->call_graph = cgn;
    }
    if (pqn) { /* a pure function of canonical: recompute it and require the same bytes */
        qs_json pj;
        qs_json_init(&pj, 0, 0);
        int same = qs_pqc_write(&pj, d, c) == QS_RC_OK && qs_json_finish(&pj) == QS_RC_OK &&
                   pj.len == d->v[pqn].len && memcmp(pj.buf, d->text + d->v[pqn].off, pj.len) == 0;
        qs_json_free(&pj);
        if (!same) FAIL("pqc_assessment differs from the one computed from the findings");
    }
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

int qs_report_check(const char *json, size_t len, qs_report_view *v, const char **why) {
    return check_impl(json, len, v, why, 0);
}
int qs_report_check_saved(const char *json, size_t len, qs_report_view *v, const char **why) {
    return check_impl(json, len, v, why, 1);
}
