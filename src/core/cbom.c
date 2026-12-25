/* See cbom.h. Every value copied from the report is type-checked here; strings are re-emitted
 * exactly as the report spelled them (the report writer escapes to ASCII, and jsonv has checked
 * the escapes), so nothing from the scanned file is reinterpreted. */
#include "qs/analyze.h"
#include "qs/pqc.h"
#include "qs/cbom.h"
#include "qs/jsonv.h"
#include "qs/pe.h"
#include "qs/protocol.h"
#include "qs/report.h"

#include <stdio.h>
#include <string.h>

/* Algorithm token (report schema enum) -> CycloneDX primitive, and whether NIST IR 8547
 * (October 2026) or OMB M-26-15 (June 2026) counts the family as quantum-vulnerable. Sources: docs/sources.md §11.
 * RSA and EC_UNSPECIFIED stay "unknown": the evidence does not say signature or key transport. */
static const struct alg_map {
    const char *alg, *primitive, *ir8547;
} ALGS[] = {
    {"RSA", "unknown", "NIST IR 8547 (Oct 2026) Table 2 (RSA) and Table 4 (RSA)"},
    {"FFDH", "key-agree", "NIST IR 8547 (Oct 2026) Table 4 (Finite Field DH and MQV)"},
    {"ECDH", "key-agree", "NIST IR 8547 (Oct 2026) Table 4 (Elliptic Curve DH and MQV)"},
    {"ECDSA", "signature", "NIST IR 8547 (Oct 2026) Table 2 (ECDSA)"},
    {"EC_UNSPECIFIED", "unknown", "NIST IR 8547 (Oct 2026) Table 2 (ECDSA) and Table 4 (Elliptic Curve DH and MQV)"},
    {"X25519", "key-agree", "OMB M-26-15 (June 2026) Appendix A Sec. 2 (asymmetric algorithms not named there or known to be resistant); not named in NIST IR 8547"},
    {"ED25519", "signature", "NIST IR 8547 (Oct 2026) Table 2 (EdDSA; Sec. 2.1.1: FIPS 186 adopts RFC 8032 EdDSA, of which Ed25519 is the edwards25519 instance)"},
    {"DSA", "signature", "OMB M-26-15 (June 2026) Appendix A Sec. 2 (DSA); not named in NIST IR 8547"},
    {"CURVE25519_UNSPECIFIED", "unknown", "OMB M-26-15 (June 2026) Appendix A Sec. 2 (X25519 or Ed25519: both are asymmetric and not resistant)"},
    {"X448", "key-agree", "OMB M-26-15 (June 2026) Appendix A Sec. 2 (asymmetric algorithms not named there or known to be resistant); not named in NIST IR 8547"},
    {"ED448", "signature", "NIST IR 8547 (Oct 2026) Table 2 (EdDSA; Sec. 2.1.1: FIPS 186 adopts RFC 8032 EdDSA, of which Ed448 is the edwards448 instance)"},
};

static const char *const OUTCOME_TEXT[][2] = {
    {"SUPPORTED", "SUPPORTED: the evidence meets the rule for this finding."},
    {"UNRESOLVED", "UNRESOLVED: evidence was found, but it does not establish that the program uses this algorithm."},
    {"CONFLICTED", "CONFLICTED: the evidence disagrees with itself; no conclusion is drawn."},
};

typedef struct ctx {
    const qs_jv *d;
    qs_json *j;
    uint32_t file;     /* SPEC D67: number of the file in the CBOM of a whole scan, else 0 */
    uint32_t max_occ;
} ctx;

/* bom-ref: unique in the document */
static void make_ref(const ctx *c, char *ref, size_t cap, const char *what, unsigned long long id) {
    if (c->file) snprintf(ref, cap, "qs-file-%u-%s-%llu", c->file, what, id);
    else snprintf(ref, cap, "qs-%s-%llu", what, id);
}

static int is_type(const qs_jv *d, uint32_t n, int t) { return n != 0 && d->v[n].type == t; }

/* Re-emits a string node with its original quotes and escapes. */
static void raw_str(ctx *c, uint32_t n) { qs_json_raw(c->j, c->d->text + c->d->v[n].off - 1, c->d->v[n].len + 2); }

static void kraw_str(ctx *c, const char *key, uint32_t n) {
    if (!is_type(c->d, n, QS_JV_STR)) return;
    qs_json_key(c->j, key);
    raw_str(c, n);
}

static void prop(ctx *c, const char *name, const char *value) {
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "name", name);
    qs_json_kstr(c->j, "value", value);
    qs_json_obj_end(c->j);
}

static void prop_node(ctx *c, const char *name, uint32_t n) {
    if (is_type(c->d, n, QS_JV_STR)) {
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "name", name);
        qs_json_key(c->j, "value");
        raw_str(c, n);
        qs_json_obj_end(c->j);
    } else if (is_type(c->d, n, QS_JV_INT)) {
        char b[32];
        snprintf(b, sizeof b, "%s%llu", c->d->v[n].neg ? "-" : "", (unsigned long long)c->d->v[n].u);
        prop(c, name, b);
    } else if (is_type(c->d, n, QS_JV_TRUE) || is_type(c->d, n, QS_JV_FALSE)) {
        prop(c, name, c->d->v[n].type == QS_JV_TRUE ? "true" : "false");
    }
}

static void prop_u64(ctx *c, const char *name, uint64_t v) {
    char b[32];
    snprintf(b, sizeof b, "%llu", (unsigned long long)v);
    prop(c, name, b);
}

/* Decodes a jsonv string (escapes as checked by jsonv) into bytes; returns the length. */
static size_t unescape(const qs_jv *d, uint32_t n, char *out, size_t cap) {
    const char *s = d->text + d->v[n].off;
    size_t len = d->v[n].len, o = 0;
    unsigned hi = 0; /* first half of a surrogate pair */
    for (size_t i = 0; i < len && o + 4 < cap; i++) {
        char ch = s[i];
        if (ch == '\\' && i + 1 < len) {
            char e = s[++i];
            if (e == 'u' && i + 4 < len) {
                unsigned v = 0;
                for (int k = 1; k <= 4; k++) {
                    char h = s[i + k];
                    v = v * 16 + (unsigned)(h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : 0);
                }
                i += 4;
                if (v >= 0xD800 && v < 0xDC00) { hi = v; continue; }
                if (v >= 0xDC00 && v < 0xE000) v = hi ? 0x10000 + ((hi - 0xD800) << 10) + (v - 0xDC00) : '?';
                hi = 0;
                if (v >= 0x80) { /* to UTF-8 */
                    int k = v < 0x800 ? 1 : v < 0x10000 ? 2 : 3;
                    out[o++] = (char)((k == 1 ? 0xC0u : k == 2 ? 0xE0u : 0xF0u) | v >> (6 * k));
                    while (k--) out[o++] = (char)(0x80 | (v >> (6 * k) & 0x3F));
                    continue;
                }
                ch = (char)v;
            } else {
                ch = e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e == 'b' ? '\b' : e == 'f' ? '\f' : e;
            }
        }
        out[o++] = ch;
    }
    out[o] = 0;
    return o;
}

static int is_hex64(const qs_jv *d, uint32_t n) {
    if (!is_type(d, n, QS_JV_STR) || d->v[n].len != 64) return 0;
    for (uint32_t i = 0; i < 64; i++) {
        char h = d->text[d->v[n].off + i];
        if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f'))) return 0;
    }
    return 1;
}

/* Evidence item with the given id, or 0. */
static uint32_t find_evidence(const qs_jv *d, uint32_t ev_arr, uint64_t id) {
    for (uint32_t x = ev_arr ? d->v[ev_arr].first : 0; x; x = d->v[x].next) {
        uint32_t i = qs_jv_get(d, x, "id");
        if (is_type(d, i, QS_JV_INT) && !d->v[i].neg && d->v[i].u == id) return x;
    }
    return 0;
}

static void occurrence(ctx *c, uint32_t e, const char *file_name) {
    const qs_jv *d = c->d;
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "location", file_name);
    uint32_t loc = qs_jv_get(d, e, "location"), fo = loc ? qs_jv_get(d, loc, "file_offset") : 0;
    if (is_type(d, fo, QS_JV_INT) && !d->v[fo].neg) qs_json_ku64(c->j, "offset", d->v[fo].u);
    uint32_t text = qs_jv_get(d, e, "text"), kind = qs_jv_get(d, e, "kind");
    /* KEY_MATERIAL never carries text (report_check principle 10); repeated here */
    if (!qs_jv_str_is(d, kind, "KEY_MATERIAL")) kraw_str(c, "symbol", text);
    /* additionalContext: enum-only fields, so the string is plain ASCII with nothing to escape */
    char ctxt[200] = "", k[24] = "?", st[16] = "?";
    if (is_type(d, kind, QS_JV_STR)) qs_jv_str_copy(d, kind, k, sizeof k);
    uint32_t sn = qs_jv_get(d, e, "strength");
    if (is_type(d, sn, QS_JV_STR)) qs_jv_str_copy(d, sn, st, sizeof st);
    uint32_t rule = qs_jv_get(d, e, "rule"), rid = rule ? qs_jv_get(d, rule, "id") : 0;
    unsigned long long rv = is_type(d, rid, QS_JV_INT) ? (unsigned long long)d->v[rid].u : 0ull;
    int w = snprintf(ctxt, sizeof ctxt, "evidence kind=%s strength=%s rule=%llu", k, st, rv);
    uint32_t fl = qs_jv_get(d, e, "flags");
    for (uint32_t f = is_type(d, fl, QS_JV_ARR) ? d->v[fl].first : 0; f && w > 0 && (size_t)w < sizeof ctxt; f = d->v[f].next) {
        char fv[24];
        if (!is_type(d, f, QS_JV_STR)) continue;
        qs_jv_str_copy(d, f, fv, sizeof fv);
        w += snprintf(ctxt + w, sizeof ctxt - (size_t)w, " %s", fv);
    }
    qs_json_kstr(c->j, "additionalContext", ctxt);
    qs_json_obj_end(c->j);
}

static void component(ctx *c, uint32_t f, uint32_t ev_arr, const char *file_name) {
    const qs_jv *d = c->d;
    uint32_t id = qs_jv_get(d, f, "id"), alg = qs_jv_get(d, f, "algorithm"), oc = qs_jv_get(d, f, "outcome");
    char ref[48], a[24], o[16] = "", ac[24] = "?", desc[400];
    unsigned long long fid = is_type(d, id, QS_JV_INT) ? (unsigned long long)d->v[id].u : 0ull;
    make_ref(c, ref, sizeof ref, "finding", fid);
    qs_jv_str_copy(d, alg, a, sizeof a);
    qs_jv_str_copy(d, oc, o, sizeof o);
    uint32_t acn = qs_jv_get(d, f, "asset_class");
    if (is_type(d, acn, QS_JV_STR)) qs_jv_str_copy(d, acn, ac, sizeof ac);
    const struct alg_map *m = NULL;
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++)
        if (strcmp(ALGS[i].alg, a) == 0) m = &ALGS[i];
    const char *otext = "outcome not recognised";
    for (size_t i = 0; i < sizeof OUTCOME_TEXT / sizeof OUTCOME_TEXT[0]; i++)
        if (strcmp(OUTCOME_TEXT[i][0], o) == 0) otext = OUTCOME_TEXT[i][1];
    snprintf(desc, sizeof desc, "%s finding (%s). %s", a, ac, otext);

    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "type", "cryptographic-asset");
    qs_json_kstr(c->j, "bom-ref", ref);
    qs_json_key(c->j, "name");
    raw_str(c, alg);
    qs_json_kstr(c->j, "description", desc);
    qs_json_key(c->j, "cryptoProperties");
    qs_json_obj_begin(c->j);
    uint32_t pn = qs_jv_get(d, f, "param"), rl = qs_jv_get(d, f, "rule"), ri = rl ? qs_jv_get(d, rl, "id") : 0;
    uint64_t key_bits = is_type(d, pn, QS_JV_INT) && !d->v[pn].neg ? d->v[pn].u : 0;
    int is_cert = strcmp(ac, "CERTIFICATE") == 0, is_key = strcmp(ac, "KEY_MATERIAL") == 0;
    qs_json_kstr(c->j, "assetType", is_cert ? "certificate" : is_key ? "related-crypto-material" : "algorithm");
    if (is_cert) { /* SPEC D36 */
        qs_json_key(c->j, "certificateProperties");
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "certificateFormat", "X.509");
        qs_json_obj_end(c->j);
    } else if (is_key) {
        qs_json_key(c->j, "relatedCryptoMaterialProperties");
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "type", is_type(d, ri, QS_JV_INT) && d->v[ri].u == QS_RULE_PRIVATE_KEY ? "private-key" : "public-key");
        if (key_bits) qs_json_ku64(c->j, "size", key_bits);
        qs_json_obj_end(c->j);
    } else {
    qs_json_key(c->j, "algorithmProperties");
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "primitive", m ? m->primitive : "unknown");
    /* only an IMPLEMENTATION finding is code inside it */
    if (strcmp(ac, "IMPLEMENTATION") == 0) {
        uint32_t mc = qs_jv_get(d, qs_jv_get(d, qs_jv_get(d, 0, "canonical"), "pe"), "machine");
        uint32_t em = qs_jv_get(d, qs_jv_get(d, 0, "canonical"), "elf_machine"); /* SPEC D56: EM_386, EM_X86_64 */
        uint32_t mm = qs_jv_get(d, qs_jv_get(d, 0, "canonical"), "macho_cpu"); /* SPEC D77 */
        uint64_t e = is_type(d, em, QS_JV_INT) ? d->v[em].u : 0, c2 = is_type(d, mm, QS_JV_INT) ? d->v[mm].u : 0;
        if (c2) e = c2 == 7 ? 3 : c2 == 0x01000007u ? 62 : c2 == 0x0100000Cu ? 183 : 1;
        int is32 = is_type(d, mc, QS_JV_INT) && d->v[mc].u == QS_PE_MACHINE_I386;
        qs_json_kstr(c->j, "implementationPlatform", (is_type(d, mc, QS_JV_INT) && d->v[mc].u == QS_PE_MACHINE_ARM64) || e == 183 ? "armv8-a" : is32 || e == 3 ? "x86_32" : e && e != 62 ? "other" : "x86_64");
    }
    if (m && m->ir8547) qs_json_ku64(c->j, "nistQuantumSecurityLevel", 0);
    { /* SPEC D30: curves the evidence names (pqc.h); the weakest one when there are several */
        qs_pqc_param pp[QS_PQC_MAX_PARAMS];
        uint32_t np = qs_pqc_params(d, qs_jv_get(d, 0, "canonical"), f, pp, QS_PQC_MAX_PARAMS), lo = UINT32_MAX;
        if (np == 1 && pp[0].curve) qs_json_kstr(c->j, "curve", pp[0].curve);
        for (uint32_t k = 0; k < np; k++)
            if (pp[k].bits < lo) lo = pp[k].bits;
        if (np) qs_json_ku64(c->j, "classicalSecurityLevel", lo);
    }
    qs_json_obj_end(c->j);
    }
    qs_json_obj_end(c->j);

    uint32_t evs = qs_jv_get(d, f, "evidence");
    uint32_t nev = is_type(d, evs, QS_JV_ARR) ? d->v[evs].count : 0, shown = 0, missing = 0;
    if (nev) {
        qs_json_key(c->j, "evidence");
        qs_json_obj_begin(c->j);
        qs_json_key(c->j, "occurrences");
        qs_json_arr_begin(c->j);
        for (uint32_t e = d->v[evs].first; e && shown < c->max_occ; e = d->v[e].next) {
            uint32_t x = is_type(d, e, QS_JV_INT) ? find_evidence(d, ev_arr, d->v[e].u) : 0;
            if (x == 0) {
                missing++;
                continue;
            }
            occurrence(c, x, file_name);
            shown++;
        }
        qs_json_arr_end(c->j);
        qs_json_obj_end(c->j);
    }

    qs_json_key(c->j, "properties");
    qs_json_arr_begin(c->j);
    prop_node(c, "quantumscan:finding_id", id);
    prop_node(c, "quantumscan:outcome", oc);
    prop_node(c, "quantumscan:asset_class", acn);
    if (key_bits) prop_u64(c, "quantumscan:key_bits", key_bits);
    prop_node(c, "quantumscan:strength", qs_jv_get(d, f, "strength"));
    prop_node(c, "quantumscan:reachability", qs_jv_get(d, f, "reachability"));
    prop_node(c, "quantumscan:runtime", qs_jv_get(d, f, "runtime"));
    uint32_t rule = qs_jv_get(d, f, "rule");
    if (is_type(d, rule, QS_JV_OBJ)) {
        prop_node(c, "quantumscan:rule_id", qs_jv_get(d, rule, "id"));
        prop_node(c, "quantumscan:rule_version", qs_jv_get(d, rule, "version"));
    }
    prop_u64(c, "quantumscan:evidence_count", nev);
    if (nev > shown) prop_u64(c, "quantumscan:occurrences_not_listed", nev - shown);
    if (missing) prop_u64(c, "quantumscan:evidence_ids_not_found", missing);
    if (m && m->ir8547) prop(c, "quantumscan:quantum_vulnerable_source", m->ir8547);
    else prop(c, "quantumscan:quantum_vulnerable_source", "not asserted: family not named in NIST IR 8547");
    qs_json_arr_end(c->j);
    qs_json_obj_end(c->j);
}

/* SPEC D44: one component per post-quantum parameter set named in the file, or one for the algorithm when none is.
 * Security categories: FIPS 203 Sec. 8, FIPS 204 Table 1, FIPS 205 Table 2. */
static void pq_component(ctx *c, uint32_t items, uint32_t s, uint32_t n, const char *file_name) {
    const qs_jv *d = c->d;
    char a[16], set[32] = "", x[32], ref[48], desc[300];
    uint32_t p = qs_jv_get(d, s, "parameter_set");
    qs_jv_str_copy(d, qs_jv_get(d, s, "algorithm"), a, sizeof a);
    if (p) qs_jv_str_copy(d, p, set, sizeof set);
    for (uint32_t t = d->v[items].first; t; t = d->v[t].next) {
        uint32_t q = qs_jv_get(d, t, "parameter_set");
        if (!qs_jv_str_is(d, qs_jv_get(d, t, "algorithm"), a)) continue;
        if (!p && q) return;
        if (t == s) { if (p) break; else continue; }
        if (q ? p && qs_jv_str_is(d, q, set) : !p && t < s) return; /* written already */
    }
    make_ref(c, ref, sizeof ref, "pq", n);
    snprintf(desc, sizeof desc, "Evidence of the post-quantum algorithm %s in the file. It is present; that the program uses it is not shown.", p ? set : a);
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "type", "cryptographic-asset");
    qs_json_kstr(c->j, "bom-ref", ref);
    qs_json_kstr(c->j, "name", p ? set : a);
    qs_json_kstr(c->j, "description", desc);
    qs_json_key(c->j, "cryptoProperties");
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "assetType", "algorithm");
    qs_json_key(c->j, "algorithmProperties");
    qs_json_obj_begin(c->j);
    qs_json_kstr(c->j, "primitive", strcmp(a, "ML-KEM") == 0 ? "kem" : "signature");
    if (p) {
        const char *num = set + strlen(a) + 1;
        if (strncmp(num, "SH", 2) == 0) num = strchr(num, '-') + 1;
        qs_json_kstr(c->j, "parameterSetIdentifier", set + strlen(a) + 1);
        static const struct { const char *n; int level; } L[] = {{"512", 1}, {"768", 3}, {"1024", 5}, {"44", 2}, {"65", 3}, {"87", 5}, {"128", 1}, {"192", 3}, {"256", 5}};
        for (size_t i = 0; i < sizeof L / sizeof L[0]; i++)
            if (strncmp(num, L[i].n, strlen(L[i].n)) == 0) { qs_json_ku64(c->j, "nistQuantumSecurityLevel", (uint64_t)L[i].level); break; }
    }
    qs_json_obj_end(c->j);
    qs_json_obj_end(c->j);
    qs_json_key(c->j, "evidence");
    qs_json_obj_begin(c->j);
    qs_json_key(c->j, "occurrences");
    qs_json_arr_begin(c->j);
    for (uint32_t t = s; t; t = d->v[t].next) {
        uint32_t q = qs_jv_get(d, t, "parameter_set"), o = qs_jv_get(d, t, "first_file_offset");
        if (!qs_jv_str_is(d, qs_jv_get(d, t, "algorithm"), a) || (p ? !q || !qs_jv_str_is(d, q, set) : q != 0)) continue;
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "location", file_name);
        if (is_type(d, o, QS_JV_INT) && !d->v[o].neg) qs_json_ku64(c->j, "offset", d->v[o].u);
        qs_jv_str_copy(d, qs_jv_get(d, t, "evidence"), x, sizeof x);
        qs_json_kstr(c->j, "additionalContext", x);
        qs_json_obj_end(c->j);
    }
    qs_json_arr_end(c->j);
    qs_json_obj_end(c->j);
    qs_json_obj_end(c->j);
}

/* SPEC D76: one asset for each protocol, with everything that shows it. write 0: only says whether there are any.
 * Checks of signatures are no protocol and are left out. */
static int protocol_components(ctx *c, uint32_t can, const char *file_name, int write) {
    static const struct { const char *protocol, *type, *text; } P[] = {
        {"TLS", "tls", "TLS (Transport Layer Security)"}, {"DTLS", "other", "DTLS (TLS over datagrams)"}, {"SSH", "ssh", "SSH (Secure Shell)"}, {"QUIC", "other", "QUIC, which uses TLS 1.3"},
        {"DTLS-SRTP", "other", "DTLS-SRTP (keys for media streams)"}, {"IKE", "ike", "IKE (Internet Key Exchange)"}, {"WireGuard", "other", "WireGuard"}};
    const qs_jv *d = c->d;
    uint32_t pr = qs_jv_get(d, can, "protocols"), l = pr ? qs_jv_get(d, pr, "items") : 0, ts = pr ? qs_jv_get(d, pr, "tls_cipher_suites") : 0, kx = pr ? qs_jv_get(d, pr, "ssh_key_exchange") : 0;
    int any = 0;
    for (uint32_t k = 0; pr && k < sizeof P / sizeof *P; k++) {
        uint32_t first = 0, n_ver = 0, names = k == 0 ? ts : k == 2 ? kx : 0;
        char ver[12] = "", x[64], ref[48], desc[256];
        for (uint32_t s = is_type(d, l, QS_JV_ARR) ? d->v[l].first : 0; s; s = d->v[s].next) {
            uint32_t v = qs_jv_get(d, s, "version");
            if (!qs_jv_str_is(d, qs_jv_get(d, s, "protocol"), P[k].protocol)) continue;
            if (!first) first = s;
            if (v && is_type(d, v, QS_JV_STR)) n_ver++, qs_jv_str_copy(d, v, ver, sizeof ver);
        }
        if (names && (!is_type(d, names, QS_JV_ARR) || !d->v[names].first)) names = 0;
        if (!first && !names) continue;
        any = 1;
        if (!write) break;
        make_ref(c, ref, sizeof ref, "pr", k);
        snprintf(desc, sizeof desc, first ? "%s: used or contained by this file. Which algorithms are used is agreed when the program runs and is not shown by the file."
                                          : "%s: only names of its cipher suites or key exchange methods stand in this file.", P[k].text);
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "type", "cryptographic-asset");
        qs_json_kstr(c->j, "bom-ref", ref);
        qs_json_kstr(c->j, "name", P[k].protocol);
        qs_json_kstr(c->j, "description", desc);
        qs_json_key(c->j, "cryptoProperties");
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "assetType", "protocol");
        qs_json_key(c->j, "protocolProperties");
        qs_json_obj_begin(c->j);
        qs_json_kstr(c->j, "type", P[k].type);
        if (n_ver == 1) qs_json_kstr(c->j, "version", ver);
        if (names && k == 0) {
            qs_json_key(c->j, "cipherSuites");
            qs_json_arr_begin(c->j);
            uint32_t i = 0;
            for (uint32_t s = d->v[names].first; s; s = d->v[s].next) {
                const char *n;
                uint16_t code = 0;
                while ((n = qs_pr_suite(i, &code, NULL)) != NULL && !qs_jv_str_is(d, s, n)) i++;
                if (!n) break;
                char hi[8], lo[8];
                snprintf(hi, sizeof hi, "0x%02X", code >> 8), snprintf(lo, sizeof lo, "0x%02X", code & 255);
                qs_json_obj_begin(c->j);
                qs_json_kstr(c->j, "name", n);
                qs_json_key(c->j, "identifiers");
                qs_json_arr_begin(c->j);
                qs_json_str(c->j, hi), qs_json_str(c->j, lo);
                qs_json_arr_end(c->j);
                qs_json_obj_end(c->j);
            }
            qs_json_arr_end(c->j);
        }
        qs_json_obj_end(c->j);
        qs_json_obj_end(c->j);
        if (first) {
            qs_json_key(c->j, "evidence");
            qs_json_obj_begin(c->j);
            qs_json_key(c->j, "occurrences");
            qs_json_arr_begin(c->j);
            for (uint32_t s = first; s; s = d->v[s].next) {
                if (!qs_jv_str_is(d, qs_jv_get(d, s, "protocol"), P[k].protocol)) continue;
                uint32_t o = qs_jv_get(d, s, "first_file_offset"), t = qs_jv_get(d, s, "through"), nm = qs_jv_get(d, s, "names");
                char what[200], one[64] = "", up[24];
                qs_jv_str_copy(d, qs_jv_get(d, s, "basis"), x, sizeof x);
                int n = snprintf(what, sizeof what, "%s", x);
                uint32_t vn = qs_jv_get(d, s, "version");
                if (vn) qs_jv_str_copy(d, vn, ver, sizeof ver), n += snprintf(what + n, sizeof what - (size_t)n, " version %s", ver);
                if (t) qs_jv_str_copy(d, t, x, sizeof x), n += snprintf(what + n, sizeof what - (size_t)n, " %s", x);
                if (nm && d->v[nm].first) qs_jv_str_copy(d, d->v[nm].first, one, sizeof one), n += snprintf(what + n, sizeof what - (size_t)n, " (%s)", one);
                qs_jv_str_copy(d, qs_jv_get(d, s, "update"), up, sizeof up);
                snprintf(what + n, sizeof what - (size_t)n, "; to change it: %s", up);
                qs_json_obj_begin(c->j);
                qs_json_kstr(c->j, "location", file_name);
                if (o && is_type(d, o, QS_JV_INT) && !d->v[o].neg) qs_json_ku64(c->j, "offset", d->v[o].u);
                qs_json_kstr(c->j, "additionalContext", what);
                qs_json_obj_end(c->j);
            }
            qs_json_arr_end(c->j);
            qs_json_obj_end(c->j);
        }
        if (names && k == 2) {
            qs_json_key(c->j, "properties");
            qs_json_arr_begin(c->j);
            for (uint32_t s = d->v[names].first; s; s = d->v[s].next) prop_node(c, "quantumscan:ssh_key_exchange", s);
            qs_json_arr_end(c->j);
        }
        qs_json_obj_end(c->j);
    }
    return any;
}

int qs_cbom_from_report(const char *report, size_t len, const char *serial, qs_json *out, const char **why) {
    static const char *dummy;
    if (why == NULL) why = &dummy;
    *why = NULL;
    qs_jv doc;
    memset(&doc, 0, sizeof doc);
    qs_json_init(out, 0, 1);
    if (report == NULL || qs_jv_parse(&doc, report, len, 0) != 0) {
        *why = "report is not strict JSON";
        goto fail;
    }
    const qs_jv *d = &doc;
    ctx c = {d, out, 0, QS_CBOM_MAX_OCCURRENCES};
    if (d->v[0].type != QS_JV_OBJ || !qs_jv_str_is(d, qs_jv_get(d, 0, "schema"), QS_REPORT_SCHEMA)) {
        *why = "not a QuantumScan report";
        goto fail;
    }
    uint32_t can = qs_jv_get(d, 0, "canonical"), run = qs_jv_get(d, 0, "run_metadata");
    if (!is_type(d, can, QS_JV_OBJ)) {
        *why = "canonical missing";
        goto fail;
    }
    uint32_t fi = qs_jv_get(d, can, "findings"), ev = qs_jv_get(d, can, "evidence");
    if (!is_type(d, fi, QS_JV_ARR) || !is_type(d, ev, QS_JV_ARR)) {
        *why = "findings or evidence missing";
        goto fail;
    }
    if (serial && (strncmp(serial, "urn:uuid:", 9) != 0 || strlen(serial) != 45)) {
        *why = "serial is not a uuid URN";
        goto fail;
    }

    /* input file name: last path component of run_metadata.input_path, else "input" */
    char path[1024], name[1024] = "input";
    uint32_t ip = run ? qs_jv_get(d, run, "input_path") : 0;
    if (is_type(d, ip, QS_JV_STR)) {
        size_t pl = unescape(d, ip, path, sizeof path);
        size_t b = pl;
        while (b > 0 && path[b - 1] != '\\' && path[b - 1] != '/' && path[b - 1] != ':') b--;
        if (b < pl) memcpy(name, path + b, pl - b + 1);
    }

    qs_json_obj_begin(out);
    qs_json_kstr(out, "bomFormat", "CycloneDX");
    qs_json_kstr(out, "specVersion", QS_CBOM_SPEC_VERSION);
    if (serial) qs_json_kstr(out, "serialNumber", serial);
    qs_json_ku64(out, "version", 1);

    qs_json_key(out, "metadata");
    qs_json_obj_begin(out);
    kraw_str(&c, "timestamp", run ? qs_jv_get(d, run, "finished_utc") : 0);
    uint32_t tool = qs_jv_get(d, can, "tool");
    qs_json_key(out, "tools");
    qs_json_obj_begin(out);
    qs_json_key(out, "components");
    qs_json_arr_begin(out);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "type", "application");
    qs_json_kstr(out, "name", "QuantumScan");
    kraw_str(&c, "version", tool ? qs_jv_get(d, tool, "version") : 0);
    qs_json_obj_end(out);
    qs_json_arr_end(out);
    qs_json_obj_end(out);

    qs_json_key(out, "component");
    qs_json_obj_begin(out);
    qs_json_kstr(out, "type", "file");
    qs_json_kstr(out, "bom-ref", "qs-input");
    qs_json_key(out, "name"), qs_json_utf8(out, name);
    uint32_t in = qs_jv_get(d, can, "input"), sha = in ? qs_jv_get(d, in, "sha256") : 0;
    if (is_hex64(d, sha)) {
        qs_json_key(out, "hashes");
        qs_json_arr_begin(out);
        qs_json_obj_begin(out);
        qs_json_kstr(out, "alg", "SHA-256");
        kraw_str(&c, "content", sha);
        qs_json_obj_end(out);
        qs_json_arr_end(out);
    }
    qs_json_obj_end(out);

    qs_json_key(out, "properties");
    qs_json_arr_begin(out);
    prop_node(&c, "quantumscan:result", qs_jv_get(d, can, "result"));
    prop_node(&c, "quantumscan:result_reason", qs_jv_get(d, can, "result_reason"));
    uint32_t sum = qs_jv_get(d, can, "summary");
    if (sum) prop_node(&c, "quantumscan:exit_class", qs_jv_get(d, sum, "exit_class"));
    prop_node(&c, "quantumscan:input_size", in ? qs_jv_get(d, in, "size") : 0);
    uint32_t un = qs_jv_get(d, can, "unpacked"); /* SPEC D38: occurrences are offsets in this image */
    if (un) {
        prop_node(&c, "quantumscan:unpacked_from", qs_jv_get(d, un, "packer"));
        prop_node(&c, "quantumscan:unpacked_sha256", qs_jv_get(d, un, "sha256"));
        prop_node(&c, "quantumscan:unpacked_size", qs_jv_get(d, un, "size"));
    }
    uint32_t db = qs_jv_get(d, can, "db");
    if (db) {
        prop_node(&c, "quantumscan:db_sha256", qs_jv_get(d, db, "sha256"));
        prop_node(&c, "quantumscan:db_signer", qs_jv_get(d, db, "signer_id"));
        prop_node(&c, "quantumscan:db_version", qs_jv_get(d, db, "version"));
    }
    uint32_t scope = qs_jv_get(d, can, "scope");
    if (scope) {
        uint32_t np = qs_jv_get(d, scope, "not_performed");
        for (uint32_t s = is_type(d, np, QS_JV_ARR) ? d->v[np].first : 0; s; s = d->v[s].next)
            prop_node(&c, "quantumscan:analysis_not_performed", s);
        prop_node(&c, "quantumscan:scope_statement", qs_jv_get(d, scope, "statement"));
    }
    uint32_t cov = qs_jv_get(d, can, "coverage");
    for (uint32_t s = is_type(d, cov, QS_JV_ARR) ? d->v[cov].first : 0; s; s = d->v[s].next) {
        uint32_t st = qs_jv_get(d, s, "status");
        if (!is_type(d, st, QS_JV_STR) || qs_jv_str_is(d, st, "ANALYZED")) continue;
        char a[32] = "?", b[16] = "?", r[40] = "?", v[100];
        uint32_t sg = qs_jv_get(d, s, "stage"), rs = qs_jv_get(d, s, "reason");
        if (is_type(d, sg, QS_JV_STR)) qs_jv_str_copy(d, sg, a, sizeof a);
        qs_jv_str_copy(d, st, b, sizeof b);
        if (is_type(d, rs, QS_JV_STR)) qs_jv_str_copy(d, rs, r, sizeof r);
        snprintf(v, sizeof v, "%s %s %s", a, b, r);
        prop(&c, "quantumscan:coverage_not_analyzed", v);
    }
    qs_json_arr_end(out);
    qs_json_obj_end(out); /* metadata */

    qs_json_key(out, "components");
    qs_json_arr_begin(out);
    for (uint32_t f = d->v[fi].first; f; f = d->v[f].next)
        if (is_type(d, f, QS_JV_OBJ) && is_type(d, qs_jv_get(d, f, "algorithm"), QS_JV_STR))
            component(&c, f, ev, name);
    uint32_t pqn = qs_jv_get(d, qs_jv_get(d, 0, "canonical"), "post_quantum"), pi = pqn ? qs_jv_get(d, pqn, "items") : 0, np = 0;
    for (uint32_t s = pi ? d->v[pi].first : 0; s; s = d->v[s].next) pq_component(&c, pi, s, np++, name);
    protocol_components(&c, qs_jv_get(d, 0, "canonical"), name, 1);
    qs_json_arr_end(out);

    /* best effort: whether the inventory is complete is not known (SPEC principle: absence of a
     * finding is not evidence of absence) */
    qs_json_key(out, "compositions");
    qs_json_arr_begin(out);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "aggregate", "unknown");
    qs_json_key(out, "assemblies");
    qs_json_arr_begin(out);
    qs_json_str(out, "qs-input");
    qs_json_arr_end(out);
    qs_json_obj_end(out);
    qs_json_arr_end(out);
    qs_json_obj_end(out);

    if (qs_json_finish(out) != QS_RC_OK) {
        *why = "CBOM too large or malformed";
        goto fail;
    }
    qs_jv_free(&doc);
    return 0;
fail:
    qs_jv_free(&doc);
    qs_json_free(out);
    return -1;
}

int qs_cbom_scan_head(const char *serial, const char *utc, const char *version, const char *name, qs_json *out) {
    qs_json_init(out, 0, 0);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "bomFormat", "CycloneDX");
    qs_json_kstr(out, "specVersion", QS_CBOM_SPEC_VERSION);
    if (serial) qs_json_kstr(out, "serialNumber", serial);
    qs_json_ku64(out, "version", 1);
    qs_json_key(out, "metadata");
    qs_json_obj_begin(out);
    qs_json_kstr(out, "timestamp", utc);
    qs_json_key(out, "tools");
    qs_json_obj_begin(out);
    qs_json_key(out, "components");
    qs_json_arr_begin(out);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "type", "application");
    qs_json_kstr(out, "name", "QuantumScan");
    qs_json_kstr(out, "version", version);
    qs_json_obj_end(out);
    qs_json_arr_end(out);
    qs_json_obj_end(out);
    qs_json_key(out, "component");
    qs_json_obj_begin(out);
    qs_json_kstr(out, "type", "application");
    qs_json_kstr(out, "bom-ref", "qs-scan");
    qs_json_key(out, "name"), qs_json_utf8(out, name);
    qs_json_obj_end(out);
    qs_json_obj_end(out);
    qs_json_key(out, "compositions"); /* best effort, as in qs_cbom_from_report */
    qs_json_arr_begin(out);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "aggregate", "unknown");
    qs_json_key(out, "assemblies");
    qs_json_arr_begin(out);
    qs_json_str(out, "qs-scan");
    qs_json_arr_end(out);
    qs_json_obj_end(out);
    qs_json_arr_end(out);
    qs_json_key(out, "components"); /* last, so that the caller can go on writing here */
    qs_json_arr_begin(out);
    qs_json_arr_end(out);
    qs_json_obj_end(out);
    if (qs_json_finish(out) != QS_RC_OK || out->len < 2) { qs_json_free(out); return -1; }
    out->len -= 2; /* "]}" */
    out->buf[out->len] = 0;
    return 0;
}

int qs_cbom_scan_file(const char *report, size_t len, uint32_t number, const char *name, qs_json *out) {
    qs_jv doc;
    memset(&doc, 0, sizeof doc);
    qs_json_init(out, 0, 0);
    const qs_jv *d = &doc;
    if (!number || qs_jv_parse(&doc, report, len, 0) != 0 || d->v[0].type != QS_JV_OBJ) goto fail;
    uint32_t can = qs_jv_get(d, 0, "canonical"), fi = can ? qs_jv_get(d, can, "findings") : 0, ev = can ? qs_jv_get(d, can, "evidence") : 0;
    if (!is_type(d, fi, QS_JV_ARR) || !is_type(d, ev, QS_JV_ARR)) goto fail;
    ctx c = {d, out, number, QS_CBOM_SCAN_OCCURRENCES};
    char ref[32];
    snprintf(ref, sizeof ref, "qs-file-%u", number);
    qs_json_obj_begin(out);
    qs_json_kstr(out, "type", "file");
    qs_json_kstr(out, "bom-ref", ref);
    qs_json_key(out, "name"), qs_json_utf8(out, name);
    uint32_t in = qs_jv_get(d, can, "input"), sha = in ? qs_jv_get(d, in, "sha256") : 0;
    if (is_hex64(d, sha)) {
        qs_json_key(out, "hashes");
        qs_json_arr_begin(out);
        qs_json_obj_begin(out);
        qs_json_kstr(out, "alg", "SHA-256");
        kraw_str(&c, "content", sha);
        qs_json_obj_end(out);
        qs_json_arr_end(out);
    }
    uint32_t pqn = qs_jv_get(d, can, "post_quantum"), pi = pqn ? qs_jv_get(d, pqn, "items") : 0, np = 0;
    if (d->v[fi].first || (pi && d->v[pi].first) || protocol_components(&c, can, name, 0)) {
        qs_json_key(out, "components");
        qs_json_arr_begin(out);
        for (uint32_t f = d->v[fi].first; f; f = d->v[f].next)
            if (is_type(d, f, QS_JV_OBJ) && is_type(d, qs_jv_get(d, f, "algorithm"), QS_JV_STR)) component(&c, f, ev, name);
        for (uint32_t s = pi ? d->v[pi].first : 0; s; s = d->v[s].next) pq_component(&c, pi, s, np++, name);
        protocol_components(&c, can, name, 1);
        qs_json_arr_end(out);
    }
    qs_json_key(out, "properties");
    qs_json_arr_begin(out);
    prop_node(&c, "quantumscan:result", qs_jv_get(d, can, "result"));
    prop_node(&c, "quantumscan:result_reason", qs_jv_get(d, can, "result_reason"));
    qs_json_arr_end(out);
    qs_json_obj_end(out);
    if (qs_json_finish(out) != QS_RC_OK) goto fail;
    qs_jv_free(&doc);
    return 0;
fail:
    qs_jv_free(&doc);
    qs_json_free(out);
    return -1;
}

void qs_cbom_uuid_urn(const unsigned char rnd[16], char out[46]) {
    unsigned char u[16];
    memcpy(u, rnd, 16);
    u[6] = (unsigned char)((u[6] & 0x0F) | 0x40); /* RFC 9562 §5.4: version 4 in octet 6 high nibble */
    u[8] = (unsigned char)((u[8] & 0x3F) | 0x80); /* §4.1: variant bits 10 in octet 8 */
    static const char hx[] = "0123456789abcdef";
    char *p = out;
    memcpy(p, "urn:uuid:", 9);
    p += 9;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) *p++ = '-';
        *p++ = hx[u[i] >> 4];
        *p++ = hx[u[i] & 15];
    }
    *p = 0;
}
