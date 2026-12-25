/* Post-quantum assessment (SPEC D30, pqc.h). Sources (docs/sources.md):
 *   IR8547  NIST IR 8547 final, Oct 2026 (S15): Sec. 2.1.1/2.1.2 (Shor), Table 2 (signatures),
 *           Table 4 (key establishment), Sec. 4.1.1/4.1.2 (deprecated after 2030, disallowed
 *           after 2035), Table 3/5 and Sec. 4.1.2 (ML-KEM-768 default), Sec. 3.1.3 (harvest now,
 *           decrypt later), Sec. 1 (OMB M-26-15 dates).
 *   SP80057 NIST SP 800-57 Part 1 Rev. 5 (S20), Table 2: ECC f=256-383 -> 128, 384-511 -> 192, 512+ -> 256.
 *   RFC5480 Sec. 2.1.1.1 curve OIDs; RFC7748 Sec. 4.1 curve25519 (~128-bit level); RFC8032 Sec. 1 Ed25519
 *           (~128-bit level; EdDSA instance on edwards25519); bcrypt.h CNG names ECDH_P256 ... (S4). */
#include "qs/pqc.h"
#include "qs/analyze.h"

#include <string.h>

typedef struct span { const char *p; uint32_t n; } span;

static const qs_pqc_param P256 = {"P-256", "secp256r1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 5480 secp256r1", NULL};
static const qs_pqc_param P384 = {"P-384", "secp384r1", 192, 0, "SP 800-57 Pt1 r5 Table 2 (f=384-511); RFC 5480 secp384r1", NULL};
static const qs_pqc_param P521 = {"P-521", "secp521r1", 256, 0, "SP 800-57 Pt1 r5 Table 2 (f=512+); RFC 5480 secp521r1", NULL};
static const qs_pqc_param C25519 = {"Curve25519", "curve25519", 128, 1, "RFC 7748 Sec. 4.1 (~128-bit level)", NULL};
static const qs_pqc_param ED25519P = {"edwards25519", "edwards25519", 128, 1,
                                      "RFC 8032 Sec. 1 (Ed25519: around the 128-bit security level)", NULL};
static const qs_pqc_param C448 = {"Curve448", "curve448", 224, 1, "RFC 7748 Sec. 4.2 (~224-bit level)", NULL};
static const qs_pqc_param ED448P = {"edwards448", "edwards448", 224, 1, "RFC 8032 Sec. 1 (Ed448: around the 224-bit security level)", NULL};

/* SPEC D48: curves that only a key stored in the file names (evidence field key_curve) */
static const qs_pqc_param KEY_CURVES[] = {
    {"secp256k1", "secp256k1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); SEC 2 v2 secp256k1", NULL},
    {"brainpoolP256r1", "brainpoolP256r1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 5639 brainpoolP256r1", NULL},
    {"brainpoolP256t1", "brainpoolP256t1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 5639 brainpoolP256t1", NULL},
    {"brainpoolP320r1", "brainpoolP320r1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 5639 brainpoolP320r1", NULL},
    {"brainpoolP320t1", "brainpoolP320t1", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 5639 brainpoolP320t1", NULL},
    {"brainpoolP384r1", "brainpoolP384r1", 192, 0, "SP 800-57 Pt1 r5 Table 2 (f=384-511); RFC 5639 brainpoolP384r1", NULL},
    {"brainpoolP384t1", "brainpoolP384t1", 192, 0, "SP 800-57 Pt1 r5 Table 2 (f=384-511); RFC 5639 brainpoolP384t1", NULL},
    {"brainpoolP512r1", "brainpoolP512r1", 256, 0, "SP 800-57 Pt1 r5 Table 2 (f=512+); RFC 5639 brainpoolP512r1", NULL},
    {"brainpoolP512t1", "brainpoolP512t1", 256, 0, "SP 800-57 Pt1 r5 Table 2 (f=512+); RFC 5639 brainpoolP512t1", NULL},
    {"P-224", "secp224r1", 112, 0, "SP 800-57 Pt1 r5 Table 2 (f=224-255); RFC 5480 secp224r1", NULL},
    {"P-192", "secp192r1", 80, 0, "SP 800-57 Pt1 r5 Table 2 (f=160-223); RFC 5480 secp192r1", "at most"}, /* SPEC D72 */
    {"SM2", "curveSM2", 128, 0, "SP 800-57 Pt1 r5 Table 2 (f=256-383); RFC 8998 curveSM2", NULL},
};
#define N_KEY_CURVES (sizeof KEY_CURVES / sizeof KEY_CURVES[0])

/* DB rule id -> parameter (db/m1_db.tsv) */
static const qs_pqc_param *param_of(uint64_t rule) {
    if (rule >= 2000 && rule < 2100) { /* SPEC D62: number (rule % 10) of a curve; brainpool r1 and t1 share p and n */
        static const char *const BP[] = {"brainpoolP256r1", "brainpoolP320r1", "brainpoolP384r1", "brainpoolP512r1"};
        uint32_t c = (uint32_t)(rule - 2000) / 10;
        const char *want = c == 0 ? "P-224" : c == 4 ? "secp256k1" : c >= 5 && c <= 8 && rule % 10 >= 2 ? BP[c - 5] : NULL;
        for (size_t i = 0; want && i < N_KEY_CURVES; i++)
            if (strcmp(KEY_CURVES[i].name, want) == 0) return &KEY_CURVES[i];
        return c == 1 ? &P256 : c == 2 ? &P384 : c == 3 ? &P521 : c == 9 ? &C25519 : NULL;
    }
    if (rule >= 250 && rule < 258) return &KEY_CURVES[1 + rule - 250]; /* SPEC D72: the brainpool OIDs, in the table's order */
    if (rule >= 2130 && rule < 2150) return &KEY_CURVES[N_KEY_CURVES - (rule < 2140 ? 1 : 2)]; /* SPEC D72: SM2, P-192 */
    switch (rule) {
    case 105: case 108: case 212: case 312: return &P256; /* ECDSA_P256 ECDH_P256 secp256r1 */
    case 106: case 109: case 213: case 313: return &P384;
    case 107: case 110: case 214: case 314: return &P521;
    case 240: case 400: case 401: case 402: case 403: case 404: case 405: case 410: case 411: case 2120: return &C25519;
    case 241: case 420: return &ED25519P;
    case 215: return &KEY_CURVES[9];  /* secp224r1 */
    case 216: return &KEY_CURVES[10]; /* secp192r1 */
    case 217: return &KEY_CURVES[0];  /* secp256k1 */
    case 218: case 219: return &KEY_CURVES[11]; /* SM2 */
    case 242: return &C448;
    case 243: case 421: case 2151: case 2152: case 2153: return &ED448P;
    default: return NULL;
    }
}

#define R_SIG 1u
#define R_KE 2u
/* DB rule id -> role the evidence itself names */
static unsigned role_of(uint64_t rule) {
    switch (rule) {
    case 111:                                         /* RSA_SIGN */
    case 202: case 203: case 302: case 303:           /* RSASSA-PSS, sha256WithRSAEncryption */
    case 105: case 106: case 107:                     /* ECDSA_P256/384/521 */
    case 220: case 221: case 222: case 320: case 321: case 322: /* ecdsa-with-SHA* */
    case 2110: case 2111: case 2112: case 2113: case 2114: case 2115: /* DigestInfo of RSASSA-PKCS1-v1_5 */
    case 241: case 420:                               /* id-Ed25519, Ed25519 dom2 prefix */
    case 219:                                         /* SM2-with-SM3 */
    case 243: case 421: case 2151: case 2152: case 2153: /* id-Ed448, Ed448 dom4 prefix, edwards448 */
    case QS_RULE_PQ_KEY:                              /* SPEC D61: here only for what signed the certificate */
        return R_SIG;
    case 201: case 301:                               /* id-RSAES-OAEP (key transport) */
    case 108: case 109: case 110: case 211: case 311: /* ECDH_P*, id-ecDH */
    case 230: case 330:                               /* dhpublicnumber */
    case 240: case 410: case 411: case 2120:          /* id-X25519, X25519 ladder constant */
    case 242:                                         /* id-X448 */
        return R_KE;
    default: return 0;
    }
}

typedef struct alg_info {
    const char *alg, *problem;
    unsigned roles;         /* every role the algorithm can play */
    int listed;             /* named in IR 8547 Table 2 or 4 */
    const char *where;      /* where IR 8547 lists it, or why not */
} alg_info;

static const alg_info ALGS[] = {
    {"RSA", "integer factorization", R_SIG | R_KE, 1, "Table 2 (RSA, FIPS 186) and Table 4 (RSA, SP 800-56B)"},
    {"FFDH", "finite-field discrete logarithm", R_KE, 1, "Table 4 (Finite Field DH and MQV, SP 800-56A)"},
    {"DSA", "finite-field discrete logarithm", R_SIG, 0, "not in Table 2 (IR 8547 lists ECDSA, EdDSA and RSA signatures); OMB M-26-15 Appendix A lists DSA as quantum-vulnerable"},
    {"ECDSA", "elliptic-curve discrete logarithm", R_SIG, 1, "Table 2 (ECDSA, FIPS 186)"},
    {"ECDH", "elliptic-curve discrete logarithm", R_KE, 1, "Table 4 (Elliptic Curve DH and MQV, SP 800-56A)"},
    {"EC_UNSPECIFIED", "elliptic-curve discrete logarithm", R_SIG | R_KE, 1,
     "Table 2 (ECDSA) or Table 4 (Elliptic Curve DH): same dates"},
    {"X25519", "elliptic-curve discrete logarithm", R_KE, 0,
     "not named: Table 4 lists Elliptic Curve DH under SP 800-56A; OMB M-26-15 Appendix A counts the asymmetric algorithms it does not name as quantum-vulnerable"},
    {"ED25519", "elliptic-curve discrete logarithm", R_SIG, 1, "Table 2 (EdDSA, FIPS 186; RFC 8032)"},
    {"CURVE25519_UNSPECIFIED", "elliptic-curve discrete logarithm", R_SIG | R_KE, 0,
     "Table 2 (EdDSA) if it is Ed25519; X25519 is not named, but OMB M-26-15 Appendix A counts it as quantum-vulnerable"},
    {"X448", "elliptic-curve discrete logarithm", R_KE, 0,
     "not named: Table 4 lists Elliptic Curve DH under SP 800-56A; OMB M-26-15 Appendix A counts the asymmetric algorithms it does not name as quantum-vulnerable"},
    {"ED448", "elliptic-curve discrete logarithm", R_SIG, 1, "Table 2 (EdDSA, FIPS 186; RFC 8032)"},
};

static const alg_info *alg_lookup(const qs_jv *d, uint32_t n) {
    for (size_t i = 0; i < sizeof ALGS / sizeof ALGS[0]; i++)
        if (qs_jv_str_is(d, n, ALGS[i].alg)) return &ALGS[i];
    return NULL;
}

/* The evidence item with this id. Findings list ids in ascending order, so the search goes on after the item found
 * last (*at) and only then starts over: a finding can have 100,000 items. */
static uint32_t ev_node(const qs_jv *d, uint32_t evs, uint64_t id, uint32_t *at) {
    uint32_t from = *at ? d->v[*at].next : 0;
    for (int again = 0; again < 2; again++)
        for (uint32_t e = again ? (evs ? d->v[evs].first : 0) : from; e; e = d->v[e].next) {
            uint32_t x = qs_jv_get(d, e, "id");
            if (x && d->v[x].type == QS_JV_INT && d->v[x].u == id) return *at = e;
        }
    return 0;
}

static uint64_t rule_id(const qs_jv *d, uint32_t e) {
    uint32_t r = qs_jv_get(d, e, "rule"), id = r ? qs_jv_get(d, r, "id") : 0;
    return id && d->v[id].type == QS_JV_INT ? d->v[id].u : 0;
}

/* SP 800-57 Pt1 r5 Table 2, IFC column (RSA) and FFC column (DSA, DH; L has the same rows): k = 1024 -> 80, 2048 -> 112, 3072 -> 128,
 * 7680 -> 192, 15360 -> 256. A size between two rows gets the lower row and "at least" (our reading: strength grows with k). */
static void size_param(const char *alg, uint32_t bits, qs_pqc_param *p) {
    static const uint32_t T[][2] = {{1024, 80}, {2048, 112}, {3072, 128}, {7680, 192}, {15360, 256}};
    memset(p, 0, sizeof *p);
    snprintf(p->name, sizeof p->name, "%s-%u", alg, bits);
    p->source = strcmp(alg, "RSA") == 0 ? "SP 800-57 Pt1 r5 Table 2 (IFC, k = modulus bits)" : "SP 800-57 Pt1 r5 Table 2 (FFC, L = modulus bits)";
    p->bits = 80, p->relation = "at most";
    for (int i = 0; i < 5; i++)
        if (bits >= T[i][0]) p->bits = T[i][1], p->relation = bits == T[i][0] ? NULL : "at least";
}

/* walk finding f's evidence: parameters found (deduplicated, table order) and roles named */
static uint32_t scan_finding(const qs_jv *d, uint32_t c, uint32_t f, qs_pqc_param *out, uint32_t max,
                             uint32_t *counts, unsigned *roles) {
    enum { FIRST = 7 };
    const qs_pqc_param *order[FIRST + N_KEY_CURVES] = {&P256, &P384, &P521, &C25519, &ED25519P, &C448, &ED448P};
    uint32_t seen[FIRST + N_KEY_CURVES] = {0}, n = 0, n_order = FIRST + (uint32_t)N_KEY_CURVES, curves = 0;
    for (uint32_t k = FIRST; k < n_order; k++) order[k] = &KEY_CURVES[k - FIRST];
    *roles = 0;
    uint32_t evs = qs_jv_get(d, c, "evidence"), fe = qs_jv_get(d, f, "evidence");
    uint32_t at = 0;
    for (uint32_t x = fe ? d->v[fe].first : 0; x; x = d->v[x].next) {
        if (d->v[x].type != QS_JV_INT) continue;
        uint32_t e = ev_node(d, evs, d->v[x].u, &at);
        if (!e) continue;
        uint64_t r = rule_id(d, e);
        *roles |= role_of(r);
        const qs_pqc_param *p = param_of(r);
        for (uint32_t k = 0; p && k < n_order; k++)
            if (order[k] == p) seen[k]++;
        uint32_t kc = qs_jv_get(d, e, "key_curve");
        for (uint32_t k = 0; kc && k < n_order; k++)
            if (qs_jv_str_is(d, kc, order[k]->name)) seen[k]++, curves++;
    }
    for (uint32_t k = 0; k < n_order && n < max; k++)
        if (seen[k]) {
            if (counts) counts[n] = seen[k];
            out[n++] = *order[k];
        }
    uint32_t pn = qs_jv_get(d, f, "param"); /* SPEC D36: the finding is a key of this size */
    if (n < max && pn && d->v[pn].type == QS_JV_INT && !d->v[pn].neg && d->v[pn].u && d->v[pn].u <= 0xFFFFFFFFu) {
        uint32_t bits = (uint32_t)d->v[pn].u, al = qs_jv_get(d, f, "algorithm");
        const qs_pqc_param *cv = NULL;
        const char *ff = qs_jv_str_is(d, al, "RSA") ? "RSA" : qs_jv_str_is(d, al, "DSA") ? "DSA" : qs_jv_str_is(d, al, "FFDH") ? "DH" : NULL;
        if (qs_jv_str_is(d, al, "ED25519")) cv = &ED25519P; /* SPEC D43: the size names the curve */
        else if (qs_jv_str_is(d, al, "X25519")) cv = &C25519;
        else if (qs_jv_str_is(d, al, "ED448")) cv = &ED448P;
        else if (qs_jv_str_is(d, al, "X448")) cv = &C448;
        else if (!ff && !curves) /* a report from before key_curve; its only curves were these */
            cv = bits == 256 ? &P256 : bits == 384 ? &P384 : bits == 521 ? &P521 : NULL;
        if (ff || cv) {
            if (counts) counts[n] = fe ? d->v[fe].count : 0;
            if (cv) out[n++] = *cv;
            else size_param(ff, bits, &out[n++]);
        }
    }
    return n;
}

uint32_t qs_pqc_params(const qs_jv *d, uint32_t c, uint32_t f, qs_pqc_param *out, uint32_t max) {
    unsigned roles;
    return scan_finding(d, c, f, out, max, NULL, &roles);
}

static void kraw(qs_json *j, const char *key, const qs_jv *d, uint32_t n) {
    qs_json_key(j, key);
    if (n && d->v[n].type == QS_JV_STR) qs_json_raw(j, d->text + d->v[n].off - 1, (size_t)d->v[n].len + 2);
    else qs_json_null(j);
}

qs_rc qs_pqc_write(qs_json *j, const qs_jv *d, uint32_t c) {
    if (!j || !d || !c) return QS_RC_BAD_ARG;
    uint32_t fs = qs_jv_get(d, c, "findings");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "statement", "Facts about each finding's algorithm from the cited standards: what breaks it, "
                                 "the NIST transition dates, what replaces it. Not a risk score. Parameters and roles "
                                 "come from the evidence where a rule names them.");
    qs_json_key(j, "sources");
    qs_json_arr_begin(j);
    qs_json_str(j, "NIST IR 8547 (final, Oct 2026): Sec. 1, 2.1.1, 2.1.2, 3.1.3, 4.1.1 Tables 2-3, 4.1.2 Tables 4-5");
    qs_json_str(j, "NIST SP 800-57 Part 1 Rev. 5, Table 2 (comparable security strengths)");
    qs_json_str(j, "RFC 5480 Sec. 2.1.1.1 (curve OIDs); RFC 7748 Sec. 4.1 (curve25519); RFC 8032 Sec. 1 (Ed25519); Windows SDK bcrypt.h (CNG names)");
    qs_json_arr_end(j);
    qs_json_key(j, "findings");
    qs_json_arr_begin(j);
    for (uint32_t f = fs ? d->v[fs].first : 0; f; f = d->v[f].next) {
        const alg_info *a = alg_lookup(d, qs_jv_get(d, f, "algorithm"));
        qs_pqc_param ps[QS_PQC_MAX_PARAMS];
        uint32_t cnt[QS_PQC_MAX_PARAMS];
        unsigned ev_roles;
        uint32_t np = scan_finding(d, c, f, ps, QS_PQC_MAX_PARAMS, cnt, &ev_roles);
        qs_json_obj_begin(j);
        uint32_t id = qs_jv_get(d, f, "id");
        qs_json_ku64(j, "finding", id && d->v[id].type == QS_JV_INT ? d->v[id].u : 0);
        kraw(j, "algorithm", d, qs_jv_get(d, f, "algorithm"));
        if (!a) { /* an algorithm this table does not know: say so, claim nothing */
            qs_json_kstr(j, "note", "algorithm not covered by the assessment table");
            qs_json_obj_end(j);
            continue;
        }
        qs_json_kstr(j, "hard_problem", a->problem);
        qs_json_kstr(j, "quantum_attack", (a->roles & R_SIG) && !(a->roles & R_KE)
                                              ? "Shor's algorithm on a cryptanalytically relevant quantum computer (IR 8547 Sec. 2.1.1)"
                                          : (a->roles & R_KE) && !(a->roles & R_SIG)
                                              ? "Shor's algorithm on a cryptanalytically relevant quantum computer (IR 8547 Sec. 2.1.2)"
                                              : "Shor's algorithm on a cryptanalytically relevant quantum computer (IR 8547 Sec. 2.1.1, 2.1.2)");
        /* roles: every role the algorithm can play; roles_evidenced: those a rule of the evidence names
           (an RSA_SIGN string shows signing, it does not show that RSA is never used for key transport) */
        unsigned r = a->roles, rev = ev_roles & a->roles;
        qs_json_key(j, "roles");
        qs_json_arr_begin(j);
        if (r & R_SIG) qs_json_str(j, "digital signature");
        if (r & R_KE) qs_json_str(j, "key establishment");
        qs_json_arr_end(j);
        qs_json_key(j, "roles_evidenced");
        qs_json_arr_begin(j);
        if (rev & R_SIG) qs_json_str(j, "digital signature");
        if (rev & R_KE) qs_json_str(j, "key establishment");
        qs_json_arr_end(j);
        qs_json_key(j, "parameters");
        qs_json_arr_begin(j);
        for (uint32_t k = 0; k < np; k++) {
            qs_json_obj_begin(j);
            qs_json_kstr(j, "name", ps[k].name);
            qs_json_ku64(j, "classical_security_bits", ps[k].bits);
            qs_json_kbool(j, "approximate", ps[k].approx);
            if (ps[k].relation) qs_json_kstr(j, "strength_relation", ps[k].relation);
            qs_json_ku64(j, "evidence_items", cnt[k]);
            qs_json_kstr(j, "source", ps[k].source);
            qs_json_obj_end(j);
        }
        qs_json_arr_end(j);
        if (np == 0)
            qs_json_kstr(j, "parameters_note", strcmp(a->alg, "RSA") == 0 || strcmp(a->alg, "FFDH") == 0 || strcmp(a->alg, "DSA") == 0
                                                   ? "key size not determined: this evidence names the algorithm, not a key"
                                                   : "curve not determined by the evidence");
        /* IR 8547 Tables 2 and 4 start at 112 bits; SP 800-57 Pt1 r5 Table 4, row "< 112" */
        int below = np == 1 && ps[0].bits < 112;
        if (below)
            qs_json_kstr(j, "already_disallowed", "below 112 bits of security: applying protection (signing, key exchange) is already disallowed; "
                                                  "processing existing data is legacy use (SP 800-57 Pt1 r5 Table 4)");
        qs_json_key(j, "nist_ir_8547");
        qs_json_obj_begin(j);
        qs_json_kbool(j, "listed", a->listed && !below);
        qs_json_kstr(j, "where", below ? "not in Tables 2 and 4: they start at 112 bits of security" : a->where);
        qs_json_key(j, "deprecated_after");
        if (a->listed && !below) qs_json_u64(j, 2030); else qs_json_null(j);
        qs_json_key(j, "disallowed_after");
        if (a->listed && !below) qs_json_u64(j, 2035); else qs_json_null(j);
        qs_json_obj_end(j);
        qs_json_kstr(j, "harvest_now_decrypt_later",
                     !(r & R_KE) ? "does not apply: signatures (IR 8547 Sec. 3.1.3: authentication may transition at a different time)"
                     : !(r & R_SIG) ? "applies: key establishment protects data that can be recorded now and decrypted later (IR 8547 Sec. 3.1.3)"
                                    : "applies if used for key establishment (IR 8547 Sec. 3.1.3)");
        qs_json_key(j, "replace_with");
        qs_json_arr_begin(j);
        if (r & R_KE) qs_json_str(j, "ML-KEM (FIPS 203); ML-KEM-768 is NIST's recommended default (IR 8547 Sec. 4.1.2)");
        if (r & R_SIG) qs_json_str(j, "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); LMS/HSS, XMSS (SP 800-208) (IR 8547 Table 3)");
        qs_json_arr_end(j);
        qs_json_key(j, "federal_deadline");
        qs_json_arr_begin(j);
        if (r & R_KE) qs_json_str(j, "key establishment: PQC by 2030-12-31 in the most sensitive federal systems (OMB M-26-15, IR 8547 Sec. 1)");
        if (r & R_SIG) qs_json_str(j, "digital signatures: PQC by 2031-12-31 in the most sensitive federal systems (OMB M-26-15, IR 8547 Sec. 1)");
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return j->err;
}

static span sp(const qs_jv *d, uint32_t n) {
    span s = {"", 0};
    if (n && d->v[n].type == QS_JV_STR) s.p = d->text + d->v[n].off, s.n = d->v[n].len;
    return s;
}

void qs_pqc_print(FILE *f, const char *report_json, size_t len) {
    qs_jv d;
    if (!f || !report_json || qs_jv_parse(&d, report_json, len, 0) != 0) return;
    uint32_t pa = qs_jv_get(&d, 0, "pqc_assessment"), fs = pa ? qs_jv_get(&d, pa, "findings") : 0;
    if (fs && d.v[fs].count) fputs("  what to replace, and by when (NIST IR 8547):\n", f);
    for (uint32_t x = fs ? d.v[fs].first : 0; x; x = d.v[x].next) {
        span al = sp(&d, qs_jv_get(&d, x, "algorithm"));
        uint32_t pp = qs_jv_get(&d, x, "parameters");
        int said = 0; /* the same algorithm again, with nothing new */
        for (uint32_t y = d.v[fs].first; y != x && !said && !(pp && d.v[pp].count); y = d.v[y].next) {
            span o = sp(&d, qs_jv_get(&d, y, "algorithm"));
            said = o.n == al.n && memcmp(o.p, al.p, al.n) == 0;
        }
        if (said) continue;
        fprintf(f, "    %-22.*s ", (int)al.n, al.p);
        uint32_t ro = qs_jv_get(&d, x, "roles"), re = qs_jv_get(&d, x, "roles_evidenced");
        int k = 0;
        for (uint32_t y = ro ? d.v[ro].first : 0; y; y = d.v[y].next, k++) {
            span s = sp(&d, y);
            int named = 0;
            for (uint32_t z = re ? d.v[re].first : 0; z && !named; z = d.v[z].next) {
                span t = sp(&d, z);
                named = t.n == s.n && memcmp(t.p, s.p, s.n) == 0;
            }
            fprintf(f, "%s%.*s%s", k ? " or " : "", (int)s.n, s.p, named ? " (the evidence names it)" : "");
        }
        k = 0;
        for (uint32_t y = pp ? d.v[pp].first : 0; y; y = d.v[y].next, k++) {
            span s = sp(&d, qs_jv_get(&d, y, "name"));
            uint32_t b = qs_jv_get(&d, y, "classical_security_bits"), ap = qs_jv_get(&d, y, "approximate");
            uint32_t rl = qs_jv_get(&d, y, "strength_relation");
            fprintf(f, "%s%.*s %s%llu-bit", k ? ", " : "; ", (int)s.n, s.p, ap && d.v[ap].type == QS_JV_TRUE ? "~" : !rl ? "" : qs_jv_str_is(&d, rl, "at least") ? ">=" : "<=",
                    (unsigned long long)(b ? d.v[b].u : 0));
        }
        uint32_t n = qs_jv_get(&d, x, "nist_ir_8547"), li = n ? qs_jv_get(&d, n, "listed") : 0;
        if (qs_jv_get(&d, x, "already_disallowed")) fputs("\n                           NIST: already disallowed (below 112-bit)", f);
        else if (li && d.v[li].type == QS_JV_TRUE) fputs("\n                           NIST: deprecated after 2030, disallowed after 2035", f);
        else fputs("\n                           NIST IR 8547 does not name it; OMB M-26-15: quantum-vulnerable", f);
        uint32_t h = qs_jv_get(&d, x, "harvest_now_decrypt_later");
        span hs = sp(&d, h);
        if (hs.n >= 7 && memcmp(hs.p, "applies", 7) == 0) fputs(hs.n > 8 && hs.p[8] == 'i' ? "\n                           if it agrees keys: data recorded today can be decrypted later" : "\n                           data recorded today can be decrypted later", f);
        uint32_t rw = qs_jv_get(&d, x, "replace_with");
        fputs("\n                           use", f);
        k = 0;
        for (uint32_t y = rw ? d.v[rw].first : 0; y; y = d.v[y].next, k++) {
            span s = sp(&d, y);
            uint32_t cut = 0;
            while (cut < s.n && s.p[cut] != ';' && !(s.p[cut] == ' ' && cut + 1 < s.n && s.p[cut + 1] == 'o' && cut + 2 < s.n && s.p[cut + 2] == 'r'))
                cut++;
            fprintf(f, "%s%.*s", k ? " / " : " ", (int)cut, s.p);
        }
        fputc('\n', f);
    }
    qs_jv_free(&d);
}
