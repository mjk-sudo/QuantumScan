/* Java class files (SPEC D59); contract: include/qs/java.h. */
#include "qs/java.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/model.h"

#define MAX_CODE 65535u /* JVMS 4.7.3 */
#define HIST 16u
#define MAX_JOIN 64u
#define MAX_SIZES 16u

typedef struct str { const uint8_t *p; uint32_t n; } str;
enum { V_NONE, V_STR, V_INT };                                 /* a constant the instruction pushes */
enum { S_OTHER, S_PUSH, S_ON_OBJECT, S_NEW, S_DUP, S_INIT0 };  /* how an argument expression can be stepped over */
typedef struct val { uint8_t kind; str s; int32_t i; } val;
typedef struct ins { uint32_t pc; uint8_t shape, target; val v; } ins;
typedef struct join { uint32_t to; val v; } join;
typedef struct qs_java_work {
    uint32_t cp[65536];                 /* offset of each entry's tag; 0: none */
    uint8_t watch[65536];               /* per Methodref: index into WATCH + 1 */
    uint8_t target[MAX_CODE / 8 + 1];
    uint8_t stores[256];                /* per local variable: number of stores, up to 2 */
    val local[256];
} qs_java_work;

/* JVMS 6.5: length of each instruction; 0: tableswitch, lookupswitch, wide, or not an instruction */
static const uint8_t OPLEN[202] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2, 3, 3, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 2, 0, 0, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3, 5, 5, 3, 2, 3, 1, 1, 3, 3, 1, 1, 0, 4, 3, 3,
    5, 5};

/* How the class is used: FACTORY: getInstance(String, ...); SIZE: initialize(int, ...); CURVE: new X(String); RSA_SPEC: new X(int, ...);
 * NAMED: new X(String), an algorithm; BC: new X, of BouncyCastle's own API (also inside a renamed copy) */
enum { FACTORY, SIZE, CURVE, RSA_SPEC, NAMED, BC };
static const struct { const char *cls; uint8_t use, alg; } WATCH[] = {
    {"java/security/KeyPairGenerator", FACTORY, 0}, {"java/security/KeyFactory", FACTORY, 0}, {"java/security/Signature", FACTORY, 0},
    {"java/security/AlgorithmParameters", FACTORY, 0}, {"java/security/AlgorithmParameterGenerator", FACTORY, 0},
    {"javax/crypto/KeyAgreement", FACTORY, 0}, {"javax/crypto/Cipher", FACTORY, 0}, {"javax/crypto/KEM", FACTORY, 0},
    {"java/security/KeyPairGenerator", SIZE, 0}, {"java/security/spec/ECGenParameterSpec", CURVE, QS_ALG_EC_UNSPECIFIED},
    {"java/security/spec/RSAKeyGenParameterSpec", RSA_SPEC, QS_ALG_RSA}, {"java/security/spec/NamedParameterSpec", NAMED, 0},
    /* class names of bcprov-jdk18on 1.80 (S59) */
    {"engines/RSAEngine", BC, QS_ALG_RSA}, {"engines/RSABlindedEngine", BC, QS_ALG_RSA}, {"engines/RSABlindingEngine", BC, QS_ALG_RSA},
    {"engines/SM2Engine", BC, QS_ALG_EC_UNSPECIFIED}, {"signers/RSADigestSigner", BC, QS_ALG_RSA}, {"signers/DSASigner", BC, QS_ALG_DSA},
    {"signers/ECDSASigner", BC, QS_ALG_ECDSA}, {"signers/Ed25519Signer", BC, QS_ALG_ED25519}, {"signers/Ed25519ctxSigner", BC, QS_ALG_ED25519},
    {"signers/Ed25519phSigner", BC, QS_ALG_ED25519}, {"signers/SM2Signer", BC, QS_ALG_EC_UNSPECIFIED},
    {"agreement/DHAgreement", BC, QS_ALG_FFDH}, {"agreement/DHBasicAgreement", BC, QS_ALG_FFDH},
    {"agreement/DHUnifiedAgreement", BC, QS_ALG_FFDH}, {"agreement/ECDHBasicAgreement", BC, QS_ALG_ECDH},
    {"agreement/ECDHCBasicAgreement", BC, QS_ALG_ECDH}, {"agreement/ECDHCUnifiedAgreement", BC, QS_ALG_ECDH},
    {"agreement/ECDHCStagedAgreement", BC, QS_ALG_ECDH}, {"agreement/X25519Agreement", BC, QS_ALG_X25519}, {"agreement/X448Agreement", BC, QS_ALG_X448}, {"signers/Ed448Signer", BC, QS_ALG_ED448},
    {"signers/Ed448phSigner", BC, QS_ALG_ED448}, {"generators/Ed448KeyPairGenerator", BC, QS_ALG_ED448}, {"generators/X448KeyPairGenerator", BC, QS_ALG_X448},
    {"generators/RSAKeyPairGenerator", BC, QS_ALG_RSA}, {"generators/DSAKeyPairGenerator", BC, QS_ALG_DSA},
    {"generators/DHKeyPairGenerator", BC, QS_ALG_FFDH}, {"generators/DHBasicKeyPairGenerator", BC, QS_ALG_FFDH},
    {"generators/ECKeyPairGenerator", BC, QS_ALG_EC_UNSPECIFIED}, {"generators/Ed25519KeyPairGenerator", BC, QS_ALG_ED25519},
    {"generators/X25519KeyPairGenerator", BC, QS_ALG_X25519}, {"kems/RSAKEMGenerator", BC, QS_ALG_RSA}, {"kems/RSAKEMExtractor", BC, QS_ALG_RSA}};
#define N_WATCH (sizeof WATCH / sizeof *WATCH)

/* ---- names ---- */
static int same(const char *a, const char *b) { return _stricmp(a, b) == 0; } /* these names are not case-sensitive */

uint32_t qs_java_algorithm(const char *sv, const char *name) {
    static const struct { const char *n; uint8_t alg; } KEY[] = {
        {"RSA", QS_ALG_RSA}, {"RSASSA-PSS", QS_ALG_RSA}, {"DSA", QS_ALG_DSA}, {"DiffieHellman", QS_ALG_FFDH}, {"DH", QS_ALG_FFDH},
        {"EC", QS_ALG_EC_UNSPECIFIED}, {"X25519", QS_ALG_X25519}, {"Ed25519", QS_ALG_ED25519},
        /* two curves */
        {"XDH", QS_ALG_EC_UNSPECIFIED}, {"EdDSA", QS_ALG_EC_UNSPECIFIED}, {"X448", QS_ALG_X448}, {"Ed448", QS_ALG_ED448}};
    if (strcmp(sv, "Cipher") == 0) {
        size_t n = strcspn(name, "/");
        return n == 3 && _strnicmp(name, "RSA", 3) == 0 ? QS_ALG_RSA : n == 5 && _strnicmp(name, "ECIES", 5) == 0 ? QS_ALG_EC_UNSPECIFIED : 0;
    }
    if (strcmp(sv, "KeyAgreement") == 0) {
        if (same(name, "ECDH")) return QS_ALG_ECDH;
        if (same(name, "ECMQV")) return QS_ALG_EC_UNSPECIFIED;
        if (same(name, "RSA") || same(name, "RSASSA-PSS") || same(name, "DSA") || same(name, "EC")) return 0;
    }
    if (strcmp(sv, "KEM") == 0) return same(name, "DHKEM") ? QS_ALG_EC_UNSPECIFIED : 0;
    if (strcmp(sv, "Signature") == 0) {
        const char *w = NULL;
        for (const char *p = name; *p; p++)
            if (_strnicmp(p, "with", 4) == 0) w = p + 4;
        if (w) {
            static const struct { const char *n; uint8_t alg; } S[] = {{"RSA", QS_ALG_RSA}, {"DSA", QS_ALG_DSA}, {"ECDSA", QS_ALG_ECDSA}};
            for (int i = 0; i < 3; i++) {
                size_t n = strlen(S[i].n);
                if (_strnicmp(w, S[i].n, n) == 0 && (w[n] == 0 || same(w + n, "inP1363Format") || _strnicmp(w + n, "and", 3) == 0)) return S[i].alg;
            }
            return 0;
        }
        if (same(name, "RSA") || same(name, "EC") || same(name, "DH") || same(name, "DiffieHellman")) return 0;
    }
    for (size_t i = 0; i < sizeof KEY / sizeof *KEY; i++)
        if (same(name, KEY[i].n)) return KEY[i].alg;
    return 0;
}

/* secp256r1, P-256, prime256v1, brainpoolP384r1, sect283k1: the first number from 112 to 571 */
static uint32_t curve_bits(const char *n) {
    for (; *n; n++) {
        if (*n < '0' || *n > '9') continue;
        char *e;
        unsigned long v = strtoul(n, &e, 10);
        if (v >= 112 && v <= 571) return (uint32_t)v;
        n = e - 1;
    }
    return 0;
}

int qs_java_is_name(const char *calls) { return calls[0] == '"' || calls[0] == '\\'; }

void qs_java_text(const char *calls, uint32_t algorithm, uint32_t bits, char *out, uint32_t cap) {
    int n = snprintf(out, cap, qs_java_is_name(calls) ? "Java class holds the name %.*s (%s" : "Java code calls %.*s (%s", (int)QS_JAVA_CALL, calls, qs_algorithm_name(algorithm));
    if (n > 0 && (uint32_t)n < cap) snprintf(out + n, cap - (uint32_t)n, bits ? ", %u bits)" : ")", bits);
}

/* ---- class file ---- */
typedef struct cls { qs_buf f; uint64_t at; int bad; qs_java_work *w; uint32_t n_cp; } cls;
static uint32_t be(cls *c, uint64_t o, uint32_t k) { /* big-endian */
    if (!qs_range_ok(c->f.len, o, k)) { c->bad = 1; return 0; }
    uint32_t v = 0;
    while (k--) v = v << 8 | c->f.ptr[o++];
    return v;
}
static uint32_t next(cls *c, uint32_t k) { uint32_t v = be(c, c->at, k); c->at += k; return v; }
/* entry i if it has this tag: the offset behind the tag; 0 otherwise */
static uint32_t entry(cls *c, uint32_t i, uint32_t tag) {
    uint32_t o = i < c->n_cp ? c->w->cp[i] : 0;
    return o && c->f.ptr[o] == tag ? o + 1 : 0;
}
static str utf8(cls *c, uint32_t i) {
    str s = {(const uint8_t *)"", 0};
    uint32_t o = entry(c, i, 1);
    if (o) s.n = be(c, o, 2), s.p = c->f.ptr + o + 2; /* checked when the pool was read */
    return s;
}
static str name_of(cls *c, uint32_t i, uint32_t tag) { /* Class and String entries */
    uint32_t o = entry(c, i, tag);
    return utf8(c, o ? be(c, o, 2) : 0);
}
static int eq(str s, const char *t) { return s.n == strlen(t) && memcmp(s.p, t, s.n) == 0; }
static int starts(str s, const char *t) { size_t n = strlen(t); return s.n >= n && memcmp(s.p, t, n) == 0; }
static int member(cls *c, uint32_t i, str *k, str *n, str *d) { /* Methodref, InterfaceMethodref */
    uint32_t o = entry(c, i, 10);
    if (!o) o = entry(c, i, 11);
    if (!o) return 0;
    *k = name_of(c, be(c, o, 2), 7);
    uint32_t t = entry(c, be(c, o + 2, 2), 12);
    *n = utf8(c, t ? be(c, t, 2) : 0), *d = utf8(c, t ? be(c, t + 2, 2) : 0);
    return t != 0;
}

static int pool(cls *c) { /* JVMS 4.4. 0: malformed */
    static const uint8_t SIZE_OF[21] = {0, 0, 0, 4, 4, 8, 8, 2, 2, 4, 4, 4, 4, 0, 0, 3, 2, 4, 4, 2, 2};
    c->at = 8, c->n_cp = next(c, 2);
    memset(c->w->cp, 0, c->n_cp * sizeof c->w->cp[0]);
    for (uint32_t i = 1; i < c->n_cp && !c->bad; i++) {
        uint32_t o = (uint32_t)c->at, tag = next(c, 1);
        uint32_t n = tag == 1 ? next(c, 2) : tag < 21 ? SIZE_OF[tag] : 0;
        if ((tag != 1 && !n) || !qs_range_ok(c->f.len, c->at, n)) return 0;
        c->w->cp[i] = o, c->at += n;
        if (tag == 5 || tag == 6) { if (++i < c->n_cp) c->w->cp[i] = 0; } /* these take two places */
    }
    return !c->bad;
}

static int watched(cls *c) { /* marks the Methodrefs of interest; 0: none */
    int any = 0;
    memset(c->w->watch, 0, sizeof c->w->watch);
    for (uint32_t i = 1; i < c->n_cp; i++) {
        str k, n, d;
        if (!entry(c, i, 10) || !member(c, i, &k, &n, &d)) continue;
        for (size_t t = 0; t < N_WATCH; t++) {
            int hit = 0;
            switch (WATCH[t].use) {
            case FACTORY: hit = eq(n, "getInstance") && starts(d, "(Ljava/lang/String;"); break;
            case SIZE: hit = eq(n, "initialize") && starts(d, "(I"); break;
            case CURVE: case NAMED: hit = eq(n, "<init>") && eq(d, "(Ljava/lang/String;)V"); break;
            case RSA_SPEC: hit = eq(n, "<init>") && starts(d, "(ILjava/math/BigInteger;"); break;
            default: hit = eq(n, "<init>"); break;
            }
            if (!hit) continue;
            if (WATCH[t].use == BC) {
                static const char BASE[] = "bouncycastle/crypto/";
                uint32_t m = (uint32_t)strlen(WATCH[t].cls) + (uint32_t)sizeof BASE - 1;
                hit = k.n >= m && memcmp(k.p + k.n - m, BASE, sizeof BASE - 1) == 0 && memcmp(k.p + k.n - m + sizeof BASE - 1, WATCH[t].cls, strlen(WATCH[t].cls)) == 0 &&
                      (k.n == m || k.p[k.n - m - 1] == '/');
            } else hit = eq(k, WATCH[t].cls);
            if (hit) { c->w->watch[i] = (uint8_t)(t + 1), any = 1; break; }
        }
    }
    return any;
}

/* ---- calls ---- */
static void clean(char *out, uint32_t cap, uint32_t *n, str s) {
    for (uint32_t i = 0; i < s.n && *n + 1 < cap; i++) out[(*n)++] = s.p[i] >= 0x20 && s.p[i] < 0x7F ? (char)s.p[i] : '?';
    out[*n] = 0;
}

typedef struct site { qs_java *r; str klass, method; uint64_t off; uint32_t len; } site;
static void add(const site *s, const char *calls, uint32_t alg, uint32_t bits) {
    qs_java *r = s->r;
    if (!qs_java_is_name(calls)) r->calls++;
    for (uint32_t i = 0; i < r->n_rows; i++)
        if (r->rows[i].algorithm == alg && r->rows[i].bits == bits && strcmp(r->rows[i].calls, calls) == 0) { r->rows[i].n++; return; }
    if (r->n_rows == QS_JAVA_MAX_ROWS) { r->truncated = 1; return; }
    qs_java_row *w = &r->rows[r->n_rows++];
    memset(w, 0, sizeof *w);
    strcpy_s(w->calls, sizeof w->calls, calls);
    uint32_t n = 0;
    clean(w->where, sizeof w->where, &n, s->klass);
    if (s->method.n && n + 2 < sizeof w->where) w->where[n++] = '.', w->where[n] = 0;
    clean(w->where, sizeof w->where, &n, s->method);
    w->off = s->off, w->len = s->len, w->n = 1, w->bits = (uint16_t)bits, w->algorithm = (uint8_t)alg;
}

static int plain(str s, char out[65]) { /* a name that can be shown as it is */
    if (s.n == 0 || s.n > 64) return 0;
    for (uint32_t i = 0; i < s.n; i++)
        if (s.p[i] <= 0x20 || s.p[i] >= 0x7F || s.p[i] == '"' || s.p[i] == '\\') return 0;
    memcpy(out, s.p, s.n), out[s.n] = 0;
    return 1;
}

/* one constant given to a watched method; *gen: algorithm a KeyPairGenerator was made for */
static void use(const site *s, uint32_t t, const val *v, uint32_t *gen) {
    const char *full = WATCH[t].cls, *shorter = strrchr(full, '/') + 1;
    char name[65], text[QS_JAVA_CALL];
    if (WATCH[t].use == RSA_SPEC) {
        if (v->i < 512 || v->i > 65535) return;
        snprintf(text, sizeof text, "new %s(%d)", shorter, (int)v->i);
        add(s, text, QS_ALG_RSA, (uint32_t)v->i);
        return;
    }
    if (!plain(v->s, name)) return;
    uint32_t alg = WATCH[t].use == FACTORY ? qs_java_algorithm(shorter, name) : WATCH[t].use == NAMED ? qs_java_algorithm("KeyFactory", name) : WATCH[t].alg;
    if (t == 0) *gen = *gen == 0 ? 0x100 | alg : 0x200; /* 0x200: more than one */
    if (!alg) return;
    snprintf(text, sizeof text, WATCH[t].use == FACTORY ? "%s.getInstance(\"%s\")" : "new %s(\"%s\")", shorter, name);
    add(s, text, alg, WATCH[t].use == CURVE ? curve_bits(name) : 0);
}

/* the instruction before the argument expression that ends at history place i (counted back from the newest, 0); -1: not simple */
static int step(const ins *h, uint32_t n, int i) {
    for (; i >= 0 && (uint32_t)i < n && i < (int)HIST; i++) {
        const ins *x = &h[(n - 1 - (uint32_t)i) % HIST];
        if (x->shape == S_PUSH) return i + 1;
        if (x->shape == S_INIT0) {
            if ((uint32_t)i + 2 >= n || i + 2 >= (int)HIST || h[(n - 2 - (uint32_t)i) % HIST].shape != S_DUP || h[(n - 3 - (uint32_t)i) % HIST].shape != S_NEW) return -1;
            return i + 3;
        }
        if (x->shape != S_ON_OBJECT) return -1; /* getfield, a call without arguments: its object comes before it */
    }
    return -1;
}

/* string constants that are names of public-key algorithms and hardly anything else ("RSA" or "EC" alone could be) */
static void names(cls *c, const site *s) {
    for (uint32_t i = 1; i < c->n_cp; i++) {
        char n[65], text[QS_JAVA_CALL];
        if (!entry(c, i, 8) || !plain(name_of(c, i, 8), n)) continue;
        uint32_t alg = strchr(n, '/') ? qs_java_algorithm("Cipher", n) : 0, bits = 0;
        if (!alg && strlen(n) > 4 && !same(n, "EdDSA")) alg = same(n, "ECDSA") ? QS_ALG_ECDSA : qs_java_algorithm("Signature", n);
        if (!alg && (same(n, "DiffieHellman") || same(n, "ECDH"))) alg = qs_java_algorithm("KeyAgreement", n);
        if (!alg && (_strnicmp(n, "secp", 4) == 0 || _strnicmp(n, "brainpoolP", 10) == 0) && (bits = curve_bits(n)) != 0) alg = QS_ALG_EC_UNSPECIFIED;
        if (!alg) continue;
        snprintf(text, sizeof text, "\"%s\"", n);
        add(s, text, alg, bits);
    }
}

void qs_java_done(qs_java *r) {
    uint32_t n = 0;
    uint8_t called[256] = {0};
    for (uint32_t i = 0; i < r->n_rows; i++)
        if (!qs_java_is_name(r->rows[i].calls)) called[r->rows[i].algorithm] = 1;
    for (uint32_t i = 0; i < r->n_rows; i++)
        if (!qs_java_is_name(r->rows[i].calls) || !called[r->rows[i].algorithm]) r->rows[n++] = r->rows[i];
    r->n_rows = n;
}

static uint32_t arg_slots(str d) { /* JVMS 4.3.3: long and double take two */
    uint32_t n = 0, i = 1;
    for (; i < d.n && d.p[i] != ')'; i++) {
        n += d.p[i] == 'J' || d.p[i] == 'D' ? 2 : 1;
        while (i < d.n && d.p[i] == '[') i++; /* an array takes one, whatever it holds */
        if (i < d.n && d.p[i] == 'L') while (i < d.n && d.p[i] != ';') i++;
    }
    return n;
}
static int no_args(str d) { return d.n > 2 && d.p[0] == '(' && d.p[1] == ')'; }

/* length of the instruction at p, 0: not valid. */
static uint32_t oplen(cls *c, uint64_t code, uint32_t p, uint32_t n) {
    uint32_t op = c->f.ptr[code + p], l = op < 202 ? OPLEN[op] : 0;
    if (op == 196) l = p + 1 < n && c->f.ptr[code + p + 1] == 132 ? 6 : 4;
    if (op == 170 || op == 171) {
        uint32_t q = (p + 4) & ~3u;
        if (q + (op == 170 ? 12 : 8) > n) return 0;
        uint64_t k = op == 170 ? (uint64_t)((int64_t)(int32_t)be(c, code + q + 8, 4) - (int32_t)be(c, code + q + 4, 4) + 1) * 4 + 12 : (uint64_t)be(c, code + q + 4, 4) * 8 + 8;
        l = k > n || q + k > n ? 0 : (uint32_t)(q + k - p);
    }
    return l && l <= n - p ? l : 0;
}

static void mark(cls *c, uint32_t n, int64_t to) {
    if (to >= 0 && to < n) c->w->target[to >> 3] |= (uint8_t)(1u << (to & 7));
    else c->bad = 1;
}

static val constant(cls *c, uint32_t i) {
    val v = {V_NONE, {NULL, 0}, 0};
    uint32_t o = entry(c, i, 3);
    if (o) v.kind = V_INT, v.i = (int32_t)be(c, o, 4);
    else if (entry(c, i, 8)) v.kind = V_STR, v.s = name_of(c, i, 8);
    return v;
}

static ins decode(cls *c, uint64_t code, uint32_t p) {
    const uint8_t *b = c->f.ptr + code + p;
    ins x = {p, S_OTHER, (uint8_t)(c->w->target[p >> 3] >> (p & 7) & 1), {V_NONE, {NULL, 0}, 0}};
    uint32_t op = b[0], slot = 256;
    str k, n, d;
    if (op >= 2 && op <= 8) x.v.kind = V_INT, x.v.i = (int32_t)op - 3;
    else if (op == 16) x.v.kind = V_INT, x.v.i = (int8_t)b[1];
    else if (op == 17) x.v.kind = V_INT, x.v.i = (int16_t)(b[1] << 8 | b[2]);
    else if (op == 18) x.v = constant(c, b[1]);
    else if (op == 19) x.v = constant(c, (uint32_t)b[1] << 8 | b[2]);
    if ((op >= 1 && op <= 25) || (op >= 26 && op <= 45) || op == 178) x.shape = S_PUSH;
    if (op == 21 || op == 25) slot = b[1];
    if (op >= 26 && op <= 29) slot = op - 26;
    if (op >= 42 && op <= 45) slot = op - 42;
    if (slot < 256 && c->w->stores[slot] == 1) x.v = c->w->local[slot];
    if (op == 180 || op == 192) x.shape = S_ON_OBJECT;
    if (op == 187) x.shape = S_NEW;
    if (op == 89) x.shape = S_DUP;
    if (op >= 182 && op <= 185 && member(c, (uint32_t)b[1] << 8 | b[2], &k, &n, &d) && no_args(d))
        x.shape = op == 183 && eq(n, "<init>") ? S_INIT0 : d.p[2] == 'V' ? S_OTHER : op == 184 ? S_PUSH : S_ON_OBJECT;
    return x;
}

static void body(cls *c, uint64_t code, uint32_t n, const site *s, uint32_t params) {
    qs_java_work *w = c->w;
    uint32_t p, l;
    int found = 0;
    memset(w->target, 0, n / 8 + 1);
    memset(w->stores, 0, sizeof w->stores);
    for (uint32_t i = 0; i < params && i < 256; i++) w->stores[i] = 2; /* set by the caller */
    for (p = 0; p < n; p += l) { /* first pass: lengths, where jumps land */
        uint32_t op = c->f.ptr[code + p];
        if ((l = oplen(c, code, p, n)) == 0) { c->bad = 1; return; }
        if ((op >= 153 && op <= 168) || op == 198 || op == 199) mark(c, n, (int64_t)p + (int16_t)be(c, code + p + 1, 2));
        if (op == 200 || op == 201) mark(c, n, (int64_t)p + (int32_t)be(c, code + p + 1, 4));
        if (op == 170 || op == 171) {
            uint32_t q = (p + 4) & ~3u;
            mark(c, n, (int64_t)p + (int32_t)be(c, code + q, 4));
            for (uint32_t i = q + 12; i + 4 <= p + l; i += op == 170 ? 4 : 8) mark(c, n, (int64_t)p + (int32_t)be(c, code + i, 4));
        }
        if (op >= 182 && op <= 184 && w->watch[be(c, code + p + 1, 2)]) found = 1;
    }
    if (c->bad || !found) return;
    ins prev = {0, S_OTHER, 0, {V_NONE, {NULL, 0}, 0}};
    for (p = 0; p < n; p += l) { /* second pass: local variables that are set once, to a constant */
        uint32_t op = c->f.ptr[code + p], slot = 256, two = 0;
        l = oplen(c, code, p, n);
        if (op >= 54 && op <= 58) slot = c->f.ptr[code + p + 1], two = op == 55 || op == 57;
        else if (op >= 59 && op <= 78) slot = (op - 59) & 3, two = (op >= 63 && op <= 66) || (op >= 71 && op <= 74);
        else if (op == 132) slot = c->f.ptr[code + p + 1];
        else if (op == 196) { slot = be(c, code + p + 2, 2); uint32_t o2 = c->f.ptr[code + p + 1]; if (o2 < 54 || o2 == 169) slot = 256; two = o2 == 55 || o2 == 57; }
        for (uint32_t i = slot; slot < 256 && i <= slot + two && i < 256; i++) {
            if (w->stores[i] < 2) w->stores[i]++;
            w->local[i] = prev.v;
            if (op == 132 || op == 196 || (w->target[p >> 3] >> (p & 7) & 1)) w->local[i].kind = V_NONE;
        }
        prev.v.kind = V_NONE;
        if (op < 21) prev = decode(c, code, p);
    }
    ins h[HIST];
    join j[MAX_JOIN];
    int32_t size[MAX_SIZES];
    uint32_t k = 0, nj = 0, gen = 0, n_size = 0;
    for (p = 0; p < n; p += l) {
        uint32_t op = c->f.ptr[code + p];
        l = oplen(c, code, p, n);
        ins x = decode(c, code, p);
        if (op == 167 && k && nj < MAX_JOIN && h[(k - 1) % HIST].v.kind) /* "b ? 1024 : 2048": the first value jumps over the second */
            j[nj].to = (uint32_t)((int64_t)p + (int16_t)be(c, code + p + 1, 2)), j[nj++].v = h[(k - 1) % HIST].v;
        uint32_t t = op >= 182 && op <= 184 ? w->watch[be(c, code + p + 1, 2)] : 0;
        if (t && op == (WATCH[t - 1].use == FACTORY ? 184u : WATCH[t - 1].use == SIZE ? 182u : 183u)) {
            t--;
            str kn, mn, d;
            member(c, be(c, code + p + 1, 2), &kn, &mn, &d);
            uint8_t want = WATCH[t].use == SIZE || WATCH[t].use == RSA_SPEC ? V_INT : V_STR;
            if (WATCH[t].use == BC) {
                char text[QS_JAVA_CALL];
                snprintf(text, sizeof text, "new %s of BouncyCastle", strrchr(WATCH[t].cls, '/') + 1);
                add(s, text, WATCH[t].alg, 0);
            } else {
                uint32_t args = arg_slots(d);
                int i = 0;
                for (uint32_t a = 1; a < args && i >= 0; a++) i = step(h, k, i);
                int hit = 0;
                if (i >= 0 && (uint32_t)i < k && i < (int)HIST) {
                    const ins *v = &h[(k - 1 - (uint32_t)i) % HIST];
                    uint32_t after = i ? h[(k - (uint32_t)i) % HIST].pc : p;
                    int joined = i ? h[(k - (uint32_t)i) % HIST].target : x.target, later = 0;
                    for (int e = 0; e + 1 < i; e++) later |= h[(k - 1 - (uint32_t)e) % HIST].target;
                    if (i) later |= x.target;
                    if (v->v.kind == want && !later) {
                        hit = 1;
                        if (want == V_STR || WATCH[t].use == RSA_SPEC) use(s, t, &v->v, &gen);
                        else if (n_size < MAX_SIZES) size[n_size++] = v->v.i;
                        int known = !joined;
                        for (uint32_t q = 0; joined && q < nj; q++)
                            if (j[q].to == after && j[q].v.kind == want) {
                                known = 1;
                                if (want == V_STR || WATCH[t].use == RSA_SPEC) use(s, t, &j[q].v, &gen);
                                else if (n_size < MAX_SIZES) size[n_size++] = j[q].v.i;
                            }
                        if (!known && WATCH[t].use == FACTORY) { /* another path brings a value that is not known */
                            s->r->unknown++;
                            if (t == 0) gen = 0x200;
                        }
                    }
                }
                if (!hit && WATCH[t].use == FACTORY) {
                    s->r->unknown++;
                    if (t == 0) gen = 0x200;
                }
            }
        }
        h[k++ % HIST] = x;
    }
    /* a size belongs to the one generator that the method makes */
    if (gen > 0x100 && gen < 0x200)
        for (uint32_t i = 0; i < n_size; i++) {
            char text[QS_JAVA_CALL];
            if (size[i] < 112 || size[i] > 65535) continue;
            snprintf(text, sizeof text, "KeyPairGenerator.initialize(%d)", (int)size[i]);
            add(s, text, gen & 0xFF, (uint32_t)size[i]);
        }
}

static void attributes(cls *c, const site *s, uint32_t params) { /* of one method */
    for (uint32_t a = next(c, 2); a && !c->bad; a--) {
        str n = utf8(c, next(c, 2));
        uint32_t len = next(c, 4);
        uint64_t at = c->at;
        if (!qs_range_ok(c->f.len, at, len)) { c->bad = 1; return; }
        if (s && eq(n, "Code")) {
            uint32_t cl = be(c, at + 4, 4);
            if (len < 12 || cl == 0 || cl > MAX_CODE || cl > len - 12) { c->bad = 1; return; }
            body(c, at + 8, cl, s, params);
        }
        c->at = at + len;
    }
}

qs_rc qs_java_class(qs_java *r, qs_buf f, uint64_t off, uint32_t len) {
    if (!r->work && !(r->work = (qs_java_work *)malloc(sizeof *r->work))) return QS_RC_NO_MEMORY;
    if (!r->rows && !(r->rows = (qs_java_row *)malloc(QS_JAVA_MAX_ROWS * sizeof *r->rows))) return QS_RC_NO_MEMORY;
    cls c = {f, 0, 0, r->work, 0};
    r->classes++;
    if (f.len > UINT32_MAX || be(&c, 0, 4) != 0xCAFEBABEu || !pool(&c)) { r->undecodable++; return QS_RC_OK; }
    c.at += 2;
    uint32_t self = next(&c, 2);
    for (uint32_t i = 1; r->prot && i < c.n_cp; i++) {
        str n = entry(&c, i, 7) ? name_of(&c, i, 7) : (str){(const uint8_t *)"", 0};
        if (n.n) qs_pr_name(r->prot, i == self ? QS_PR_CONTAINS : QS_PR_CALLS, n.p, n.n);
    }
    site s = {r, name_of(&c, self, 7), {(const uint8_t *)"", 0}, off, len};
    names(&c, &s);
    if (!watched(&c)) return QS_RC_OK;
    c.at += 2;
    c.at += 2ull * next(&c, 2);
    for (int kind = 0; kind < 2; kind++) /* fields, methods */
        for (uint32_t m = next(&c, 2); m && !c.bad; m--) {
            uint32_t flags = next(&c, 2);
            s.method = utf8(&c, next(&c, 2));
            str d = utf8(&c, next(&c, 2));
            attributes(&c, kind ? &s : NULL, arg_slots(d) + !(flags & 8)); /* 8: static */
        }
    r->undecodable += c.bad != 0;
    return QS_RC_OK;
}

void qs_java_free(qs_java *r) {
    free(r->rows), free(r->work);
    memset(r, 0, sizeof *r);
}

void qs_java_write(qs_json *j, const qs_java *r) {
    qs_json_obj_begin(j);
    qs_json_ku64(j, "classes", r->classes);
    qs_json_ku64(j, "undecodable", r->undecodable);
    qs_json_ku64(j, "calls", r->calls);
    qs_json_ku64(j, "algorithm_not_constant", r->unknown);
    qs_json_kbool(j, "truncated", r->truncated);
    qs_json_key(j, "listed");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < r->n_rows; i++) {
        const qs_java_row *w = &r->rows[i];
        qs_json_obj_begin(j);
        qs_json_kstr(j, "calls", w->calls);
        qs_json_kstr(j, "algorithm", qs_algorithm_name(w->algorithm));
        if (w->bits) qs_json_ku64(j, "key_bits", w->bits);
        qs_json_ku64(j, "count", w->n);
        qs_json_kstr(j, "first_in", w->where);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
}
