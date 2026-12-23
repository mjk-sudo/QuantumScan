/* Public-key and certificate reader (RSA: SPEC D36; EC, DSA, DH: D43); contract and sources: include/qs/rsakey.h. All positions are
 * 64-bit and every read is bounded by the enclosing element or the file. */
#include "qs/rsakey.h"

#include <string.h>

#include "qs/der.h"
#include "qs/hash.h"
#include "qs/model.h"

#define PEM_MAX_DER 16384u

typedef struct tlv { uint64_t off, val, end; uint32_t tag; } tlv;
typedef struct rd {
    const uint8_t *p;
    uint32_t (*hdr)(qs_der_job *);
    int whole;                  /* the object's end is known (PEM), so weaker forms may be read */
    uint8_t alg;                /* out: qs_algorithm of the accepted key */
    uint32_t *points, *limited; /* curve checks done; set when they ran out */
} rd;

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* The element at pos, which must have this tag, a minimal length and end by `end`. */
static int elem(const rd *r, uint64_t pos, uint64_t end, uint32_t tag, tlv *t) {
    if (pos >= end || r->p[pos] != tag) return 0;
    qs_der_job j;
    memset(&j, 0, sizeof j);
    j.p = r->p, j.len = end, j.pos = pos;
    if (r->hdr(&j) != QS_DER_OK || (j.flags & QS_DER_F_NONMINIMAL)) return 0;
    t->off = pos, t->val = j.value_off, t->end = j.value_off + j.value_len, t->tag = j.tag;
    return 1;
}

static uint32_t top_bits(uint8_t b) {
    uint32_t n = 0;
    for (; b; b >>= 1) n++;
    return n;
}

/* A positive INTEGER with a minimal encoding; v/n: its magnitude without the sign byte. */
static int uint_elem(const rd *r, uint64_t pos, uint64_t end, tlv *t, const uint8_t **v, uint64_t *n) {
    if (!elem(r, pos, end, 0x02, t) || t->end == t->val) return 0;
    *v = r->p + t->val, *n = t->end - t->val;
    if ((*v)[0] & 0x80) return 0;
    if ((*v)[0] == 0) {
        if (*n < 2 || !((*v)[1] & 0x80)) return 0;
        ++*v, --*n;
    }
    return 1;
}

/* big-endian modulus without leading zero bytes; 0 = not acceptable */
static uint32_t modulus_bits(const uint8_t *v, uint64_t n) {
    if (n == 0 || n > QS_RSA_MAX_BITS / 8 || v[0] == 0 || !(v[n - 1] & 1)) return 0;
    uint32_t b = (uint32_t)(n - 1) * 8 + top_bits(v[0]);
    return b >= QS_RSA_MIN_BITS ? b : 0;
}

static int exponent_ok(const uint8_t *v, uint64_t n) {
    return n >= 1 && n <= 32 && (v[n - 1] & 1) && (n > 1 || v[0] >= 3);
}

/* n and e at pos; returns the bits, *after = the byte after e */
static uint32_t n_and_e(const rd *r, uint64_t pos, uint64_t end, uint64_t *after) {
    tlv t;
    const uint8_t *v;
    uint64_t n;
    if (!uint_elem(r, pos, end, &t, &v, &n)) return 0;
    uint32_t bits = modulus_bits(v, n);
    if (!bits || !uint_elem(r, t.end, end, &t, &v, &n) || !exponent_ok(v, n)) return 0;
    *after = t.end;
    return bits;
}

static uint32_t pkcs1_public(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s;
    uint64_t after;
    if (!elem(r, pos, end, 0x30, &s)) return 0;
    uint32_t bits = n_and_e(r, s.val, s.end, &after);
    *obj_end = s.end;
    return bits && after == s.end ? bits : 0;
}

static int is_zero_int(const rd *r, uint64_t pos, uint64_t end) {
    return end - pos >= 3 && r->p[pos] == 0x02 && r->p[pos + 1] == 0x01 && r->p[pos + 2] == 0;
}

static uint32_t pkcs1_private(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, t;
    uint64_t at;
    if (!elem(r, pos, end, 0x30, &s) || !is_zero_int(r, s.val, s.end)) return 0;
    uint32_t bits = n_and_e(r, s.val + 3, s.end, &at);
    if (!bits) return 0;
    for (int i = 0; i < 6; i++) { /* d, p, q, dP, dQ, qInv */
        const uint8_t *v;
        uint64_t n;
        if (!uint_elem(r, at, s.end, &t, &v, &n)) return 0;
        at = t.end;
    }
    *obj_end = s.end;
    return at == s.end ? bits : 0;
}

/* AlgorithmIdentifier { rsaEncryption, NULL } (RFC 8017 App. A.1) */
static const uint8_t RSA_ALG[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

static int rsa_alg(const rd *r, uint64_t pos, uint64_t end) {
    return pos <= end && end - pos >= sizeof RSA_ALG && memcmp(r->p + pos, RSA_ALG, sizeof RSA_ALG) == 0;
}

static uint32_t spki(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, b;
    uint64_t e;
    if (!elem(r, pos, end, 0x30, &s) || !rsa_alg(r, s.val, s.end) ||
        !elem(r, s.val + sizeof RSA_ALG, s.end, 0x03, &b) || b.end != s.end || b.end == b.val || r->p[b.val] != 0)
        return 0;
    uint32_t bits = pkcs1_public(r, b.val + 1, b.end, &e);
    *obj_end = s.end;
    return bits && e == b.end ? bits : 0;
}

static uint32_t pkcs8_private(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, o, a;
    uint64_t e;
    if (!elem(r, pos, end, 0x30, &s) || !is_zero_int(r, s.val, s.end) || !rsa_alg(r, s.val + 3, s.end) ||
        !elem(r, s.val + 3 + sizeof RSA_ALG, s.end, 0x04, &o))
        return 0;
    if (o.end != s.end && !(elem(r, o.end, s.end, 0xA0, &a) && a.end == s.end)) return 0; /* attributes */
    uint32_t bits = pkcs1_private(r, o.val, o.end, &e);
    *obj_end = s.end;
    return bits && e == o.end ? bits : 0;
}

/* ---- elliptic curves (SPEC D43) ---- */
#define FE 18 /* 576 bits: sums and doublings of 521-bit values never carry out */
typedef struct curve {
    uint32_t bits, bytes, oid_len;
    uint8_t oid[8];
    uint32_t p[FE], b[FE]; /* SP 800-186 Sec. 3.2.1.3-5, least significant word first; a = -3 */
} curve;
static const curve CURVES[3] = {
    {256, 32, 8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07},
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu},
     {0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u, 0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u}},
    {384, 48, 5, {0x2B, 0x81, 0x04, 0x00, 0x22},
     {0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu},
     {0xD3EC2AEFu, 0x2A85C8EDu, 0x8A2ED19Du, 0xC656398Du, 0x5013875Au, 0x0314088Fu, 0xFE814112u, 0x181D9C6Eu, 0xE3F82D19u, 0x988E056Bu, 0xE23EE7E4u, 0xB3312FA7u}},
    {521, 66, 5, {0x2B, 0x81, 0x04, 0x00, 0x23},
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu},
     {0x6B503F00u, 0xEF451FD4u, 0x3D2C34F1u, 0x3573DF88u, 0x3BB1BF07u, 0x1652C0BDu, 0xEC7E937Bu, 0x56193951u, 0x8EF109E1u, 0xB8B48991u, 0x99B315F3u, 0xA2DA725Bu, 0xB68540EEu, 0x929A21A0u, 0x8E1C9A1Fu, 0x953EB961u, 0x00000051u}},
};

static int fe_cmp(const uint32_t *a, const uint32_t *b) {
    for (int i = FE - 1; i >= 0; i--)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

static void fe_add(uint32_t *r, const uint32_t *a, const uint32_t *b, const uint32_t *p) {
    uint64_t c = 0;
    for (int i = 0; i < FE; i++) c += (uint64_t)a[i] + b[i], r[i] = (uint32_t)c, c >>= 32;
    if (fe_cmp(r, p) < 0) return;
    int64_t d = 0;
    for (int i = 0; i < FE; i++) d += (int64_t)r[i] - p[i], r[i] = (uint32_t)d, d >>= 32;
}

static void fe_mul(uint32_t *r, const uint32_t *a, const uint32_t *b, const curve *c) {
    uint32_t t[FE] = {0};
    for (uint32_t i = c->bits; i-- > 0;) {
        fe_add(t, t, t, c->p);
        if (b[i / 32] >> (i % 32) & 1) fe_add(t, t, a, c->p);
    }
    memcpy(r, t, sizeof t);
}

/* big-endian coordinate below p */
static int fe_read(uint32_t *r, const uint8_t *v, const curve *c) {
    memset(r, 0, FE * sizeof *r);
    for (uint32_t i = 0; i < c->bytes; i++) r[i / 4] |= (uint32_t)v[c->bytes - 1 - i] << (8 * (i % 4));
    return fe_cmp(r, c->p) < 0;
}

/* y^2 + 3x = x^3 + b (mod p) */
static int on_curve(rd *r, const uint8_t *xy, const curve *c) {
    uint32_t x[FE], y[FE], t[FE];
    if (!fe_read(x, xy, c) || !fe_read(y, xy + c->bytes, c)) return 0;
    if (*r->points == QS_KEY_MAX_POINTS) { *r->limited = 1; return 0; }
    ++*r->points;
    fe_mul(y, y, y, c);
    for (int i = 0; i < 3; i++) fe_add(y, y, x, c->p);
    fe_mul(t, x, x, c);
    fe_mul(t, t, x, c);
    fe_add(t, t, c->b, c->p);
    return fe_cmp(y, t) == 0;
}

/* The bytes [at, end) are an EC public key (SEC 1 point). A compressed point cannot be checked cheaply, so it
 * counts only where the whole object is delimited (PEM). */
static int ec_point(rd *r, uint64_t at, uint64_t end, const curve *c) {
    const uint8_t *v = r->p + at;
    uint32_t x[FE];
    if (end - at == 1 + 2ull * c->bytes && v[0] == 4) return on_curve(r, v + 1, c);
    return r->whole && end - at == 1ull + c->bytes && (v[0] == 2 || v[0] == 3) && fe_read(x, v + 1, c);
}

static const curve *curve_oid(const rd *r, uint64_t pos, uint64_t end) {
    tlv o;
    if (!elem(r, pos, end, 0x06, &o) || o.end != end) return NULL;
    for (int i = 0; i < 3; i++)
        if (o.end - o.val == CURVES[i].oid_len && memcmp(r->p + o.val, CURVES[i].oid, CURVES[i].oid_len) == 0) return &CURVES[i];
    return NULL;
}

/* RFC 5915 ECPrivateKey; c is the curve named outside it, or NULL */
static uint32_t sec1_private(rd *r, uint64_t pos, uint64_t end, const curve *c, uint64_t *obj_end) {
    tlv s, v, k, x, b;
    int pub = 0;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x02, &v) || v.end - v.val != 1 || r->p[v.val] != 1 ||
        !elem(r, v.end, s.end, 0x04, &k))
        return 0;
    uint64_t at = k.end;
    if (elem(r, at, s.end, 0xA0, &x)) {
        const curve *in = curve_oid(r, x.val, x.end);
        if (!in || (c && c != in)) return 0;
        c = in, at = x.end;
    }
    if (!c || k.end - k.val != c->bytes) return 0;
    if (elem(r, at, s.end, 0xA1, &x)) {
        if (!elem(r, x.val, x.end, 0x03, &b) || b.end != x.end || b.end == b.val || r->p[b.val] != 0 ||
            !ec_point(r, b.val + 1, b.end, c))
            return 0;
        pub = 1, at = x.end;
    }
    *obj_end = s.end;
    /* without the public key only a fixed prefix would be checked, and programs carry such prefixes as constants */
    return at == s.end && (pub || r->whole) ? c->bits : 0;
}

/* ---- AlgorithmIdentifier of the other key types ---- */
typedef struct alg_id { uint8_t alg; uint32_t bits; const curve *c; const uint8_t *p; uint64_t n; } alg_id;

/* 1 < v < p, both big-endian without leading zeros */
static int below(const uint8_t *v, uint64_t n, const uint8_t *p, uint64_t pn) {
    if (n == 0 || (n == 1 && v[0] < 2)) return 0;
    return n < pn || (n == pn && memcmp(v, p, (size_t)n) < 0);
}

static int other_alg(const rd *r, uint64_t pos, uint64_t end, alg_id *a, uint64_t *after) {
    static const uint8_t EC[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}, DSA[] = {0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01},
                         DHX[] = {0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01},
                         DH3[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01};
    tlv s, o, q, t;
    memset(a, 0, sizeof *a);
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x06, &o)) return 0;
    const uint8_t *id = r->p + o.val;
    uint64_t n = o.end - o.val;
    *after = s.end;
    if (n == 3 && id[0] == 0x2B && id[1] == 0x65 && (id[2] == 0x6E || id[2] == 0x70)) { /* RFC 8410 */
        a->alg = id[2] == 0x6E ? QS_ALG_X25519 : QS_ALG_ED25519, a->bits = 255;
        return o.end == s.end;
    }
    if (n == sizeof EC && memcmp(id, EC, n) == 0) {
        a->alg = QS_ALG_EC_UNSPECIFIED, a->c = curve_oid(r, o.end, s.end);
        if (a->c) a->bits = a->c->bits;
        return a->c != NULL;
    }
    int dsa = n == sizeof DSA && memcmp(id, DSA, n) == 0, dhx = n == sizeof DHX && memcmp(id, DHX, n) == 0;
    if (!dsa && !dhx && !(n == sizeof DH3 && memcmp(id, DH3, n) == 0)) return 0;
    const uint8_t *g;
    uint64_t gn;
    if (!elem(r, o.end, s.end, 0x30, &q) || q.end != s.end || !uint_elem(r, q.val, q.end, &t, &a->p, &a->n)) return 0;
    a->alg = dsa ? QS_ALG_DSA : QS_ALG_FFDH, a->bits = modulus_bits(a->p, a->n);
    if (!a->bits || !uint_elem(r, t.end, q.end, &t, &g, &gn) || !below(g, gn, a->p, a->n)) return 0; /* DSA: q, DH: g */
    if (dsa) return uint_elem(r, t.end, q.end, &t, &g, &gn) && below(g, gn, a->p, a->n) && t.end == q.end;
    return !dhx || (uint_elem(r, t.end, q.end, &t, &g, &gn) && below(g, gn, a->p, a->n)); /* then j, validationParms */
}

static uint32_t spki_other(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, b, t;
    alg_id a;
    uint64_t at, n;
    const uint8_t *y;
    if (!elem(r, pos, end, 0x30, &s) || !other_alg(r, s.val, s.end, &a, &at) || !elem(r, at, s.end, 0x03, &b) || b.end != s.end ||
        b.end == b.val || r->p[b.val] != 0)
        return 0;
    int ok = a.c ? ec_point(r, b.val + 1, b.end, a.c)
             : a.p ? uint_elem(r, b.val + 1, b.end, &t, &y, &n) && t.end == b.end && below(y, n, a.p, a.n)
                   : r->whole && b.end - b.val == 33;
    r->alg = a.alg, *obj_end = s.end;
    return ok ? a.bits : 0;
}

static uint32_t pkcs8_other(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, o, t;
    alg_id a;
    uint64_t at, n, e = 0;
    const uint8_t *x;
    if (!elem(r, pos, end, 0x30, &s) || !is_zero_int(r, s.val, s.end) || !other_alg(r, s.val + 3, s.end, &a, &at) ||
        !elem(r, at, s.end, 0x04, &o) || (o.end != s.end && !(elem(r, o.end, s.end, 0xA0, &t) && t.end == s.end)))
        return 0;
    int ok = a.c ? sec1_private(r, o.val, o.end, a.c, &e) && e == o.end
             : a.p ? uint_elem(r, o.val, o.end, &t, &x, &n) && t.end == o.end && below(x, n, a.p, a.n)
                   : r->whole && elem(r, o.val, o.end, 0x04, &t) && t.end == o.end && t.end - t.val == 32;
    r->alg = a.alg, *obj_end = s.end;
    return ok ? a.bits : 0;
}

/* BCRYPT_ECCKEY_BLOB: "ECS1".."ECS6" / "ECK1".."ECK6", cbKey, X, Y, then d in the even (private) ones */
static uint32_t ecc_blob(rd *r, uint64_t len, uint64_t pos, uint8_t *form, uint64_t *obj_end) {
    const uint8_t *p = r->p + pos;
    if (len - pos < 8 || p[1] != 'C' || (p[2] != 'S' && p[2] != 'K') || p[3] < '1' || p[3] > '6') return 0;
    const curve *c = &CURVES[(p[3] - '1') / 2];
    int priv = (p[3] - '1') & 1;
    uint64_t need = 8 + (2ull + (uint64_t)priv) * c->bytes;
    if (rd32(p + 4) != c->bytes || len - pos < need || !on_curve(r, p + 8, c)) return 0;
    r->alg = p[2] == 'S' ? QS_ALG_ECDSA : QS_ALG_ECDH;
    *form = priv ? QS_KEY_CNG_PRIVATE : QS_KEY_CNG_PUBLIC, *obj_end = pos + need;
    return c->bits;
}

/* BCRYPT_DH_KEY_BLOB "DHPB"/"DHPV", BCRYPT_DSA_KEY_BLOB "DSPB"/"DSPV", BCRYPT_DSA_KEY_BLOB_V2 "DPB2"/"DPV2":
 * header, (seed, q,) p, g, y, then x in the private ones; all big-endian, cbKey bytes each */
static uint32_t ff_blob(rd *r, uint64_t len, uint64_t pos, uint8_t *form, uint64_t *obj_end) {
    const uint8_t *p = r->p + pos;
    if (len - pos < 28) return 0;
    int dh = memcmp(p, "DHP", 3) == 0, v1 = memcmp(p, "DSP", 3) == 0, v2 = p[1] == 'P' && p[3] == '2';
    uint8_t kind = v2 ? p[2] : p[3];
    if ((!dh && !v1 && !v2) || (kind != 'B' && kind != 'V')) return 0;
    uint64_t k = rd32(p + 4), head = dh ? 8 : 52, xn = dh ? k : 20;
    if (k < QS_RSA_MIN_BITS / 8 || k > QS_RSA_MAX_BITS / 8 || (v1 && k > 128)) return 0;
    if (v2) {
        uint64_t seed = rd32(p + 16);
        xn = rd32(p + 20);
        if (rd32(p + 8) > 2 || rd32(p + 12) > 1 || seed > 64 || xn < 20 || xn > 64) return 0;
        head = 28 + seed + xn;
    }
    uint64_t need = head + 3 * k + (kind == 'V' ? xn : 0);
    if (len - pos < need) return 0;
    const uint8_t *m = p + head;
    uint32_t bits = modulus_bits(m, k);
    for (int i = 1; bits && i < 3; i++) { /* g, y */
        const uint8_t *v = m + (uint64_t)i * k;
        uint64_t n = k;
        while (n && *v == 0) v++, n--;
        if (!below(v, n, m, k)) return 0;
    }
    r->alg = dh ? QS_ALG_FFDH : QS_ALG_DSA;
    *form = kind == 'V' ? QS_KEY_CNG_PRIVATE : QS_KEY_CNG_PUBLIC, *obj_end = pos + need;
    return bits;
}

static uint32_t spki_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    uint32_t bits = spki(r, pos, end, obj_end);
    return bits ? bits : spki_other(r, pos, end, obj_end);
}
static uint32_t pkcs8_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    uint32_t bits = pkcs8_private(r, pos, end, obj_end);
    return bits ? bits : pkcs8_other(r, pos, end, obj_end);
}
static uint32_t sec1_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    r->alg = QS_ALG_EC_UNSPECIFIED;
    return sec1_private(r, pos, end, NULL, obj_end);
}

static uint32_t certificate(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, tbs, t;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x30, &tbs)) return 0;
    uint64_t at = tbs.val, e;
    if (elem(r, at, tbs.end, 0xA0, &t)) at = t.end;    /* version */
    if (!elem(r, at, tbs.end, 0x02, &t)) return 0;     /* serialNumber */
    for (int i = 0; i < 4; i++)                        /* signature, issuer, validity, subject */
        if (!elem(r, t.end, tbs.end, 0x30, &t)) return 0;
    uint32_t bits = spki_any(r, t.end, tbs.end, &e);
    if (!bits || !elem(r, tbs.end, s.end, 0x30, &t) || !elem(r, t.end, s.end, 0x03, &t) || t.end != s.end) return 0;
    *obj_end = s.end;
    return bits;
}

static uint32_t pkcs1_pub(rd *r, uint64_t pos, uint64_t end, uint64_t *e) { return pkcs1_public(r, pos, end, e); }
static uint32_t pkcs1_priv(rd *r, uint64_t pos, uint64_t end, uint64_t *e) { return pkcs1_private(r, pos, end, e); }

/* Any of the DER forms at pos; outer forms first, since each contains the inner ones. */
static uint32_t der_key(rd *r, uint64_t pos, uint64_t end, uint8_t *form, uint64_t *obj_end) {
    static const struct { uint8_t form; uint32_t (*fn)(rd *, uint64_t, uint64_t, uint64_t *); } F[] = {
        {QS_KEY_X509_CERTIFICATE, certificate}, {QS_KEY_SPKI, spki_any},      {QS_KEY_PKCS1_PUBLIC, pkcs1_pub},
        {QS_KEY_PKCS8_PRIVATE, pkcs8_any},      {QS_KEY_PKCS1_PRIVATE, pkcs1_priv}, {QS_KEY_SEC1_PRIVATE, sec1_any}};
    for (size_t i = 0; i < sizeof F / sizeof F[0]; i++) {
        r->alg = QS_ALG_RSA;
        uint32_t bits = F[i].fn(r, pos, end, obj_end);
        if (bits) { *form = F[i].form; return bits; }
    }
    return 0;
}

/* ContentInfo { signedData, [0] SignedData { version, digestAlgorithms, { SPC_INDIRECT_DATA ... } } }:
 * an Authenticode signature, also when it belongs to a program embedded in this file. */
static int authenticode(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    static const uint8_t signed_data[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02}; /* 1.2.840.113549.1.7.2 */
    static const uint8_t spc[] = {0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};   /* 1.3.6.1.4.1.311.2.1.4 */
    tlv s, x, d, t;
    if (!elem(r, pos, end, 0x30, &s) || s.end - s.val < sizeof signed_data ||
        memcmp(r->p + s.val, signed_data, sizeof signed_data) != 0 || !elem(r, s.val + sizeof signed_data, s.end, 0xA0, &x) ||
        !elem(r, x.val, x.end, 0x30, &d) || !elem(r, d.val, d.end, 0x02, &t) || !elem(r, t.end, d.end, 0x31, &t) ||
        !elem(r, t.end, d.end, 0x30, &t) || t.end - t.val < sizeof spc || memcmp(r->p + t.val, spc, sizeof spc) != 0)
        return 0;
    *obj_end = s.end;
    return 1;
}

/* BCRYPT_RSAKEY_BLOB: "RSA1"/"RSA2"/"RSA3", BitLength, cbPublicExp, cbModulus, cbPrime1, cbPrime2, then
 * exponent and modulus (big-endian), then the private parts. */
static uint32_t cng_blob(qs_buf f, uint64_t pos, uint8_t *form, uint64_t *obj_end) {
    if (f.len - pos < 24) return 0;
    const uint8_t *p = f.ptr + pos;
    uint32_t bits = rd32(p + 4), ce = rd32(p + 8), cm = rd32(p + 12), c1 = rd32(p + 16), c2 = rd32(p + 20);
    if (bits < QS_RSA_MIN_BITS || bits > QS_RSA_MAX_BITS || ce == 0 || ce > 32 || cm != (bits + 7) / 8) return 0;
    if (p[3] == '1' ? (c1 | c2) != 0 : (c1 == 0 || c2 == 0 || c1 > cm || c2 > cm)) return 0;
    uint64_t need = 24ull + ce + cm + c1 + c2;
    if (p[3] == '3') need += 2ull * c1 + c2 + cm; /* dP, dQ, qInv, d */
    if (f.len - pos < need) return 0;
    const uint8_t *e = p + 24, *en = e;
    uint32_t el = ce;
    while (el && *en == 0) en++, el--;
    if (!exponent_ok(en, el) || modulus_bits(e + ce, cm) != bits) return 0;
    *form = p[3] == '1' ? QS_KEY_CNG_PUBLIC : QS_KEY_CNG_PRIVATE;
    *obj_end = pos + need;
    return bits;
}

/* PUBLICKEYSTRUC { type, version 2, 0, ALG_ID } + RSAPUBKEY { magic, bitlen, pubexp } + modulus
 * (little-endian) + private parts. pos is the magic, 8 bytes into the blob. */
static uint32_t capi_blob(qs_buf f, uint64_t pos, uint8_t *form, uint64_t *obj_end, int *strong_name) {
    if (pos < 8 || f.len - pos < 12) return 0;
    const uint8_t *p = f.ptr + pos;
    uint32_t alg = rd32(p - 4), bits = rd32(p + 4), exp = rd32(p + 8);
    int priv = p[3] == '2';
    if (p[-8] != (priv ? 7 : 6) || p[-7] != 2 || p[-6] || p[-5] || (alg != 0xA400u && alg != 0x2400u)) return 0;
    if (bits < QS_RSA_MIN_BITS || bits > QS_RSA_MAX_BITS || bits % 16 || !(exp & 1) || exp < 3) return 0;
    uint64_t cm = bits / 8, need = 12 + cm + (priv ? 5 * (cm / 2) + cm : 0);
    if (f.len - pos < need || !(p[12] & 1) || !(p[12 + cm - 1] & 0x80)) return 0;
    *form = priv ? QS_KEY_CAPI_PRIVATE : QS_KEY_CAPI_PUBLIC;
    *obj_end = pos + need;
    /* StrongName.h PublicKeyBlob: SigAlgID, HashAlgID (ALG_CLASS_HASH), cbPublicKey before the blob */
    *strong_name = !priv && pos >= 20 && rd32(p - 20) == 0x2400u && (rd32(p - 16) & 0xE000u) == 0x8000u && rd32(p - 12) == 8 + need;
    return bits;
}

static int b64(uint8_t c) {
    return c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52
           : c == '+' ? 62 : c == '/' ? 63 : -1;
}

static int lit(qs_buf f, uint64_t *pos, const char *s) {
    size_t n = strlen(s);
    if (f.len - *pos < n || memcmp(f.ptr + *pos, s, n) != 0) return 0;
    *pos += n;
    return 1;
}

/* -----BEGIN label----- base64 -----END label-----. Line breaks may be written as the two characters
 * \n or \r (text inside a script or JSON string). */
static uint32_t pem_key(qs_buf f, uint64_t pos, rd *in, uint8_t *der, uint8_t *form,
                        uint64_t *der_len, uint64_t *obj_end) {
    static const struct { const char *label; uint8_t form; } L[] = {
        {"CERTIFICATE-----", QS_KEY_X509_CERTIFICATE}, {"PUBLIC KEY-----", QS_KEY_SPKI},
        {"RSA PUBLIC KEY-----", QS_KEY_PKCS1_PUBLIC},  {"RSA PRIVATE KEY-----", QS_KEY_PKCS1_PRIVATE},
        {"PRIVATE KEY-----", QS_KEY_PKCS8_PRIVATE},    {"EC PRIVATE KEY-----", QS_KEY_SEC1_PRIVATE}};
    if (!lit(f, &pos, "-----BEGIN ")) return 0;
    size_t l = 0;
    while (l < sizeof L / sizeof L[0] && !lit(f, &pos, L[l].label)) l++;
    if (l == sizeof L / sizeof L[0]) return 0;
    uint32_t acc = 0, nb = 0, n = 0, pad = 0, chars = 0;
    for (; pos < f.len && f.ptr[pos] != '-'; pos++) {
        uint8_t c = f.ptr[pos];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '\\' && f.len - pos > 1 && (f.ptr[pos + 1] == 'n' || f.ptr[pos + 1] == 'r')) { pos++; continue; }
        chars++;
        if (c == '=') { pad++; continue; }
        int v = b64(c);
        if (v < 0 || pad) return 0;
        acc = acc << 6 | (uint32_t)v, nb += 6;
        if (nb >= 8) {
            if (n == PEM_MAX_DER) return 0;
            nb -= 8;
            der[n++] = (uint8_t)(acc >> nb);
        }
    }
    if (chars % 4 || pad > 2 || !lit(f, &pos, "-----END ") || !lit(f, &pos, L[l].label)) return 0;
    rd r = *in;
    r.p = der, r.whole = 1;
    uint64_t e = 0;
    uint32_t bits = der_key(&r, 0, n, form, &e);
    if (!bits || e != n || *form != L[l].form) return 0;
    in->alg = r.alg;
    *der_len = n, *obj_end = pos;
    return bits;
}

qs_rc qs_rsa_next(qs_buf f, int use_asm, qs_rsa_cursor *c, qs_rsa_key *k, int *found) {
    if (!c || !k || !found || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    rd r = {f.ptr, use_asm ? qs_der_header_asm : qs_der_header_c, 0, 0, &c->points, &c->limited};
    uint8_t der[PEM_MAX_DER];
    *found = 0;
    for (uint64_t i = c->pos; i < f.len; i++) {
        uint8_t b = f.ptr[i];
        if (b != 0x30 && b != 'R' && b != '-' && b != 'E' && b != 'D') continue;
        uint64_t end = 0, start = i, dn = 0;
        uint32_t bits = 0;
        int sn = 0;
        memset(k, 0, sizeof *k);
        if (b == 0x30) {
            /* the smallest accepted object is longer than 63 bytes; long-form lengths start 81..84 */
            if (f.len - i < 64 || f.ptr[i + 1] < 0x40) continue;
            if (authenticode(&r, i, f.len, &end)) {
                if (end > c->auth_end) c->auth_end = end;
                continue;
            }
            bits = der_key(&r, i, f.len, &k->form, &end);
        } else if (b == 'E') {
            bits = ecc_blob(&r, f.len, i, &k->form, &end);
        } else if (b == 'D') {
            bits = ff_blob(&r, f.len, i, &k->form, &end);
        } else if (b == 'R') {
            r.alg = QS_ALG_RSA;
            if (f.len - i < 4 || f.ptr[i + 1] != 'S' || f.ptr[i + 2] != 'A' || f.ptr[i + 3] < '1' || f.ptr[i + 3] > '3') continue;
            bits = f.ptr[i + 3] == '3' ? 0 : capi_blob(f, i, &k->form, &end, &sn);
            if (bits) start = i - 8;
            else bits = cng_blob(f, i, &k->form, &end);
        } else {
            bits = pem_key(f, i, &r, der, &k->form, &dn, &end);
            k->pem = bits != 0;
        }
        if (!bits) continue;
        k->off = start, k->len = end - start, k->bits = bits, k->alg = r.alg;
        k->signing = (uint8_t)(sn || i < c->auth_end);
        c->pos = end;
        *found = 1;
        return qs_hash(QS_HASH_SHA256, k->pem ? der : f.ptr + start, k->pem ? dn : k->len, k->sha256, 32);
    }
    c->pos = f.len;
    return QS_RC_OK;
}

int qs_key_is_private(uint32_t form) {
    return form == QS_KEY_PKCS1_PRIVATE || form == QS_KEY_PKCS8_PRIVATE || form == QS_KEY_CAPI_PRIVATE || form == QS_KEY_CNG_PRIVATE ||
           form == QS_KEY_SEC1_PRIVATE;
}

const char *qs_key_form_name(uint32_t form) {
    static const char *const N[] = {"?",           "X509_CERTIFICATE", "SPKI",         "PKCS1_PUBLIC", "PKCS1_PRIVATE",
                                    "PKCS8_PRIVATE", "CAPI_PUBLIC",      "CAPI_PRIVATE", "CNG_PUBLIC",   "CNG_PRIVATE", "SEC1_PRIVATE"};
    return form < QS_KEY_FORM_COUNT_ ? N[form] : N[0];
}
