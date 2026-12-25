/* Files and text blocks with several keys (SPEC D71); contract and sources: include/qs/keytext.h. */
#include "qs/keytext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/der.h"
#include "qs/hash.h"
#include "qs/model.h"

/* post-quantum parameter sets by their number in qs_rsa_key.pq (the order of qs/pqscan.h) */
enum { KEM768 = 2, KEM1024 = 3, DSA44 = 4, DSA65 = 5, DSA87 = 6, SHAKE128S = 13, SHAKE128F = 14, SHAKE256S = 17 };

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static qs_rc add_key(qs_keytext *t, const qs_rsa_key *k) {
    if (t->n == QS_KEYTEXT_MAX) { t->limited = 1; return QS_RC_OK; }
    if (t->n == t->cap) {
        uint32_t c = t->cap ? t->cap * 2 : 16;
        qs_rsa_key *q = (qs_rsa_key *)realloc(t->k, (size_t)c * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        t->k = q, t->cap = c;
    }
    t->k[t->n++] = *k;
    return QS_RC_OK;
}

static qs_rc add_span(qs_keytext *t, uint64_t off, uint64_t end) {
    if (t->n_span == t->cap_span) {
        uint32_t c = t->cap_span ? t->cap_span * 2 : 16;
        qs_keyspan *q = (qs_keyspan *)realloc(t->span, (size_t)c * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        t->span = q, t->cap_span = c;
    }
    t->span[t->n_span].off = off, t->span[t->n_span++].end = end;
    return QS_RC_OK;
}

void qs_keytext_free(qs_keytext *t) {
    if (!t) return;
    free(t->k), free(t->span);
    memset(t, 0, sizeof *t);
}

static int lit(qs_buf f, uint64_t at, const char *s) {
    size_t n = strlen(s);
    return at <= f.len && f.len - at >= n && memcmp(f.ptr + at, s, n) == 0;
}

/* ---- OpenPGP ---- */

/* RFC 9580 Sec. 3.2: a bit count, then the number without leading zeros */
static int mpi(const uint8_t *p, uint64_t end, uint64_t *at, const uint8_t **v, uint32_t *n) {
    if (end - *at < 2) return 0;
    uint32_t bits = (uint32_t)p[*at] << 8 | p[*at + 1], len = (bits + 7) / 8;
    if (!bits || end - *at - 2 < len) return 0;
    *v = p + *at + 2, *n = len, *at += 2 + (uint64_t)len;
    return (*v)[0] >> ((bits - 1) % 8) == 1;
}

/* a key packet body [at, end). 1: read, *pub = the end of its public part; 0: another kind of key; -1: not a key */
static int pgp_public(const uint8_t *p, uint64_t at, uint64_t end, qs_rsa_key *k, uint64_t *pub) {
    static const uint8_t ED[] = {0x2B, 6, 1, 4, 1, 0xDA, 0x47, 0x0F, 1}, CV[] = {0x2B, 6, 1, 4, 1, 0x97, 0x55, 1, 5, 1};
    if (end - at < 10) return -1;
    uint8_t v = p[at], algo;
    if (v == 4) algo = p[at + 5], at += 6;
    else if (v == 2 || v == 3) algo = p[at + 7], at += 8;
    else if (v == 5 || v == 6) {
        uint32_t len = be32(p + at + 6);
        algo = p[at + 5], at += 10;
        if (len > end - at) return -1;
    } else return -1;
    const uint8_t *a, *b;
    uint32_t an, bn, fixed = 0, bits = 0;
    k->alg = 0, k->curve = 0, k->pq = 0, k->bits = 0;
    switch (algo) {
    case 1: case 2: case 3:
        if (!mpi(p, end, &at, &a, &an) || !mpi(p, end, &at, &b, &bn) || !(bits = qs_key_modulus_bits(a, an))) return -1;
        k->alg = QS_ALG_RSA, k->bits = bits;
        break;
    case 17: /* p, q, g, y */
        if (!mpi(p, end, &at, &a, &an) || !(bits = qs_key_modulus_bits(a, an))) return -1;
        for (int i = 0; i < 3; i++)
            if (!mpi(p, end, &at, &b, &bn) || bn > an) return -1;
        k->alg = QS_ALG_DSA, k->bits = bits;
        break;
    case 16: case 20: /* RFC 9580 Sec. 5.5.5.3 Elgamal { p, g, y = g^x mod p }: a finite-field Diffie-Hellman key */
        if (!mpi(p, end, &at, &a, &an) || !(bits = qs_key_modulus_bits(a, an))) return -1;
        for (int i = 0; i < 2; i++)
            if (!mpi(p, end, &at, &b, &bn) || bn > an) return -1;
        k->alg = QS_ALG_FFDH, k->bits = bits;
        break;
    case 18: case 19: case 22: {
        uint32_t n = at < end ? p[at] : 0;
        if (n == 0 || n == 0xFF || end - at - 1 < n) return -1;
        const uint8_t *oid = p + at + 1;
        at += 1 + (uint64_t)n;
        if (!mpi(p, end, &at, &a, &an)) return -1;
        uint32_t c = qs_key_curve_find(oid, n, &bits);
        if (c && algo != 22) {
            if (an != 1 + 2 * qs_key_curve_bytes(c) || a[0] != 4) return -1;
            k->alg = algo == 18 ? QS_ALG_ECDH : QS_ALG_ECDSA, k->bits = bits, k->curve = (uint8_t)c;
        } else if (algo == 22 && n == sizeof ED && memcmp(oid, ED, n) == 0 && an == 33 && a[0] == 0x40) k->alg = QS_ALG_ED25519, k->bits = 255;
        else if (algo == 18 && n == sizeof CV && memcmp(oid, CV, n) == 0 && an == 33 && a[0] == 0x40) k->alg = QS_ALG_X25519, k->bits = 255;
        else if (algo != 19 && n == 3 && oid[0] == 0x2B && oid[1] == 0x65 && oid[2] == (algo == 18 ? 0x6F : 0x71) && an >= 48 && an <= 58) /* GnuPG: the OIDs of RFC 8410 */
            k->alg = algo == 18 ? QS_ALG_X448 : QS_ALG_ED448, k->bits = 448;
        else return 0;
        if (algo == 18) { /* key derivation parameters */
            if (at == end || p[at] == 0 || p[at] == 0xFF || end - at - 1 < p[at]) return -1;
            at += 1 + (uint64_t)p[at];
        }
        break;
    }
    case 25: k->alg = QS_ALG_X25519, k->bits = 255, fixed = 32; break;
    case 26: k->alg = QS_ALG_X448, k->bits = 448, fixed = 56; break;
    case 27: k->alg = QS_ALG_ED25519, k->bits = 255, fixed = 32; break;
    case 28: k->alg = QS_ALG_ED448, k->bits = 448, fixed = 57; break;
    case 30: k->pq = DSA65, fixed = 32 + 1952; break;   /* with Ed25519 */
    case 31: k->pq = DSA87, fixed = 57 + 2592; break;   /* with Ed448 */
    case 32: k->pq = SHAKE128S, fixed = 32; break;
    case 33: k->pq = SHAKE128F, fixed = 32; break;
    case 34: k->pq = SHAKE256S, fixed = 64; break;
    case 35: k->pq = KEM768, fixed = 32 + 1184; break;  /* with X25519 */
    case 36: k->pq = KEM1024, fixed = 56 + 1568; break; /* with X448 */
    default: return 0; /* private use, or newer than this program */
    }
    if (fixed > end - at) return -1;
    *pub = at + fixed;
    return 1;
}

typedef struct pkt { uint32_t tag; uint64_t body, end; } pkt;
/* RFC 9580 Sec. 4.2; a packet of unknown length cannot hold a key */
static int packet(const uint8_t *p, uint64_t n, uint64_t at, pkt *k) {
    if (at >= n || !(p[at] & 0x80)) return 0;
    uint8_t h = p[at++];
    uint64_t len = 0;
    if (h & 0x40) {
        k->tag = h & 0x3Fu;
        if (at == n) return 0;
        uint8_t a = p[at++];
        if (a < 192) len = a;
        else if (a < 224 && at < n) len = ((uint64_t)(a - 192u) << 8) + p[at++] + 192;
        else if (a == 255 && n - at >= 4) len = be32(p + at), at += 4;
        else return 0;
    } else {
        k->tag = h >> 2 & 15u;
        uint32_t w = 1u << (h & 3);
        if (w == 8 || n - at < w) return 0;
        for (; w; w--) len = len << 8 | p[at++];
    }
    if (k->tag == 0 || len > n - at) return 0;
    k->body = at, k->end = at + len;
    return 1;
}

/* All keys of a packet sequence. text: the block they were decoded from, or NULL: offsets are those of the packets plus base.
 * *framed: the packets fill the range exactly. */
static qs_rc pgp_keys(qs_keytext *t, const uint8_t *p, uint64_t n, uint64_t base, const qs_keyspan *text, int *framed) {
    qs_rc rc = QS_RC_OK;
    uint64_t at = 0;
    pkt q;
    for (; rc == QS_RC_OK && packet(p, n, at, &q); at = q.end) {
        if (q.tag != 5 && q.tag != 6 && q.tag != 7 && q.tag != 14) continue;
        qs_rsa_key k;
        uint64_t pub = 0;
        memset(&k, 0, sizeof k);
        if (pgp_public(p, q.body, q.end, &k, &pub) != 1) { t->unread++; continue; }
        k.form = QS_KEY_OPENPGP_PUBLIC;
        if (q.tag == 5 || q.tag == 7) {
            uint8_t use = pub < q.end ? p[pub] : 0;
            uint64_t s = pub + (p[q.body] >= 5 ? 1 : 0) + 2; /* the S2K specifier after the cipher; GnuPG's type 101: "the secret part is not here" */
            if (use == 254 || use == 255 || use == 253) {
                k.form = q.end - pub > 6 && p[s] == 101 ? QS_KEY_OPENPGP_PUBLIC : QS_KEY_OPENPGP_ENCRYPTED;
            } else if (use) k.form = QS_KEY_OPENPGP_ENCRYPTED;
            else if (q.end - pub > 3) k.form = QS_KEY_OPENPGP_PRIVATE;
        }
        k.pem = text != NULL;
        k.off = text ? text->off : base + at, k.len = text ? text->end - text->off : q.end - at;
        rc = qs_hash(QS_HASH_SHA256, p + q.body, pub - q.body, k.sha256, 32);
        if (rc == QS_RC_OK) rc = add_key(t, &k);
    }
    *framed = at == n;
    return rc;
}

/* the text of a block after its BEGIN line, up to its END line; *end: after the END line's dashes */
static int block_end(qs_buf f, uint64_t at, const char *label, uint64_t *stop, uint64_t *end) {
    size_t n = strlen(label);
    while (at < f.len) {
        const uint8_t *d = (const uint8_t *)memchr(f.ptr + at, '-', (size_t)(f.len - at));
        if (!d) return 0;
        at = (uint64_t)(d - f.ptr);
        if (lit(f, at, "-----END ") && lit(f, at + 9, label) && lit(f, at + 9 + n, "-----")) return *stop = at, *end = at + 14 + n, 1;
        if (lit(f, at, "-----BEGIN ")) return 0; /* another block starts: this one has no end */
        while (at < f.len && f.ptr[at] == '-') at++;
    }
    return 0;
}

/* the end of the line at at; lines may end in the two characters \n (text inside a script or JSON string) */
static uint64_t line_end(qs_buf f, uint64_t at, uint64_t *next) {
    for (; at < f.len && f.ptr[at] != '\n'; at++)
        if (f.ptr[at] == '\\' && f.len - at >= 2 && f.ptr[at + 1] == 'n') return *next = at + 2, at;
    *next = at + (at < f.len);
    return at;
}

/* RFC 9580 Sec. 6.2: headers, an empty line, base64, a checksum line that starts with '=' */
static qs_rc pgp_armor(qs_keytext *t, qs_buf f, uint64_t at, uint64_t stop, const qs_keyspan *text) {
    qs_buf b = {f.ptr, stop};
    for (int first = 1; at < stop; first = 0) { /* the rest of the BEGIN line, header lines, an empty line */
        uint64_t next, e = line_end(b, at, &next), q = at;
        while (q < e && (b.ptr[q] == ' ' || b.ptr[q] == '\t' || b.ptr[q] == '\r' || (b.ptr[q] == '\\' && b.ptr[q + 1] == 'r'))) q += b.ptr[q] == '\\' ? 2 : 1;
        if (q < e && (first || !memchr(b.ptr + q, ':', (size_t)(e - q)))) break;
        at = next;
        if (q >= e && !first) break;
    }
    uint64_t sum = stop;
    for (uint64_t i = stop; i > at + 1; i--)
        if (b.ptr[i - 1] == '=' && (b.ptr[i - 2] == '\n' || (b.ptr[i - 2] == 'n' && i >= at + 3 && b.ptr[i - 3] == '\\'))) { sum = i - 1; break; }
        else if (stop - i > 16) break;
    b.len = sum;
    uint8_t *d = (uint8_t *)malloc((size_t)(sum - at) / 4 * 3 + 4);
    if (!d) return QS_RC_NO_MEMORY;
    uint32_t cap = (uint32_t)((sum - at) / 4 * 3 + 4), n = qs_b64_text(b, &at, d, cap, 1);
    int framed = 0;
    qs_rc rc = QS_RC_OK;
    if (n != QS_B64_BAD && at == sum) rc = pgp_keys(t, d, n, 0, text, &framed);
    if (!framed) t->unread++;
    free(d);
    return rc;
}

/* ---- PKCS #7 / CMS ---- */
typedef struct tlv { uint64_t val, end; } tlv;
static int elem(const uint8_t *p, uint64_t at, uint64_t end, uint32_t tag, tlv *t) {
    if (at >= end || p[at] != tag) return 0;
    qs_der_job j;
    memset(&j, 0, sizeof j);
    j.p = p, j.len = end, j.pos = at;
    if (qs_der_header_c(&j) != QS_DER_OK) return 0;
    t->val = j.value_off, t->end = j.value_off + j.value_len;
    return 1;
}

/* RFC 5652 Sec. 3, 5.1: ContentInfo { signedData, [0] { version, digestAlgorithms, { type, [0] content }, [0] certificates, ... } } that fills
 * the n bytes. 0: another structure; 1; 2: with content */
static int signed_data(const uint8_t *p, uint64_t n, uint32_t *certs, uint32_t *other) {
    static const uint8_t ID[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
    tlv s, x, d, c, t, set;
    *certs = *other = 0;
    if (!elem(p, 0, n, 0x30, &s) || s.end != n || s.end - s.val < sizeof ID || memcmp(p + s.val, ID, sizeof ID) != 0 || !elem(p, s.val + sizeof ID, s.end, 0xA0, &x) ||
        !elem(p, x.val, x.end, 0x30, &d) || !elem(p, d.val, d.end, 0x02, &t) || !elem(p, t.end, d.end, 0x31, &t) || !elem(p, t.end, d.end, 0x30, &c) ||
        !elem(p, c.val, c.end, 0x06, &t))
        return 0;
    int content = t.end != c.end;
    if (elem(p, c.end, d.end, 0xA0, &set))
        for (uint64_t at = set.val; at < set.end; at = t.end) {
            if (elem(p, at, set.end, 0x30, &t)) ++*certs;
            else if (elem(p, at, set.end, 0xA0, &t) || elem(p, at, set.end, 0xA1, &t) || elem(p, at, set.end, 0xA2, &t) || elem(p, at, set.end, 0xA3, &t)) ++*other;
            else return 0;
        }
    return 1 + content;
}

/* RFC 5280 Sec. 5.1 CertificateList { { [version,] signature, issuer, thisUpdate, ... }, AlgorithmIdentifier, BIT STRING } that fills the n bytes.
 * A certificate has a SEQUENCE where this has a time. *sig: qs_cert_sig_name of what signed it, or 0 */
static int revocation_list(const uint8_t *p, uint64_t n, uint32_t *sig) {
    tlv s, t, a, o;
    if (!elem(p, 0, n, 0x30, &s) || s.end != n || !elem(p, s.val, s.end, 0x30, &t) || !elem(p, t.end, s.end, 0x30, &a) || !elem(p, a.val, a.end, 0x06, &o) ||
        !elem(p, a.end, s.end, 0x03, &a) || a.end != n)
        return 0;
    *sig = qs_cert_sig_find(p + o.val, o.end - o.val);
    uint64_t at = t.val;
    if (elem(p, at, t.end, 0x02, &a)) at = a.end;
    return elem(p, at, t.end, 0x30, &a) && elem(p, a.end, t.end, 0x30, &a) && (elem(p, a.end, t.end, 0x17, &o) || elem(p, a.end, t.end, 0x18, &o));
}

static qs_rc pem_bundle(qs_keytext *t, qs_buf f, int use_asm, uint64_t at, uint64_t stop, const qs_keyspan *text) {
    qs_buf b = {f.ptr, stop};
    uint32_t cap = (uint32_t)((stop - at) / 4 * 3 + 4), certs, other, got = 0;
    uint8_t *d = (uint8_t *)malloc(cap);
    if (!d) return QS_RC_NO_MEMORY;
    uint32_t n = qs_b64_text(b, &at, d, cap, 1);
    qs_rc rc = QS_RC_OK;
    if (n == QS_B64_BAD || at != stop || !signed_data(d, n, &certs, &other)) t->unread++;
    else {
        qs_buf in = {d, n};
        qs_rsa_cursor c = {0};
        for (;;) {
            qs_rsa_key k;
            int found = 0;
            rc = qs_rsa_next(in, use_asm, &c, &k, &found);
            if (rc != QS_RC_OK || !found) break;
            got += k.form == QS_KEY_X509_CERTIFICATE;
            k.off = text->off, k.len = text->end - text->off, k.pem = 1;
            if ((rc = add_key(t, &k)) != QS_RC_OK) break;
        }
        if (got < certs) t->unread += certs - got;
        t->unread += other;
        t->no_key += certs + other == 0; /* a revocation list, or a signature without its certificates */
    }
    free(d);
    return rc;
}

/* ---- JSON web keys ---- */
enum { KTY, N_, E_, CRV, X_, Y_, D_, ALG, PUB, PRIV, J_COUNT };
static const char *const J_NAME[J_COUNT] = {"kty", "n", "e", "crv", "x", "y", "d", "alg", "pub", "priv"};
typedef struct jstr { const uint8_t *p; uint32_t n; } jstr;
typedef struct jobj { uint64_t at; jstr f[J_COUNT]; } jobj;

static int is(const jstr *s, const char *t) { return s->p && s->n == strlen(t) && memcmp(s->p, t, s->n) == 0; }

/* RFC 7515 Sec. 2 base64url: no padding, no white space. The number of bytes, or QS_B64_BAD */
static uint32_t b64url(const jstr *s, uint8_t *out, uint32_t cap) {
    uint32_t acc = 0, nb = 0, n = 0;
    if (!s->p || s->n % 4 == 1) return QS_B64_BAD;
    for (uint32_t i = 0; i < s->n; i++) {
        uint8_t c = s->p[i];
        int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '-' ? 62 : c == '_' ? 63 : -1;
        if (v < 0) return QS_B64_BAD;
        acc = acc << 6 | (uint32_t)v, nb += 6;
        if (nb >= 8) {
            if (n == cap) return QS_B64_BAD;
            nb -= 8, out[n++] = (uint8_t)(acc >> nb);
        }
    }
    return n;
}

/* RFC 7638 thumbprint: the hash of {"name":"value",...} with the required members in this order */
static qs_rc thumbprint(const jobj *o, const uint8_t *order, uint32_t n, uint8_t out[32]) {
    size_t len = 2;
    for (uint32_t i = 0; i < n; i++) len += strlen(J_NAME[order[i]]) + o->f[order[i]].n + 6;
    char *s = (char *)malloc(len), *w = s;
    if (!s) return QS_RC_NO_MEMORY;
    *w++ = '{';
    for (uint32_t i = 0; i < n; i++) {
        size_t l = strlen(J_NAME[order[i]]);
        if (i) *w++ = ',';
        *w++ = '"', memcpy(w, J_NAME[order[i]], l), w += l;
        memcpy(w, "\":\"", 3), w += 3;
        memcpy(w, o->f[order[i]].p, o->f[order[i]].n), w += o->f[order[i]].n;
        *w++ = '"';
    }
    *w++ = '}';
    qs_rc rc = qs_hash(QS_HASH_SHA256, (const uint8_t *)s, (size_t)(w - s), out, 32);
    free(s);
    return rc;
}

static qs_rc jwk(qs_keytext *t, const jobj *o, uint64_t end) {
    static const uint8_t RSA_[] = {E_, KTY, N_}, EC_[] = {CRV, KTY, X_, Y_}, OKP_[] = {CRV, KTY, X_}, AKP_[] = {ALG, KTY, PUB};
    static const struct { const char *crv; uint32_t curve, bytes, bits; } C[] = {{"P-256", 1, 32, 256}, {"P-384", 2, 48, 384}, {"P-521", 3, 66, 521}, {"secp256k1", 4, 32, 256}};
    static const struct { const char *alg; uint32_t pq, bytes; } M[] = {{"ML-DSA-44", DSA44, 1312}, {"ML-DSA-65", DSA65, 1952}, {"ML-DSA-87", DSA87, 2592}};
    uint8_t b[2600];
    qs_rsa_key k;
    const uint8_t *order = NULL;
    uint32_t n_order = 0;
    if (!o->f[KTY].p) return QS_RC_OK;
    if (is(&o->f[KTY], "oct")) { t->symmetric++; return QS_RC_OK; }
    memset(&k, 0, sizeof k);
    if (is(&o->f[KTY], "RSA")) {
        uint32_t n = b64url(&o->f[N_], b, sizeof b), e = o->f[E_].n && o->f[E_].n < 44 ? 1 : 0;
        if (n != QS_B64_BAD && e && (k.bits = qs_key_modulus_bits(b, n)) != 0) k.alg = QS_ALG_RSA, order = RSA_, n_order = 3;
    } else if (is(&o->f[KTY], "EC")) {
        for (uint32_t i = 0; i < 4; i++)
            if (is(&o->f[CRV], C[i].crv) && b64url(&o->f[X_], b, sizeof b) == C[i].bytes && b64url(&o->f[Y_], b, sizeof b) == C[i].bytes)
                k.alg = QS_ALG_EC_UNSPECIFIED, k.bits = C[i].bits, k.curve = (uint8_t)C[i].curve, order = EC_, n_order = 4;
    } else if (is(&o->f[KTY], "OKP")) {
        static const struct { const char *crv; uint8_t alg, bytes; uint16_t bits; } K[] = { /* RFC 8037 Sec. 3 */
            {"Ed25519", QS_ALG_ED25519, 32, 255}, {"X25519", QS_ALG_X25519, 32, 255}, {"Ed448", QS_ALG_ED448, 57, 448}, {"X448", QS_ALG_X448, 56, 448}};
        for (uint32_t i = 0; i < 4; i++)
            if (is(&o->f[CRV], K[i].crv) && b64url(&o->f[X_], b, sizeof b) == K[i].bytes) k.alg = K[i].alg, k.bits = K[i].bits, order = OKP_, n_order = 3;
    } else if (is(&o->f[KTY], "AKP")) {
        for (uint32_t i = 0; i < 3; i++)
            if (is(&o->f[ALG], M[i].alg) && b64url(&o->f[PUB], b, sizeof b) == M[i].bytes) k.pq = (uint8_t)M[i].pq, order = AKP_, n_order = 3;
    }
    if (!order) { t->unread++; return QS_RC_OK; }
    k.form = o->f[D_].n || (k.pq && o->f[PRIV].n) ? QS_KEY_JWK_PRIVATE : QS_KEY_JWK_PUBLIC;
    k.pem = 1, k.off = o->at, k.len = end - o->at;
    qs_rc rc = thumbprint(o, order, n_order, k.sha256);
    return rc == QS_RC_OK ? add_key(t, &k) : rc;
}

static uint64_t white(qs_buf f, uint64_t i) {
    while (i < f.len && (f.ptr[i] == ' ' || f.ptr[i] == '\t' || f.ptr[i] == '\r' || f.ptr[i] == '\n')) i++;
    return i;
}

/* a string at the quotation mark i; the position after it, or 0. Values with escapes are no key material */
static uint64_t jstring(qs_buf f, uint64_t i, jstr *s) {
    uint64_t b = ++i;
    int esc = 0;
    for (; i < f.len && f.ptr[i] != '"'; i++) {
        if (f.ptr[i] < 0x20) return 0;
        if (f.ptr[i] == '\\') esc = 1, i++;
    }
    if (i >= f.len || i - b > 0xFFFFFFu) return 0;
    s->p = esc ? NULL : f.ptr + b, s->n = esc ? 0 : (uint32_t)(i - b);
    return i + 1;
}

static qs_rc json_keys(qs_keytext *t, qs_buf f, uint64_t i) {
    enum { DEPTH = 64 };
    jobj *st = (jobj *)calloc(DEPTH, sizeof *st);
    if (!st) return QS_RC_NO_MEMORY;
    int sp = -1;
    qs_rc rc = QS_RC_OK;
    while (rc == QS_RC_OK && i < f.len) {
        uint8_t c = f.ptr[i];
        if (c == '{') {
            if (++sp == DEPTH) break;
            memset(&st[sp], 0, sizeof *st);
            st[sp].at = i++;
        } else if (c == '}') {
            if (sp < 0) break;
            i++;
            rc = jwk(t, &st[sp--], i);
        } else if (c == '"') {
            jstr s, v;
            uint64_t q = jstring(f, i, &s), w;
            if (!q) break;
            i = q, w = white(f, q);
            if (sp < 0 || w >= f.len || f.ptr[w] != ':') continue;
            i = white(f, w + 1);
            if (i >= f.len || f.ptr[i] != '"') continue;
            if (!(q = jstring(f, i, &v))) break;
            i = q;
            for (int m = 0; m < J_COUNT; m++)
                if (is(&s, J_NAME[m])) st[sp].f[m] = v;
        } else i++;
    }
    free(st);
    return rc;
}

/* ---- WireGuard settings, wg(8) "CONFIGURATION FILE FORMAT" ---- */
static int word(const uint8_t *p, uint64_t n, const char *w) { /* names are compared without regard to case */
    if (n != strlen(w)) return 0;
    for (uint64_t i = 0; i < n; i++)
        if ((p[i] | 0x20) != (w[i] | 0x20)) return 0;
    return 1;
}
static qs_rc wireguard(qs_keytext *t, qs_buf f) {
    int section = 0;
    qs_rc rc = QS_RC_OK;
    for (uint64_t at = 0, e; rc == QS_RC_OK && at < f.len; at = e + 1) {
        for (e = at; e < f.len && f.ptr[e] != '\n'; e++)
            if (f.ptr[e] == 0) return QS_RC_OK;
        uint64_t b = at, x = e;
        while (b < x && (f.ptr[b] == ' ' || f.ptr[b] == '\t')) b++;
        while (x > b && (f.ptr[x - 1] == ' ' || f.ptr[x - 1] == '\t' || f.ptr[x - 1] == '\r')) x--;
        if (word(f.ptr + b, x - b, "[Interface]") || word(f.ptr + b, x - b, "[Peer]")) { section = 1; continue; }
        const uint8_t *eq = (const uint8_t *)memchr(f.ptr + b, '=', (size_t)(x - b));
        if (!section || !eq) continue;
        uint64_t ne = (uint64_t)(eq - f.ptr), v = ne + 1;
        while (ne > b && (f.ptr[ne - 1] == ' ' || f.ptr[ne - 1] == '\t')) ne--;
        while (v < x && (f.ptr[v] == ' ' || f.ptr[v] == '\t')) v++;
        int priv = word(f.ptr + b, ne - b, "PrivateKey"), psk = word(f.ptr + b, ne - b, "PresharedKey");
        if (!priv && !psk && !word(f.ptr + b, ne - b, "PublicKey")) continue;
        uint8_t key[40];
        uint64_t q = v;
        qs_buf line = {f.ptr, x};
        if (x - v != 44 || qs_b64_text(line, &q, key, sizeof key, 0) != 32 || q != x) { t->unread++; continue; }
        t->what = "WireGuard settings";
        if (psk) { t->symmetric++; continue; }
        qs_rsa_key k;
        memset(&k, 0, sizeof k);
        k.off = v, k.len = 44, k.bits = 255, k.alg = QS_ALG_X25519, k.pem = 1, k.form = priv ? QS_KEY_WIREGUARD_PRIVATE : QS_KEY_WIREGUARD_PUBLIC;
        rc = qs_hash(QS_HASH_SHA256, key, 32, k.sha256, 32);
        if (rc == QS_RC_OK) rc = add_key(t, &k);
    }
    return rc;
}

/* ---- GnuPG private key files (gnupg agent/keyformat.txt): an S-expression, alone or after "Key:" ---- */
static int hexv(uint8_t c) { return c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1; }

/* RFC 9804 Sec. 4.2: "..." with the escapes of C, \ooo, \xhh and escaped line ends. GnuPG writes any octets this way when they look like
 * text, so a \" can stand in a random value (SPEC D85). */
static int64_t quoted_atom(qs_buf f, uint64_t *i, uint8_t *out, uint32_t cap) {
    static const char from[] = "abtvnfr\"'?\\", to[] = "\a\b\t\v\n\f\r\"'?\\";
    uint32_t n = 0;
    uint64_t q = *i + 1;
    while (q < f.len) {
        uint8_t c = f.ptr[q++];
        if (c == '"') return *i = q, n;
        if (c == '\\') {
            if (q >= f.len) return -1;
            c = f.ptr[q++];
            const char *e = c ? strchr(from, c) : NULL;
            if (c == '\r' || c == '\n') {
                if (q < f.len && f.ptr[q] == (c == '\r' ? '\n' : '\r')) q++;
                continue;
            }
            if (e) c = (uint8_t)to[e - from];
            else if (c >= '0' && c <= '3' && f.len - q >= 2 && (f.ptr[q] & 0xF8) == '0' && (f.ptr[q + 1] & 0xF8) == '0')
                c = (uint8_t)((c - '0') << 6 | (f.ptr[q] - '0') << 3 | (f.ptr[q + 1] - '0')), q += 2;
            else if (c == 'x' && f.len - q >= 2 && hexv(f.ptr[q]) >= 0 && hexv(f.ptr[q + 1]) >= 0) c = (uint8_t)(hexv(f.ptr[q]) << 4 | hexv(f.ptr[q + 1])), q += 2;
            else return -1;
        }
        if (n < cap) out[n] = c;
        n += n <= cap;
    }
    return -1;
}

/* the atom at *i: 3:abc, #6162#, "ab c" or ab-c. Its length (cap + 1: longer than cap), or -1 */
static int64_t atom(qs_buf f, uint64_t *i, uint8_t *out, uint32_t cap) {
    uint32_t n = 0;
    uint8_t c = f.ptr[*i];
    if (c >= '0' && c <= '9') {
        uint64_t len = 0, q = *i;
        while (q < f.len && f.ptr[q] >= '0' && f.ptr[q] <= '9' && len < 1000000) len = len * 10 + (f.ptr[q++] - '0');
        if (q < f.len && f.ptr[q] == ':') {
            if (len > f.len - q - 1) return -1;
            if (len <= cap) memcpy(out, f.ptr + q + 1, (size_t)len);
            *i = q + 1 + len;
            return len <= cap ? (int64_t)len : (int64_t)cap + 1;
        }
    }
    if (c == '#') {
        int half = -1;
        for (++*i; *i < f.len && f.ptr[*i] != '#'; ++*i) {
            int v = hexv(f.ptr[*i]);
            if (v < 0) { if (white(f, *i) == *i) return -1; continue; }
            if (half < 0) half = v;
            else { if (n < cap) out[n] = (uint8_t)(half << 4 | v); n += n <= cap; half = -1; }
        }
        if (*i == f.len || half >= 0) return -1;
        ++*i;
        return n;
    }
    if (c == '"') return quoted_atom(f, i, out, cap);
    for (; *i < f.len; ++*i) {
        c = f.ptr[*i];
        if (c <= ' ' || c == '(' || c == ')' || c == '#' || c == '"') break;
        if (n < cap) out[n] = c;
        n += n <= cap;
    }
    return n ? (int64_t)n : -1;
}

static int space(uint8_t c) { return c == ' ' || (c >= 9 && c <= 13); }

/* the value of a "Name: value" entry without its line folding, as continuation_length() in GnuPG's common/name-value.c does it: one space at the
 * start of a line and all space at its end go away, a blank line is a line end. A fold can stand anywhere, inside an escape too. Writes at most
 * cap bytes and returns their number; *raw is the place in f after them. */
static uint64_t unfold(qs_buf f, uint64_t at, uint8_t *out, uint64_t cap, uint64_t *raw) {
    uint64_t n = 0;
    int blank = 0;
    for (uint64_t line = at; line < f.len;) {
        uint64_t e = line, next, s = line;
        while (e < f.len && f.ptr[e] != '\n') e++;
        next = e + (e < f.len);
        if (blank) while (s < e && space(f.ptr[s])) s++;
        else if (s < e && space(f.ptr[s])) s++;
        while (e > s && space(f.ptr[e - 1])) e--;
        blank = e == s;
        if (blank && n < cap) out[n++] = '\n', *raw = next;
        for (; s < e && n < cap; s++) out[n++] = f.ptr[s], *raw = s + 1;
        if (n == cap || next >= f.len || (f.ptr[next] != ' ' && f.ptr[next] != '\t' && f.ptr[next] != '\r' && f.ptr[next] != '\n')) break;
        line = next;
    }
    return n;
}

/* file: the whole file, for the places in the report. entry: f is an unfolded value that starts at base in it */
static qs_rc gnupg_key(qs_keytext *t, qs_buf f, qs_buf file, uint64_t base, int entry) {
    enum { CAP = QS_RSA_MAX_BITS / 8 + 1 };
    uint8_t a[CAP], val[CAP]; /* val: n of RSA, p of DSA and Elgamal, q of ECC */
    char kind[24] = "", alg[8] = "", par[8] = "", crv[24] = "";
    uint32_t idx[4] = {0}, n_val = 0;
    int depth = 0, lists = 0;
    uint64_t i = 0;
    do {
        i = white(f, i);
        if (i >= f.len) return QS_RC_OK;
        if (f.ptr[i] == '(') { if (++depth > 32) return QS_RC_OK; if (depth < 4) idx[depth] = 0; if (depth == 2) lists++; i++; continue; }
        if (f.ptr[i] == ')') { depth--, i++; continue; }
        int64_t n = atom(f, &i, a, CAP);
        if (n < 0 || depth == 0) return QS_RC_OK;
        if (depth > 3) continue;
        uint32_t k = ++idx[depth];
        char *to = depth == 1 && k == 1 ? kind : depth == 2 && k == 1 && lists == 1 ? alg : depth == 3 && k == 1 ? par : NULL;
        size_t cap = to == kind ? sizeof kind : sizeof alg;
        if (depth == 3 && k == 2 && lists == 1 && strcmp(par, "curve") == 0) to = crv, cap = sizeof crv;
        if (to) {
            memset(to, 0, cap);
            if ((size_t)n < cap) memcpy(to, a, (size_t)n);
        } else if (depth == 3 && k == 2 && lists == 1 && n <= CAP && !par[1] && par[0] == (alg[0] == 'r' ? 'n' : alg[0] == 'd' || alg[1] == 'l' ? 'p' : 'q')) memcpy(val, a, (size_t)n), n_val = (uint32_t)n;
    } while (depth > 0);
    int open = strcmp(kind, "private-key") == 0, card = strcmp(kind, "shadowed-private-key") == 0;
    if (!open && !card && strcmp(kind, "protected-private-key") != 0) return QS_RC_OK;
    t->what = "GnuPG private key file";
    qs_rsa_key k;
    memset(&k, 0, sizeof k);
    const uint8_t *v = val;
    if ((strcmp(alg, "rsa") == 0 || strcmp(alg, "dsa") == 0 || strcmp(alg, "elg") == 0) && n_val) {
        if (v[0] == 0) v++, n_val--;
        k.bits = qs_key_modulus_bits(v, n_val), k.alg = alg[0] == 'r' ? QS_ALG_RSA : alg[0] == 'd' ? QS_ALG_DSA : QS_ALG_FFDH;
    } else if (strcmp(alg, "ecc") == 0) {
        const char *c = strncmp(crv, "NIST ", 5) == 0 ? crv + 5 : crv;
        int ed = strcmp(c, "Ed25519") == 0;
        if ((ed || strcmp(c, "Curve25519") == 0) && n_val == 33 && v[0] == 0x40) k.alg = ed ? QS_ALG_ED25519 : QS_ALG_X25519, k.bits = 255;
        else if ((strcmp(c, "Ed448") == 0 && n_val == 57) || (strcmp(c, "X448") == 0 && n_val == 56)) k.alg = c[0] == 'E' ? QS_ALG_ED448 : QS_ALG_X448, k.bits = 448;
        for (uint32_t j = 1; !k.bits && qs_key_curve_bytes(j); j++)
            if (strcmp(c, qs_key_curve_name(j)) == 0 && n_val == 1 + 2 * qs_key_curve_bytes(j) && v[0] == 4)
                k.alg = QS_ALG_EC_UNSPECIFIED, k.curve = (uint8_t)j, k.bits = j == 1 ? 256 : j == 2 ? 384 : j == 3 ? 521 : (qs_key_curve_bytes(j) * 8);
    }
    qs_rc rc = add_span(t, 0, file.len);
    if (rc != QS_RC_OK) return rc;
    if (!k.bits) { t->unread++; return rc; }
    uint64_t end = base + i;
    if (entry) unfold(file, base, (uint8_t *)f.ptr, i, &end); /* the same bytes again, for the place where the key ends */
    k.form = open ? QS_KEY_OPENPGP_PRIVATE : card ? QS_KEY_OPENPGP_PUBLIC : QS_KEY_OPENPGP_ENCRYPTED;
    k.pem = 1, k.off = base, k.len = end - base;
    rc = qs_hash(QS_HASH_SHA256, v, n_val, k.sha256, 32);
    return rc == QS_RC_OK ? add_key(t, &k) : rc;
}

/* ---- all formats ---- */
static qs_rc whole_file(qs_keytext *t, qs_buf f) {
    qs_rc rc = QS_RC_OK;
    pkt q;
    if (f.len < 16) return rc;
    if (f.ptr[0] == 0x30) {
        uint32_t other = 0;
        t->bundle = signed_data(f.ptr, f.len, &t->certs, &other);
        t->unread += other;
        uint32_t sig;
        if (!t->bundle && revocation_list(f.ptr, f.len, &sig)) { /* the key is in the issuer's certificate */
            snprintf(t->crl, sizeof t->crl, "certificate revocation list, signed with %s", sig ? qs_cert_sig_name(sig) : "an algorithm that is not known here");
            t->what = t->crl;
            return add_span(t, 0, f.len);
        }
        return rc;
    }
    if (f.len >= 32 && f.ptr[4] == 1 && memcmp(f.ptr + 8, "KBXf", 4) == 0) { /* GnuPG keybox: blobs with their length first */
        int framed = 1;
        uint64_t at = 0;
        t->what = "GnuPG keyring";
        for (; rc == QS_RC_OK && f.len - at >= 5;) {
            uint32_t len = be32(f.ptr + at), type = f.ptr[at + 4];
            if (len < 5 || len > f.len - at) break;
            if (type == 2 && len >= 20) {
                uint32_t off = be32(f.ptr + at + 8), n = be32(f.ptr + at + 12);
                if (off <= len && n <= len - off) rc = pgp_keys(t, f.ptr + at + off, n, at + off, NULL, &framed);
                else framed = 0;
                if (!framed) t->unread++;
            }
            at += len;
            if (at == f.len) break;
        }
        if (at != f.len) t->unread++;
        return rc == QS_RC_OK ? add_span(t, 0, f.len) : rc;
    }
    if (memcmp(f.ptr, "\1gpg", 4) == 0) { t->what = "GnuPG trust database"; return add_span(t, 0, f.len); } /* gnupg doc/DETAILS */
    if (packet(f.ptr, f.len, 0, &q) && q.tag == 1 && q.end - q.body > 12 && f.ptr[q.body] == 3 && q.end < f.len && (f.ptr[q.end] & 0x80)) { /* RFC 9580 Sec. 5.1.1 */
        uint8_t algo = f.ptr[q.body + 9];
        t->what = algo == 1 || algo == 2 ? "OpenPGP message encrypted to an RSA key" : algo == 16 ? "OpenPGP message encrypted to an Elgamal key" : algo == 18 ? "OpenPGP message encrypted to an ECDH key"
                  : algo == 25 ? "OpenPGP message encrypted to an X25519 key" : algo == 26 ? "OpenPGP message encrypted to an X448 key" : algo == 35 || algo == 36 ? "OpenPGP message encrypted to a post-quantum key (ML-KEM)" : NULL;
        if (t->what) return add_span(t, 0, f.len);
    }
    if (packet(f.ptr, f.len, 0, &q) && (q.tag == 5 || q.tag == 6)) {
        qs_rsa_key k;
        uint64_t pub;
        memset(&k, 0, sizeof k);
        if (pgp_public(f.ptr, q.body, q.end, &k, &pub) >= 0) {
            int framed = 0;
            t->what = "OpenPGP keys";
            rc = pgp_keys(t, f.ptr, f.len, 0, NULL, &framed);
            if (!framed) t->unread++;
            return rc == QS_RC_OK ? add_span(t, 0, f.len) : rc;
        }
    }
    if (f.ptr[0] == '(') rc = gnupg_key(t, f, f, 0, 0);
    for (uint64_t at = 0, e; rc == QS_RC_OK && !t->what && at < f.len && at < 65536; at = e + 1) { /* extended format: "Name: value" lines */
        for (e = at; e < f.len && f.ptr[e] != '\n'; e++) {}
        if (lit(f, at, "Key: (")) {
            uint64_t cap = f.len - at - 5, raw = 0;
            if (cap > 1u << 20) cap = 1u << 20;
            uint8_t *v = (uint8_t *)malloc((size_t)cap);
            if (!v) return QS_RC_NO_MEMORY;
            qs_buf val = {v, unfold(f, at + 5, v, cap, &raw)};
            rc = gnupg_key(t, val, f, at + 5, 1);
            free(v);
            break;
        }
    }
    if (rc != QS_RC_OK || t->what) return rc;
    uint64_t i = f.ptr[0] == 0xEF && f.ptr[1] == 0xBB && f.ptr[2] == 0xBF ? 3 : 0;
    i = white(f, i);
    if (i < f.len && (f.ptr[i] == '{' || f.ptr[i] == '[') && !memchr(f.ptr, 0, (size_t)(f.len < 4096 ? f.len : 4096))) {
        rc = json_keys(t, f, i);
        if (t->n || t->symmetric) t->what = "JSON web keys";
        else t->unread = 0; /* some other JSON file */
        if (rc != QS_RC_OK || t->what) return rc;
    }
    return wireguard(t, f);
}

qs_rc qs_keytext_scan(qs_buf f, int use_asm, int whole, qs_keytext *t) {
    /* bundle: certificates; no key of its own */
    static const struct { const char *label; int kind; } L[] = {
        {"PGP PUBLIC KEY BLOCK", 1}, {"PGP PRIVATE KEY BLOCK", 1}, {"PKCS7", 2}, {"CMS", 2}, {"PKCS #7 SIGNED DATA", 2}, /* RFC 7468 Sec. 8, 9 */
        {"PGP SIGNED MESSAGE", 4}, {"PGP SIGNATURE", 3}, {"PGP MESSAGE", 3}, {"X509 CRL", 3}, {"ATTRIBUTE CERTIFICATE", 3}, {"EC PARAMETERS", 3}, {"DSA PARAMETERS", 3}, {"SSH SIGNATURE", 3},
        {"OpenVPN Static key V1", 3}};
    qs_rc rc = QS_RC_OK;
    memset(t, 0, sizeof *t);
    if (!f.ptr && f.len) return QS_RC_BAD_ARG;
    if (whole) rc = whole_file(t, f);
    for (uint64_t at = 0; rc == QS_RC_OK && at < f.len;) {
        const uint8_t *d = (const uint8_t *)memchr(f.ptr + at, '-', (size_t)(f.len - at));
        if (!d) break;
        at = (uint64_t)(d - f.ptr);
        if (!lit(f, at, "-----BEGIN ")) {
            while (at < f.len && f.ptr[at] == '-' && !lit(f, at, "-----BEGIN ")) at++;
            if (!lit(f, at, "-----BEGIN ")) continue;
        }
        size_t l = 0, n = 0;
        for (; l < sizeof L / sizeof L[0]; l++)
            if (n = strlen(L[l].label), lit(f, at + 11, L[l].label) && lit(f, at + 11 + n, "-----")) break;
        qs_keyspan s = {at, 0};
        uint64_t from = at + 16 + n, stop;
        at += 11;
        if (l == sizeof L / sizeof L[0]) continue;
        if (L[l].kind == 4) { s.end = at = from, t->no_key++, rc = add_span(t, s.off, s.end); continue; } /* readable text, then its signature */
        if (!block_end(f, from, L[l].label, &stop, &s.end)) { t->unread += L[l].kind < 3; continue; }
        if (L[l].kind == 1) rc = pgp_armor(t, f, from, stop, &s);
        else if (L[l].kind == 2) rc = pem_bundle(t, f, use_asm, from, stop, &s);
        else t->no_key++;
        if (rc == QS_RC_OK) rc = add_span(t, s.off, s.end);
        at = s.end;
    }
    return rc;
}
