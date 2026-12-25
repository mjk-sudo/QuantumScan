/* Public-key and certificate reader (RSA: SPEC D36; EC, DSA, DH: D43; more curves, encrypted keys: D48); contract and sources: include/qs/rsakey.h. All positions are
 * 64-bit and every read is bounded by the enclosing element or the file. */
#include "qs/rsakey.h"

#include <string.h>

#include "qs/der.h"
#include "qs/hash.h"
#include "qs/model.h"

#define PEM_MAX_DER 65536u /* an SLH-DSA signature alone takes up to 49,856 bytes */

typedef struct tlv { uint64_t off, val, end; uint32_t tag; } tlv;
typedef struct rd {
    const uint8_t *p;
    uint32_t (*hdr)(qs_der_job *);
    int whole;                  /* the object's end is known (PEM), so weaker forms may be read */
    uint8_t alg, curve;         /* out: qs_algorithm of the accepted key (0 = encrypted, not known); its curve */
    uint32_t *points, *limited; /* curve checks done; set when they ran out */
    uint8_t pq, in_cert;        /* out: post-quantum parameter set; set while a certificate's key is read */
    uint8_t sig;                /* out, certificates: signature algorithm and validity */
    uint64_t from, to;
    uint64_t inner;             /* out, PKCS#12: where its content starts */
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

/* the end of an AlgorithmIdentifier of an RSA key, or 0: rsaEncryption, or (RFC 4055 Sec. 1.2, 3.1, 4.1) id-RSASSA-PSS and id-RSAES-OAEP,
 * whose parameters are a SEQUENCE or absent */
static uint64_t rsa_alg(const rd *r, uint64_t pos, uint64_t end) {
    static const uint8_t PKCS1[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01};
    tlv s, q;
    if (pos <= end && end - pos >= sizeof RSA_ALG && memcmp(r->p + pos, RSA_ALG, sizeof RSA_ALG) == 0) return pos + sizeof RSA_ALG;
    if (!elem(r, pos, end, 0x30, &s) || s.end - s.val < 11 || memcmp(r->p + s.val, PKCS1, sizeof PKCS1) != 0 || (r->p[s.val + 10] != 10 && r->p[s.val + 10] != 7)) return 0;
    return s.end - s.val == 11 || (elem(r, s.val + 11, s.end, 0x30, &q) && q.end == s.end) ? s.end : 0;
}

static uint32_t spki(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, b;
    uint64_t e, at;
    if (!elem(r, pos, end, 0x30, &s) || (at = rsa_alg(r, s.val, s.end)) == 0 ||
        !elem(r, at, s.end, 0x03, &b) || b.end != s.end || b.end == b.val || r->p[b.val] != 0)
        return 0;
    uint32_t bits = pkcs1_public(r, b.val + 1, b.end, &e);
    *obj_end = s.end;
    return bits && e == b.end ? bits : 0;
}

static uint32_t pkcs8_private(const rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, o, a;
    uint64_t e, at;
    if (!elem(r, pos, end, 0x30, &s) || !is_zero_int(r, s.val, s.end) || (at = rsa_alg(r, s.val + 3, s.end)) == 0 ||
        !elem(r, at, s.end, 0x04, &o))
        return 0;
    if (o.end != s.end && !(elem(r, o.end, s.end, 0xA0, &a) && a.end == s.end)) return 0; /* attributes */
    uint32_t bits = pkcs1_private(r, o.val, o.end, &e);
    *obj_end = s.end;
    return bits && e == o.end ? bits : 0;
}

/* ---- elliptic curves (SPEC D43) ---- */
#define ENCRYPTED_SIZE 0xFFFFFFFFu /* instead of a size: an encrypted object */
#define PQ_SIZE 0xFFFFFFFEu       /* instead of a size: a post-quantum key */
#define FE 18 /* 576 bits: sums and doublings of 521-bit values never carry out */
typedef struct curve {
    uint32_t bits, bytes, oid_len;
    uint8_t oid[9];
    const char *name;
    uint32_t p[FE], a[FE], b[FE]; /* least significant word first */
    int minus3;                   /* a = -3, field a not filled in */
} curve;
/* P-256, P-384, P-521: SP 800-186 Sec. 3.2.1.3-5, first because the CNG magics index them. The others: SEC 2 v2
 * Sec. 2.4.1 and RFC 5639 Sec. 3.4-3.7, 4.1, printed and checked by tools/ec_curves.py. */
static const curve CURVES[] = {
    {256, 32, 8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}, "P-256",
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu}, {0},
     {0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u, 0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u}, 1},
    {384, 48, 5, {0x2B, 0x81, 0x04, 0x00, 0x22}, "P-384",
     {0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu}, {0},
     {0xD3EC2AEFu, 0x2A85C8EDu, 0x8A2ED19Du, 0xC656398Du, 0x5013875Au, 0x0314088Fu, 0xFE814112u, 0x181D9C6Eu, 0xE3F82D19u, 0x988E056Bu, 0xE23EE7E4u, 0xB3312FA7u}, 1},
    {521, 66, 5, {0x2B, 0x81, 0x04, 0x00, 0x23}, "P-521",
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu}, {0},
     {0x6B503F00u, 0xEF451FD4u, 0x3D2C34F1u, 0x3573DF88u, 0x3BB1BF07u, 0x1652C0BDu, 0xEC7E937Bu, 0x56193951u, 0x8EF109E1u, 0xB8B48991u, 0x99B315F3u, 0xA2DA725Bu, 0xB68540EEu, 0x929A21A0u, 0x8E1C9A1Fu, 0x953EB961u, 0x00000051u}, 1},
    {256, 32, 5, {0x2B, 0x81, 0x04, 0x00, 0x0A}, "secp256k1",
     {0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu},
     {0x00000000u},
     {0x00000007u}},
    {256, 32, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07}, "brainpoolP256r1",
     {0x1F6E5377u, 0x2013481Du, 0xD5262028u, 0x6E3BF623u, 0x9D838D72u, 0x3E660A90u, 0xA1EEA9BCu, 0xA9FB57DBu},
     {0xF330B5D9u, 0xE94A4B44u, 0x26DC5C6Cu, 0xFB8055C1u, 0x417AFFE7u, 0xEEF67530u, 0xFC2C3057u, 0x7D5A0975u},
     {0xFF8C07B6u, 0x6BCCDC18u, 0x5CF7E1CEu, 0x95841629u, 0xBBD77CBFu, 0xF330B5D9u, 0xE94A4B44u, 0x26DC5C6Cu}},
    {256, 32, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x08}, "brainpoolP256t1",
     {0x1F6E5377u, 0x2013481Du, 0xD5262028u, 0x6E3BF623u, 0x9D838D72u, 0x3E660A90u, 0xA1EEA9BCu, 0xA9FB57DBu},
     {0x1F6E5374u, 0x2013481Du, 0xD5262028u, 0x6E3BF623u, 0x9D838D72u, 0x3E660A90u, 0xA1EEA9BCu, 0xA9FB57DBu},
     {0xFEE92B04u, 0x6AE58101u, 0xAF2F4925u, 0xBF93EBC4u, 0x3D0B76B7u, 0xFE66A773u, 0x30D84EA4u, 0x662C61C4u}},
    {320, 40, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09}, "brainpoolP320r1",
     {0xF1B32E27u, 0xFCD412B1u, 0x7893EC28u, 0x4F92B9ECu, 0xF6F40DEFu, 0xF98FCFA6u, 0xD201E065u, 0xE13C785Eu, 0x36BC4FB7u, 0xD35E4720u},
     {0x7D860EB4u, 0x92F375A9u, 0x85FFA9F4u, 0x66190EB0u, 0xF5EB79DAu, 0xA2A73513u, 0x6D3F3BB8u, 0x83CCEBD4u, 0x8FBAB0F8u, 0x3EE30B56u},
     {0x8FB1F1A6u, 0x6F5EB4ACu, 0x88453981u, 0xCC31DCCDu, 0x9554B49Au, 0xE13F4134u, 0x40688A6Fu, 0xD3AD1986u, 0x9DFDBC42u, 0x52088394u}},
    {320, 40, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0A}, "brainpoolP320t1",
     {0xF1B32E27u, 0xFCD412B1u, 0x7893EC28u, 0x4F92B9ECu, 0xF6F40DEFu, 0xF98FCFA6u, 0xD201E065u, 0xE13C785Eu, 0x36BC4FB7u, 0xD35E4720u},
     {0xF1B32E24u, 0xFCD412B1u, 0x7893EC28u, 0x4F92B9ECu, 0xF6F40DEFu, 0xF98FCFA6u, 0xD201E065u, 0xE13C785Eu, 0x36BC4FB7u, 0xD35E4720u},
     {0x22340353u, 0xB5B4FEF4u, 0xB8A547CEu, 0x80AAF77Fu, 0x7ED27C67u, 0x064C19F2u, 0xDB782013u, 0x60B3D147u, 0x38EB1ED5u, 0xA7F561E0u}},
    {384, 48, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B}, "brainpoolP384r1",
     {0x3107EC53u, 0x87470013u, 0x901D1A71u, 0xACD3A729u, 0x7FB71123u, 0x12B1DA19u, 0xED5456B4u, 0x152F7109u, 0x50E641DFu, 0x0F5D6F7Eu, 0xA3386D28u, 0x8CB91E82u},
     {0x22CE2826u, 0x04A8C7DDu, 0x503AD4EBu, 0x8AA5814Au, 0xBA91F90Fu, 0x139165EFu, 0x4FB22787u, 0xC2BEA28Eu, 0xCE05AFA0u, 0x3C72080Au, 0x3D8C150Cu, 0x7BC382C6u},
     {0xFA504C11u, 0x3AB78696u, 0x95DBC994u, 0x7CB43902u, 0x3EEB62D5u, 0x2E880EA5u, 0x07DCD2A6u, 0x2FB77DE1u, 0x16F0447Cu, 0x8B39B554u, 0x22CE2826u, 0x04A8C7DDu}},
    {384, 48, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0C}, "brainpoolP384t1",
     {0x3107EC53u, 0x87470013u, 0x901D1A71u, 0xACD3A729u, 0x7FB71123u, 0x12B1DA19u, 0xED5456B4u, 0x152F7109u, 0x50E641DFu, 0x0F5D6F7Eu, 0xA3386D28u, 0x8CB91E82u},
     {0x3107EC50u, 0x87470013u, 0x901D1A71u, 0xACD3A729u, 0x7FB71123u, 0x12B1DA19u, 0xED5456B4u, 0x152F7109u, 0x50E641DFu, 0x0F5D6F7Eu, 0xA3386D28u, 0x8CB91E82u},
     {0x33B471EEu, 0xED70355Au, 0x3B88805Cu, 0x2074AA26u, 0x756DCE1Du, 0x4B1ABD11u, 0x8CCDC64Eu, 0x4B9346EDu, 0x47910F8Cu, 0xD826DBA6u, 0xA7BDA81Bu, 0x7F519EADu}},
    {512, 64, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D}, "brainpoolP512r1",
     {0x583A48F3u, 0x28AA6056u, 0x2D82C685u, 0x2881FF2Fu, 0xE6A380E6u, 0xAECDA12Au, 0x9BC66842u, 0x7D4D9B00u, 0x70330871u, 0xD6639CCAu, 0xB3C9D20Eu, 0xCB308DB3u, 0x33C9FC07u, 0x3FD4E6AEu, 0xDBE9C48Bu, 0xAADD9DB8u},
     {0x77FC94CAu, 0xE7C1AC4Du, 0x2BF2C7B9u, 0x7F1117A7u, 0x8B9AC8B5u, 0x0A2EF1C9u, 0xA8253AA1u, 0x2DED5D5Au, 0xEA9863BCu, 0xA83441CAu, 0x3DF91610u, 0x94CBDD8Du, 0xAC234CC5u, 0xE2327145u, 0x8B603B89u, 0x7830A331u},
     {0x8016F723u, 0x2809BD63u, 0x5EBAE5DDu, 0x984050B7u, 0xDC083E67u, 0x77FC94CAu, 0xE7C1AC4Du, 0x2BF2C7B9u, 0x7F1117A7u, 0x8B9AC8B5u, 0x0A2EF1C9u, 0xA8253AA1u, 0x2DED5D5Au, 0xEA9863BCu, 0xA83441CAu, 0x3DF91610u}},
    {512, 64, 9, {0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0E}, "brainpoolP512t1",
     {0x583A48F3u, 0x28AA6056u, 0x2D82C685u, 0x2881FF2Fu, 0xE6A380E6u, 0xAECDA12Au, 0x9BC66842u, 0x7D4D9B00u, 0x70330871u, 0xD6639CCAu, 0xB3C9D20Eu, 0xCB308DB3u, 0x33C9FC07u, 0x3FD4E6AEu, 0xDBE9C48Bu, 0xAADD9DB8u},
     {0x583A48F0u, 0x28AA6056u, 0x2D82C685u, 0x2881FF2Fu, 0xE6A380E6u, 0xAECDA12Au, 0x9BC66842u, 0x7D4D9B00u, 0x70330871u, 0xD6639CCAu, 0xB3C9D20Eu, 0xCB308DB3u, 0x33C9FC07u, 0x3FD4E6AEu, 0xDBE9C48Bu, 0xAADD9DB8u},
     {0x1867423Eu, 0x180EA257u, 0x65763689u, 0xC22553B4u, 0xF2DAE145u, 0xF6450085u, 0x04976540u, 0x2BCDFA23u, 0xEC3E36A6u, 0x7897504Bu, 0xCB498152u, 0x21F70C0Bu, 0x6884EAE3u, 0x6E1890E4u, 0x441CFAB7u, 0x7CBBBCF9u}},
    /* SP 800-186 Sec. 3.2.1.2; OID: RFC 5480 secp224r1 */
    {224, 28, 5, {0x2B, 0x81, 0x04, 0x00, 0x21}, "P-224",
     {0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu}, {0},
     {0x2355FFB4u, 0x270B3943u, 0xD7BFD8BAu, 0x5044B0B7u, 0xF5413256u, 0x0C04B3ABu, 0xB4050A85u}, 1},
    /* SPEC D72: P-192 (SEC 2 v2 Sec. 2.2.2; OID: RFC 5480 secp192r1) and curveSM2 (RFC 8998 Sec. 3.2.1; OID: OpenSSL objects.txt) */
    {192, 24, 8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01}, "P-192",
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu}, {0},
     {0xC146B9B1u, 0xFEB8DEECu, 0x72243049u, 0x0FA7E9ABu, 0xE59C80E7u, 0x64210519u}, 1},
    {256, 32, 8, {0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D}, "SM2",
     {0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu}, {0},
     {0x4D940E93u, 0xDDBCBD41u, 0x15AB8F92u, 0xF39789F5u, 0xCF6509A7u, 0x4D5A9E4Bu, 0x9D9F5E34u, 0x28E9FA9Eu}, 1},
};
#define N_CURVES (sizeof CURVES / sizeof CURVES[0])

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

/* y^2 = x^3 + ax + b (mod p), for a = -3 as y^2 + 3x = x^3 + b */
static int on_curve(rd *r, const uint8_t *xy, const curve *c) {
    uint32_t x[FE], y[FE], t[FE];
    if (!fe_read(x, xy, c) || !fe_read(y, xy + c->bytes, c)) return 0;
    if (*r->points == QS_KEY_MAX_POINTS) { *r->limited = 1; return 0; }
    ++*r->points;
    fe_mul(y, y, y, c);
    for (int i = 0; c->minus3 && i < 3; i++) fe_add(y, y, x, c->p);
    fe_mul(t, x, x, c);
    if (!c->minus3) fe_add(t, t, c->a, c->p); /* (x^2 + a) x */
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

/* RFC 3279 Sec. 2.3.5 ECParameters written out: { 1, { prime-field, p }, { a, b, ... }, G, n, ... }. Passports and some Java software do this.
 * Only the curves known by name are recognised. */
static const curve *curve_written_out(const rd *r, uint64_t pos, uint64_t end) {
    static const uint8_t PRIME_FIELD[] = {0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x01, 0x01};
    tlv s, f, c, a, b, t;
    const uint8_t *p;
    uint64_t n;
    if (!elem(r, pos, end, 0x30, &s) || s.end != end || !elem(r, s.val, s.end, 0x02, &t) || !elem(r, t.end, s.end, 0x30, &f) || f.end - f.val < sizeof PRIME_FIELD ||
        memcmp(r->p + f.val, PRIME_FIELD, sizeof PRIME_FIELD) != 0 || !uint_elem(r, f.val + sizeof PRIME_FIELD, f.end, &t, &p, &n) || !elem(r, f.end, s.end, 0x30, &c) ||
        !elem(r, c.val, c.end, 0x04, &a) || !elem(r, a.end, c.end, 0x04, &b))
        return NULL;
    for (size_t i = 0; i < N_CURVES; i++) {
        const curve *k = &CURVES[i];
        uint8_t w[3][66] = {{0}}; /* p, a, b */
        uint32_t bn = k->bytes, borrow = k->minus3 ? 3 : 0;
        for (uint32_t j = 0; j < bn; j++) {
            uint32_t at = bn - 1 - j, sh = 8 * (j % 4), v = (k->p[j / 4] >> sh & 255);
            w[0][at] = (uint8_t)v, w[2][at] = (uint8_t)(k->b[j / 4] >> sh);
            if (k->minus3) w[1][at] = (uint8_t)(v - borrow), borrow = v < borrow;
            else w[1][at] = (uint8_t)(k->a[j / 4] >> sh);
        }
        int same = n == bn && memcmp(p, w[0], bn) == 0;
        for (int x = 1; x < 3 && same; x++) { /* field elements; some writers drop leading zeros */
            const tlv *q = x == 1 ? &a : &b;
            uint64_t len = q->end - q->val, lead = bn - len;
            same = len <= bn && memcmp(r->p + q->val, w[x] + lead, (size_t)len) == 0;
            for (uint64_t z = 0; z < lead && same; z++) same = w[x][z] == 0;
        }
        if (same) return k;
    }
    return NULL;
}

static const curve *curve_oid(const rd *r, uint64_t pos, uint64_t end) {
    tlv o;
    if (pos < end && r->p[pos] == 0x30) return curve_written_out(r, pos, end);
    if (!elem(r, pos, end, 0x06, &o) || o.end != end) return NULL;
    for (size_t i = 0; i < N_CURVES; i++)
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
    *obj_end = s.end, r->curve = (uint8_t)(c - CURVES + 1);
    /* without the public key only a fixed prefix would be checked, and programs carry such prefixes as constants */
    return at == s.end && (pub || r->whole) ? c->bits : 0;
}

/* ---- AlgorithmIdentifier of the other key types ---- */
typedef struct alg_id { uint8_t alg, raw; /* raw: length of the key itself */ uint32_t bits; const curve *c; const uint8_t *p; uint64_t n; } alg_id;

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
    if (n == 3 && id[0] == 0x2B && id[1] == 0x65 && id[2] >= 0x6E && id[2] <= 0x71) { /* RFC 8410 Sec. 3 */
        static const uint8_t A[4] = {QS_ALG_X25519, QS_ALG_X448, QS_ALG_ED25519, QS_ALG_ED448}, LEN[4] = {32, 56, 32, 57}; /* RFC 7748, RFC 8032 */
        a->alg = A[id[2] - 0x6E], a->raw = LEN[id[2] - 0x6E], a->bits = a->raw == 32 ? 255 : 448;
        return o.end == s.end;
    }
    if (n == sizeof EC && memcmp(id, EC, n) == 0) {
        a->alg = QS_ALG_EC_UNSPECIFIED, a->c = curve_oid(r, o.end, s.end);
        if (a->c) a->bits = a->c->bits;
        return a->c != NULL;
    }
    if (n == CURVES[N_CURVES - 1].oid_len && memcmp(id, CURVES[N_CURVES - 1].oid, n) == 0) { /* SM2 as the algorithm, not only as the curve (GmSSL, wolfSSL) */
        a->alg = QS_ALG_EC_UNSPECIFIED, a->c = &CURVES[N_CURVES - 1], a->bits = a->c->bits;
        return 1;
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
                   : (r->whole || r->in_cert) && b.end - b.val == 1u + a.raw;
    r->alg = a.alg, r->curve = (uint8_t)(a.c ? a.c - CURVES + 1 : 0), *obj_end = s.end;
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
                   : r->whole && elem(r, o.val, o.end, 0x04, &t) && t.end == o.end && t.end - t.val == a.raw;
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
    r->alg = p[2] == 'S' ? QS_ALG_ECDSA : QS_ALG_ECDH, r->curve = (uint8_t)(c - CURVES + 1);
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

/* ---- post-quantum keys (SPEC D61) ---- */
/* sizes in bytes: public key, private key, its seed. RFC 9935 Sec. 4 and 6, RFC 9881 Sec. 4 and 6, FIPS 205 Table 2 (S65-S67) */
static const struct { uint16_t pub, priv, seed; } PQ[QS_KEY_PQ_SETS] = {
    {800, 1632, 64}, {1184, 2400, 64}, {1568, 3168, 64}, {1312, 2560, 32}, {1952, 4032, 32}, {2592, 4896, 32},
#define SLH(n) {2 * n, 4 * n, 0}, {2 * n, 4 * n, 0}
    SLH(16), SLH(24), SLH(32), SLH(16), SLH(24), SLH(32)
#undef SLH
};
/* AlgorithmIdentifier { OID } without parameters; 0 = none of them, else the set + 1 */
static uint32_t pq_alg(const rd *r, uint64_t pos, uint64_t end, uint64_t *after) {
    static const uint8_t ID[] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04};
    if (pos > end || end - pos < sizeof ID + 2 || memcmp(r->p + pos, ID, sizeof ID) != 0) return 0;
    uint8_t arc = r->p[pos + sizeof ID], n = r->p[pos + sizeof ID + 1];
    *after = pos + sizeof ID + 2;
    if (arc == 4) return n >= 1 && n <= 3 ? n : 0;
    return arc == 3 && n >= 17 && n <= 31 ? n - 13u : 0;
}
/* FIPS 203 Sec. 7.2: 12-bit numbers, all below q; the first ones not all zero, as in a buffer to be filled */
static int kem_numbers(const uint8_t *v, uint32_t n) {
    uint8_t any = 0;
    for (uint32_t i = 0; i < 24; i++) any |= v[i];
    for (uint32_t i = 0; i < n; i += 3)
        if ((v[i] | (v[i + 1] & 15u) << 8) >= 3329 || (v[i + 1] >> 4 | (uint32_t)v[i + 2] << 4) >= 3329) return 0;
    return any != 0;
}

static uint32_t spki_pq(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, b;
    uint64_t at;
    uint32_t k;
    if (!elem(r, pos, end, 0x30, &s) || !(k = pq_alg(r, s.val, s.end, &at)) || !elem(r, at, s.end, 0x03, &b) || b.end != s.end ||
        b.end - b.val != 1ull + PQ[k - 1].pub || r->p[b.val] != 0)
        return 0;
    if (k <= 3 ? !kem_numbers(r->p + b.val + 1, PQ[k - 1].pub - 32u) : !r->whole && !r->in_cert) return 0;
    r->alg = 0, r->curve = 0, r->pq = (uint8_t)k, *obj_end = s.end;
    return PQ_SIZE;
}

static uint32_t pkcs8_pq(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, v, o, t, x;
    uint64_t at;
    uint32_t k;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x02, &v) || v.end - v.val != 1 || r->p[v.val] > 1 ||
        !(k = pq_alg(r, v.end, s.end, &at)) || !elem(r, at, s.end, 0x04, &o))
        return 0;
    uint32_t full = PQ[k - 1].priv, seed = PQ[k - 1].seed;
    const uint8_t *dk = NULL;
    uint64_t bare = o.end - o.val;
    if (!seed) { /* SLH-DSA: the key itself */
        if (bare != full) return 0;
    } else if (bare == seed || bare == full || bare == full + PQ[k - 1].pub) { /* SPEC D72: the drafts before RFC 9881 and 9935 had no inner structure */
        dk = bare == seed ? NULL : r->p + o.val;
    } else if (elem(r, o.val, o.end, 0x80, &t)) { /* [0] seed */
        if (t.end != o.end || t.end - t.val != seed) return 0;
    } else if (elem(r, o.val, o.end, 0x04, &t)) {
        if (t.end != o.end || (t.end - t.val != full && t.end - t.val != full + PQ[k - 1].pub)) return 0; /* the OQS provider: the public key follows */
        dk = r->p + t.val;
    } else {
        if (!elem(r, o.val, o.end, 0x30, &t) || t.end != o.end || !elem(r, t.val, t.end, 0x04, &x) || x.end - x.val != seed ||
            !elem(r, x.end, t.end, 0x04, &x) || x.end != t.end || x.end - x.val != full)
            return 0;
        dk = r->p + x.val;
    }
    uint32_t half = k <= 3 ? PQ[k - 1].pub - 32u : 0; /* ML-KEM: the secret numbers, then the public key (FIPS 203 Sec. 7.1) */
    if (half && dk ? !kem_numbers(dk, half) || !kem_numbers(dk + half, half) : !r->whole) return 0;
    at = o.end;
    if (elem(r, at, s.end, 0xA0, &t)) at = t.end;                      /* attributes */
    if (r->p[v.val] == 1 && elem(r, at, s.end, 0x81, &t)) at = t.end;  /* the public key */
    if (at != s.end) return 0;
    r->alg = 0, r->curve = 0, r->pq = (uint8_t)k, *obj_end = s.end;
    return PQ_SIZE;
}

static uint32_t spki_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    uint32_t bits = spki(r, pos, end, obj_end);
    if (!bits) bits = spki_other(r, pos, end, obj_end);
    return bits ? bits : spki_pq(r, pos, end, obj_end);
}
static uint32_t pkcs8_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    uint32_t bits = pkcs8_private(r, pos, end, obj_end);
    if (!bits) bits = pkcs8_other(r, pos, end, obj_end);
    return bits ? bits : pkcs8_pq(r, pos, end, obj_end);
}
static uint32_t sec1_any(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    r->alg = QS_ALG_EC_UNSPECIFIED;
    return sec1_private(r, pos, end, NULL, obj_end);
}

/* Signature algorithms: RFC 8017 App. A.2.4, RFC 5480 App. A, RFC 8410 Sec. 3, RFC 9881 Sec. 2, RFC 9909 Sec. 3 */
static const struct { uint8_t n; uint8_t oid[9]; const char *name; } SIGS[] = {
#define PKCS1(k, s) {9, {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, k}, s}
    PKCS1(2, "md2WithRSAEncryption"), PKCS1(4, "md5WithRSAEncryption"), PKCS1(5, "sha1WithRSAEncryption"), PKCS1(10, "RSASSA-PSS"),
    PKCS1(11, "sha256WithRSAEncryption"), PKCS1(12, "sha384WithRSAEncryption"), PKCS1(13, "sha512WithRSAEncryption"),
    PKCS1(14, "sha224WithRSAEncryption"),
#undef PKCS1
    {7, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 1}, "ecdsa-with-SHA1"}, {8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 1}, "ecdsa-with-SHA224"},
    {8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2}, "ecdsa-with-SHA256"}, {8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3}, "ecdsa-with-SHA384"},
    {8, {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 4}, "ecdsa-with-SHA512"}, {3, {0x2B, 0x65, 0x70}, "Ed25519"}, {3, {0x2B, 0x65, 0x71}, "Ed448"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17}, "ML-DSA-44"}, {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 18}, "ML-DSA-65"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19}, "ML-DSA-87"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 20}, "SLH-DSA-SHA2-128s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 21}, "SLH-DSA-SHA2-128f"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 22}, "SLH-DSA-SHA2-192s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 23}, "SLH-DSA-SHA2-192f"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 24}, "SLH-DSA-SHA2-256s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 25}, "SLH-DSA-SHA2-256f"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 26}, "SLH-DSA-SHAKE-128s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 27}, "SLH-DSA-SHAKE-128f"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 28}, "SLH-DSA-SHAKE-192s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 29}, "SLH-DSA-SHAKE-192f"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 30}, "SLH-DSA-SHAKE-256s"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 31}, "SLH-DSA-SHAKE-256f"},
    /* SPEC D72: OpenSSL objects.txt (sm-scheme 501), RFC 3279 Sec. 2.2.2, RFC 5758 Sec. 3.1 */
    {8, {0x2A, 0x81, 0x1C, 0xCF, 0x55, 1, 0x83, 0x75}, "SM2-with-SM3"}, {7, {0x2A, 0x86, 0x48, 0xCE, 0x38, 4, 3}, "dsa-with-SHA1"},
    {9, {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 2}, "dsa-with-SHA256"}};
#define N_SIGS (sizeof SIGS / sizeof SIGS[0])
uint32_t qs_cert_sig_find(const uint8_t *oid, uint64_t n) {
    for (uint32_t i = 0; i < N_SIGS; i++)
        if (n == SIGS[i].n && memcmp(oid, SIGS[i].oid, SIGS[i].n) == 0) return i + 1;
    return 0;
}

/* RFC 5280 Sec. 4.1.2.5: UTCTime YYMMDDHHMMSSZ (YY >= 50 is 19YY) or GeneralizedTime YYYYMMDDHHMMSSZ. 0 = not such a time. */
static uint64_t cert_time(const rd *r, uint64_t pos, uint64_t end, uint64_t *next) {
    tlv t;
    int utc = elem(r, pos, end, 0x17, &t);
    if (!utc && !elem(r, pos, end, 0x18, &t)) return 0;
    uint64_t n = utc ? 12 : 14, v = 0;
    if (t.end - t.val != n + 1 || r->p[t.val + n] != 'Z') return 0;
    for (uint64_t i = 0; i < n; i++) {
        uint8_t c = r->p[t.val + i];
        if (c < '0' || c > '9') return 0;
        v = v * 10 + (c - '0');
    }
    if (utc) v += (v / 10000000000u >= 50 ? 19u : 20u) * 1000000000000u;
    uint32_t mo = (uint32_t)(v / 100000000 % 100), d = (uint32_t)(v / 1000000 % 100);
    *next = t.end;
    return mo < 1 || mo > 12 || d < 1 || d > 31 || v / 10000 % 100 > 23 || v / 100 % 100 > 59 || v % 100 > 59 || v < 10000000000000u ? 0 : v;
}

static uint32_t certificate(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, tbs, t;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x30, &tbs)) return 0;
    uint64_t at = tbs.val, e;
    if (elem(r, at, tbs.end, 0xA0, &t)) at = t.end;    /* version */
    if (!elem(r, at, tbs.end, 0x02, &t)) return 0;     /* serialNumber */
    uint64_t from = 0, to = 0;
    for (int i = 0; i < 4; i++) {                      /* signature, issuer, validity, subject */
        if (!elem(r, t.end, tbs.end, 0x30, &t)) return 0;
        if (i == 2) {
            uint64_t q = t.val;
            from = cert_time(r, t.val, t.end, &q);
            if (from) to = cert_time(r, q, t.end, &q);
            if (!to || q != t.end) from = to = 0;
        }
    }
    r->in_cert = 1;
    uint32_t bits = spki_any(r, t.end, tbs.end, &e);
    r->in_cert = 0;
    if (!bits || !elem(r, tbs.end, s.end, 0x30, &t) || !elem(r, t.end, s.end, 0x03, &t) || t.end != s.end) return 0;
    r->sig = (uint8_t)(N_SIGS + 1), r->from = from, r->to = to;
    if (elem(r, tbs.end, s.end, 0x30, &t) && elem(r, t.val, t.end, 0x06, &t)) {
        uint32_t i = qs_cert_sig_find(r->p + t.val, t.end - t.val);
        if (i) r->sig = (uint8_t)i;
    }
    *obj_end = s.end;
    return bits;
}

/* RFC 2986 Sec. 4 CertificationRequest { { 0, subject, subjectPKInfo, [0] attributes }, AlgorithmIdentifier, BIT STRING } */
static uint32_t request(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, q, t;
    uint64_t e;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x30, &q) || !elem(r, q.val, q.end, 0x02, &t) || t.end - t.val != 1 ||
        !elem(r, t.end, q.end, 0x30, &t))
        return 0;
    r->in_cert = 1;
    uint32_t bits = spki_any(r, t.end, q.end, &e);
    r->in_cert = 0;
    if (!bits || (e != q.end && !(elem(r, e, q.end, 0xA0, &t) && t.end == q.end))) return 0;
    if (!elem(r, q.end, s.end, 0x30, &t) || !elem(r, t.end, s.end, 0x03, &t) || t.end != s.end) return 0;
    *obj_end = s.end;
    return bits;
}

/* The form before PKCS #8 (OpenSSL crypto/dsa/dsa_asn1.c, DSAPrivateKey): { 0, p, q, g, y, x } */
static uint32_t dsa_private(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    tlv s, t;
    const uint8_t *v[5];
    uint64_t n[5];
    if (!elem(r, pos, end, 0x30, &s) || !is_zero_int(r, s.val, s.end)) return 0;
    uint64_t at = s.val + 3;
    for (int i = 0; i < 5; i++, at = t.end)
        if (!uint_elem(r, at, s.end, &t, &v[i], &n[i])) return 0;
    uint32_t bits = modulus_bits(v[0], n[0]);
    if (!bits || at != s.end || n[1] < 20 || n[1] > 64 || !(v[1][n[1] - 1] & 1) || !below(v[1], n[1], v[0], n[0]) || /* FIPS 186: q is a prime of 160 to 256 bits */
        !below(v[2], n[2], v[0], n[0]) || !below(v[3], n[3], v[0], n[0]) || n[4] == 0 || !below(v[4], n[4], v[1], n[1]))
        return 0;
    r->alg = QS_ALG_DSA, r->curve = 0, *obj_end = s.end;
    return bits;
}

/* PKCS #3 DHParameter { p, g, privateValueLength OPTIONAL } or RFC 3279 Sec. 2.3.3 DomainParameters { p, g, q, ... } */
static uint32_t dh_parameters(rd *r, uint64_t end) {
    tlv s, t;
    const uint8_t *p, *g;
    uint64_t pn, gn;
    if (!elem(r, 0, end, 0x30, &s) || s.end != end || !uint_elem(r, s.val, s.end, &t, &p, &pn) || !uint_elem(r, t.end, s.end, &t, &g, &gn) || !below(g, gn, p, pn)) return 0;
    if (gn >= 20 && gn <= 32 && elem(r, t.end, s.end, 0x02, &t) && t.end == s.end && t.end - t.val > 64) return 0; /* DSA parameters { p, q, g } */
    while (t.end < s.end)
        if (!elem(r, t.end, s.end, 0x02, &t) && !elem(r, t.end, s.end, 0x30, &t)) return 0;
    r->alg = QS_ALG_FFDH, r->curve = 0;
    return modulus_bits(p, pn);
}

/* ... as a DER file of its own; inside a program two numbers say too little */
static uint32_t dh_file(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    *obj_end = end;
    tlv s, p, g;
    if (!r->whole || pos || !elem(r, 0, end, 0x30, &s) || !elem(r, s.val, s.end, 0x02, &p) || !elem(r, p.end, s.end, 0x02, &g)) return 0;
    return g.end - g.val == 1 || g.end - g.val > 64 ? dh_parameters(r, end) : 0; /* 2 or 5; or a number as long as p */
}

/* RFC 5958 Sec. 3 EncryptedPrivateKeyInfo { AlgorithmIdentifier, OCTET STRING }, with a password-based scheme of
 * RFC 8018 App. A (pkcs-5 1, 3, 4, 6, 10, 11, 13) or RFC 7292 App. C (pkcs-12PbeIds 1-6). What is encrypted
 * cannot be read: neither the algorithm nor the size is reported. */
static uint32_t pkcs8_encrypted(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    static const uint8_t PKCS[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01}; /* 1.2.840.113549.1 */
    /* SPEC D64, the schemes of OpenJDK's key stores: 1.3.6.1.4.1.42.2.17.1.1 (JKS), 1.3.6.1.4.1.42.2.19.1 (JCEKS) */
    static const uint8_t JKS[] = {0x2B, 6, 1, 4, 1, 0x2A, 2, 0x11, 1, 1}, JCE[] = {0x2B, 6, 1, 4, 1, 0x2A, 2, 0x13, 1};
    tlv s, a, o, q, t, u;
    if (elem(r, pos, end, 0x30, &s) && elem(r, s.val, s.end, 0x30, &a) && elem(r, a.val, a.end, 0x06, &o) &&
        ((o.end - o.val == sizeof JKS && memcmp(r->p + o.val, JKS, sizeof JKS) == 0) ||
         (o.end - o.val == sizeof JCE && memcmp(r->p + o.val, JCE, sizeof JCE) == 0 && elem(r, o.end, a.end, 0x30, &q) && q.end == a.end)) &&
        elem(r, a.end, s.end, 0x04, &t) && t.end == s.end && t.end - t.val >= 40) {
        r->alg = 0, *obj_end = s.end;
        return ENCRYPTED_SIZE;
    }
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x30, &a) || !elem(r, a.val, a.end, 0x06, &o) ||
        o.end - o.val < sizeof PKCS + 2 || memcmp(r->p + o.val, PKCS, sizeof PKCS) != 0 || !elem(r, o.end, a.end, 0x30, &q) ||
        q.end != a.end || !elem(r, a.end, s.end, 0x04, &t) || t.end != s.end || t.end - t.val < 40) /* the smallest key, Ed25519, takes 48 bytes before padding */
        return 0;
    const uint8_t *id = r->p + o.val + sizeof PKCS;
    uint64_t n = o.end - o.val - sizeof PKCS;
    int p5 = n == 2 && id[0] == 5, p12 = n == 3 && id[0] == 12 && id[1] == 1 && id[2] >= 1 && id[2] <= 6;
    if (p5 && id[1] == 13) { /* PBES2-params { keyDerivationFunc, encryptionScheme } */
        if (!elem(r, q.val, q.end, 0x30, &t) || !elem(r, t.val, t.end, 0x06, &u) || u.end == u.val || !elem(r, t.end, q.end, 0x30, &t) ||
            t.end != q.end || !elem(r, t.val, t.end, 0x06, &u) || u.end == u.val)
            return 0;
    } else if (p12 || (p5 && (id[1] == 1 || id[1] == 3 || id[1] == 4 || id[1] == 6 || id[1] == 10 || id[1] == 11))) { /* salt, iterations */
        if (!elem(r, q.val, q.end, 0x04, &t) || !elem(r, t.end, q.end, 0x02, &t) || t.end != q.end) return 0;
    } else return 0;
    r->alg = 0, *obj_end = s.end;
    return ENCRYPTED_SIZE;
}

/* RFC 7292 Sec. 4 PFX { 3, ContentInfo { data or signedData, [0] ... }, MacData OPTIONAL }: a key store. What is
 * inside is not read; most, not all, hold a private key. */
static uint32_t pkcs12(rd *r, uint64_t pos, uint64_t end, uint64_t *obj_end) {
    static const uint8_t CT[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07}; /* pkcs-7: 1 = data, 2 = signedData */
    tlv s, v, c, o, x, t;
    if (!elem(r, pos, end, 0x30, &s) || !elem(r, s.val, s.end, 0x02, &v) || v.end - v.val != 1 || r->p[v.val] != 3 ||
        !elem(r, v.end, s.end, 0x30, &c) || !elem(r, c.val, c.end, 0x06, &o) || o.end - o.val != sizeof CT + 1 ||
        memcmp(r->p + o.val, CT, sizeof CT) != 0 || !elem(r, o.end, c.end, 0xA0, &x) || x.end != c.end)
        return 0;
    uint8_t kind = r->p[o.end - 1];
    if ((kind != 1 && kind != 2) || !elem(r, x.val, x.end, kind == 1 ? 0x04 : 0x30, &t) || t.end != x.end) return 0;
    if (kind == 1 && (!elem(r, t.val, t.end, 0x30, &x) || x.end != t.end)) return 0; /* AuthenticatedSafe */
    r->inner = t.val;
    if (c.end != s.end && !(elem(r, c.end, s.end, 0x30, &t) && t.end == s.end)) return 0;
    r->alg = 0, *obj_end = s.end;
    return ENCRYPTED_SIZE;
}

static uint32_t pkcs1_pub(rd *r, uint64_t pos, uint64_t end, uint64_t *e) { return pkcs1_public(r, pos, end, e); }
static uint32_t pkcs1_priv(rd *r, uint64_t pos, uint64_t end, uint64_t *e) { return pkcs1_private(r, pos, end, e); }

/* Any of the DER forms at pos; outer forms first, since each contains the inner ones. */
static uint32_t der_key(rd *r, uint64_t pos, uint64_t end, uint8_t *form, uint64_t *obj_end) {
    static const struct { uint8_t form; uint32_t (*fn)(rd *, uint64_t, uint64_t, uint64_t *); } F[] = {
        {QS_KEY_X509_CERTIFICATE, certificate}, {QS_KEY_PKCS10_REQUEST, request}, {QS_KEY_SPKI, spki_any}, {QS_KEY_PKCS1_PUBLIC, pkcs1_pub},
        {QS_KEY_PKCS8_PRIVATE, pkcs8_any},      {QS_KEY_PKCS1_PRIVATE, pkcs1_priv}, {QS_KEY_SEC1_PRIVATE, sec1_any}, {QS_KEY_DSA_PRIVATE, dsa_private},
        {QS_KEY_PKCS8_ENCRYPTED, pkcs8_encrypted}, {QS_KEY_PKCS12, pkcs12}, {QS_KEY_DH_PARAMETERS, dh_file}};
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

/* ---- OpenSSH private keys (SPEC D51) ---- */
typedef struct sshs { const uint8_t *p; uint32_t n; } sshs;
/* RFC 4251 Sec. 5 string: a big-endian length and that many bytes */
static int ssh_str(const uint8_t *b, uint64_t *pos, uint64_t end, sshs *s) {
    if (end - *pos < 4) return 0;
    s->n = (uint32_t)b[*pos] << 24 | (uint32_t)b[*pos + 1] << 16 | (uint32_t)b[*pos + 2] << 8 | b[*pos + 3];
    if (end - *pos - 4 < s->n) return 0;
    s->p = b + *pos + 4, *pos += 4 + (uint64_t)s->n;
    return 1;
}
static int ssh_eq(const sshs *s, const char *t) { return s->n == strlen(t) && memcmp(s->p, t, s->n) == 0; }
static int ssh_same(const sshs *a, const sshs *b) { return a->n == b->n && memcmp(a->p, b->p, a->n) == 0; }
/* a positive mpint in its shortest form; without the sign byte */
static int ssh_uint(sshs v, sshs *u) {
    *u = v;
    if (v.n == 0 || (v.p[0] & 0x80)) return 0;
    if (v.p[0] == 0) {
        if (v.n < 2 || !(v.p[1] & 0x80)) return 0;
        u->p++, u->n--;
    }
    return 1;
}

static const char *const SSH_EC[3] = {"nistp256", "nistp384", "nistp521"}; /* the order of CURVES */

/* The key types of RFC 4253 Sec. 6.6, RFC 5656 Sec. 3.1, RFC 8709 Sec. 4 and OpenSSH PROTOCOL.u2f (sk-: the private key is in a
 * security key). The number of fields after the type; 0: another type. *hw: an sk- type, whose last field is the application. */
static uint32_t ssh_kind(const sshs *t, uint32_t *ec, int *hw) {
    static const char SK[] = "@openssh.com";
    sshs b = *t;
    *hw = b.n > 3 && memcmp(b.p, "sk-", 3) == 0;
    if (*hw) {
        b.p += 3, b.n -= 3;
        if (b.n > sizeof SK - 1 && memcmp(b.p + b.n - (sizeof SK - 1), SK, sizeof SK - 1) == 0) b.n -= sizeof SK - 1;
    }
    *ec = 0;
    if (ssh_eq(&b, "ssh-ed25519")) return *hw ? 2 : 1;
    for (uint32_t i = 0; i < 3; i++)
        if (b.n == 19 && memcmp(b.p, "ecdsa-sha2-", 11) == 0 && memcmp(b.p + 11, SSH_EC[i], 8) == 0) return *ec = i + 1, *hw ? 3 : 2;
    return *hw ? 0 : ssh_eq(&b, "ssh-rsa") ? 2 : ssh_eq(&b, "ssh-dss") ? 4 : 0;
}

/* the size of a key of this type with these fields, or 0 */
static uint32_t ssh_fields(rd *r, const sshs *type, const sshs *f, uint32_t n) {
    sshs a, b;
    uint32_t ec;
    int hw;
    r->curve = 0, r->pq = 0;
    if (!n || ssh_kind(type, &ec, &hw) != n) return 0;
    if (hw && f[n - 1].n == 0) return 0;
    if (ssh_eq(type, "ssh-rsa")) {
        r->alg = QS_ALG_RSA;
        return ssh_uint(f[0], &a) && ssh_uint(f[1], &b) && exponent_ok(a.p, a.n) ? modulus_bits(b.p, b.n) : 0;
    }
    if (ssh_eq(type, "ssh-dss")) { /* p, q, g, y */
        r->alg = QS_ALG_DSA;
        if (!ssh_uint(f[0], &a)) return 0;
        for (int i = 1; i < 4; i++)
            if (!ssh_uint(f[i], &b) || !below(b.p, b.n, a.p, a.n)) return 0;
        return modulus_bits(a.p, a.n);
    }
    if (!ec) {
        r->alg = QS_ALG_ED25519;
        return f[0].n == 32 ? 255 : 0;
    }
    const curve *c = &CURVES[ec - 1];
    r->alg = QS_ALG_ECDSA, r->curve = (uint8_t)ec;
    return ssh_eq(&f[0], SSH_EC[ec - 1]) && f[1].n == 1 + 2 * c->bytes && f[1].p[0] == 4 && on_curve(r, f[1].p + 1, c) ? c->bits : 0;
}

/* the public key blob: its type, its fields after the type (*n of them), the size */
static uint32_t ssh_public(rd *r, const sshs *blob, sshs *type, sshs *f, uint32_t *n) {
    uint64_t at = 0;
    if (!ssh_str(blob->p, &at, blob->n, type)) return 0;
    for (*n = 0; at < blob->n; ++*n)
        if (*n == 4 || !ssh_str(blob->p, &at, blob->n, &f[*n])) return 0;
    return ssh_fields(r, type, f, *n);
}

/* OpenSSH PROTOCOL.certkeys: type, nonce, the key's fields, serial, kind, id, principals, validity, options, CA key, signature */
static uint32_t ssh_certificate(rd *r, const sshs *blob, sshs *type) {
    static const char SUF[] = "-cert-v01@openssh.com";
    uint64_t at = 0;
    sshs x, f[4], base;
    uint32_t ec, n;
    int hw;
    if (!ssh_str(blob->p, &at, blob->n, type) || type->n < sizeof SUF || memcmp(type->p + type->n - (sizeof SUF - 1), SUF, sizeof SUF - 1) != 0) return 0;
    base = *type, base.n -= (uint32_t)(sizeof SUF - 1);
    if (!(n = ssh_kind(&base, &ec, &hw)) || !ssh_str(blob->p, &at, blob->n, &x)) return 0;
    for (uint32_t i = 0; i < n; i++)
        if (!ssh_str(blob->p, &at, blob->n, &f[i])) return 0;
    for (uint32_t i = 0; i < 2; i++) { /* a number block, then strings: 12 bytes and 2, 16 bytes and 5 */
        if (blob->n - at < (i ? 16u : 12u)) return 0;
        at += i ? 16 : 12;
        for (uint32_t k = 0; k < (i ? 5u : 2u); k++)
            if (!ssh_str(blob->p, &at, blob->n, &x)) return 0;
    }
    return at == blob->n ? ssh_fields(r, &base, f, n) : 0;
}

/* PROTOCOL.key; one key, which is all that ssh-keygen writes */
static uint32_t openssh_key(rd *r, uint64_t len, uint8_t *form) {
    static const char MAGIC[] = "openssh-key-v1"; /* with its zero byte */
    const uint8_t *b = r->p;
    uint64_t at = sizeof MAGIC;
    sshs cipher, kdf, opt, pub, priv, type, f[4], t2, x = {0}, no;
    uint32_t n = 0;
    if (len < sizeof MAGIC || memcmp(b, MAGIC, sizeof MAGIC) != 0) return 0;
    if (!ssh_str(b, &at, len, &cipher) || !ssh_str(b, &at, len, &kdf) || !ssh_str(b, &at, len, &opt)) return 0;
    if (len - at < 4 || memcmp(b + at, "\0\0\0\1", 4) != 0) return 0;
    at += 4;
    if (!ssh_str(b, &at, len, &pub) || !ssh_str(b, &at, len, &priv) || priv.n < 8 || priv.n % 8) return 0;
    uint32_t bits = ssh_public(r, &pub, &type, f, &n);
    if (!bits) return 0;
    if (!ssh_eq(&cipher, "none")) { /* some ciphers put a tag after the private part */
        *form = QS_KEY_OPENSSH_ENCRYPTED;
        return cipher.n && ssh_eq(&kdf, "bcrypt") && opt.n >= 8 && len - at <= 16 ? bits : 0;
    }
    uint32_t ec;
    int hw;
    if (ssh_kind(&type, &ec, &hw) && hw) { *form = QS_KEY_SSH_PUBLIC; return bits; } /* the private key is in the security key, only a handle is here */
    *form = QS_KEY_OPENSSH_PRIVATE;
    if (!ssh_eq(&kdf, "none") || opt.n || at != len || memcmp(priv.p, priv.p + 4, 4) != 0) return 0;
    at = 8;
    if (!ssh_str(priv.p, &at, priv.n, &t2) || !ssh_same(&type, &t2)) return 0;
    /* the public fields again (RSA: n before e), then the private ones, then the comment */
    int rsa = r->alg == QS_ALG_RSA;
    for (uint32_t i = 0; i < n; i++)
        if (!ssh_str(priv.p, &at, priv.n, &x) || !ssh_same(&x, &f[rsa ? 1 - i : i])) return 0;
    for (uint32_t i = 0; i < (rsa ? 4u : 1u); i++)
        if (!ssh_str(priv.p, &at, priv.n, &x) || x.n == 0) return 0;
    if (r->alg == QS_ALG_ED25519 && x.n != 64) return 0;
    if (!ssh_str(priv.p, &at, priv.n, &no)) return 0;
    for (uint32_t i = 1; at < priv.n; at++, i++)
        if (priv.p[at] != (i & 0xFF)) return 0;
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

static int skip_space(qs_buf f, uint64_t *pos) { /* one character of white space, or \n, \r written out */
    if (*pos >= f.len) return 0;
    uint8_t c = f.ptr[*pos];
    if (c == '\r' || c == '\n' || c == ' ' || c == '\t') return ++*pos, 1;
    if (c == '\\' && f.len - *pos > 1 && (f.ptr[*pos + 1] == 'n' || f.ptr[*pos + 1] == 'r')) return *pos += 2, 1;
    return 0;
}

uint32_t qs_b64_text(qs_buf f, uint64_t *pos, uint8_t *out, uint32_t cap, int spaces) {
    uint32_t acc = 0, nb = 0, n = 0, pad = 0, chars = 0;
    while (*pos < f.len) {
        if (spaces && skip_space(f, pos)) continue;
        uint8_t c = f.ptr[*pos];
        int v = b64(c);
        if (v < 0 && c != '=') break;
        ++*pos, chars++;
        if (c == '=') { pad++; continue; }
        if (pad) return QS_B64_BAD;
        acc = acc << 6 | (uint32_t)v, nb += 6;
        if (nb >= 8) {
            if (n == cap) return QS_B64_BAD;
            nb -= 8;
            out[n++] = (uint8_t)(acc >> nb);
        }
    }
    return chars % 4 || pad > 2 ? QS_B64_BAD : n;
}

static uint32_t ssh_blob(const rd *in, const uint8_t *der, uint32_t n, uint8_t *form, sshs *type, rd *r) {
    sshs blob = {der, n}, f[4];
    uint32_t cnt;
    *r = *in, r->p = der, r->whole = 1;
    if (n == QS_B64_BAD) return 0;
    *form = QS_KEY_SSH_PUBLIC;
    uint32_t bits = ssh_public(r, &blob, type, f, &cnt);
    if (!bits && (bits = ssh_certificate(r, &blob, type)) != 0) *form = QS_KEY_SSH_CERTIFICATE;
    return bits;
}

/* "type base64" of .pub, authorized_keys and known_hosts files; pos is the base64 text, which repeats the type */
static uint32_t ssh_line(qs_buf f, uint64_t pos, rd *in, uint8_t *der, uint8_t *form, uint64_t *n, uint64_t *start, uint64_t *obj_end) {
    uint64_t t = pos, te;
    while (t > 0 && pos - t < 8 && (f.ptr[t - 1] == ' ' || f.ptr[t - 1] == '\t')) t--;
    te = t;
    while (t > 0 && te - t < 64) {
        uint8_t c = f.ptr[t - 1];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '@' || c == '.')) break;
        t--;
    }
    if (te == pos || te - t < 7) return 0;
    rd r;
    sshs type;
    uint32_t len = qs_b64_text(f, &pos, der, PEM_MAX_DER, 0), bits = ssh_blob(in, der, len, form, &type, &r);
    if (!bits || type.n != te - t || memcmp(type.p, f.ptr + t, type.n) != 0) return 0;
    in->alg = r.alg, in->curve = r.curve, in->pq = 0;
    *n = len, *start = t, *obj_end = pos;
    return bits;
}

static uint64_t line_end(qs_buf f, uint64_t pos) {
    while (pos < f.len && f.ptr[pos] != '\n' && f.ptr[pos] != '\r') pos++;
    return pos;
}
static int next_line(qs_buf f, uint64_t *pos) {
    if (*pos < f.len && f.ptr[*pos] == '\r') ++*pos, *pos += *pos < f.len && f.ptr[*pos] == '\n';
    else if (*pos < f.len && f.ptr[*pos] == '\n') ++*pos;
    else return 0;
    return 1;
}

/* RFC 4716 Sec. 3: headers "Tag: value", continued after a backslash, then base64 */
static uint32_t ssh2_key(qs_buf f, uint64_t pos, rd *in, uint8_t *der, uint8_t *form, uint64_t *n, uint64_t *obj_end) {
    if (!lit(f, &pos, "---- BEGIN SSH2 PUBLIC KEY ----") || !next_line(f, &pos)) return 0;
    for (int h = 0; h < 64; h++) {
        uint64_t e = line_end(f, pos);
        if (!memchr(f.ptr + pos, ':', (size_t)(e - pos))) break;
        while (e > pos && f.ptr[e - 1] == '\\' && next_line(f, &e)) e = line_end(f, e);
        pos = e;
        if (!next_line(f, &pos)) return 0;
    }
    rd r;
    sshs type;
    uint32_t len = qs_b64_text(f, &pos, der, PEM_MAX_DER, 1), bits = ssh_blob(in, der, len, form, &type, &r);
    if (!bits || !lit(f, &pos, "---- END SSH2 PUBLIC KEY ----")) return 0;
    in->alg = r.alg, in->curve = r.curve, in->pq = 0;
    *n = len, *obj_end = pos;
    return bits;
}

static uint32_t lines_of(qs_buf f, uint64_t *pos) { /* a decimal number that ends its line; 0: none */
    uint32_t v = 0;
    while (*pos < f.len && f.ptr[*pos] >= '0' && f.ptr[*pos] <= '9' && v < 10000) v = v * 10 + (uint32_t)(f.ptr[(*pos)++] - '0');
    return v < 10000 && next_line(f, pos) ? v : 0;
}

/* PuTTY manual App. C (PPK): the public blob is that of SSH; the private one may be encrypted */
static uint32_t putty_key(qs_buf f, uint64_t pos, rd *in, uint8_t *der, uint8_t *form, uint64_t *n, uint64_t *obj_end) {
    if (!lit(f, &pos, "PuTTY-User-Key-File-") || f.len - pos < 3 || (f.ptr[pos] != '2' && f.ptr[pos] != '3')) return 0;
    pos++;
    if (!lit(f, &pos, ": ")) return 0;
    uint64_t ts = pos, te = line_end(f, pos);
    pos = te;
    if (!next_line(f, &pos) || !lit(f, &pos, "Encryption: ")) return 0;
    int open = lit(f, &pos, "none");
    pos = line_end(f, pos);
    if (!next_line(f, &pos) || !lit(f, &pos, "Comment: ")) return 0;
    pos = line_end(f, pos);
    if (!next_line(f, &pos) || !lit(f, &pos, "Public-Lines: ")) return 0;
    uint32_t len = 0;
    for (uint32_t k = lines_of(f, &pos); k; k--) {
        uint32_t m = qs_b64_text(f, &pos, der + len, PEM_MAX_DER - len, 0);
        if (m == QS_B64_BAD || !m || !next_line(f, &pos)) return 0;
        len += m;
    }
    rd r;
    sshs type;
    uint8_t what;
    uint32_t bits = ssh_blob(in, der, len, &what, &type, &r);
    if (!bits || type.n != te - ts || memcmp(type.p, f.ptr + ts, type.n) != 0) return 0;
    for (int h = 0; h < 8 && !lit(f, &pos, "Private-Lines: "); h++) { /* how the password is used */
        pos = line_end(f, pos);
        if (!next_line(f, &pos)) return 0;
    }
    uint32_t k = lines_of(f, &pos);
    if (!k) return 0;
    for (; k; k--) {
        uint64_t e = line_end(f, pos);
        if (e == pos || !next_line(f, &e)) return 0;
        pos = e;
    }
    if (!lit(f, &pos, "Private-MAC: ")) return 0;
    in->alg = r.alg, in->curve = r.curve, in->pq = 0;
    *form = open ? QS_KEY_PUTTY_PRIVATE : QS_KEY_PUTTY_ENCRYPTED, *n = len, *obj_end = line_end(f, pos);
    return bits;
}

/* RFC 1421 Sec. 4.6.1.1, 4.6.1.3 header of an encrypted OpenSSL key: "Proc-Type: 4,ENCRYPTED", "DEK-Info: cipher,IV".
 * 1 = there is one, 0 = none, -1 = damaged */
static int dek_info(qs_buf f, uint64_t *pos) {
    while (skip_space(f, pos)) {}
    if (!lit(f, pos, "Proc-Type: 4,ENCRYPTED")) return 0;
    while (skip_space(f, pos)) {}
    if (!lit(f, pos, "DEK-Info: ")) return -1;
    uint32_t name = 0, iv = 0;
    for (; *pos < f.len && f.ptr[*pos] != ',' && name < 32; ++*pos, name++) {
        uint8_t c = f.ptr[*pos];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return -1;
    }
    if (!name || !lit(f, pos, ",")) return -1;
    for (; *pos < f.len && iv < 64; ++*pos, iv++) {
        uint8_t c = f.ptr[*pos];
        if (!((c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9'))) break;
    }
    return iv >= 16 && skip_space(f, pos) ? 1 : -1;
}

/* Programs mix up the labels of the forms of a private key, and of a public key; OpenSSL reads such files too */
static int same_side(uint32_t a, uint32_t b) {
    int pub_a = a == QS_KEY_SPKI || a == QS_KEY_PKCS1_PUBLIC, pub_b = b == QS_KEY_SPKI || b == QS_KEY_PKCS1_PUBLIC;
    return a == b || (qs_key_is_private(a) && qs_key_is_private(b)) || (pub_a && pub_b);
}

/* -----BEGIN label----- base64 -----END label-----. Line breaks may be written as the two characters
 * \n or \r (text inside a script or JSON string). */
static uint32_t pem_key(qs_buf f, uint64_t pos, rd *in, uint8_t *der, uint8_t *form,
                        uint64_t *der_len, uint64_t *obj_end) {
    static const struct { const char *label; uint8_t form, enc_alg; } L[] = { /* enc_alg: may have a DEK-Info header */
        {"CERTIFICATE-----", QS_KEY_X509_CERTIFICATE}, {"PUBLIC KEY-----", QS_KEY_SPKI},
        {"RSA PUBLIC KEY-----", QS_KEY_PKCS1_PUBLIC},  {"RSA PRIVATE KEY-----", QS_KEY_PKCS1_PRIVATE, QS_ALG_RSA},
        {"PRIVATE KEY-----", QS_KEY_PKCS8_PRIVATE},    {"EC PRIVATE KEY-----", QS_KEY_SEC1_PRIVATE, QS_ALG_EC_UNSPECIFIED},
        {"SM2 PRIVATE KEY-----", QS_KEY_SEC1_PRIVATE, QS_ALG_EC_UNSPECIFIED}, /* OpenSSL */
        {"DSA PRIVATE KEY-----", QS_KEY_DSA_PRIVATE, QS_ALG_DSA},       {"ENCRYPTED PRIVATE KEY-----", QS_KEY_PKCS8_ENCRYPTED},
        {"OPENSSH PRIVATE KEY-----", QS_KEY_OPENSSH_PRIVATE}, {"EDDSA PRIVATE KEY-----", QS_KEY_PKCS8_PRIVATE}, /* wolfSSL */
        {"TRUSTED CERTIFICATE-----", QS_KEY_X509_CERTIFICATE}, /* OpenSSL: the certificate, then its trust settings */
        {"CERTIFICATE REQUEST-----", QS_KEY_PKCS10_REQUEST}, {"NEW CERTIFICATE REQUEST-----", QS_KEY_PKCS10_REQUEST}, /* RFC 7468 Sec. 7 */
        {"X509 CERTIFICATE-----", QS_KEY_X509_CERTIFICATE}, {"X.509 CERTIFICATE-----", QS_KEY_X509_CERTIFICATE}, /* RFC 7468 Sec. 5.1 */
        {"DH PARAMETERS-----", QS_KEY_DH_PARAMETERS}, {"X9.42 DH PARAMETERS-----", QS_KEY_DH_PARAMETERS}};
    if (!lit(f, &pos, "-----BEGIN ")) return 0;
    size_t l = 0;
    while (l < sizeof L / sizeof L[0] && !lit(f, &pos, L[l].label)) l++;
    if (l == sizeof L / sizeof L[0]) return 0;
    int enc = L[l].enc_alg ? dek_info(f, &pos) : 0;
    if (enc < 0) return 0;
    uint32_t n = qs_b64_text(f, &pos, der, PEM_MAX_DER, 1);
    if (n == QS_B64_BAD || !lit(f, &pos, "-----END ") || !lit(f, &pos, L[l].label)) return 0;
    if (enc) { /* the label names the algorithm; block ciphers of 8 or 16 bytes */
        if (n < 32 || n % 8) return 0;
        in->alg = L[l].enc_alg, in->curve = 0;
        *form = QS_KEY_PEM_ENCRYPTED, *der_len = n, *obj_end = pos;
        return ENCRYPTED_SIZE;
    }
    rd r = *in;
    r.p = der, r.whole = 1;
    uint64_t e = n;
    int ssh = L[l].form == QS_KEY_OPENSSH_PRIVATE;
    uint32_t bits = ssh ? openssh_key(&r, n, form) : 0;
    if (L[l].form == QS_KEY_DH_PARAMETERS) bits = dh_parameters(&r, n), *form = QS_KEY_DH_PARAMETERS;
    else if (!ssh) bits = der_key(&r, 0, n, form, &e);
    if (bits && e < n && L[l].label[0] == 'T') {
        tlv aux;
        if (elem(&r, e, n, 0x30, &aux) && aux.end == n) n = (uint32_t)e; /* the hash is of the certificate alone */
    }
    if (!bits || e != n || (!ssh && !same_side(*form, L[l].form))) return 0;
    in->alg = r.alg, in->curve = r.curve, in->pq = r.pq, in->sig = r.sig, in->from = r.from, in->to = r.to;
    *der_len = n, *obj_end = pos;
    return bits;
}

qs_rc qs_rsa_next(qs_buf f, int use_asm, qs_rsa_cursor *c, qs_rsa_key *k, int *found) {
    if (!c || !k || !found || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    rd r = {f.ptr, use_asm ? qs_der_header_asm : qs_der_header_c, 0, 0, 0, &c->points, &c->limited, 0, 0, 0, 0, 0, 0};
    uint8_t der[PEM_MAX_DER];
    *found = 0;
    for (uint64_t i = c->pos; i < f.len; i++) {
        uint8_t b = f.ptr[i];
        if (b != 0x30 && b != 'R' && b != '-' && b != 'E' && b != 'D' && b != 'A' && b != 'P') continue;
        uint64_t end = 0, start = i, dn = 0;
        uint32_t bits = 0;
        int sn = 0;
        r.curve = 0, r.sig = 0;
        memset(k, 0, sizeof *k);
        if (b == 0x30) {
            if (i == 0) { /* a DER file: one object that ends with the file, so weaker forms may be read (SPEC D56) */
                r.whole = 1;
                bits = der_key(&r, 0, f.len, &k->form, &end);
                r.whole = 0;
                if (end != f.len) bits = 0, r.curve = 0, r.sig = 0;
            }
            /* the smallest accepted object is longer than 63 bytes; long-form lengths start 81..84 */
            if (bits) goto accepted;
            if (f.len - i < 64 || f.ptr[i + 1] < 0x40) continue;
            if (authenticode(&r, i, f.len, &end)) {
                if (end > c->auth_end) { /* else it lies in the one before */
                    if (c->n_auth < QS_KEY_MAX_SIGNED) c->auth[c->n_auth][0] = i, c->auth[c->n_auth++][1] = end;
                    c->auth_end = end;
                }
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
        } else if (b == 'A') {
            if (f.len - i < 40 || f.ptr[i + 1] != 'A' || f.ptr[i + 2] != 'A' || f.ptr[i + 3] != 'A') continue; /* the blob starts with a length below 256 */
            bits = ssh_line(f, i, &r, der, &k->form, &dn, &start, &end);
            k->pem = bits != 0;
        } else if (b == 'P') {
            if (f.len - i < 100 || f.ptr[i + 1] != 'u' || f.ptr[i + 2] != 'T') continue;
            bits = putty_key(f, i, &r, der, &k->form, &dn, &end);
            k->pem = bits != 0;
        } else {
            if (f.len - i < 40 || f.ptr[i + 1] != '-') continue;
            bits = pem_key(f, i, &r, der, &k->form, &dn, &end);
            if (!bits) bits = ssh2_key(f, i, &r, der, &k->form, &dn, &end);
            k->pem = bits != 0;
        }
    accepted:
        if (!bits) continue;
        k->off = start, k->len = end - start, k->bits = bits >= PQ_SIZE ? 0 : bits, k->pq = bits == PQ_SIZE ? r.pq : 0, k->alg = r.alg, k->curve = r.curve;
        if (k->form == QS_KEY_X509_CERTIFICATE) k->sig = r.sig, k->not_before = r.from, k->not_after = r.to;
        k->signing = (uint8_t)(sn || i < c->auth_end);
        c->pos = k->form == QS_KEY_PKCS12 && !k->pem ? r.inner : end; /* SPEC D64: what is not encrypted inside is read too */
        *found = 1;
        return qs_hash(QS_HASH_SHA256, k->pem ? der : f.ptr + start, k->pem ? dn : k->len, k->sha256, 32);
    }
    c->pos = f.len;
    return QS_RC_OK;
}

int qs_key_is_private(uint32_t form) {
    return form == QS_KEY_PKCS1_PRIVATE || form == QS_KEY_PKCS8_PRIVATE || form == QS_KEY_CAPI_PRIVATE || form == QS_KEY_CNG_PRIVATE ||
           form == QS_KEY_SEC1_PRIVATE || form == QS_KEY_DSA_PRIVATE || form == QS_KEY_OPENSSH_PRIVATE || form == QS_KEY_PUTTY_PRIVATE || form == QS_KEY_OPENPGP_PRIVATE ||
           form == QS_KEY_JWK_PRIVATE || form == QS_KEY_WIREGUARD_PRIVATE;
}

uint32_t qs_cert_sig_algorithm(uint32_t sig) {
    const char *s = qs_cert_sig_name(sig);
    return strstr(s, "RSA") ? QS_ALG_RSA : strncmp(s, "ecdsa", 5) == 0 ? QS_ALG_ECDSA : strncmp(s, "dsa", 3) == 0 ? QS_ALG_DSA : strncmp(s, "SM2", 3) == 0 ? QS_ALG_EC_UNSPECIFIED : strcmp(s, "Ed25519") == 0 ? QS_ALG_ED25519 : strcmp(s, "Ed448") == 0 ? QS_ALG_ED448 : 0;
}

const char *qs_cert_sig_name(uint32_t sig) { return sig && sig <= N_SIGS ? SIGS[sig - 1].name : "OTHER"; }

uint32_t qs_key_curve_find(const uint8_t *oid, uint32_t n, uint32_t *bits) {
    for (uint32_t i = 0; i < N_CURVES; i++)
        if (n == CURVES[i].oid_len && memcmp(oid, CURVES[i].oid, n) == 0) return *bits = CURVES[i].bits, i + 1;
    return 0;
}
uint32_t qs_key_curve_bytes(uint32_t curve) { return curve && curve <= N_CURVES ? CURVES[curve - 1].bytes : 0; }
uint32_t qs_key_modulus_bits(const uint8_t *v, uint64_t n) { return modulus_bits(v, n); }

const char *qs_key_curve_name(uint32_t curve) { return curve && curve <= N_CURVES ? CURVES[curve - 1].name : "?"; }

const char *qs_key_form_name(uint32_t form) {
    static const char *const N[] = {"?",           "X509_CERTIFICATE", "SPKI",         "PKCS1_PUBLIC", "PKCS1_PRIVATE",
                                    "PKCS8_PRIVATE", "CAPI_PUBLIC",      "CAPI_PRIVATE", "CNG_PUBLIC",   "CNG_PRIVATE", "SEC1_PRIVATE",
                                    "PKCS8_ENCRYPTED", "PEM_ENCRYPTED", "PKCS12", "OPENSSH_PRIVATE", "OPENSSH_ENCRYPTED",
                                    "PKCS10_REQUEST", "DH_PARAMETERS", "DSA_PRIVATE", "SSH_PUBLIC", "SSH_CERTIFICATE", "PUTTY_PRIVATE", "PUTTY_ENCRYPTED",
                                    "OPENPGP_PUBLIC", "OPENPGP_PRIVATE", "OPENPGP_ENCRYPTED", "JWK_PUBLIC", "JWK_PRIVATE", "WIREGUARD_PUBLIC", "WIREGUARD_PRIVATE"};
    return form < QS_KEY_FORM_COUNT_ ? N[form] : N[0];
}
