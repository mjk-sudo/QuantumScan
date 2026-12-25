/* SPEC D36: RSA key and certificate reader. Objects are built here from their published layouts with a
 * made-up modulus (odd, right length): the reader checks structure and size, not primality. */
#include <stdlib.h>
#include <string.h>

#include <windows.h>
#include <bcrypt.h>

#include "ec_points.h"
#include "guardpage.h"
#include "qs/hash.h"
#include "qs/model.h"
#include "qs/rsakey.h"
#include "qs_test.h"

typedef struct buf { uint8_t b[100000]; size_t n; } buf;
static void put(buf *o, const void *p, size_t n) { memcpy(o->b + o->n, p, n), o->n += n; }
static void puts_(buf *o, const char *s) { put(o, s, strlen(s)); }
static void le32(buf *o, uint32_t v) { uint8_t x[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)}; put(o, x, 4); }

static void wrap(buf *o, uint8_t tag, const buf *in) {
    uint8_t h[5];
    size_t k = 0;
    h[k++] = tag;
    if (in->n < 128) h[k++] = (uint8_t)in->n;
    else if (in->n < 256) h[k++] = 0x81, h[k++] = (uint8_t)in->n;
    else h[k++] = 0x82, h[k++] = (uint8_t)(in->n >> 8), h[k++] = (uint8_t)in->n;
    put(o, h, k);
    put(o, in->b, in->n);
}

/* big-endian magnitude of exactly `bits` bits, odd */
static size_t number(uint8_t *v, uint32_t bits, uint8_t seed) {
    size_t n = (bits + 7) / 8;
    for (size_t i = 0; i < n; i++) v[i] = (uint8_t)(seed + i * 37);
    uint32_t top = (bits - 1) % 8;
    v[0] = (uint8_t)((v[0] & ((1u << top) - 1)) | 1u << top);
    v[n - 1] |= 1;
    return n;
}
static void integer(buf *o, uint32_t bits, uint8_t seed) {
    static buf t;
    uint8_t v[2100];
    size_t n = number(v, bits, seed);
    t.n = 0;
    if (v[0] & 0x80) put(&t, "\0", 1);
    put(&t, v, n);
    wrap(o, 0x02, &t);
}
static const uint8_t E65537[] = {0x02, 0x03, 0x01, 0x00, 0x01};
static const uint8_t ALG[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};

static void mk_pub(buf *o, uint32_t bits) {
    static buf t;
    t.n = 0;
    integer(&t, bits, 1);
    put(&t, E65537, sizeof E65537);
    wrap(o, 0x30, &t);
}
static void mk_spki(buf *o, uint32_t bits) {
    static buf t, u;
    u.n = 0, t.n = 0;
    put(&u, "\0", 1);
    mk_pub(&u, bits);
    put(&t, ALG, sizeof ALG);
    wrap(&t, 0x03, &u);
    wrap(o, 0x30, &t);
}
static void mk_priv(buf *o, uint32_t bits) {
    static buf t;
    t.n = 0;
    put(&t, "\x02\x01\x00", 3);
    integer(&t, bits, 1);
    put(&t, E65537, sizeof E65537);
    integer(&t, bits - 3, 9);
    for (uint8_t i = 0; i < 5; i++) integer(&t, bits / 2, (uint8_t)(20 + i));
    wrap(o, 0x30, &t);
}
static void mk_p8(buf *o, uint32_t bits, int attributes) {
    static buf t, u;
    t.n = u.n = 0;
    mk_priv(&u, bits);
    put(&t, "\x02\x01\x00", 3);
    put(&t, ALG, sizeof ALG);
    wrap(&t, 0x04, &u);
    if (attributes) put(&t, "\xA0\x02\x05\x00", 4);
    wrap(o, 0x30, &t);
}
static void mk_cert(buf *o, uint32_t bits, int version) {
    static buf t, c;
    t.n = c.n = 0;
    if (version) put(&t, "\xA0\x03\x02\x01\x02", 5);
    put(&t, "\x02\x02\x12\x34", 4);
    for (int i = 0; i < 4; i++) put(&t, "\x30\x03\x02\x01\x07", 5);
    mk_spki(&t, bits);
    wrap(&c, 0x30, &t);
    put(&c, "\x30\x02\x05\x00", 4);
    put(&c, "\x03\x03\x00\xAA\xBB", 5);
    wrap(o, 0x30, &c);
}
static void mk_capi(buf *o, uint32_t bits, int priv, uint32_t alg) {
    uint8_t v[2100];
    size_t n = number(v, bits, 3);
    put(o, priv ? "\x07\x02\0\0" : "\x06\x02\0\0", 4);
    le32(o, alg);
    puts_(o, priv ? "RSA2" : "RSA1");
    le32(o, bits);
    le32(o, 65537);
    for (size_t i = n; i-- > 0;) put(o, &v[i], 1);
    if (priv) for (size_t i = 0; i < 5 * (n / 2) + n; i++) put(o, "\x5A", 1);
}
static void mk_cng(buf *o, uint32_t bits, char kind) {
    uint8_t v[2100];
    size_t n = number(v, bits, 5), pr = kind == '1' ? 0 : n / 2, extra = kind == '1' ? 0 : kind == '2' ? 2 * pr : 5 * pr + n;
    puts_(o, "RSA");
    put(o, &kind, 1);
    le32(o, bits), le32(o, 3), le32(o, (uint32_t)n), le32(o, (uint32_t)pr), le32(o, (uint32_t)pr);
    put(o, "\x01\x00\x01", 3);
    put(o, v, n);
    for (size_t i = 0; i < extra; i++) put(o, "\x5A", 1);
}
static void pem(buf *o, const char *label, const buf *in, const char *nl) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    puts_(o, "-----BEGIN "), puts_(o, label), puts_(o, "-----");
    for (size_t i = 0; i < in->n; i += 3) {
        if (i % 48 == 0) puts_(o, nl);
        size_t k = in->n - i;
        uint32_t x = (uint32_t)in->b[i] << 16 | (k > 1 ? (uint32_t)in->b[i + 1] << 8 : 0) | (k > 2 ? in->b[i + 2] : 0);
        char c[4] = {A[x >> 18], A[x >> 12 & 63], k > 1 ? A[x >> 6 & 63] : '=', k > 2 ? A[x & 63] : '='};
        put(o, c, 4);
    }
    puts_(o, nl), puts_(o, "-----END "), puts_(o, label), puts_(o, "-----");
}

/* scan with both header decoders, right against a protected page; returns the number of keys */
static int scan(const uint8_t *p, size_t n, qs_rsa_key *out, int cap) {
    int cnt[2] = {0, 0};
    static qs_rsa_key k2[2][8];
    for (int im = 0; im < 2; im++) {
        qs_gp_region g;
        QS_CHECK(qs_gp_alloc(n, &g) == 0);
        uint8_t *q = qs_gp_trailing(&g, n);
        memcpy(q, p, n);
        qs_rsa_cursor c = {0, 0};
        for (;;) {
            int found = 0;
            qs_rsa_key k;
            QS_CHECK(qs_rsa_next((qs_buf){q, n}, im, &c, &k, &found) == QS_RC_OK);
            if (!found) break;
            QS_CHECK(k.off + k.len <= n && k.len > 0);
            if (cnt[im] < 8) k2[im][cnt[im]] = k;
            cnt[im]++;
        }
        qs_gp_free(&g);
    }
    QS_CHECK(cnt[0] == cnt[1]);
    for (int i = 0; i < cnt[0] && i < 8; i++) {
        QS_CHECK(k2[0][i].off == k2[1][i].off && k2[0][i].bits == k2[1][i].bits);
        if (i < cap) out[i] = k2[1][i];
    }
    return cnt[0];
}

static buf o, d, x;
static qs_rsa_key k[4];

static void one(uint8_t form, uint32_t bits, int is_pem, int signing, size_t off, size_t len, int line) {
    int n = scan(o.b, o.n, k, 4);
    if (n != 1 || k[0].form != form || k[0].bits != bits || k[0].pem != is_pem || k[0].signing != signing || k[0].off != off || k[0].len != len) {
        fprintf(stderr, "case at line %d: n=%d form=%u bits=%u pem=%u signing=%u off=%llu len=%llu\n", line, n, k[0].form, k[0].bits,
                k[0].pem, k[0].signing, (unsigned long long)k[0].off, (unsigned long long)k[0].len);
        QS_CHECK(!"key");
    }
}
static void none(int line) {
    int n = scan(o.b, o.n, k, 4);
    if (n) fprintf(stderr, "line %d: %d keys, expected none\n", line, n);
    QS_CHECK(n == 0);
}
#define ONE(form, bits, pm, sg, off, len) one(form, bits, pm, sg, off, len, __LINE__)
#define NONE() none(__LINE__)

static void forms(void) {
    static const uint32_t sizes[] = {512, 1023, 1024, 2047, 2048, 3072, 4096, 15360, 16384};
    for (int i = 0; i < 9; i++) {
        uint32_t b = sizes[i];
        o.n = 0, puts_(&o, "0R-xx"), mk_pub(&o, b);
        size_t l = o.n - 5;
        ONE(QS_KEY_PKCS1_PUBLIC, b, 0, 0, 5, l);
        o.n = 0, mk_spki(&o, b), l = o.n, puts_(&o, "tail");
        ONE(QS_KEY_SPKI, b, 0, 0, 0, l);
        for (int v = 0; v < 2; v++) o.n = 0, mk_cert(&o, b, v), ONE(QS_KEY_X509_CERTIFICATE, b, 0, 0, 0, o.n);
        o.n = 0, mk_priv(&o, b), ONE(QS_KEY_PKCS1_PRIVATE, b, 0, 0, 0, o.n);
        for (int v = 0; v < 2; v++) o.n = 0, mk_p8(&o, b, v), ONE(QS_KEY_PKCS8_PRIVATE, b, 0, 0, 0, o.n);
        o.n = 0, mk_cng(&o, b, '1'), ONE(QS_KEY_CNG_PUBLIC, b, 0, 0, 0, o.n);
        o.n = 0, mk_cng(&o, b, '2'), ONE(QS_KEY_CNG_PRIVATE, b, 0, 0, 0, o.n);
        o.n = 0, mk_cng(&o, b, '3'), ONE(QS_KEY_CNG_PRIVATE, b, 0, 0, 0, o.n);
        if (b % 16) continue;
        o.n = 0, puts_(&o, "ab"), mk_capi(&o, b, 0, 0xA400), ONE(QS_KEY_CAPI_PUBLIC, b, 0, 0, 2, o.n - 2);
        o.n = 0, mk_capi(&o, b, 1, 0x2400), ONE(QS_KEY_CAPI_PRIVATE, b, 0, 0, 0, o.n);
    }
    /* sizes just outside the accepted range */
    o.n = 0, mk_pub(&o, 511), NONE();
    o.n = 0, mk_pub(&o, 16385), NONE();
    o.n = 0, mk_cng(&o, 511, '1'), NONE();
    o.n = 0, mk_cng(&o, 16385, '1'), NONE();
    o.n = 0, mk_capi(&o, 496, 0, 0xA400), NONE();
    /* two keys in a row; the hash is that of the object */
    o.n = 0, mk_pub(&o, 1024);
    size_t l = o.n;
    mk_cert(&o, 2048, 1);
    QS_REQUIRE(scan(o.b, o.n, k, 4) == 2);
    QS_CHECK(k[0].bits == 1024 && k[1].bits == 2048 && k[1].off == l && k[1].form == QS_KEY_X509_CERTIFICATE);
    uint8_t h[32];
    QS_REQUIRE(qs_hash(QS_HASH_SHA256, o.b, l, h, 32) == QS_RC_OK);
    QS_CHECK_MEM_EQ(h, k[0].sha256, 32);
}

static void pem_text(void) {
    static const char *const nls[] = {"\n", "\r\n", "\\n", "\\r\\n", ""};
    static const struct { const char *l; uint8_t f; } T[] = {{"CERTIFICATE", QS_KEY_X509_CERTIFICATE}, {"PUBLIC KEY", QS_KEY_SPKI},
        {"RSA PUBLIC KEY", QS_KEY_PKCS1_PUBLIC}, {"RSA PRIVATE KEY", QS_KEY_PKCS1_PRIVATE}, {"PRIVATE KEY", QS_KEY_PKCS8_PRIVATE}};
    for (int t = 0; t < 5; t++)
        for (int n = 0; n < 5; n++)
            for (uint32_t b = 2032; b <= 2048; b += 8) { /* all three paddings */
                d.n = 0;
                if (t == 0) mk_cert(&d, b, 1);
                else if (t == 1) mk_spki(&d, b);
                else if (t == 2) mk_pub(&d, b);
                else if (t == 3) mk_priv(&d, b);
                else mk_p8(&d, b, 0);
                o.n = 0, puts_(&o, "--x"), pem(&o, T[t].l, &d, nls[n]);
                size_t l = o.n - 3;
                puts_(&o, "\n");
                ONE(T[t].f, b, 1, 0, 3, l);
                uint8_t h[32];
                QS_REQUIRE(qs_hash(QS_HASH_SHA256, d.b, d.n, h, 32) == QS_RC_OK);
                QS_CHECK_MEM_EQ(h, k[0].sha256, 32);
            }
    d.n = 0, mk_spki(&d, 2048);
    o.n = 0, pem(&o, "CERTIFICATE", &d, "\n"), NONE();        /* label and content disagree */
    o.n = 0, pem(&o, "ENCRYPTED PRIVATE KEY", &d, "\n"), NONE();
    o.n = 0, pem(&o, "PUBLIC KEY", &d, "\n");
    for (size_t cut = 0; cut < o.n; cut += 7) QS_CHECK_EQ_U64(scan(o.b, cut, k, 4), 0);
    size_t full = o.n;
    o.b[60] = '*', NONE();                                     /* not base64 */
    o.n = 0, pem(&o, "PUBLIC KEY", &d, "\n"), o.b[60] = '=', NONE(); /* padding in the middle */
    QS_CHECK(full == o.n);
    put(&d, "\0", 1); /* a byte after the object */
    o.n = 0, pem(&o, "PUBLIC KEY", &d, "\n"), NONE();
    o.n = 0, puts_(&o, "-----BEGIN CERTIFICATE-----");         /* longer than the decode buffer */
    while (o.n < 23000) puts_(&o, "A");
    NONE();
}

static void signing(void) {
    /* ContentInfo{signedData,[0]{SignedData{1, SET{}, {SPC_INDIRECT_DATA}, certificate}}} then a free key */
    static const uint8_t sd[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
    uint8_t spc[] = {0x30, 0x0C, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};
    for (int real = 1; real >= 0; real--) {
        static buf a, b;
        a.n = b.n = o.n = d.n = 0;
        spc[13] = real ? 4 : 5;
        put(&a, "\x02\x01\x01\x31\x00", 5), put(&a, spc, sizeof spc), mk_cert(&a, 3072, 1);
        wrap(&b, 0x30, &a);
        put(&d, sd, sizeof sd), wrap(&d, 0xA0, &b);
        wrap(&o, 0x30, &d);
        mk_pub(&o, 1024);
        QS_REQUIRE(scan(o.b, o.n, k, 4) == 2);
        QS_CHECK(k[0].bits == 3072 && k[0].signing == real && k[1].bits == 1024 && k[1].signing == 0);
    }
    /* .NET strong name: SigAlgID, HashAlgID, cbPublicKey, blob */
    for (int bad = 0; bad < 4; bad++) {
        x.n = o.n = 0;
        mk_capi(&x, 1024, 0, 0x2400);
        le32(&o, bad == 1 ? 0xA400 : 0x2400), le32(&o, bad == 2 ? 0x6004 : 0x8004), le32(&o, (uint32_t)x.n + (bad == 3));
        put(&o, x.b, x.n);
        ONE(QS_KEY_CAPI_PUBLIC, 1024, 0, bad == 0, 12, x.n);
    }
}

/* every length or structure byte changed: a non-zero sign byte really makes a 1025..1031-bit number;
 * nothing else changes the size, and no read leaves the buffer */
static void damaged(void) {
    void (*mk[])(buf *, uint32_t) = {mk_pub, mk_spki, mk_priv};
    for (int m = 0; m < 3; m++) {
        o.n = 0, mk[m](&o, 1024);
        size_t n = o.n, head = m == 1 ? 34 : 14;
        for (size_t cut = 0; cut < n; cut++) QS_CHECK(m == 1 || scan(o.b, cut, k, 4) == 0);
        for (size_t i = 0; i < head; i++)
            for (int v = 0; v < 256; v += 1) {
                uint8_t s = o.b[i];
                if (v == s) continue;
                o.b[i] = (uint8_t)v;
                int c = scan(o.b, n, k, 4);
                for (int q = 0; q < c && q < 4; q++) QS_CHECK(k[q].bits > 1016 && k[q].bits <= 1031);
                o.b[i] = s;
            }
    }
    o.n = 0, mk_pub(&o, 1024);
    o.b[o.n - 6] ^= 1, NONE();            /* even modulus */
    o.b[o.n - 6] ^= 1, o.b[o.n - 1] = 2, NONE(); /* even exponent */
    o.n = 0, d.n = 0, integer(&d, 1024, 1), put(&d, "\x02\x01\x01", 3), wrap(&o, 0x30, &d), NONE(); /* e = 1 */
    o.n = 0, d.n = 0, integer(&d, 1024, 1), put(&d, "\x02\x01\x03", 3), wrap(&o, 0x30, &d);
    ONE(QS_KEY_PKCS1_PUBLIC, 1024, 0, 0, 0, o.n);
    o.n = 0, d.n = 0, integer(&d, 1024, 1), put(&d, "\x02\x02\x00\x03", 4), wrap(&o, 0x30, &d), NONE(); /* non-minimal e */
    o.n = 0, d.n = 0, integer(&d, 1024, 1), put(&d, E65537, 5), put(&d, "\x05\x00", 2), wrap(&o, 0x30, &d), NONE(); /* extra element */
    /* CAPI and CNG: each header field wrong, then truncated */
    for (int f = 0; f < 16; f++) {
        o.n = 0, mk_capi(&o, 1024, 0, 0xA400);
        o.b[f] ^= f >= 12 ? 0x10 : 0x41; /* 12..15: bitlen */
        NONE();
        o.n = 0, mk_cng(&o, 1024, '1');
        o.b[4 + f] ^= 0x20;
        NONE();
    }
    o.n = 0, mk_capi(&o, 1024, 0, 0xA400), o.n--, NONE();
    o.n = 0, mk_capi(&o, 1024, 1, 0xA400), o.n--, NONE();
    o.n = 0, mk_cng(&o, 1024, '1'), o.b[o.n - 1] &= 0xFE, NONE();
    for (char c = '1'; c <= '3'; c++) o.n = 0, mk_cng(&o, 1024, c), o.n--, NONE();
    QS_CHECK_EQ_U64(scan((const uint8_t *)"", 0, k, 4), 0);
}

/* one structural rule broken at a time in otherwise good objects; every one must be refused as that object */
static int has(uint8_t form) {
    int n = scan(o.b, o.n, k, 4);
    for (int i = 0; i < n && i < 4; i++) if (k[i].form == form) return 1;
    return 0;
}
static void strict(void) {
    static buf t, u, v;
    /* PKCS#1: the outer length in a longer form than needed (30 83 00 xx xx) */
    t.n = o.n = 0, mk_pub(&t, 1024);
    put(&o, "\x30\x83\x00\x00", 4), put(&o, t.b + 2, t.n - 2), NONE();
    /* private key: a tenth INTEGER */
    t.n = o.n = 0, mk_priv(&t, 1024);
    u.n = 0, put(&u, t.b + 4, t.n - 4), put(&u, "\x02\x01\x05", 3), wrap(&o, 0x30, &u);
    QS_CHECK(!has(QS_KEY_PKCS1_PRIVATE));
    /* SPKI: unused-bits byte 1; then an element after the BIT STRING */
    for (int c = 0; c < 2; c++) {
        t.n = u.n = o.n = 0;
        put(&u, c ? "\0" : "\x01", 1), mk_pub(&u, 1024);
        put(&t, ALG, sizeof ALG), wrap(&t, 0x03, &u);
        if (c) put(&t, "\x05\x00", 2);
        wrap(&o, 0x30, &t);
        QS_CHECK(!has(QS_KEY_SPKI) && has(QS_KEY_PKCS1_PUBLIC));
    }
    /* PKCS#8: something other than [0] attributes; [0] attributes followed by more */
    for (int c = 0; c < 2; c++) {
        t.n = u.n = o.n = 0, mk_priv(&u, 1024);
        put(&t, "\x02\x01\x00", 3), put(&t, ALG, sizeof ALG), wrap(&t, 0x04, &u);
        put(&t, c ? "\xA0\x02\x05\x00\x05\x00" : "\x05\x00", c ? 6 : 2);
        wrap(&o, 0x30, &t);
        QS_CHECK(!has(QS_KEY_PKCS8_PRIVATE) && has(QS_KEY_PKCS1_PRIVATE));
    }
    /* certificate: an element after signatureValue */
    t.n = u.n = o.n = 0, mk_cert(&t, 2048, 1);
    put(&u, t.b + 4, t.n - 4), put(&u, "\x05\x00", 2), wrap(&o, 0x30, &u);
    QS_CHECK(!has(QS_KEY_X509_CERTIFICATE) && has(QS_KEY_SPKI));
    /* CNG: cbModulus one more than BitLength needs; primes in a public blob; a modulus shorter than BitLength */
    o.n = 0, mk_cng(&o, 1024, '1'), o.b[12]++, v.n = 0, put(&v, o.b, 27), put(&v, "\0", 1), put(&v, o.b + 27, o.n - 27);
    o.n = 0, put(&o, v.b, v.n), NONE();
    o.n = 0, mk_cng(&o, 1024, '1'), o.b[16] = 1, puts_(&o, "pad"), NONE();
    o.n = 0, mk_cng(&o, 1024, '1'), o.b[27] = 0x7F, NONE();
    o.n = 0, mk_cng(&o, 1023, '1'), o.b[4] = 0, o.b[5] = 4, NONE();
    /* CryptoAPI: a size that is not a multiple of 16; the top bit of the modulus clear */
    o.n = 0, mk_capi(&o, 1032, 0, 0xA400), NONE();
    o.n = 0, mk_capi(&o, 1024, 0, 0xA400), o.b[o.n - 1] &= 0x7F, NONE();
    /* PEM: a character after the padding */
    for (uint32_t b = 2032; b <= 2048; b += 8) {
        d.n = 0, mk_spki(&d, b), o.n = 0, pem(&o, "PUBLIC KEY", &d, "");
        uint8_t *q = (uint8_t *)memchr(o.b, '=', o.n);
        if (!q) continue;
        size_t at = (size_t)(q - o.b);
        uint8_t last = o.b[at - 1]; /* "xy=z" instead of "xyz=" */
        o.b[at - 1] = '=', o.b[at] = last, NONE();
        o.b[at - 1] = last, o.b[at] = '=';
        t.n = 0, put(&t, o.b, at + (o.b[at + 1] == '=' ? 2 : 1)), puts_(&t, o.b[at + 1] == '=' ? "AA==" : "AAA=");
        put(&t, o.b + t.n - 4, o.n - (t.n - 4));
        o.n = 0, put(&o, t.b, t.n), NONE();
    }
}

/* ---- EC, DSA and DH keys (SPEC D43). Windows makes them here, so no key is stored in the repository. ---- */
static size_t make(const wchar_t *alg, ULONG bits, const wchar_t *type, uint8_t *b, ULONG cap) {
    BCRYPT_ALG_HANDLE a = NULL;
    BCRYPT_KEY_HANDLE h = NULL;
    ULONG n = 0;
    QS_CHECK(BCryptOpenAlgorithmProvider(&a, alg, NULL, 0) == 0);
    QS_CHECK(BCryptGenerateKeyPair(a, &h, bits, 0) == 0 && BCryptFinalizeKeyPair(h, 0) == 0);
    QS_CHECK(BCryptExportKey(h, NULL, type, b, cap, &n, 0) == 0);
    if (h) BCryptDestroyKey(h);
    if (a) BCryptCloseAlgorithmProvider(a, 0);
    return n;
}
static int only(const uint8_t *b, size_t n, uint8_t alg, uint32_t bits, uint8_t form) {
    qs_rsa_key r[4];
    int c = scan(b, n, r, 4);
    return c == 1 && r[0].alg == alg && r[0].bits == bits && r[0].form == form && !r[0].signing;
}
static void blobs(void) {
    static const struct { const wchar_t *alg, *pub, *priv; ULONG bits; uint8_t id; } K[] = {
        {L"ECDSA_P256", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 256, QS_ALG_ECDSA}, {L"ECDSA_P384", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 384, QS_ALG_ECDSA},
        {L"ECDSA_P521", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 521, QS_ALG_ECDSA}, {L"ECDH_P256", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 256, QS_ALG_ECDH},
        {L"ECDH_P384", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 384, QS_ALG_ECDH},   {L"ECDH_P521", L"ECCPUBLICBLOB", L"ECCPRIVATEBLOB", 521, QS_ALG_ECDH},
        {L"DSA", L"DSAPUBLICBLOB", L"DSAPRIVATEBLOB", 1024, QS_ALG_DSA},         {L"DSA", L"DSAPUBLICBLOB", L"DSAPRIVATEBLOB", 2048, QS_ALG_DSA}};
    static uint8_t b[4096];
    for (size_t i = 0; i < sizeof K / sizeof K[0]; i++)
        for (int priv = 0; priv < 2; priv++) {
            memset(b, 0xCC, sizeof b);
            size_t n = make(K[i].alg, K[i].bits, priv ? K[i].priv : K[i].pub, b + 5, sizeof b - 5);
            uint8_t form = priv ? QS_KEY_CNG_PRIVATE : QS_KEY_CNG_PUBLIC;
            QS_CHECK(only(b, sizeof b, K[i].id, K[i].bits, form));
            QS_CHECK(only(b, 5 + n, K[i].id, K[i].bits, form)); /* ends with the file */
            QS_CHECK(!only(b, 4 + n, K[i].id, K[i].bits, form)); /* one byte short */
            b[9]++;                                              /* cbKey */
            QS_CHECK(!only(b, sizeof b, K[i].id, K[i].bits, form));
            b[9]--;
            if (K[i].bits == 2048) { /* DPB2: hashAlgorithm, standardVersion */
                b[5 + 8] += 3; QS_CHECK(!only(b, sizeof b, K[i].id, K[i].bits, form)); b[5 + 8] -= 3;
                b[5 + 12] += 2; QS_CHECK(!only(b, sizeof b, K[i].id, K[i].bits, form)); b[5 + 12] -= 2;
            }
            if (K[i].bits > 600) continue;
            b[5 + 8 + 3] ^= 1; /* the point leaves the curve */
            QS_CHECK(!only(b, sizeof b, K[i].id, K[i].bits, form));
            b[5 + 8 + 3] ^= 1;
            memset(b + 5 + 8, 0xFF, (K[i].bits + 7) / 8); /* x >= p */
            QS_CHECK(!only(b, sizeof b, K[i].id, K[i].bits, form));
        }
}
/* DH and DSA numbers by hand: p has the top bit set and is odd, the others are small */
static void dh_blob(void) {
    static uint8_t b[8 + 4 * 128 + 8];
    for (int priv = 0; priv < 2; priv++) {
        memset(b, 0, sizeof b);
        memcpy(b, priv ? "DHPV" : "DHPB", 4), b[4] = 128;
        memset(b + 8, 0xA5, 128);
        b[8 + 255] = 2, b[8 + 383] = 9;
        uint8_t form = priv ? QS_KEY_CNG_PRIVATE : QS_KEY_CNG_PUBLIC;
        QS_CHECK(only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        QS_CHECK(only(b, 8 + (3 + (size_t)priv) * 128, QS_ALG_FFDH, 1024, form));
        QS_CHECK(!only(b, 7 + (3 + (size_t)priv) * 128, QS_ALG_FFDH, 1024, form));
        b[8 + 255] = 1; /* g = 1 */
        QS_CHECK(!only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        b[8 + 255] = 2, b[8 + 383] = 0; /* y = 0 */
        QS_CHECK(!only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        memset(b + 8 + 256, 0xA5, 128); /* y = p */
        QS_CHECK(!only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        b[8 + 383]--;
        QS_CHECK(only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        b[8 + 127] = 0xA4; /* p even */
        QS_CHECK(!only(b, sizeof b, QS_ALG_FFDH, 1024, form));
        b[8 + 127] = 0xA5, b[3] = 'M'; /* DHPM: parameters, not a key */
        QS_CHECK(!only(b, sizeof b, QS_ALG_FFDH, 1024, form));
    }
}
static const uint8_t EC_ALG[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
static uint8_t g_ec[8 + 96]; /* a P-256 key: header, X, Y, d */
/* parts: 1 = [0] curve, 2 = [1] public key */
static void mk_sec1(buf *out, int parts, uint8_t version, size_t dlen) {
    static buf t, u, v;
    t.n = u.n = v.n = 0;
    const uint8_t ver[] = {2, 1, version};
    put(&t, ver, 3);
    u.n = 0, put(&u, g_ec + 72, dlen), wrap(&t, 0x04, &u);
    if (parts & 1) u.n = 0, put(&u, EC_ALG + 11, 10), wrap(&t, 0xA0, &u);
    if (parts & 2) u.n = 0, v.n = 0, put(&u, "\0\4", 2), put(&u, g_ec + 8, 64), wrap(&v, 0x03, &u), wrap(&t, 0xA1, &v);
    wrap(out, 0x30, &t);
}
static void mk_ec_p8(buf *out, int parts) {
    static buf t, u;
    t.n = u.n = 0;
    put(&t, "\x02\x01\x00", 3), put(&t, EC_ALG, sizeof EC_ALG);
    mk_sec1(&u, parts, 1, 32), wrap(&t, 0x04, &u), wrap(out, 0x30, &t);
}
static void mk_ec_spki(buf *out, uint8_t lead, size_t n) {
    static buf t, u;
    t.n = u.n = 0;
    put(&t, EC_ALG, sizeof EC_ALG);
    put(&u, "\0", 1), put(&u, &lead, 1), put(&u, g_ec + 8, n), wrap(&t, 0x03, &u), wrap(out, 0x30, &t);
}
static int der_and_pem(const char *label, uint8_t form) { /* 1 = found as DER, 2 = found as PEM */
    static buf t;
    static uint8_t pad[24000];
    memset(pad, 0, sizeof pad);
    memcpy(pad, d.b, d.n);
    int r = only(pad, d.n + 80, QS_ALG_EC_UNSPECIFIED, 256, form);
    t.n = 0;
    pem(&t, label, &d, "\n");
    return r | only(t.b, t.n, QS_ALG_EC_UNSPECIFIED, 256, form) << 1;
}
static void ec_der(void) {
    make(L"ECDSA_P256", 256, L"ECCPRIVATEBLOB", g_ec, sizeof g_ec);
    d.n = 0, mk_ec_spki(&d, 4, 64); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 3);
    d.n = 0, mk_ec_spki(&d, 2, 32); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 2);
    d.n = 0, mk_ec_spki(&d, 5, 32); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 0);
    d.n = 0, mk_ec_spki(&d, 5, 64); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 0);
    d.n = 0, mk_ec_spki(&d, 4, 63); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 0);
    d.n = 0, mk_sec1(&d, 3, 1, 32); QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 3);
    d.n = 0, mk_sec1(&d, 1, 1, 32); QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 2);
    d.n = 0, mk_sec1(&d, 2, 1, 32); QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 0); /* no curve */
    d.n = 0, mk_sec1(&d, 3, 0, 32); QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 0);
    d.n = 0, mk_sec1(&d, 3, 1, 31); QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 0);
    d.b[1]++, put(&d, "\5", 1); /* one more byte inside the SEQUENCE */
    QS_CHECK(der_and_pem("EC PRIVATE KEY", QS_KEY_SEC1_PRIVATE) == 0);
    d.n = 0, mk_ec_p8(&d, 2); QS_CHECK(der_and_pem("PRIVATE KEY", QS_KEY_PKCS8_PRIVATE) == 3);
    d.n = 0, mk_ec_p8(&d, 3); QS_CHECK(der_and_pem("PRIVATE KEY", QS_KEY_PKCS8_PRIVATE) == 3);
    d.n = 0, mk_ec_p8(&d, 0); QS_CHECK(der_and_pem("PRIVATE KEY", QS_KEY_PKCS8_PRIVATE) == 2);
    QS_CHECK(qs_key_is_private(QS_KEY_SEC1_PRIVATE) && !qs_key_is_private(QS_KEY_CNG_PUBLIC));
    g_ec[8 + 40] ^= 4; /* off the curve */
    d.n = 0, mk_ec_spki(&d, 4, 64); QS_CHECK(der_and_pem("PUBLIC KEY", QS_KEY_SPKI) == 0);
    d.n = 0, mk_ec_p8(&d, 2); QS_CHECK(der_and_pem("PRIVATE KEY", QS_KEY_PKCS8_PRIVATE) == 0);
}
/* a file full of false points: the checks stop at the limit, and say so */
static void point_limit(void) {
    size_t n = ((size_t)QS_KEY_MAX_POINTS + 1) * 72;
    uint8_t *b = (uint8_t *)calloc(1, n);
    if (!b) { QS_CHECK(!"memory"); return; }
    for (size_t i = 0; i < n; i += 72) memcpy(b + i, "ECS1\x20", 5), b[i + 39] = 1;
    for (int extra = 0; extra < 2; extra++) {
        qs_rsa_cursor c = {0};
        qs_rsa_key r;
        int found = 1;
        QS_CHECK(qs_rsa_next((qs_buf){b, n - (extra ? 0 : 72)}, 0, &c, &r, &found) == QS_RC_OK && !found);
        QS_CHECK(c.points == QS_KEY_MAX_POINTS && c.limited == (uint32_t)extra);
    }
    free(b);
}

/* SPEC D48: every added curve, in every form; one wrong bit in the point and it is no key */
static void more_curves(void) {
    static buf t, u, v, alg;
    QS_CHECK_EQ_U64(sizeof EC_BASE_POINTS / sizeof EC_BASE_POINTS[0], 10);
    for (size_t i = 0; i < sizeof EC_BASE_POINTS / sizeof EC_BASE_POINTS[0]; i++) {
        const ec_pt *c = &EC_BASE_POINTS[i];
        uint32_t w = c->bits / 8;
        uint8_t xy[128], filler[64];
        memset(filler, 0x11, sizeof filler);
        for (uint32_t q = 0; q < 2 * w; q++) { char h[3] = {c->xy[2 * q], c->xy[2 * q + 1], 0}; xy[q] = (uint8_t)strtoul(h, NULL, 16); }
        for (int bad = 0; bad < 3; bad++) {
            if (bad == 1) xy[2 * w - 1] ^= 1;
            if (bad == 2) xy[2 * w - 1] ^= 1, xy[w - 1] ^= 1;
            alg.n = u.n = t.n = 0;
            put(&t, EC_ALG + 2, 9), put(&u, c->oid, c->on), wrap(&t, 6, &u), wrap(&alg, 0x30, &t);
            t.n = u.n = o.n = 0; /* SubjectPublicKeyInfo */
            put(&t, alg.b, alg.n), put(&u, "\0\4", 2), put(&u, xy, 2 * w), wrap(&t, 3, &u), wrap(&o, 0x30, &t);
            int n = scan(o.b, o.n, k, 4);
            QS_CHECK(n == !bad);
            if (n) QS_CHECK(k[0].bits == c->bits && k[0].alg == QS_ALG_EC_UNSPECIFIED && strcmp(qs_key_curve_name(k[0].curve), c->name) == 0);
            t.n = u.n = v.n = o.n = 0; /* RFC 5915 */
            put(&t, "\2\1\1", 3), put(&u, filler, w), wrap(&t, 4, &u);
            u.n = 0, put(&v, c->oid, c->on), wrap(&u, 6, &v), wrap(&t, 0xA0, &u);
            u.n = v.n = 0, put(&v, "\0\4", 2), put(&v, xy, 2 * w), wrap(&u, 3, &v), wrap(&t, 0xA1, &u), wrap(&o, 0x30, &t);
            n = scan(o.b, o.n, k, 4);
            QS_CHECK(n == !bad);
            if (n) QS_CHECK(k[0].form == QS_KEY_SEC1_PRIVATE && strcmp(qs_key_curve_name(k[0].curve), c->name) == 0);
        }
    }
    d.n = o.n = t.n = u.n = 0; /* alg is still that of the last curve; its point is off the curve now */
    put(&t, alg.b, alg.n), put(&u, "\0\4", 2), put(&u, k[0].sha256, 32);
    for (int q = 0; q < 96; q++) put(&u, "\1", 1);
    wrap(&t, 3, &u), wrap(&o, 0x30, &t), mk_cng(&o, 2048, '1');
    QS_REQUIRE(scan(o.b, o.n, k, 4) == 1);
    QS_CHECK(k[0].alg == QS_ALG_RSA && k[0].curve == 0); /* nothing of the refused key is left */
    make(L"ECDSA_P256", 256, L"ECCPRIVATEBLOB", g_ec, sizeof g_ec);
    d.n = o.n = 0, mk_ec_p8(&d, 2), pem(&o, "PRIVATE KEY", &d, "\n");
    QS_REQUIRE(scan(o.b, o.n, k, 4) == 1);
    QS_CHECK(strcmp(qs_key_curve_name(k[0].curve), "P-256") == 0);
    make(L"ECDH_P384", 384, L"ECCPUBLICBLOB", o.b, sizeof o.b);
    o.n = 8 + 96;
    mk_pub(&o, 2048); /* the curve of one key does not stay for the next */
    QS_REQUIRE(scan(o.b, o.n, k, 4) == 2);
    QS_CHECK(strcmp(qs_key_curve_name(k[0].curve), "P-384") == 0 && k[1].curve == 0 && k[1].alg == QS_ALG_RSA);
    QS_CHECK(strcmp(qs_key_curve_name(0), "?") == 0 && strcmp(qs_key_curve_name(12), "brainpoolP512t1") == 0 && strcmp(qs_key_curve_name(13), "P-224") == 0 && strcmp(qs_key_curve_name(14), "P-192") == 0 &&
             strcmp(qs_key_curve_name(15), "SM2") == 0 && strcmp(qs_key_curve_name(16), "?") == 0);
}

/* arc: after 1.2.840.113549.1; kind 0 = salt + iterations, 1 = PBES2 parameters. The "ciphertext" is filler. */
static void mk_enc(buf *out, const char *arc, size_t arc_n, int kind, size_t body) {
    static buf t, u, a;
    t.n = u.n = a.n = 0;
    put(&u, "\x2A\x86\x48\x86\xF7\x0D\x01", 7), put(&u, arc, arc_n), wrap(&a, 6, &u);
    if (kind == 0) put(&a, "\x30\x0D\x04\x08" "saltsalt" "\x02\x01\x05", 15);
    else put(&a, "\x30\x0A\x30\x03\x06\x01\x2A\x30\x03\x06\x01\x2B", 12);
    wrap(&t, 0x30, &a);
    u.n = 0;
    for (size_t i = 0; i < body; i++) put(&u, "\x5A", 1);
    wrap(&t, 4, &u);
    wrap(out, 0x30, &t);
}
static int locked(uint8_t form, uint8_t alg) {
    int n = scan(o.b, o.n, k, 4);
    QS_CHECK(n <= 1);
    return n == 1 && k[0].form == form && k[0].alg == alg && k[0].bits == 0 && k[0].curve == 0 && !qs_key_is_private(form);
}
/* every structural byte of o, changed in three ways, must make it unrecognised; free_[i] = 1: any value will do */
static void every_byte(const uint8_t *free_, size_t n, int line) {
    for (size_t i = 0; i < n; i++)
        for (int how = 0; how < 3 && !free_[i]; how++) {
            uint8_t was = o.b[i];
            o.b[i] = (uint8_t)(how == 0 ? was ^ 0x40 : how == 1 ? was + 1 : was - 1);
            if (scan(o.b, o.n, k, 4)) {
                fprintf(stderr, "line %d: byte %zu as %02X still accepted\n", line, i, o.b[i]);
                QS_CHECK(!"structure");
            }
            o.b[i] = was;
        }
}
static void encrypted(void) {
    static const char A5[] = {1, 3, 4, 6, 10, 11};
    for (int i = 0; i < 16; i++) { /* pkcs-5 arcs */
        char arc[2] = {5, (char)i};
        o.n = 0, mk_enc(&o, arc, 2, i == 13, 64);
        QS_CHECK(locked(QS_KEY_PKCS8_ENCRYPTED, 0) == (i == 13 || (i && memchr(A5, i, sizeof A5) != NULL)));
        QS_CHECK(!locked(QS_KEY_PKCS12, 0));
        char p12[3] = {12, 1, (char)i};
        o.n = 0, mk_enc(&o, p12, 3, 0, 64);
        QS_CHECK(locked(QS_KEY_PKCS8_ENCRYPTED, 0) == (i >= 1 && i <= 6));
    }
    o.n = 0, mk_enc(&o, "\5\15", 2, 0, 64), NONE();       /* parameters of the other kind */
    o.n = 0, mk_enc(&o, "\5\3", 2, 1, 64), NONE();
    o.n = 0, mk_enc(&o, "\14\2\3", 3, 0, 64), NONE();
    o.n = 0, mk_enc(&o, "\13\1\3", 3, 0, 64), NONE();
    o.n = 0, mk_enc(&o, "\5\3", 2, 0, 64), o.b[1] += 2, o.b[3] += 2, memmove(o.b + 32, o.b + 30, o.n - 30), o.b[30] = 5, o.b[31] = 0, o.n += 2, NONE(); /* a third element in the AlgorithmIdentifier */
    o.n = 0, mk_enc(&o, "\5\15", 2, 1, 40); QS_CHECK(locked(QS_KEY_PKCS8_ENCRYPTED, 0));
    o.n = 0, mk_enc(&o, "\5\15", 2, 1, 39), NONE();
    o.n = 0, mk_enc(&o, "\5\15", 2, 1, 64), o.b[1]++, put(&o, "\5", 1), NONE(); /* something after the ciphertext */
    uint8_t fr[64] = {0};
    memset(fr + 19, 1, 8), fr[29] = 1, fr[14] = 1;                 /* salt, iterations; last arc: tested above */
    o.n = 0, mk_enc(&o, "\5\3", 2, 0, 64), every_byte(fr, 32, __LINE__);
    memset(fr, 0, sizeof fr), fr[21] = fr[26] = 1;                /* the two inner OIDs */
    o.n = 0, mk_enc(&o, "\5\15", 2, 1, 64), every_byte(fr, 29, __LINE__);
    d.n = o.n = 0, mk_enc(&d, "\5\15", 2, 1, 64), pem(&o, "ENCRYPTED PRIVATE KEY", &d, "\n");
    QS_CHECK(locked(QS_KEY_PKCS8_ENCRYPTED, 0) && k[0].pem);
    o.n = 0, pem(&o, "PRIVATE KEY", &d, "\n"), NONE();

    /* PEM with a DEK-Info header */
    static const struct { const char *label, *head; size_t body; uint8_t alg; } P[] = {
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n", 64, QS_ALG_RSA},
        {"EC PRIVATE KEY", "\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: DES-EDE3-CBC,0011223344556677\\n\\n", 40, QS_ALG_EC_UNSPECIFIED},
        {"DSA PRIVATE KEY", "\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,00112233445566778899aabbccddeeff\r\n\r\n", 32, QS_ALG_DSA},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n", 24, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n", 63, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-CBC,001122334455667\n\n", 64, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: ,0011223344556677\n\n", 64, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES CBC,0011223344556677\n\n", 64, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-CBC,0011223344556677ZZZZ\n", 61, 0},
        {"RSA PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\n\n", 64, 0},
        {"DSA PRIVATE KEY", "\n", 64, 0},
        {"PRIVATE KEY", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n", 64, 0}};
    for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
        static buf t;
        d.n = t.n = o.n = 0;
        for (size_t q = 0; q < P[i].body; q++) put(&d, "\x5A", 1);
        pem(&t, P[i].label, &d, "");
        size_t head = 16 + strlen(P[i].label); /* "-----BEGIN " label "-----" */
        put(&o, t.b, head), puts_(&o, P[i].head), put(&o, t.b + head, t.n - head);
        if (P[i].alg) QS_CHECK(locked(QS_KEY_PEM_ENCRYPTED, P[i].alg) && k[0].pem);
        else NONE();
        if (i == 0) o.n = head + strlen(P[i].head) - 1, NONE(); /* the file ends inside the header */
    }

    /* PFX: version, content type 1/2, [0], optional MacData */
    for (int c = 0; c < 64; c++) {
        static buf t, u, v;
        int version = c & 1 ? 4 : 3, type = 1 + (c >> 1 & 3), inner = c >> 3 & 3, tail = c >> 5;
        uint8_t ver[3] = {2, 1, (uint8_t)version}, oid[11] = {6, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, (uint8_t)type};
        t.n = u.n = v.n = o.n = d.n = 0;
        for (int q = 0; q < 40; q++) put(&t, "\5\0", 2);
        wrap(&u, 0x30, &t);                       /* SEQUENCE */
        if (inner == 1) wrap(&v, 4, &u);          /* OCTET STRING { SEQUENCE } */
        else if (inner == 2) wrap(&v, 4, &t);     /* OCTET STRING, no SEQUENCE */
        else put(&v, u.b, u.n);
        t.n = u.n = 0;
        put(&u, oid, 11), wrap(&u, 0xA0, &v), put(&t, ver, 3), wrap(&t, 0x30, &u);
        if (tail) put(&t, "\x30\x02\x05\x00", 4);
        wrap(&o, 0x30, &t);
        int ok = version == 3 && ((type == 1 && inner == 1) || (type == 2 && (inner == 0 || inner == 3)));
        QS_CHECK(locked(QS_KEY_PKCS12, 0) == ok);
        if (ok) {
            uint8_t fr2[64] = {0};
            every_byte(fr2, type == 1 ? 24 : 22, __LINE__); /* what is inside signedData is not looked at */
        }
        if (ok && tail) {
            o.b[o.n - 4] = 4, NONE();                /* not a MacData */
            o.b[o.n - 4] = 0x30, o.b[o.n - 3] = 1, NONE();
        }
    }
}

/* SPEC D51: OpenSSH private keys; every bad >= 1 breaks one rule of the format */
static void s4(buf *to, const void *p, size_t n) {
    uint8_t h[4] = {0, 0, (uint8_t)(n >> 8), (uint8_t)n};
    put(to, h, 4), put(to, p, n);
}
#define S4(o, s) s4(o, s, sizeof(s) - 1)
enum { S_RSA, S_DSS, S_ED, S_EC };
static void mk_ssh(buf *out, int type, int enc, int bad) {
    static buf pub, prv;
    static uint8_t n[129], q[21], pv[64], pt[65], z = 5;
    const char *T[] = {"ssh-rsa", "ssh-dss", "ssh-ed25519", bad == 26 ? "ecdsa-sha2-nistp384" : "ecdsa-sha2-nistp256"}; /* 26: the curve is another */
    static const char G[] = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296" "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"; /* SP 800-186 Sec. 3.2.1.3 */
    memset(n, 0xC1, sizeof n), n[0] = 0;
    memset(q, 0xB1, sizeof q), q[0] = 0;
    memset(pv, 0x33, sizeof pv);
    pt[0] = 4;
    for (int i = 0; i < 64; i++) { char h[3] = {G[2 * i], G[2 * i + 1], 0}; pt[1 + i] = (uint8_t)strtoul(h, NULL, 16); }
    pub.n = prv.n = out->n = 0;
    if (bad == 1) n[128] ^= 1;                               /* even modulus */
    if (bad == 2) pt[64] ^= 1;                               /* off the curve */
    s4(&pub, T[type], strlen(T[type]));
    put(&prv, "abcdabcd", 8);
    if (bad == 3) prv.b[7] ^= 1;                             /* check numbers differ */
    s4(&prv, bad == 4 ? "ssh-xxx" : T[type], strlen(bad == 4 ? "ssh-xxx" : T[type]));
    if (type == S_RSA) {
        s4(&pub, bad == 24 ? "\1\0\2" : "\1\0\1", 3), s4(&pub, n + (bad == 5), 129 - (bad == 5)); /* 5: negative */
        s4(&prv, n, 129), s4(&prv, bad == 24 ? "\1\0\2" : "\1\0\1", 3); /* 24: even exponent */
        for (int i = 0; i < 4; i++) s4(&prv, pv, bad == 6 && i == 3 ? 0 : 64);
    } else if (type == S_DSS) {
        s4(&pub, n, 129), s4(&pub, bad == 7 ? n : q, bad == 7 ? 129 : 21), s4(&pub, &z, 1);
        if (bad != 25) s4(&pub, &z, 1); /* 7: q = p; 25: no y */
        s4(&prv, n, 129), s4(&prv, bad == 7 ? n : q, bad == 7 ? 129 : 21), s4(&prv, &z, 1), s4(&prv, &z, 1), s4(&prv, pv, 20);
    } else if (type == S_ED) {
        s4(&pub, pv, bad == 8 ? 31 : 32), s4(&prv, pv, bad == 8 ? 31 : 32), s4(&prv, pv, bad == 9 ? 63 : 64);
    } else {
        s4(&pub, bad == 10 ? "nistp384" : "nistp256", 8), s4(&pub, pt, 65);
        s4(&prv, bad == 10 ? "nistp384" : "nistp256", 8), s4(&prv, pt, 65), s4(&prv, pv, 32);
    }
    if (bad == 11) S4(&pub, "more");
    if (bad == 12) prv.b[8 + 4 + strlen(T[type]) + 4 + 3] ^= 2; /* the two public halves differ */
    S4(&prv, "me@pc");
    for (uint8_t i = 1; i == 1 || prv.n % 8; i++) put(&prv, &i, 1); /* at least one byte, for 13 */
    if (bad == 13) prv.b[prv.n - 1] ^= 1;                    /* padding */
    if (bad == 14) prv.n--;                                  /* no whole block */
    put(out, "openssh-key-v1", 15);
    if (bad == 15) out->b[13] = '2';
    if (enc) s4(out, "aes256-ctr", bad == 16 ? 0 : 10), s4(out, bad == 17 ? "scrypt" : "bcrypt", 6), s4(out, pv, bad == 18 ? 7 : 24);
    else S4(out, "none"), s4(out, bad == 19 ? "bcrypt" : "none", bad == 19 ? 6 : 4), s4(out, pv, bad == 20 ? 8 : 0);
    put(out, bad == 21 ? "\0\0\0\2" : "\0\0\0\1", 4);
    s4(out, pub.b, pub.n), s4(out, prv.b, prv.n);
    if (enc) put(out, pv, bad == 22 ? 17 : 16);
    else if (bad == 23) put(out, pv, 1);
}
static void openssh(void) {
    static const struct { uint32_t bits; uint8_t alg, curve; } W[] = {{1024, QS_ALG_RSA, 0}, {1024, QS_ALG_DSA, 0}, {255, QS_ALG_ED25519, 0}, {256, QS_ALG_ECDSA, 1}};
    static const uint32_t bads[4] = {1u << 1 | 1u << 5 | 1u << 6 | 1u << 24, 1u << 1 | 1u << 7 | 1u << 25, 1u << 8 | 1u << 9, 1u << 2 | 1u << 10 | 1u << 26}; /* rules of one type */
    const uint32_t all = 1u << 11 | 1u << 14 | 1u << 15 | 1u << 21, plain = 1u << 3 | 1u << 4 | 1u << 12 | 1u << 13 | 1u << 19 | 1u << 20 | 1u << 23,
                   locked = 1u << 16 | 1u << 17 | 1u << 18 | 1u << 22, inner = 1u << 6 | 1u << 9; /* inside the encrypted part */
    for (int t = 0; t < 4; t++)
        for (int enc = 0; enc < 2; enc++)
            for (int bad = 0; bad < 27; bad++) {
                uint32_t rules = all | (enc ? locked | (bads[t] & ~inner) : plain | bads[t]);
                if (bad && !(rules >> bad & 1)) continue;
                mk_ssh(&d, t, enc, bad);
                o.n = 0, pem(&o, "OPENSSH PRIVATE KEY", &d, "\n");
                int n = scan(o.b, o.n, k, 4);
                if (n != !bad) printf("openssh: type %d enc %d bad %d: %d keys\n", t, enc, bad, n);
                QS_CHECK(n == !bad);
                if (n && !bad) QS_CHECK(k[0].bits == W[t].bits && k[0].alg == W[t].alg && k[0].curve == W[t].curve && k[0].pem && k[0].form == (enc ? QS_KEY_OPENSSH_ENCRYPTED : QS_KEY_OPENSSH_PRIVATE));
            }
    mk_ssh(&d, S_ED, 0, 0); /* cut anywhere, or under another label */
    size_t full = d.n;
    for (d.n = 0; d.n < full; d.n++) o.n = 0, pem(&o, "OPENSSH PRIVATE KEY", &d, "\n"), NONE();
    o.n = 0, pem(&o, "PRIVATE KEY", &d, "\n"), NONE();
}

/* ---- SPEC D61: post-quantum keys; sizes written out again from FIPS 203 Table 3, FIPS 204 Table 2, FIPS 205 Table 2 ---- */
static const struct { uint8_t arc, n; uint16_t pub, priv, seed; } PQT[18] = {
    {4, 1, 800, 1632, 64}, {4, 2, 1184, 2400, 64}, {4, 3, 1568, 3168, 64}, {3, 17, 1312, 2560, 32}, {3, 18, 1952, 4032, 32}, {3, 19, 2592, 4896, 32},
    {3, 20, 32, 64, 0}, {3, 21, 32, 64, 0}, {3, 22, 48, 96, 0}, {3, 23, 48, 96, 0}, {3, 24, 64, 128, 0}, {3, 25, 64, 128, 0},
    {3, 26, 32, 64, 0}, {3, 27, 32, 64, 0}, {3, 28, 48, 96, 0}, {3, 29, 48, 96, 0}, {3, 30, 64, 128, 0}, {3, 31, 64, 128, 0}};
static void pq_id(buf *to, uint8_t arc, uint8_t n) {
    uint8_t a[13] = {0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, arc, n};
    put(to, a, 13);
}
static void fill(buf *to, size_t n) { /* every 12-bit number is 0x111 or 0x101, below q */
    for (size_t i = 0; i < n; i++) put(to, "\x11", 1);
}
static void pq_spki(buf *to, int s, size_t len) {
    static buf t, u;
    t.n = u.n = 0;
    put(&u, "\0", 1), fill(&u, len);
    pq_id(&t, PQT[s].arc, PQT[s].n), wrap(&t, 0x03, &u);
    wrap(to, 0x30, &t);
}
/* how: 0 seed, 1 expanded, 2 both, 3 the key itself; tail: 0 none, 1 attributes, 2 public key, 3 rubbish */
static void pq_p8(buf *to, int s, int how, size_t seed, size_t full, uint8_t version, int tail) {
    static buf t, u, v, w;
    t.n = u.n = v.n = w.n = 0;
    if (how == 0) fill(&v, seed), wrap(&u, 0x80, &v);
    if (how == 1) fill(&v, full), wrap(&u, 0x04, &v);
    if (how == 2) fill(&v, seed), wrap(&w, 0x04, &v), v.n = 0, fill(&v, full), wrap(&w, 0x04, &v), wrap(&u, 0x30, &w);
    if (how == 3) fill(&u, full);
    put(&t, "\x02\x01", 2), put(&t, &version, 1);
    pq_id(&t, PQT[s].arc, PQT[s].n), wrap(&t, 0x04, &u);
    if (tail) put(&t, tail == 1 ? "\xA0\x01\x05" : tail == 2 ? "\x81\x01\x05" : "\x05\x01\x05", 3);
    wrap(to, 0x30, &t);
}
static int pq_is(const buf *b, int s, uint8_t form) {
    int n = scan(b->b, b->n, k, 4);
    return n == 1 && k[0].form == form && k[0].pq == s + 1 && k[0].bits == 0 && k[0].alg == 0 && k[0].curve == 0;
}
/* 1 = as a whole DER file, 2 = as PEM, 4 = in the middle of a program */
static int pq_where(const char *label, int s, uint8_t form) {
    static buf t;
    int r = pq_is(&d, s, form);
    t.n = 0, pem(&t, label, &d, "\n"), r |= pq_is(&t, s, form) << 1;
    t.n = 0, put(&t, "\1\2\3\4", 4), put(&t, d.b, d.n), put(&t, "\1\2\3\4", 4);
    return r | pq_is(&t, s, form) << 2;
}
static void post_quantum(void) {
    for (int s = 0; s < 18; s++) {
        int kem = s < 3;
        d.n = 0, pq_spki(&d, s, PQT[s].pub);
        QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == (kem ? 7 : 3));
        for (int by = -1; by <= 1; by += 2) {
            d.n = 0, pq_spki(&d, s, (size_t)(PQT[s].pub + by));
            QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == 0);
        }
        for (int how = PQT[s].seed ? 0 : 3; how <= (PQT[s].seed ? 2 : 3); how++) {
            d.n = 0, pq_p8(&d, s, how, PQT[s].seed, PQT[s].priv, 0, 0);
            QS_CHECK(pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) == (kem && how ? 7 : 3));
            for (int by = -1; by <= 1; by += 2) {
                if (how == 0 || how == 2) {
                    d.n = 0, pq_p8(&d, s, how, (size_t)(PQT[s].seed + by), PQT[s].priv, 0, 0);
                    QS_CHECK(pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) == 0);
                }
                if (how) {
                    d.n = 0, pq_p8(&d, s, how, PQT[s].seed, (size_t)(PQT[s].priv + by), 0, 0);
                    QS_CHECK(pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) == 0);
                }
            }
        }
        int how = PQT[s].seed ? 1 : 3;
        static const uint8_t OKAY[3][4] = {{1, 1, 0, 0}, {1, 1, 1, 0}, {0, 0, 0, 0}}; /* [version][tail] */
        for (uint8_t v = 0; v < 3; v++)
            for (int tail = 0; tail < 4; tail++) {
                d.n = 0, pq_p8(&d, s, how, 0, PQT[s].priv, v, tail);
                QS_CHECK((pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) & 3) == (OKAY[v][tail] ? 3 : 0));
            }
    }
    /* neighbours of the known identifiers */
    static const uint8_t NOT[][2] = {{4, 0}, {4, 4}, {3, 16}, {3, 32}, {3, 35}, {5, 1}, {5, 18}, {4, 17}};
    for (size_t i = 0; i < sizeof NOT / sizeof NOT[0]; i++)
        for (int s = 0; s < 18; s++) {
            d.n = 0, pq_spki(&d, s, PQT[s].pub);
            for (size_t at = 0; at + 13 < d.n && at < 12; at++)
                if (d.b[at] == 0x30 && d.b[at + 1] == 0x0B) d.b[at + 11] = NOT[i][0], d.b[at + 12] = NOT[i][1];
            QS_CHECK(scan(d.b, d.n, k, 4) == 0);
        }
    for (int s = 0; s < 18; s++) { /* every byte of the identifier; the unused-bits byte; something after a part */
        static buf t, u, v;
        for (size_t i = 0; i < 11; i++) {
            d.n = 0, pq_spki(&d, s, PQT[s].pub);
            d.b[d.n - PQT[s].pub - (PQT[s].pub < 128 ? 3 : 5) - 13 + i] ^= 1;
            QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == 0);
        }
        d.n = 0, pq_spki(&d, s, PQT[s].pub), d.b[d.n - PQT[s].pub - 1] = 1;
        QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == 0);
        t.n = u.n = d.n = 0, put(&u, "\0", 1), fill(&u, PQT[s].pub), pq_id(&t, PQT[s].arc, PQT[s].n), wrap(&t, 0x03, &u), put(&t, "\5\0", 2), wrap(&d, 0x30, &t);
        QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == 0);
        for (int how = 0; how < 2 && PQT[s].seed; how++) {
            t.n = u.n = v.n = d.n = 0, fill(&v, how ? PQT[s].priv : PQT[s].seed), wrap(&u, how ? 0x04 : 0x80, &v), put(&u, "\5\0", 2);
            put(&t, "\2\1\0", 3), pq_id(&t, PQT[s].arc, PQT[s].n), wrap(&t, 0x04, &u), wrap(&d, 0x30, &t);
            QS_CHECK(pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) == 0);
        }
    }
    /* ML-KEM numbers: 3328 is the largest, in either half of a triple; a buffer of zeros is no key */
    for (int s = 0; s < 3; s++)
        for (int hi = 0; hi < 2; hi++)
            for (uint32_t v = 3328; v <= 3329; v++) {
                d.n = 0, pq_spki(&d, s, PQT[s].pub);
                uint8_t *q = d.b + d.n - 32 - 3; /* the last triple; after it 32 free bytes */
                if (hi) q[1] = (uint8_t)((q[1] & 15) | v << 4), q[2] = (uint8_t)(v >> 4);
                else q[0] = (uint8_t)v, q[1] = (uint8_t)((q[1] & 0xF0) | v >> 8);
                memset(d.b + d.n - 32, 0xFF, 32);
                QS_CHECK(pq_where("PUBLIC KEY", s, QS_KEY_SPKI) == (v == 3328 ? 7 : 0));
                d.n = 0, pq_p8(&d, s, 1, 0, PQT[s].priv, 0, 0);
                q = d.b + d.n - PQT[s].priv + (hi ? (PQT[s].pub - 32) * 2 - 3 : 0); /* last public triple; first secret one */
                q[0] = (uint8_t)v, q[1] = (uint8_t)((q[1] & 0xF0) | v >> 8);
                QS_CHECK(pq_where("PRIVATE KEY", s, QS_KEY_PKCS8_PRIVATE) == (v == 3328 ? 7 : 0));
            }
    d.n = 0, pq_spki(&d, 1, PQT[1].pub), memset(d.b + d.n - 1184, 0, 1184);
    QS_CHECK(pq_where("PUBLIC KEY", 1, QS_KEY_SPKI) == 0);
    /* a certificate is read anywhere, for every set, with any signature algorithm */
    static const struct { const char *der; size_t n; const char *name; uint8_t alg; } SG[] = {
        {"\x30\x0D\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B\x05\x00", 15, "sha256WithRSAEncryption", QS_ALG_RSA},
        {"\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02", 12, "ecdsa-with-SHA256", QS_ALG_ECDSA},
        {"\x30\x05\x06\x03\x2B\x65\x70", 7, "Ed25519", QS_ALG_ED25519},
        {"\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12", 13, "ML-DSA-65", 0},
        {"\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14", 13, "SLH-DSA-SHA2-128s", 0},
        {"\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1F", 13, "SLH-DSA-SHAKE-256f", 0},
        {"\x30\x03\x06\x01\x07", 5, "OTHER", 0}};
    for (int s = 0; s < 18; s++)
        for (size_t g = 0; g < sizeof SG / sizeof SG[0]; g++) {
            static buf t, c, sig;
            t.n = c.n = sig.n = d.n = 0;
            put(&t, "\xA0\x03\x02\x01\x02\x02\x02\x12\x34", 9), put(&t, SG[g].der, SG[g].n);
            put(&t, "\x30\x00", 2);
            put(&t, "\x30\x1E\x17\x0D" "260101000000Z" "\x17\x0D" "400101000000Z", 32);
            put(&t, "\x30\x00", 2), pq_spki(&t, s, PQT[s].pub);
            wrap(&c, 0x30, &t), put(&c, SG[g].der, SG[g].n);
            put(&sig, "\0", 1), fill(&sig, g == 5 ? 49856 : 64) /* the longest one, FIPS 205 Table 2 */, wrap(&c, 0x03, &sig);
            wrap(&d, 0x30, &c);
            QS_CHECK(pq_where("CERTIFICATE", s, QS_KEY_X509_CERTIFICATE) == 7);
            QS_CHECK(strcmp(qs_cert_sig_name(k[0].sig), SG[g].name) == 0 && qs_cert_sig_algorithm(k[0].sig) == SG[g].alg);
            QS_CHECK(k[0].not_before != 0 && k[0].not_after != 0);
        }
    /* the certificate allowance ends with the certificate: a template after it is no key */
    x.n = 0, put(&x, d.b, d.n), pq_spki(&x, 4, PQT[4].pub), put(&x, "\1\2", 2);
    QS_CHECK(scan(x.b, x.n, k, 4) == 1);
}

/* SPEC D72 */
static void hex(buf *w, const char *s) {
    for (; *s; s += 2) {
        unsigned v = 0;
        (void)sscanf_s(s, "%2x", &v);
        w->b[w->n++] = (uint8_t)v;
    }
}
static void hexint(buf *w, const char *s) { /* INTEGER of a number whose top bit is set */
    static buf v;
    v.n = 0, put(&v, "\0", 1), hex(&v, s), wrap(w, 0x02, &v);
}
static const struct { const char *name; uint32_t bits; const char *oid, *p, *a, *b, *x, *y, *n; } CV[] = {
        {"P-256", 256, "2A8648CE3D030107",
         "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
         "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"},
        {"P-192", 192, "2A8648CE3D030101",
         "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC", "64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1",
         "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012", "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811", "FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831"},
        {"SM2", 256, "2A811CCF5501822D",
         "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC", "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93",
         "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7", "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0", "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123"}};
/* RFC 3279 Sec. 2.3.5 ECParameters; bad: which part is changed */
static void written_out(buf *w, int c, int bad) {
    static buf t, u, v;
    t.n = u.n = v.n = 0, put(&t, "\x02\x01\x01", 3);
    hex(&u, bad == 1 ? "06072A8648CE3D0102" : "06072A8648CE3D0101"), hexint(&u, CV[c].p), wrap(&t, 0x30, &u);
    u.n = 0, v.n = 0, hex(&v, CV[c].a), v.b[9] ^= bad == 2, wrap(&u, 0x04, &v), v.n = 0, hex(&v, CV[c].b), v.b[9] ^= bad == 3, wrap(&u, 0x04, &v), wrap(&t, 0x30, &u);
    v.n = 0, put(&v, "\4", 1), hex(&v, CV[c].x), hex(&v, CV[c].y), wrap(&t, 0x04, &v), hexint(&t, CV[c].n), put(&t, "\x02\x01\x01", 3);
    wrap(w, 0x30, &t);
}
static void ec_spki(buf *w, int c, int how, int bad) { /* how 0: the curve's name; 1: written out; 2: SM2 as the algorithm */
    static buf t, u, v;
    t.n = u.n = v.n = 0;
    if (how == 2) v.n = 0, hex(&v, CV[c].oid), wrap(&u, 0x06, &v);
    else hex(&u, "06072A8648CE3D0201");
    if (how == 1) written_out(&u, c, bad);
    else v.n = 0, hex(&v, CV[c].oid), wrap(&u, 0x06, &v);
    wrap(&t, 0x30, &u), v.n = 0, put(&v, "\0\4", 2), hex(&v, CV[c].x), hex(&v, CV[c].y), wrap(&t, 0x03, &v), wrap(w, 0x30, &t);
}
static void written_curves(void) {
    for (int c = 0; c < 3; c++)
        for (int how = 0; how < (c == 2 ? 3 : 2); how++) {
            o.n = 0, ec_spki(&o, c, how, 0), ONE(QS_KEY_SPKI, CV[c].bits, 0, 0, 0, o.n);
            QS_CHECK(strcmp(qs_key_curve_name(k[0].curve), CV[c].name) == 0 && k[0].alg == QS_ALG_EC_UNSPECIFIED);
            size_t n = o.n;
            for (size_t cut = 0; cut < n; cut += 3) QS_CHECK(scan(o.b, cut, k, 4) == 0);
            for (size_t i = 0; i < n; i++) { /* no changed byte may read outside, or name another curve */
                o.b[i] ^= 0x21;
                int q = scan(o.b, n, k, 4);
                QS_CHECK(q == 0 || k[0].bits == CV[c].bits);
                o.b[i] ^= 0x21;
            }
        }
    for (int bad = 1; bad < 4; bad++) o.n = 0, ec_spki(&o, 0, 1, bad), NONE();
}
static void dsa_old(buf *w, int bad) { /* { 0, p, q, g, y, x } */
    static buf t;
    t.n = 0, put(&t, bad == 1 ? "\x02\x01\x01" : "\x02\x01\x00", 3);
    integer(&t, 2048, 1), integer(&t, bad == 2 ? 152 : 256, 2), integer(&t, bad == 3 ? 2056 : 2040, 3), integer(&t, bad == 4 ? 2056 : 2047, 4), integer(&t, bad == 5 ? 264 : 248, 5);
    if (bad == 6) put(&t, "\x02\x01\x05", 3);
    wrap(w, 0x30, &t);
}
static void older_forms(void) {
    o.n = 0, dsa_old(&o, 0), ONE(QS_KEY_DSA_PRIVATE, 2048, 0, 0, 0, o.n);
    QS_CHECK(k[0].alg == QS_ALG_DSA && qs_key_is_private(k[0].form));
    d.n = o.n = 0, dsa_old(&d, 0), pem(&o, "DSA PRIVATE KEY", &d, "\n"), ONE(QS_KEY_DSA_PRIVATE, 2048, 1, 0, 0, o.n);
    for (int bad = 1; bad < 7; bad++) o.n = 0, dsa_old(&o, bad), NONE();
    /* RSASSA-PSS and RSAES-OAEP keys: the parameters may be there or not; other PKCS #1 algorithms are no keys */
    for (int alg = 0; alg < 6; alg++) {
        static const char *const A[] = {"300B06092A864886F70D01010A", "300B06092A864886F70D010107", "300D06092A864886F70D01010A3000", "300B06092A864886F70D01010B", "300D06092A864886F70D01010A0500", "300D06092A864886F70D01010A3001"};
        static buf t, u;
        t.n = u.n = o.n = 0, hex(&t, A[alg]), put(&u, "\0", 1), mk_pub(&u, 2048), wrap(&t, 0x03, &u), wrap(&o, 0x30, &t);
        QS_CHECK(has(QS_KEY_SPKI) == (alg < 3));
        t.n = u.n = o.n = 0, put(&t, "\x02\x01\x00", 3), hex(&t, A[alg]), mk_priv(&u, 2048), wrap(&t, 0x04, &u), wrap(&o, 0x30, &t);
        QS_CHECK(has(QS_KEY_PKCS8_PRIVATE) == (alg < 3));
    }
    /* a DER file of Diffie-Hellman parameters; not inside other data, not { p, q, g }, not { n, e } */
    for (int c = 0; c < 6; c++) {
        d.n = o.n = 0, integer(&d, 2048, 1);
        if (c == 0 || c == 5) put(&d, "\x02\x01\x02", 3);
        if (c == 1) integer(&d, 2040, 3), integer(&d, 256, 2);
        if (c == 2) integer(&d, 256, 2), integer(&d, 2040, 3);
        if (c == 3) put(&d, "\x02\x02\x01\x02", 4);
        if (c == 4) put(&d, "\x02\x01\x01", 3);
        if (c == 5) put(&o, "\0", 1);
        wrap(&o, 0x30, &d);
        QS_CHECK(has(QS_KEY_DH_PARAMETERS) == (c < 2));
    }
    d.n = o.n = 0, integer(&d, 2048, 1), integer(&d, 256, 2), integer(&d, 2040, 3), x.n = 0, wrap(&x, 0x30, &d), pem(&o, "DH PARAMETERS", &x, "\n"), NONE();
    /* labels of the other form of the same kind */
    d.n = o.n = 0, mk_pub(&d, 2048), pem(&o, "PUBLIC KEY", &d, "\n"), ONE(QS_KEY_PKCS1_PUBLIC, 2048, 1, 0, 0, o.n);
    d.n = o.n = 0, mk_priv(&d, 2048), pem(&o, "PRIVATE KEY", &d, "\n"), ONE(QS_KEY_PKCS1_PRIVATE, 2048, 1, 0, 0, o.n);
    d.n = o.n = 0, mk_priv(&d, 2048), pem(&o, "PUBLIC KEY", &d, "\n"), NONE();
    d.n = o.n = 0, mk_pub(&d, 2048), pem(&o, "PRIVATE KEY", &d, "\n"), NONE();
}
/* RFC 8410: X448 and Ed448 have keys of 56 and 57 bytes */
static void curve448(void) {
    for (int c = 0; c < 4; c++) {
        static const struct { const char *alg; uint32_t len, bits; uint8_t a; } T[] = {{"300506032B656F", 56, 448, QS_ALG_X448}, {"300506032B6571", 57, 448, QS_ALG_ED448}, {"300506032B656E", 32, 255, QS_ALG_X25519}, {"300506032B6570", 32, 255, QS_ALG_ED25519}};
        for (int off = -1; off < 2; off++) {
            static buf t, u;
            t.n = u.n = d.n = o.n = 0, hex(&t, T[c].alg), put(&u, "\0", 1);
            for (uint32_t i = 0; i < T[c].len + (uint32_t)off; i++) u.b[u.n++] = (uint8_t)(i + 7);
            wrap(&t, 0x03, &u), wrap(&d, 0x30, &t), pem(&o, "PUBLIC KEY", &d, "\n");
            if (off) { NONE(); continue; }
            ONE(QS_KEY_SPKI, T[c].bits, 1, 0, 0, o.n);
            QS_CHECK(k[0].alg == T[c].a);
        }
    }
    QS_CHECK(qs_cert_sig_algorithm(qs_cert_sig_find((const uint8_t *)"\x2B\x65\x71", 3)) == QS_ALG_ED448 && qs_cert_sig_find((const uint8_t *)"\x2B\x65\x72", 3) == 0);
    QS_CHECK(strcmp(qs_cert_sig_name(qs_cert_sig_find((const uint8_t *)"\x2A\x81\x1C\xCF\x55\x01\x83\x75", 8)), "SM2-with-SM3") == 0);
}

static void names(void) {
    QS_CHECK(strcmp(qs_key_form_name(QS_KEY_CNG_PRIVATE), "CNG_PRIVATE") == 0 && strcmp(qs_key_form_name(99), "?") == 0);
    QS_CHECK(strcmp(qs_key_form_name(QS_KEY_X509_CERTIFICATE), "X509_CERTIFICATE") == 0);
    static const uint8_t priv[] = {0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0};
    for (uint32_t i = 0; i < 16; i++) QS_CHECK(qs_key_is_private(i) == priv[i]);
}

QS_TEST_MAIN(QS_T(forms), QS_T(pem_text), QS_T(signing), QS_T(damaged), QS_T(strict), QS_T(blobs), QS_T(dh_blob), QS_T(ec_der), QS_T(point_limit), QS_T(more_curves), QS_T(encrypted), QS_T(openssh), QS_T(post_quantum), QS_T(written_curves), QS_T(older_forms), QS_T(curve448), QS_T(names))
