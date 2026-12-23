/* SPEC D36: RSA key and certificate reader. Objects are built here from their published layouts with a
 * made-up modulus (odd, right length): the reader checks structure and size, not primality. */
#include <stdlib.h>
#include <string.h>

#include <windows.h>
#include <bcrypt.h>

#include "guardpage.h"
#include "qs/hash.h"
#include "qs/model.h"
#include "qs/rsakey.h"
#include "qs_test.h"

typedef struct buf { uint8_t b[24000]; size_t n; } buf;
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

static void names(void) {
    QS_CHECK(strcmp(qs_key_form_name(QS_KEY_CNG_PRIVATE), "CNG_PRIVATE") == 0 && strcmp(qs_key_form_name(99), "?") == 0);
    QS_CHECK(strcmp(qs_key_form_name(QS_KEY_X509_CERTIFICATE), "X509_CERTIFICATE") == 0);
    static const uint8_t priv[] = {0, 0, 0, 0, 1, 1, 0, 1, 0, 1};
    for (uint32_t i = 0; i < 10; i++) QS_CHECK(qs_key_is_private(i) == priv[i]);
}

QS_TEST_MAIN(QS_T(forms), QS_T(pem_text), QS_T(signing), QS_T(damaged), QS_T(strict), QS_T(blobs), QS_T(dh_blob), QS_T(ec_der), QS_T(point_limit), QS_T(names))
