/* Keys in OpenPGP, PKCS #7, JSON web key, WireGuard and GnuPG files (SPEC D71). The inputs are made here byte by byte from the
 * format descriptions; tools/check_key_files.py compares the reader with openssl, ssh-keygen and gpg. Every input also runs
 * against a guard page, cut at every length and with every byte changed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../guardpage.h"
#include "../qs_test.h"
#include "qs/keytext.h"
#include "qs/model.h"

/* openssl crl2pkcs7 -nocrl -certfile with one Ed25519 certificate; its throw-away key was not kept */
static const char BUNDLE[] =
    "-----BEGIN PKCS7-----\n"
    "MIIBWwYJKoZIhvcNAQcCoIIBTDCCAUgCAQExADALBgkqhkiG9w0BBwGgggEwMIIB\n"
    "LDCB36ADAgECAhQOH/Dp5Sq60yL5GHk9VPH0neTJFTAFBgMrZXAwDDEKMAgGA1UE\n"
    "AwwBdDAeFw0yNjEyMjUwODA5NTNaFw0zNjEyMjIwODA5NTNaMAwxCjAIBgNVBAMM\n"
    "AXQwKjAFBgMrZXADIQBqeMSPOS1j1IOpjTtSo2Fb7kxOXVT+nm7rodMTVsaSlaNT\n"
    "MFEwHQYDVR0OBBYEFBlc9+Ali+s9c46NoqgoHaG/9/+WMB8GA1UdIwQYMBaAFBlc\n"
    "9+Ali+s9c46NoqgoHaG/9/+WMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAY8NN\n"
    "0dsk7OQXzQ/HrDyQEnz3BXDhKdhq3/UeLIc9gww2eIPee4/RTQTHSypmAC0U9a3h\n"
    "uxCuNRdmdU+YlTVZATEA\n"
    "-----END PKCS7-----\n";

typedef struct bytes { uint8_t b[300000]; uint32_t n; } bytes;
static void put(bytes *o, const void *p, uint32_t n) { memcpy(o->b + o->n, p, n), o->n += n; }
static void str(bytes *o, const char *s) { put(o, s, (uint32_t)strlen(s)); }
static void rep(bytes *o, uint8_t v, uint32_t n) { memset(o->b + o->n, v, n), o->n += n; }
static void num(bytes *o, uint32_t v, int n) { while (n--) o->b[o->n++] = (uint8_t)(v >> 8 * n); }
/* a multiprecision integer of so many bits: high bit set, odd */
static void mpi(bytes *o, uint32_t bits) {
    uint32_t n = (bits + 7) / 8, at = o->n + 2;
    num(o, bits, 2), rep(o, 0x5A, n);
    o->b[at] = (uint8_t)(1u << ((bits - 1) % 8)), o->b[at + n - 1] |= 1;
}
/* RFC 9580 Sec. 4.2: header kinds 0 new format; 1, 2, 4 old format with a length of so many bytes; 5: new format, five-byte length */
static void packet(bytes *o, uint32_t tag, const bytes *body, int kind) {
    if (kind == 1 || kind == 2 || kind == 4) num(o, 0x80 | tag << 2 | (uint32_t)(kind == 1 ? 0 : kind == 2 ? 1 : 2), 1), num(o, body->n, kind);
    else {
        num(o, 0xC0 | tag, 1);
        if (kind == 5) num(o, 255, 1), num(o, body->n, 4);
        else if (body->n < 192) num(o, body->n, 1);
        else num(o, ((body->n - 192) >> 8) + 192, 1), num(o, (body->n - 192) & 255, 1);
    }
    put(o, body->b, body->n);
}
static bytes g_body, g_in;
/* the public part of a key of this algorithm: version 4, or 6 with a length */
static void pub(bytes *o, int version, uint32_t algo, const char *oid, uint32_t a, uint32_t b) {
    o->n = 0;
    num(o, (uint32_t)version, 1), num(o, 0x60000000, 4), num(o, algo, 1);
    uint32_t at = o->n;
    if (version == 6) num(o, 0, 4);
    if (algo <= 3) mpi(o, a), mpi(o, 17);
    else if (algo == 17) mpi(o, a), mpi(o, 256), mpi(o, a - 1), mpi(o, a - 2);
    else if (algo == 16) mpi(o, a), mpi(o, 3), mpi(o, a - 1);
    else if (algo == 18 || algo == 19 || algo == 22) {
        num(o, (uint32_t)strlen(oid), 1), str(o, oid);
        num(o, (a - 1) * 8 + (b == 4 ? 3 : 7), 2), num(o, b, 1), rep(o, 0x33, a - 1);
        if (algo == 18) num(o, 0x03010809, 4);
    } else rep(o, 0x44, a);
    if (version == 6) o->b[at + 2] = (uint8_t)((o->n - at - 4) >> 8), o->b[at + 3] = (uint8_t)(o->n - at - 4);
}

static qs_gp_region g_gp;
static char g_text[4096];
/* scans a copy that ends at a guard page; the text: every key and the counters */
static const char *scan(const uint8_t *p, uint32_t n, int whole, int use_asm) {
    qs_keytext t;
    uint8_t *q = qs_gp_trailing(&g_gp, n);
    memcpy(q, p, n);
    qs_buf f = {q, n};
    size_t w = 0;
    g_text[0] = 0;
    if (qs_keytext_scan(f, use_asm, whole, &t) != QS_RC_OK) { qs_keytext_free(&t); return "ERROR"; }
    for (uint32_t i = 0; i < t.n && w < sizeof g_text - 200; i++) {
        const qs_rsa_key *k = &t.k[i];
        if (k->off > n || k->len > n - k->off || k->len == 0) { qs_keytext_free(&t); return "KEY OUTSIDE THE FILE"; }
        w += (size_t)snprintf(g_text + w, sizeof g_text - w, "%s%s-%u%s %s%s@%u+%u", i ? "; " : "", k->pq ? "PQ" : qs_algorithm_name(k->alg), k->pq ? k->pq : k->bits,
                              k->curve ? qs_key_curve_name(k->curve) : "", qs_key_form_name(k->form), k->pem ? "" : " blob", (unsigned)k->off, (unsigned)k->len);
    }
    for (uint32_t i = 0; i < t.n_span; i++)
        if (t.span[i].off > t.span[i].end || t.span[i].end > n || (i && t.span[i].off < t.span[i - 1].off)) { qs_keytext_free(&t); return "BAD SPAN"; }
    if (t.unread) w += (size_t)snprintf(g_text + w, sizeof g_text - w, " unread=%u", t.unread);
    if (t.no_key) w += (size_t)snprintf(g_text + w, sizeof g_text - w, " no_key=%u", t.no_key);
    if (t.symmetric) w += (size_t)snprintf(g_text + w, sizeof g_text - w, " symmetric=%u", t.symmetric);
    if (t.bundle) w += (size_t)snprintf(g_text + w, sizeof g_text - w, " bundle=%d/%u", t.bundle, t.certs);
    if (t.limited) w += (size_t)snprintf(g_text + w, sizeof g_text - w, " limited");
    if (t.what) snprintf(g_text + w, sizeof g_text - w, " [%s]", t.what);
    qs_keytext_free(&t);
    return g_text;
}
static void want_(const uint8_t *p, uint32_t n, int whole, const char *text, int line) {
    for (int a = 0; a < 2; a++) {
        const char *g = scan(p, n, whole, a);
        if (strcmp(g, text) != 0) printf("line %d: got  \"%s\"\n          want \"%s\"\n", line, g, text);
        QS_CHECK(strcmp(g, text) == 0);
    }
}
#define WANT(o, whole, text) want_((o).b, (o).n, whole, text, __LINE__)
#define WANT_S(s, whole, text) want_((const uint8_t *)(s), (uint32_t)strlen(s), whole, text, __LINE__)

#define P256 "\x2A\x86\x48\xCE\x3D\x03\x01\x07"
#define ED "\x2B\x06\x01\x04\x01\xDA\x47\x0F\x01"
#define CV "\x2B\x06\x01\x04\x01\x97\x55\x01\x05\x01"

static void one(int version, uint32_t algo, const char *oid, uint32_t a, uint32_t b, uint32_t tag, int kind) {
    pub(&g_body, version, algo, oid, a, b);
    g_in.n = 0, packet(&g_in, tag, &g_body, kind);
}

static void openpgp_algorithms(void) {
    one(4, 1, "", 2048, 0, 6, 0), WANT(g_in, 1, "RSA-2048 OPENPGP_PUBLIC blob@0+272 [OpenPGP keys]");
    one(6, 1, "", 3072, 0, 6, 0), WANT(g_in, 1, "RSA-3072 OPENPGP_PUBLIC blob@0+404 [OpenPGP keys]");
    one(4, 17, "", 2048, 0, 6, 0), WANT(g_in, 1, "DSA-2048 OPENPGP_PUBLIC blob@0+817 [OpenPGP keys]");
    one(4, 19, P256, 65, 4, 6, 0), WANT(g_in, 1, "ECDSA-256P-256 OPENPGP_PUBLIC blob@0+84 [OpenPGP keys]");
    one(4, 18, P256, 65, 4, 14, 0), WANT(g_in, 1, ""); /* a subkey does not start a key file */
    one(4, 18, P256, 65, 4, 6, 0), WANT(g_in, 1, "ECDH-256P-256 OPENPGP_PUBLIC blob@0+88 [OpenPGP keys]");
    one(4, 22, ED, 33, 0x40, 6, 0), WANT(g_in, 1, "ED25519-255 OPENPGP_PUBLIC blob@0+53 [OpenPGP keys]");
    one(4, 18, CV, 33, 0x40, 6, 0), WANT(g_in, 1, "X25519-255 OPENPGP_PUBLIC blob@0+58 [OpenPGP keys]");
    one(6, 27, "", 32, 0, 6, 0), WANT(g_in, 1, "ED25519-255 OPENPGP_PUBLIC blob@0+44 [OpenPGP keys]");
    one(6, 25, "", 32, 0, 6, 0), WANT(g_in, 1, "X25519-255 OPENPGP_PUBLIC blob@0+44 [OpenPGP keys]");
    one(6, 30, "", 1984, 0, 6, 0), WANT(g_in, 1, "PQ-5 OPENPGP_PUBLIC blob@0+1997 [OpenPGP keys]");
    one(6, 31, "", 2649, 0, 6, 0), WANT(g_in, 1, "PQ-6 OPENPGP_PUBLIC blob@0+2662 [OpenPGP keys]");
    one(6, 32, "", 32, 0, 6, 0), WANT(g_in, 1, "PQ-13 OPENPGP_PUBLIC blob@0+44 [OpenPGP keys]");
    one(6, 33, "", 32, 0, 6, 0), WANT(g_in, 1, "PQ-14 OPENPGP_PUBLIC blob@0+44 [OpenPGP keys]");
    one(6, 34, "", 64, 0, 6, 0), WANT(g_in, 1, "PQ-17 OPENPGP_PUBLIC blob@0+76 [OpenPGP keys]");
    one(6, 35, "", 1216, 0, 6, 0), WANT(g_in, 1, "PQ-2 OPENPGP_PUBLIC blob@0+1229 [OpenPGP keys]");
    one(6, 36, "", 1624, 0, 6, 0), WANT(g_in, 1, "PQ-3 OPENPGP_PUBLIC blob@0+1637 [OpenPGP keys]");
    /* SPEC D72: Elgamal; Ed448 and X448 as RFC 9580 and as GnuPG write them */
    one(4, 16, "", 2048, 0, 6, 0), WANT(g_in, 1, "FFDH-2048 OPENPGP_PUBLIC blob@0+528 [OpenPGP keys]");
    one(6, 28, "", 57, 0, 6, 0), WANT(g_in, 1, "ED448-448 OPENPGP_PUBLIC blob@0+69 [OpenPGP keys]");
    one(6, 26, "", 56, 0, 6, 0), WANT(g_in, 1, "X448-448 OPENPGP_PUBLIC blob@0+68 [OpenPGP keys]");
    one(4, 22, "\x2B\x65\x71", 57, 0x40, 6, 0), WANT(g_in, 1, "ED448-448 OPENPGP_PUBLIC blob@0+71 [OpenPGP keys]");
    one(4, 18, "\x2B\x65\x6F", 56, 0x40, 6, 0), WANT(g_in, 1, "X448-448 OPENPGP_PUBLIC blob@0+74 [OpenPGP keys]");
    one(4, 22, "\x2B\x65\x6F", 56, 0x40, 6, 0), WANT(g_in, 1, " unread=1 [OpenPGP keys]"); /* X448 does not sign */
    /* another kind of key is said to be unread, never guessed */
    one(6, 24, "", 57, 0, 6, 0), WANT(g_in, 1, " unread=1 [OpenPGP keys]");
    one(6, 100, "", 57, 0, 6, 0), WANT(g_in, 1, " unread=1 [OpenPGP keys]");
    one(4, 19, "\x2B\x81\x04\x00\x21", 57, 4, 6, 0), WANT(g_in, 1, " unread=1 [OpenPGP keys]"); /* P-224 has no number here... */
}

static void openpgp_headers(void) {
    static const int KIND[] = {1, 2, 4, 5};
    static const char *const T[] = {"ED25519-255 OPENPGP_PUBLIC blob@0+53 [OpenPGP keys]", "ED25519-255 OPENPGP_PUBLIC blob@0+54 [OpenPGP keys]",
                                    "ED25519-255 OPENPGP_PUBLIC blob@0+56 [OpenPGP keys]", "ED25519-255 OPENPGP_PUBLIC blob@0+57 [OpenPGP keys]"};
    for (int i = 0; i < 4; i++) one(4, 22, ED, 33, 0x40, 6, KIND[i]), WANT(g_in, 1, T[i]);
    /* version 3: two more bytes in front of the algorithm */
    pub(&g_body, 4, 1, "", 2048, 0), g_body.b[0] = 3, memmove(g_body.b + 7, g_body.b + 5, g_body.n - 5), g_body.n += 2;
    g_in.n = 0, packet(&g_in, 6, &g_body, 2), WANT(g_in, 1, "RSA-2048 OPENPGP_PUBLIC blob@0+274 [OpenPGP keys]");
    /* packets between the keys are passed over; a length beyond the end or left open ends the reading, said aloud */
    one(4, 22, ED, 33, 0x40, 6, 0);
    str(&g_in, "\xCD\x03" "abc");
    pub(&g_body, 4, 18, CV, 33, 0x40), packet(&g_in, 14, &g_body, 0);
    WANT(g_in, 1, "ED25519-255 OPENPGP_PUBLIC blob@0+53; X25519-255 OPENPGP_PUBLIC blob@58+58 [OpenPGP keys]");
    str(&g_in, "\xCD\x30" "x"), WANT(g_in, 1, "ED25519-255 OPENPGP_PUBLIC blob@0+53; X25519-255 OPENPGP_PUBLIC blob@58+58 unread=1 [OpenPGP keys]");
    one(4, 22, ED, 33, 0x40, 6, 0), num(&g_in, 0xE1, 1), WANT(g_in, 1, "ED25519-255 OPENPGP_PUBLIC blob@0+53 unread=1 [OpenPGP keys]");
    WANT(g_in, 0, ""); /* inside a program such bytes mean nothing */
    /* damaged numbers: not a key at all */
    one(4, 1, "", 2048, 0, 6, 0), g_in.b[11] = 0x40, WANT(g_in, 1, "");       /* the bit count does not fit the first byte */
    one(4, 1, "", 2048, 0, 6, 0), g_in.b[11 + 255] = 0x5A, WANT(g_in, 1, ""); /* an even modulus */
    one(4, 19, P256, 64, 4, 6, 0), WANT(g_in, 1, "");                         /* a point that is too short */
    one(4, 22, ED, 33, 0x41, 6, 0), WANT(g_in, 1, " unread=1 [OpenPGP keys]");
}

static void openpgp_secret(void) {
    static const struct { const char *tail; uint32_t n; const char *form; } T[] = {
        {"\0" "\x01\x00\xFF" "\x12\x34", 6, "OPENPGP_PRIVATE"},           /* open: number and checksum */
        {"\xFE\x09\x03\x08" "saltsalt" "\x60" "iviviviviviviviv", 29, "OPENPGP_ENCRYPTED"},
        {"\xFF\x09\x03\x08" "saltsalt" "\x60" "iviviviviviviviv", 29, "OPENPGP_ENCRYPTED"},
        {"\xFD\x09\x02\x03\x08" "saltsalt" "\x60" "iviviviviviviviv", 30, "OPENPGP_ENCRYPTED"},
        {"\x09" "iviviviviviviviv" "datadata", 25, "OPENPGP_ENCRYPTED"},
        {"\xFE\x00\x65\x00" "GNU\x01", 8, "OPENPGP_PUBLIC"},              /* gpg --export-secret-subkeys: no secret part here */
        {"", 0, "OPENPGP_PUBLIC"}};
    for (int i = 0; i < (int)(sizeof T / sizeof T[0]); i++) {
        char text[120];
        pub(&g_body, 4, 22, ED, 33, 0x40), put(&g_body, T[i].tail, T[i].n);
        g_in.n = 0, packet(&g_in, 5, &g_body, 0);
        snprintf(text, sizeof text, "ED25519-255 %s blob@0+%u [OpenPGP keys]", T[i].form, g_in.n);
        WANT(g_in, 1, text);
    }
    /* version 6 has the length of the protection fields in front of the specifier */
    pub(&g_body, 6, 27, "", 32, 0), put(&g_body, "\xFE\x1A\x09\x0B\x03\x08" "saltsalt" "\x60" "iviviviviviviviv", 31);
    g_in.n = 0, packet(&g_in, 5, &g_body, 0), WANT(g_in, 1, "ED25519-255 OPENPGP_ENCRYPTED blob@0+75 [OpenPGP keys]");
    /* the hash is of the public part: the same key in both forms */
    qs_keytext a, b;
    uint8_t copy[64];
    pub(&g_body, 4, 22, ED, 33, 0x40), g_in.n = 0, packet(&g_in, 6, &g_body, 0), memcpy(copy, g_in.b, g_in.n);
    qs_buf fa = {copy, g_in.n};
    QS_REQUIRE(qs_keytext_scan(fa, 0, 1, &a) == QS_RC_OK && a.n == 1);
    str(&g_body, "\x09" "0123456789"), g_in.n = 0, packet(&g_in, 7, &g_body, 0), packet(&g_in, 5, &g_body, 0);
    memmove(g_in.b, g_in.b + g_in.n / 2, g_in.n / 2);
    qs_buf fb = {g_in.b, g_in.n / 2};
    QS_REQUIRE(qs_keytext_scan(fb, 0, 1, &b) == QS_RC_OK && b.n == 1);
    QS_CHECK(memcmp(a.k[0].sha256, b.k[0].sha256, 32) == 0 && a.k[0].form != b.k[0].form);
    qs_keytext_free(&a), qs_keytext_free(&b);
}

static void b64(bytes *o, const uint8_t *p, uint32_t n) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (uint32_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        char q[5] = {A[v >> 18], A[v >> 12 & 63], i + 1 < n ? A[v >> 6 & 63] : '=', i + 2 < n ? A[v & 63] : '=', 0};
        str(o, q);
        if (i % 48 == 45) str(o, "\n");
    }
    if (o->b[o->n - 1] != '\n') str(o, "\n");
}
static bytes g_txt;
static void armor(const char *head, const char *tail) {
    one(4, 22, ED, 33, 0x40, 6, 0);
    g_txt.n = 0;
    str(&g_txt, "text\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), str(&g_txt, head), b64(&g_txt, g_in.b, g_in.n), str(&g_txt, tail);
    str(&g_txt, "-----END PGP PUBLIC KEY BLOCK-----\nmore");
}

static void openpgp_armor(void) {
    static const char *const HEAD[] = {"\n", "Version: x 1\nComment: a: b\n\n", "Comment: y\r\n \t\r\n", "\r\n\r\n", ""};
    static const char *const TAIL[] = {"", "=njUN\n", "=AAAA\n", "=\n"};
    for (int h = 0; h < 5; h++)
        for (int t = 0; t < 4; t++)
            for (int whole = 0; whole < 2; whole++) {
                char text[100];
                armor(HEAD[h], TAIL[t]);
                snprintf(text, sizeof text, "ED25519-255 OPENPGP_PUBLIC@5+%u", g_txt.n - 10);
                WANT(g_txt, whole, text);
            }
    /* inside a JSON string: line ends as two characters */
    armor("Version: 1\n\n", "=njUN\n");
    g_in.n = 0;
    for (uint32_t i = 0; i < g_txt.n; i++)
        if (g_txt.b[i] == '\n') str(&g_in, i % 2 ? "\\n" : "\\r\\n");
        else put(&g_in, g_txt.b + i, 1);
    const char *g = scan(g_in.b, g_in.n, 0, 0);
    QS_CHECK(strncmp(g, "ED25519-255 OPENPGP_PUBLIC@", 27) == 0 && !strstr(g, "unread"));
    armor("\n", "!!!!\n"), WANT(g_txt, 1, " unread=1");
    armor("Comment: no empty line\n", ""), WANT(g_txt, 1, "ED25519-255 OPENPGP_PUBLIC@5+168"); /* against the RFC, and clear */
    armor("\n", ""), g_txt.b[g_txt.n - 12] = 'X', WANT(g_txt, 1, " unread=1"); /* no end */
    WANT_S("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----", 1, "");
}

static void blocks_without_a_key(void) {
    WANT_S("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----", 0, " no_key=1");
    WANT_S("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nhello\n-----BEGIN PGP SIGNATURE-----\nAAAA\n-----END PGP SIGNATURE-----\n", 0, " no_key=2");
    WANT_S("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL----------BEGIN EC PARAMETERS-----\nBggq\n-----END EC PARAMETERS-----", 0, " no_key=2");
    WANT_S("-----BEGIN X509 CRL-----\nAAAA\n", 0, "");                              /* no end: not understood, not counted */
    WANT_S("-----BEGIN PKCS7-----\nAAAA\n", 0, " unread=1");
    WANT_S("-----BEGIN PKCS7-----\n-----BEGIN EC PARAMETERS-----\nBggq\n-----END EC PARAMETERS-----", 0, " unread=1 no_key=1");
    WANT_S("-----BEGIN SOMETHING-----\nAAAA\n-----END SOMETHING-----", 0, "");
    WANT_S("--------BEGIN EC PARAMETERS-----\nBggq\n-----END EC PARAMETERS-----", 0, " no_key=1"); /* more dashes in front */
}

static void pkcs7(void) {
    char text[100];
    snprintf(text, sizeof text, "ED25519-255 X509_CERTIFICATE@0+%u", (unsigned)strlen(BUNDLE) - 1);
    WANT_S(BUNDLE, 0, text);
    char s[sizeof BUNDLE];
    memcpy(s, BUNDLE, sizeof s), s[120] = s[120] == 'A' ? 'B' : 'A'; /* something in the certificate */
    const char *g = scan((const uint8_t *)s, (uint32_t)strlen(s), 0, 0);
    QS_CHECK(strncmp(g, "ED25519-255", 11) == 0 || strcmp(g, " unread=1") == 0);
    memcpy(s, BUNDLE, sizeof s), s[60] = '!', WANT_S(s, 0, " unread=1");
    /* the DER form is one structure that fills the file: the certificates are found by qs_rsa_next, here they are counted */
    qs_buf f = {(const uint8_t *)BUNDLE, sizeof BUNDLE - 1};
    uint64_t at = 21;
    static uint8_t der[1024];
    uint32_t n = qs_b64_text(f, &at, der, sizeof der, 1);
    QS_REQUIRE(n > 100 && n != QS_B64_BAD);
    want_(der, n, 1, " bundle=1/1", __LINE__), want_(der, n, 0, "", __LINE__), want_(der, n - 1, 1, "", __LINE__);
    der[n] = 0, want_(der, n + 1, 1, "", __LINE__);
}

static void keyring(void) { /* gnupg kbx/keybox-blob.c */
    bytes *o = &g_txt;
    pub(&g_body, 4, 22, ED, 33, 0x40), g_in.n = 0, packet(&g_in, 6, &g_body, 0);
    o->n = 0, num(o, 32, 4), num(o, 1, 1), num(o, 1, 1), num(o, 2, 2), str(o, "KBXf"), rep(o, 0, 20);
    uint32_t start = o->n;
    num(o, 40 + g_in.n + 8, 4), num(o, 2, 1), num(o, 1, 1), num(o, 0, 2), num(o, 40, 4), num(o, g_in.n, 4), rep(o, 0, 24), put(o, g_in.b, g_in.n), rep(o, 7, 8);
    WANT(*o, 1, "ED25519-255 OPENPGP_PUBLIC blob@72+53 [GnuPG keyring]");
    uint32_t n = o->n;
    num(o, 9, 4), num(o, 3, 1), rep(o, 0, 4), WANT(*o, 1, "ED25519-255 OPENPGP_PUBLIC blob@72+53 [GnuPG keyring]"); /* an X.509 blob is passed over */
    o->b[n + 3] = 10, WANT(*o, 1, "ED25519-255 OPENPGP_PUBLIC blob@72+53 unread=1 [GnuPG keyring]");               /* longer than the file */
    o->n = n, o->b[start + 15] = 200, WANT(*o, 1, " unread=1 [GnuPG keyring]");                                      /* the key lies outside its blob */
    o->b[start + 15] = (uint8_t)g_in.n, o->b[start + 11] = 255, WANT(*o, 1, " unread=1 [GnuPG keyring]");
    WANT_S("\x01gpg and the rest of a trust database", 1, " [GnuPG trust database]");
}

static void message(void) { /* RFC 9580 Sec. 5.1.1 */
    static const struct { uint32_t algo; const char *text; } T[] = {{1, " [OpenPGP message encrypted to an RSA key]"}, {16, " [OpenPGP message encrypted to an Elgamal key]"},
        {18, " [OpenPGP message encrypted to an ECDH key]"}, {25, " [OpenPGP message encrypted to an X25519 key]"}, {35, " [OpenPGP message encrypted to a post-quantum key (ML-KEM)]"}, {9, ""}};
    for (int i = 0; i < 6; i++) {
        g_body.n = 0, num(&g_body, 3, 1), rep(&g_body, 0x11, 8), num(&g_body, T[i].algo, 1), rep(&g_body, 0x22, 40);
        g_in.n = 0, packet(&g_in, 1, &g_body, 0), str(&g_in, "\xD2\x05" "abcde");
        WANT(g_in, 1, T[i].text);
    }
}

#define X32 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" /* 32 bytes in base64url */
static void json_web_keys(void) {
    WANT_S("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" X32 "\"}", 1, "ED25519-255 JWK_PUBLIC@0+79 [JSON web keys]");
    WANT_S("  {\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"" X32 "\",\"d\":\"" X32 "\"} ", 1, "X25519-255 JWK_PRIVATE@2+128 [JSON web keys]");
    WANT_S("{\"keys\" : [ {\"kid\":\"\\\"}{\", \"y\" : \"" X32 "\",\n\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" X32 "\",\"n\":1.5e3,\"o\":{\"kty\":\"oct\",\"k\":\"AA\"}}, null, true]}", 1,
           "EC_UNSPECIFIED-256P-256 JWK_PUBLIC@12+180 symmetric=1 [JSON web keys]");
    WANT_S("{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"" X32 "\",\"y\":\"" X32 "\"}", 1, "EC_UNSPECIFIED-256secp256k1 JWK_PUBLIC@0+130 [JSON web keys]");
    WANT_S("{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"" X32 "\",\"y\":\"" X32 "\"}", 1, "");           /* wrong length; the only key: some other file */
    WANT_S("{\"a\":{\"kty\":\"oct\"},\"b\":{\"kty\":\"OKP\",\"crv\":\"X448\",\"x\":\"AA\"}}", 1, " unread=1 symmetric=1 [JSON web keys]");
    WANT_S("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" X32 "=\"}", 1, "");                          /* base64url has no padding here */
    WANT_S("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" X32 "\"", 1, "");                            /* not closed */
    WANT_S("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" X32 "\"}", 0, "");
    WANT_S("\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" X32 "\"}", 1, "");
    g_in.n = 0, str(&g_in, "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"_"), rep(&g_in, 'x', 340), str(&g_in, "Q\"}");
    WANT(g_in, 1, "RSA-2048 JWK_PUBLIC@0+373 [JSON web keys]");
    g_in.n = 0, rep(&g_in, '{', 70), rep(&g_in, '}', 70), WANT(g_in, 1, ""); /* deeper than anything real */
}

static void thumbprint(void) { /* the example of RFC 7638 Sec. 3.1 */
    static const char J[] = "{\"kty\": \"RSA\",\"n\": \"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs"
                            "tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdk"
                            "t-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\",\"e\": \"AQAB\",\"alg\": \"RS256\",\"kid\": \"2011-04-29\"}";
    static const uint8_t H[32] = {55, 54, 203, 177, 120, 124, 184, 48, 156, 119, 238, 140, 55, 5, 197, 225, 111, 251, 158, 133, 151, 21, 144, 31, 30, 76, 89, 177, 17, 130, 245, 123};
    qs_buf f = {(const uint8_t *)J, sizeof J - 1};
    qs_keytext t;
    QS_REQUIRE(qs_keytext_scan(f, 0, 1, &t) == QS_RC_OK);
    QS_CHECK(t.n == 1 && t.k[0].bits == 2048 && memcmp(t.k[0].sha256, H, 32) == 0);
    qs_keytext_free(&t);
}

#define K44 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
static void wireguard(void) {
    WANT_S("[Interface]\nPrivateKey = " K44 "\n", 1, "X25519-255 WIREGUARD_PRIVATE@25+44 [WireGuard settings]");
    WANT_S("# x\r\n [interface] \r\nprivatekey=" K44 " \r\n[PEER]\r\nPublicKey\t=\t" K44 "\r\nPresharedKey=" K44, 1,
           "X25519-255 WIREGUARD_PRIVATE@31+44; X25519-255 WIREGUARD_PUBLIC@98+44 symmetric=1 [WireGuard settings]");
    WANT_S("PrivateKey = " K44 "\n", 1, "");
    WANT_S("[Peer]\nPublicKey = AAAA\n", 1, " unread=1");
    WANT_S("[Peer]\nPublicKey = " K44 "x\n", 1, " unread=1");
    WANT_S("[Peer]\nPublicKeys = " K44 "\n", 1, "");
    WANT_S("[Interface]\nPrivateKey = " K44 "\n", 0, "");
}

static void gnupg_private(void) { /* gnupg agent/keyformat.txt */
    g_in.n = 0, str(&g_in, "Created: 1\nKey: (private-key (ecc (curve Ed25519)(flags eddsa)(q\n  #40"), rep(&g_in, 'a', 64), str(&g_in, "#)(d #11#)))\n");
    WANT(g_in, 1, "ED25519-255 OPENPGP_PRIVATE@16+130 [GnuPG private key file]");
    g_in.n = 0, str(&g_in, "(21:protected-private-key(3:ecc(5:curve10:NIST P-256)(1:q65:\x04"), rep(&g_in, 1, 64), str(&g_in, ")(9:protected3:abc(1:x)))(7:comment1:c))");
    WANT(g_in, 1, "EC_UNSPECIFIED-256P-256 OPENPGP_ENCRYPTED@0+165 [GnuPG private key file]");
    g_in.n = 0, str(&g_in, "(20:shadowed-private-key(3:rsa(1:n257:"), num(&g_in, 0xC1, 2), rep(&g_in, 1, 255), str(&g_in, ")(1:e3:\x01"), num(&g_in, 1, 2), str(&g_in, ")(8:shadowed5:t1-v1(1:x))))");
    WANT(g_in, 1, "RSA-2048 OPENPGP_PUBLIC@0+332 [GnuPG private key file]"); /* on a smart card */
    /* SPEC D85: quoted text with escapes (RFC 9804 Sec. 4.2) and folds anywhere (GnuPG common/name-value.c) */
#define A31 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    static const char *const same[] = {"\"@" A31 "a\"", "\"\\100" A31 "\\141\"", "\"\\x40" A31 "\\x61\"", "\"@" A31 "\\x6\n 1\"", "\"@" A31 "\\\n x61\"",
                                       "\"@" A31 "\\\r\n 141\"", "\"@\n " A31 "a\"", "#40\n " "61616161616161616161616161616161616161616161616161616161616161 61#"};
    uint8_t first[32] = {0};
    for (int i = 0; i < 8; i++) {
        g_in.n = 0, str(&g_in, "Key: (protected-private-key (ecc (curve Ed25519)(q "), str(&g_in, same[i]), str(&g_in, ")(protected x \"\\\"(\")))\nMore: (x\n");
        uint32_t end = g_in.n - 10;
        qs_keytext t;
        QS_REQUIRE(qs_keytext_scan((qs_buf){g_in.b, g_in.n}, 0, 1, &t) == QS_RC_OK);
        QS_CHECK(t.n == 1 && t.k[0].alg == QS_ALG_ED25519 && t.k[0].form == QS_KEY_OPENPGP_ENCRYPTED && t.k[0].off == 5 && t.k[0].len == end - 5);
        if (t.n == 1 && i == 0) memcpy(first, t.k[0].sha256, 32);
        QS_CHECK(t.n == 1 && memcmp(first, t.k[0].sha256, 32) == 0);
        qs_keytext_free(&t);
    }
    static const char esc[] = "\"@\\a\\b\\t\\v\\n\\f\\r\\\"\\'\\?\\\\\\377\\xfE" "aaaaaaaaaaaaaaaaaaa\"", hex[] = "#40070809 0b0a0c0d22273f5cfffe61616161616161616161616161616161616161#";
    uint8_t h[2][32] = {{0}, {1}};
    for (int i = 0; i < 2; i++) {
        g_in.n = 0, str(&g_in, "Key: (private-key (ecc (curve Ed25519)(q "), str(&g_in, i ? hex : esc), str(&g_in, ")))");
        qs_keytext t;
        QS_REQUIRE(qs_keytext_scan((qs_buf){g_in.b, g_in.n}, 0, 1, &t) == QS_RC_OK);
        QS_CHECK(t.n == 1);
        if (t.n == 1) memcpy(h[i], t.k[0].sha256, 32);
        qs_keytext_free(&t);
    }
    QS_CHECK(memcmp(h[0], h[1], 32) == 0);
    WANT_S("(private-key (ecc (curve Ed25519)(q \"@\\\n" A31 "\\\r\na\")))", 1, "ED25519-255 OPENPGP_PRIVATE@0+79 [GnuPG private key file]"); /* escaped line ends */
    WANT_S("Key: (private-key (ecc (curve Ed25519)(q \"@" A31 "\\q\")))", 1, ""); /* no such escape */
    WANT_S("Key: (private-key (ecc (curve Ed25519)(q \"@" A31 "\\x6", 1, "");
    WANT_S("Key: (private-key (ecc (curve Ed25519)(q \"@" A31 "\\", 1, "");
    WANT_S("Key: (private-key (ecc (curve Ed25519)\n(q \"@" A31 "a\")))", 1, ""); /* a line without a space in front starts another entry */
    WANT_S("Key: (private-key (elg (p #11#)(y #11#)))", 1, " unread=1 [GnuPG private key file]");
    WANT_S("(private-key (ecc (curve \"Ed448\")(q #40#)))", 1, " unread=1 [GnuPG private key file]");
    WANT_S("(private-key (ecc (curve Ed25519)(q #40", 1, "");
    WANT_S("(some-other (list of) \"things\")", 1, "");
    WANT_S("(9999999999:abc)", 1, "");
}

static void many_keys(void) {
    pub(&g_body, 6, 27, "", 32, 0), g_in.n = 0;
    for (int i = 0; i < 5000; i++) packet(&g_in, 6, &g_body, 0);
    qs_buf f = {g_in.b, g_in.n};
    qs_keytext t;
    QS_REQUIRE(qs_keytext_scan(f, 0, 1, &t) == QS_RC_OK);
    QS_CHECK(t.n == QS_KEYTEXT_MAX && t.limited);
    qs_keytext_free(&t);
}

/* every length and every changed byte: no access outside the input (guard page), no key or span outside it (scan) */
static void damage(const uint8_t *p, uint32_t n) {
    static uint8_t c[8192];
    uint32_t bad = 0;
    QS_REQUIRE(n <= sizeof c);
    memcpy(c, p, n);
    for (uint32_t i = 0; i <= n; i++) { const char *g = scan(c, i, 1, 1); bad += g != g_text; }
    static const uint8_t V[] = {0, 0xFF, '-', '=', '\n', '(', ')', '#', '"', '{', '}', 0x80, 0x7F};
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t v = 0; v < sizeof V; v++) {
            uint8_t old = c[i];
            c[i] = V[v];
            const char *g = scan(c, n, 1, 0);
            bad += g != g_text;
            c[i] = old;
        }
    }
    QS_CHECK(bad == 0);
}
static void damaged_inputs(void) {
    one(4, 1, "", 1024, 0, 6, 2), pub(&g_body, 6, 25, "", 32, 0), str(&g_body, "\x01\x00\xFF\x12\x34"), packet(&g_in, 7, &g_body, 0), damage(g_in.b, g_in.n);
    one(4, 18, P256, 65, 4, 6, 0), damage(g_in.b, g_in.n);
    armor("Comment: y\n\n", "=njUN\n"), damage(g_txt.b, g_txt.n);
    damage((const uint8_t *)BUNDLE, sizeof BUNDLE - 1);
    keyring(), damage(g_txt.b, g_txt.n);
    static const char J[] = "{\"k\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" X32 "\",\"y\":\"" X32 "\",\"d\":\"" X32 "\"},{\"kty\":\"oct\"}]}";
    damage((const uint8_t *)J, sizeof J - 1);
    static const char W[] = "[Interface]\r\nPrivateKey = " K44 "\r\n[Peer]\nPublicKey=" K44;
    damage((const uint8_t *)W, sizeof W - 1);
    g_in.n = 0, str(&g_in, "Key: (protected-private-key (ecc (curve \"NIST P-256\")(q #04"), rep(&g_in, 'a', 128), str(&g_in, "#)(9:protected3:abc)))\n"), damage(g_in.b, g_in.n);
}

static void setup(void) { QS_REQUIRE(qs_gp_alloc(sizeof g_in.b, &g_gp) == 0); }
static void bad_arguments(void) {
    qs_keytext t;
    qs_buf f = {NULL, 4}, e = {NULL, 0};
    QS_CHECK(qs_keytext_scan(f, 0, 1, &t) == QS_RC_BAD_ARG);
    QS_CHECK(qs_keytext_scan(e, 0, 1, &t) == QS_RC_OK && t.n == 0 && !t.what);
    qs_keytext_free(&t), qs_keytext_free(NULL);
}

QS_TEST_MAIN(QS_T(setup), QS_T(openpgp_algorithms), QS_T(openpgp_headers), QS_T(openpgp_secret), QS_T(openpgp_armor), QS_T(blocks_without_a_key), QS_T(pkcs7), QS_T(keyring), QS_T(message),
             QS_T(json_web_keys), QS_T(thumbprint), QS_T(wireguard), QS_T(gnupg_private), QS_T(many_keys), QS_T(damaged_inputs), QS_T(bad_arguments))
