/* SPEC D56, D57: ELF symbol tables, certificate dates, library version texts. */
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/elf.h"
#include "qs/libver.h"
#include "qs/model.h"
#include "qs/rsakey.h"
#include "qs_test.h"

/* A self-signed P-256 certificate made for this test with OpenSSL (public part only) */
static const uint8_t CERT[] = {
    0x30, 0x82, 0x01, 0x6C, 0x30, 0x82, 0x01, 0x13, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x5B, 0xA3, 0xDE, 0x0A, 0xD4, 0xF0, 0x31, 0x83, 0x74, 0x6C,
    0xD1, 0x2C, 0x56, 0x48, 0x19, 0xC0, 0x88, 0x20, 0x5F, 0x90, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03, 0x30, 0x0C, 0x31,
    0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x36, 0x31, 0x32, 0x32, 0x34, 0x30, 0x35, 0x35, 0x34,
    0x34, 0x33, 0x5A, 0x17, 0x0D, 0x33, 0x37, 0x31, 0x32, 0x30, 0x36, 0x30, 0x35, 0x35, 0x34, 0x34, 0x33, 0x5A, 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48,
    0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xD3, 0x66, 0xEE, 0x5D, 0x49, 0x4A, 0xD4, 0x0D, 0x8C, 0x52, 0x01, 0x10, 0x93, 0xA0, 0x7C, 0x33,
    0x01, 0x41, 0xE8, 0x2A, 0x80, 0x20, 0xF3, 0x1B, 0xDA, 0x1B, 0x1C, 0x87, 0x94, 0xCD, 0x9D, 0xC1, 0xA1, 0xD3, 0xF8, 0xE9, 0x82, 0xB3, 0x69, 0xA1, 0xC3,
    0x33, 0x25, 0x4D, 0xC3, 0xF9, 0x60, 0xAE, 0xF1, 0x13, 0xB6, 0x47, 0x41, 0x81, 0xA9, 0xF1, 0xFB, 0x09, 0xF4, 0x71, 0x52, 0x60, 0x81, 0xEC, 0xA3, 0x53,
    0x30, 0x51, 0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x87, 0x6F, 0x59, 0xC6, 0x58, 0x07, 0x6F, 0xB9, 0x46, 0xB3, 0xE9, 0xA7,
    0xC4, 0x1E, 0x27, 0xA2, 0xEA, 0xB9, 0x3C, 0x67, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x87, 0x6F, 0x59, 0xC6,
    0x58, 0x07, 0x6F, 0xB9, 0x46, 0xB3, 0xE9, 0xA7, 0xC4, 0x1E, 0x27, 0xA2, 0xEA, 0xB9, 0x3C, 0x67, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01,
    0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03, 0x03, 0x47, 0x00, 0x30, 0x44,
    0x02, 0x20, 0x2E, 0x80, 0x01, 0x9C, 0xFA, 0x5A, 0x12, 0x21, 0xAE, 0xBA, 0x3D, 0x10, 0xDC, 0xCC, 0xC1, 0x77, 0x74, 0x91, 0x8E, 0xCC, 0xC8, 0x93, 0x5B,
    0x27, 0xC6, 0x8A, 0x4F, 0x1E, 0x25, 0xC2, 0x5E, 0x9A, 0x02, 0x20, 0x6F, 0x9E, 0x4F, 0xEE, 0x3F, 0xBE, 0x7B, 0xD4, 0x0F, 0x1F, 0xD7, 0xDD, 0x19, 0x78,
    0x8E, 0x8A, 0xAE, 0xA8, 0xA5, 0xFE, 0x57, 0xBC, 0xC6, 0xF1, 0xF9, 0x60, 0xBF, 0x88, 0x20, 0xA4, 0xE4, 0x75};
enum { DATES = 63 }; /* two UTCTime elements of 15 bytes */

static void le(uint8_t *p, uint64_t v, int n) { for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/* header, section table (null, symbols, strings), symbols, strings; w = 64-bit */
static const char STR[] = "\0RSA_sign\0DH_new\0data\0ECDSA_sign";
static size_t mk(uint8_t *b, int w, uint32_t type) {
    memset(b, 0, 1024);
    memcpy(b, "\x7f" "ELF", 4);
    b[4] = (uint8_t)(w ? 2 : 1), b[5] = 1;
    le(b + 18, w ? 62 : 3, 2);
    const uint32_t hs = w ? 64 : 40, ss = w ? 24 : 16, sh = 64, sy = sh + 3 * hs, st = sy + 6 * ss;
    le(b + (w ? 40 : 32), sh, w ? 8 : 4);
    le(b + (w ? 58 : 46), hs, 2), le(b + (w ? 60 : 48), 3, 2);
    uint8_t *s = b + sh + hs, *q = s + hs;
    le(s + 4, type, 4), le(q + 4, 3, 4);
    if (w) le(s + 24, sy, 8), le(s + 32, 6 * ss, 8), le(s + 40, 2, 4), le(s + 56, ss, 8), le(q + 24, st, 8), le(q + 32, sizeof STR, 8);
    else le(s + 16, sy, 4), le(s + 20, 6 * ss, 4), le(s + 24, 2, 4), le(s + 36, ss, 4), le(q + 16, st, 4), le(q + 20, sizeof STR, 4);
    static const struct { uint32_t name; uint8_t info; uint16_t shndx; } Y[6] = {{0, 0, 0}, {1, 0x10, 0}, {10, 0x12, 5}, {17, 0x11, 5}, {22, 0x1A, 7}, {10, 0x11, 0}};
    for (uint32_t i = 0; i < 6; i++) {
        uint8_t *y = b + sy + i * ss;
        le(y, Y[i].name, 4), y[w ? 4 : 12] = Y[i].info, le(y + (w ? 6 : 14), Y[i].shndx, 2);
    }
    memcpy(b + st, STR, sizeof STR);
    return st + sizeof STR;
}

static void symbols(void) {
    uint8_t b[1024];
    for (int k = 0; k < 4; k++) {
        int w = k & 1, dyn = k >> 1;
        qs_buf f = {b, mk(b, w, dyn ? 11 : 2)};
        qs_elf e;
        QS_REQUIRE(qs_elf_parse(f, &e) == QS_ELF_OK);
        QS_CHECK(e.is64 == w && e.machine == (w ? 62 : 3) && e.sections && e.dyn.present == dyn && e.sym.present == !dyn);
        const qs_elf_table *t = dyn ? &e.dyn : &e.sym;
        QS_REQUIRE(t->n == 6 && !t->partial);
        static const struct { int kind; const char *name; } want[6] = {{0, ""}, {2, "RSA_sign"}, {1, "DH_new"}, {0, ""}, {1, "ECDSA_sign"}, {0, ""}};
        for (uint32_t i = 0; i < 7; i++) {
            const uint8_t *s = NULL;
            uint32_t n = 0;
            uint64_t off = 0;
            int got = qs_elf_symbol(f, &e, t, i, &s, &n, &off);
            QS_CHECK(got == (i < 6 ? want[i].kind : 0));
            if (got) QS_CHECK(n == strlen(want[i].name) && memcmp(s, want[i].name, n) == 0 && off == t->off + i * (w ? 24u : 16u));
        }
    }
}

static void walk(qs_buf f) {
    qs_elf e;
    if (qs_elf_parse(f, &e) != QS_ELF_OK) return;
    const uint8_t *s;
    uint32_t n, sum = 0;
    uint64_t off;
    for (uint32_t i = 0; i < e.dyn.n; i++)
        if (qs_elf_symbol(f, &e, &e.dyn, i, &s, &n, &off)) sum += s[n - 1];
    for (uint32_t i = 0; i < e.sym.n; i++)
        if (qs_elf_symbol(f, &e, &e.sym, i, &s, &n, &off)) sum += s[n - 1];
    QS_CHECK(sum != 0xFFFFFFFFu);
}

/* every cut, and every byte set to extreme values, right against an unreadable page */
static void hostile(void) {
    uint8_t b[1024];
    static const uint8_t V[] = {0, 1, 0x7F, 0x80, 0xFF};
    for (int w = 0; w < 2; w++) {
        size_t n = mk(b, w, 2);
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
        for (size_t c = 0; c <= n; c++) {
            uint8_t *p = qs_gp_trailing(&g, c);
            memcpy(p, b, c);
            walk((qs_buf){p, c});
        }
        uint8_t *p = qs_gp_trailing(&g, n);
        memcpy(p, b, n);
        for (size_t i = 0; i < n; i++)
            for (size_t v = 0; v < sizeof V; v++) p[i] = V[v], walk((qs_buf){p, n}), p[i] = b[i];
        qs_gp_free(&g);
    }
    size_t n = mk(b, 1, 2);
    qs_elf e;
    b[58] = 65; /* section entries of another size */
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_OK && !e.sections);
    b[58] = 64, b[64 + 64 + 56] = 25; /* symbols of another size */
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_OK && e.sym.present && e.sym.partial && e.sym.n == 0);
    mk(b, 1, 2);
    b[64 + 128 + 4] = 2; /* a second symbol table is not read */
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_OK && e.sym.n == 6);
    {   /* past the end of a table that more valid symbols follow */
        const uint8_t *s;
        uint32_t len;
        uint64_t off;
        e.sym.n = 2;
        QS_CHECK(qs_elf_symbol((qs_buf){b, n}, &e, &e.sym, 1, &s, &len, &off) == 2 && qs_elf_symbol((qs_buf){b, n}, &e, &e.sym, 2, &s, &len, &off) == 0);
    }
    mk(b, 1, 2);
    b[5] = 2;
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_UNSUPPORTED);
    b[5] = 1, b[4] = 3;
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_UNSUPPORTED);
    b[4] = 2, b[0] = 'M';
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_NO);
    b[0] = 0x7F, b[40] = 0; /* no section table */
    QS_CHECK(qs_elf_parse((qs_buf){b, n}, &e) == QS_ELF_OK && !e.sections);
}

static int cert(const uint8_t *p, size_t n, qs_rsa_key *k) {
    qs_rsa_cursor c = {0};
    int found = 0;
    QS_CHECK(qs_rsa_next((qs_buf){p, n}, 0, &c, k, &found) == QS_RC_OK);
    return found && k->form == QS_KEY_X509_CERTIFICATE;
}

static void dates(void) {
    uint8_t b[sizeof CERT];
    qs_rsa_key k;
    QS_REQUIRE(cert(CERT, sizeof CERT, &k));
    QS_CHECK(k.bits == 256 && strcmp(qs_cert_sig_name(k.sig), "ecdsa-with-SHA384") == 0);
    static const struct { const char *a, *z; uint64_t from, to; } T[] = {
        {"200229235959Z", "491231000000Z", 20200229235959u, 20491231000000u}, {"500101000000Z", "991231235959Z", 19500101000000u, 19991231235959u},
        {"200001000000Z", "491231000000Z", 0, 0}, {"201301000000Z", "491231000000Z", 0, 0}, {"200132000000Z", "491231000000Z", 0, 0}, {"200100000000Z", "491231000000Z", 0, 0},
        {"200101240000Z", "491231000000Z", 0, 0}, {"200101006000Z", "491231000000Z", 0, 0}, {"200101000060Z", "491231000000Z", 0, 0},
        {"2001010000000", "491231000000Z", 0, 0}, {"200101000000Z", "4912310000x0Z", 0, 0}, {"000101000000Z", "000102000000Z", 20000101000000u, 20000102000000u}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        memcpy(b, CERT, sizeof b);
        memcpy(b + DATES + 2, T[i].a, 13), memcpy(b + DATES + 17, T[i].z, 13);
        QS_REQUIRE(cert(b, sizeof b, &k)); /* a key with an odd date is still a key */
        QS_CHECK(k.not_before == T[i].from && k.not_after == T[i].to);
    }
    /* the signature algorithm after the signed part; an unknown one is OTHER, never a guess */
    memcpy(b, CERT, sizeof b);
    static const uint8_t S384[] = {0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3};
    size_t last = 0;
    for (size_t i = 0; i + sizeof S384 <= sizeof b; i++)
        if (memcmp(b + i, S384, sizeof S384) == 0) last = i;
    b[last + 7] = 1;
    QS_CHECK(cert(b, sizeof b, &k) && strcmp(qs_cert_sig_name(k.sig), "ecdsa-with-SHA224") == 0);
    b[last + 7] = 9;
    QS_CHECK(cert(b, sizeof b, &k) && k.sig && strcmp(qs_cert_sig_name(k.sig), "OTHER") == 0);
    QS_CHECK(strcmp(qs_cert_sig_name(0), "OTHER") == 0 && strcmp(qs_cert_sig_name(255), "OTHER") == 0);
}

static void versions(void) {
    static const struct { const char *text; uint8_t lib; const char *v; int since, has; } T[] = {
        {"xOpenSSL 3.5.4 30 Sep 2025", QS_LIB_OPENSSL, "3.5.4", 1, 1}, {"OpenSSL 3.4.9 1 Jan 2025", QS_LIB_OPENSSL, "3.4.9", 1, 0},
        {"OpenSSL 1.1.1w  11 Sep 2023", QS_LIB_OPENSSL, "1.1.1w", 1, 0}, {"OpenSSL 4.0.0 14 Apr 2026", QS_LIB_OPENSSL, "4.0.0", 1, 1},
        {"OpenSSL 3.10.0 1 Jan 2030", QS_LIB_OPENSSL, "3.10.0", 1, 1}, {"LibreSSL 3.8.2 padding", QS_LIB_LIBRESSL, "3.8.2", 0, 0},
        {"Mbed TLS 3.6.8 padding", QS_LIB_MBEDTLS, "3.6.8", 0, 0}, {"wolfSSL 5.9.4 padding", QS_LIB_WOLFSSL, "5.9.4", 0, 0},
        {"OpenSSL 3.5.4", QS_LIB_OPENSSL, "3.5.4", 1, 1}, {"OpenSSL 3.5. and more", 0, "", 0, 0}, {"OpenSSL 1.2.3.4 text", 0, "", 0, 0}, {"OpenSSL 3.0 legacy provider", 0, "", 0, 0}, {"OpenSSL PKCS#1 v2.1 text", 0, "", 0, 0}, {"openssl 3.5.4 30 Sep 2025", 0, "", 0, 0}};
    qs_libvers r;
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        size_t n = strlen(T[i].text);
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(n, &g) == 0);
        memcpy(qs_gp_trailing(&g, n), T[i].text, n);
        qs_libver_scan((qs_buf){qs_gp_trailing(&g, n), n}, &r);
        QS_CHECK(r.n == (T[i].lib ? 1u : 0u));
        if (r.n) {
            int has;
            const char *s = qs_libver_pq_since(&r.v[0], &has);
            QS_CHECK(r.v[0].lib == T[i].lib && strcmp(r.v[0].version, T[i].v) == 0 && (s != NULL) == T[i].since && has == T[i].has);
            QS_CHECK(r.v[0].off == (T[i].text[0] == 'x'));
        }
        for (size_t c = 0; c < n; c++) qs_libver_scan((qs_buf){qs_gp_trailing(&g, c), c}, &r);
        qs_gp_free(&g);
    }
    uint8_t go[64] = {0};
    memcpy(go, "\xff Go buildinf:", 14);
    go[14] = 8, go[15] = 2, go[32] = 8;
    memcpy(go + 33, "go1.23.7", 8);
    int has;
    qs_libver_scan((qs_buf){go, sizeof go}, &r);
    QS_CHECK(r.n == 1 && r.v[0].lib == QS_LIB_GO && strcmp(r.v[0].version, "1.23.7") == 0 && qs_libver_pq_since(&r.v[0], &has) && !has);
    memcpy(go + 33, "go1.24xx", 8), go[32] = 6;
    qs_libver_scan((qs_buf){go, sizeof go}, &r);
    QS_CHECK(r.n == 1 && strcmp(r.v[0].version, "1.24") == 0 && qs_libver_pq_since(&r.v[0], &has) && has);
    go[32] = 120; /* longer than the file */
    qs_libver_scan((qs_buf){go, sizeof go}, &r);
    QS_CHECK(r.n == 0);
    go[32] = 6, go[15] = 0; /* before Go 1.18: a pointer, not a text */
    qs_libver_scan((qs_buf){go, sizeof go}, &r);
    QS_CHECK(r.n == 0);
    for (size_t c = 14; c < 48; c++) { /* cut right before an unreadable page */
        qs_gp_region g;
        QS_REQUIRE(qs_gp_alloc(c, &g) == 0);
        go[15] = 2, go[32] = 8;
        memcpy(qs_gp_trailing(&g, c), go, c);
        qs_libver_scan((qs_buf){qs_gp_trailing(&g, c), c}, &r);
        QS_CHECK(r.n == 0);
        qs_gp_free(&g);
    }
    char many[1200] = "";
    for (int i = 0; i < 40; i++) snprintf(many + strlen(many), 30, "OpenSSL 1.%d.0 x ", i / 2);
    qs_libver_scan((qs_buf){(const uint8_t *)many, strlen(many)}, &r);
    QS_CHECK(r.n == QS_LIBVER_MAX && strcmp(r.v[1].version, "1.1.0") == 0); /* each version once, no more than the list holds */
}

/* seeds for the fuzzer (tools/fuzz_seeds.py) */
static void seeds(void) {
    uint8_t b[1024];
    for (int k = 0; k < 3; k++) {
        size_t n = k < 2 ? mk(b, k, 11) : sizeof CERT;
        char path[600];
        snprintf(path, sizeof path, "%s/other_%d.bin", QS_TEST_OUT_DIR, k);
        FILE *f = NULL;
        QS_REQUIRE(fopen_s(&f, path, "wb") == 0 && f);
        QS_CHECK(fwrite(k < 2 ? b : CERT, 1, n, f) == n);
        fclose(f);
    }
}

QS_TEST_MAIN(QS_T(seeds), QS_T(symbols), QS_T(hostile), QS_T(dates), QS_T(versions))
