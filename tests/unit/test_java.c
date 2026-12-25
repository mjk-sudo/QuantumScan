/* SPEC D59: Java class files. CALLS is corpus/java/Calls.java compiled; tools/check_java.py checks every line of it. */
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "java_data.h"
#include "qs/java.h"
#include "qs/model.h"
#include "qs_test.h"

static const qs_java_row *row_of(const qs_java *r, const char *calls, uint32_t bits, uint32_t alg) {
    for (uint32_t i = 0; i < r->n_rows; i++)
        if (strcmp(r->rows[i].calls, calls) == 0 && r->rows[i].bits == bits && (!alg || r->rows[i].algorithm == alg)) return &r->rows[i];
    return NULL;
}
static const qs_java_row *row(const qs_java *r, const char *calls, uint32_t bits) { return row_of(r, calls, bits, 0); }

static void known_answers(void) {
    static const struct { const char *calls; uint32_t bits, alg, n; } W[] = {
        {"KeyPairGenerator.getInstance(\"RSA\")", 0, QS_ALG_RSA, 5}, {"KeyPairGenerator.initialize(2048)", 2048, QS_ALG_RSA, 1},
        {"KeyPairGenerator.initialize(3072)", 3072, QS_ALG_RSA, 1}, {"KeyPairGenerator.initialize(1024)", 1024, QS_ALG_DSA, 1},
        {"KeyPairGenerator.initialize(1536)", 1536, QS_ALG_RSA, 1}, {"KeyPairGenerator.initialize(4096)", 4096, QS_ALG_RSA, 1},
        {"KeyPairGenerator.initialize(1024)", 1024, QS_ALG_RSA, 1}, {"Signature.getInstance(\"SHA1withDSA\")", 0, QS_ALG_DSA, 2}, {"Signature.getInstance(\"SHA256withECDSA\")", 0, QS_ALG_ECDSA, 2},
        {"new ECGenParameterSpec(\"secp384r1\")", 384, QS_ALG_EC_UNSPECIFIED, 1}, {"new RSAKeyGenParameterSpec(8192)", 8192, QS_ALG_RSA, 1},
        {"new NamedParameterSpec(\"X25519\")", 0, QS_ALG_X25519, 1}, {"KeyFactory.getInstance(\"RSA\")", 0, QS_ALG_RSA, 1}};
    qs_java r;
    memset(&r, 0, sizeof r);
    qs_buf c = {CALLS, sizeof CALLS};
    QS_REQUIRE(qs_java_class(&r, c, 77, 5) == QS_RC_OK);
    QS_CHECK(r.classes == 1 && r.undecodable == 0 && r.calls == 34 && r.unknown == 6 && !r.truncated);
    for (size_t i = 0; i < sizeof W / sizeof *W; i++) {
        const qs_java_row *w = row_of(&r, W[i].calls, W[i].bits, W[i].alg);
        QS_CHECK(w && w->algorithm == W[i].alg && w->n == W[i].n && w->off == 77 && w->len == 5);
    }
    const qs_java_row *w = row(&r, "KeyPairGenerator.initialize(2048)", 2048);
    QS_CHECK(w && strcmp(w->where, "Calls.rsa") == 0);
    QS_CHECK(!row(&r, "KeyPairGenerator.initialize(384)", 384)); /* two generators: not said which */
    QS_CHECK(row(&r, "\"SHA256withRSA\"", 0) != NULL && !row(&r, "\"RSA\"", 0) && !row(&r, "\"EdDSA\"", 0));
    qs_java_done(&r); /* RSA is called: its names go */
    for (uint32_t i = 0; i < r.n_rows; i++) QS_CHECK(!qs_java_is_name(r.rows[i].calls));
    /* a second class adds to the counts, not to the rows */
    uint32_t n = r.n_rows;
    QS_REQUIRE(qs_java_class(&r, c, 99, 5) == QS_RC_OK);
    qs_java_done(&r);
    w = row(&r, "KeyFactory.getInstance(\"RSA\")", 0);
    QS_CHECK(r.n_rows == n && r.classes == 2 && r.calls == 68 && w && w->n == 2 && w->off == 77);
    qs_java_free(&r);
}

static void algorithm_names(void) {
    static const struct { const char *sv, *n; uint32_t alg; } T[] = {
        {"Signature", "SHA256withRSA", QS_ALG_RSA}, {"Signature", "SHA256withRSA/PSS", 0}, {"Signature", "NONEwithDSA", QS_ALG_DSA},
        {"Signature", "SHA3-256withECDSAinP1363Format", QS_ALG_ECDSA}, {"Signature", "MD5andSHA1withRSA", QS_ALG_RSA},
        {"Signature", "SHA256withRSAandMGF1", QS_ALG_RSA}, {"Signature", "SHA256withPLAIN-ECDSA", 0}, {"Signature", "RSA", 0}, {"Signature", "EC", 0},
        {"Signature", "RSASSA-PSS", QS_ALG_RSA}, {"Signature", "Ed448", QS_ALG_ED448}, {"KeyAgreement", "X448", QS_ALG_X448}, {"Signature", "ML-DSA", 0}, {"Signature", "with", 0},
        {"Cipher", "RSA", QS_ALG_RSA}, {"Cipher", "rsa/ECB/OAEPPadding", QS_ALG_RSA}, {"Cipher", "RSAX/ECB", 0}, {"Cipher", "ECIES", QS_ALG_EC_UNSPECIFIED},
        {"Cipher", "AES", 0}, {"Cipher", "EC", 0}, {"KeyAgreement", "DiffieHellman", QS_ALG_FFDH}, {"KeyAgreement", "ECDH", QS_ALG_ECDH},
        {"KeyAgreement", "ECMQV", QS_ALG_EC_UNSPECIFIED}, {"KeyAgreement", "RSA", 0}, {"KeyAgreement", "XDH", QS_ALG_EC_UNSPECIFIED},
        {"KEM", "DHKEM", QS_ALG_EC_UNSPECIFIED}, {"KEM", "RSA", 0}, {"KEM", "ML-KEM", 0}, {"KeyFactory", "DH", QS_ALG_FFDH}, {"KeyFactory", "ML-KEM-768", 0},
        {"KeyFactory", "", 0}, {"KeyFactory", "ECDH", 0}};
    for (size_t i = 0; i < sizeof T / sizeof *T; i++) QS_CHECK(qs_java_algorithm(T[i].sv, T[i].n) == T[i].alg);
}

static void texts(void) {
    char t[180];
    qs_java_text("new X(1)", QS_ALG_RSA, 2048, t, sizeof t);
    QS_CHECK(strcmp(t, "Java code calls new X(1) (RSA, 2048 bits)") == 0);
    qs_java_text("\"ECDSA\"", QS_ALG_ECDSA, 0, t, sizeof t);
    QS_CHECK(strcmp(t, "Java class holds the name \"ECDSA\" (ECDSA)") == 0);
    qs_java_text("new X(1)", QS_ALG_RSA, 2048, t, 10);
    QS_CHECK(strlen(t) == 9);
}

/* every cut, and every byte changed in four ways, right in front of a page that cannot be read */
static void hostile(void) {
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(sizeof CALLS, &g) == 0);
    qs_java r;
    memset(&r, 0, sizeof r);
    uint32_t bad = 0;
    for (uint32_t n = 0; n < sizeof CALLS; n++) {
        uint8_t *p = qs_gp_trailing(&g, n);
        memcpy(p, CALLS, n);
        qs_buf c = {p, n};
        bad += qs_java_class(&r, c, 0, 0) != QS_RC_OK;
    }
    QS_CHECK(bad == 0 && r.classes == sizeof CALLS && r.undecodable > sizeof CALLS - 32);
    uint8_t *p = qs_gp_trailing(&g, sizeof CALLS);
    memcpy(p, CALLS, sizeof CALLS);
    qs_buf c = {p, sizeof CALLS};
    uint32_t before = r.undecodable;
    p[3] ^= 1; /* not CAFEBABE */
    QS_CHECK(qs_java_class(&r, c, 0, 0) == QS_RC_OK && r.undecodable == before + 1);
    p[3] ^= 1;
    static const uint8_t X[4] = {0x01, 0x80, 0xFF, 0x7F};
    for (uint32_t i = 0; i < sizeof CALLS; i++)
        for (int k = 0; k < 4; k++) {
            p[i] = (uint8_t)(CALLS[i] ^ X[k]);
            bad += qs_java_class(&r, c, 0, 0) != QS_RC_OK;
            p[i] = CALLS[i];
        }
    QS_CHECK(bad == 0 && r.n_rows <= QS_JAVA_MAX_ROWS && r.truncated);
    qs_java_free(&r);
    qs_gp_free(&g);
}

/* a class built by hand: one static method with the given code; entry 14 is Signature.getInstance, 15 "RSA..." */
static uint32_t put(uint8_t *b, uint32_t n, const char *s) { b[n++] = 1, b[n++] = 0, b[n++] = (uint8_t)strlen(s); memcpy(b + n, s, strlen(s)); return n + (uint32_t)strlen(s); }
static const char *g_class, *g_name, *g_desc, *g_text;
static void run_code(const uint8_t *code, uint32_t len, qs_java *r) {
    static uint8_t b[512];
    uint32_t n = 0;
    static const uint8_t head[10] = {0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 16};
    memcpy(b, head, 10), n = 10;
    n = put(b, n, "T");                                     /* 1 */
    n = put(b, n, g_class); /* 2 */
    n = put(b, n, g_name); /* 3 */
    n = put(b, n, g_desc); /* 4 */
    n = put(b, n, "m"), n = put(b, n, "()V"), n = put(b, n, "Code"); /* 5 6 7 */
    n = put(b, n, g_text); /* 8 */
    static const uint8_t rest[] = {7, 0, 1, 7, 0, 2, 12, 0, 3, 0, 4, 5, 1, 2, 3, 4, 5, 6, 7, 8, /* 9 10 11, 12+13: a long */
                                   10, 0, 10, 0, 11, 8, 0, 8};                                  /* 14 15 */
    memcpy(b + n, rest, sizeof rest), n += sizeof rest;
    const uint8_t mid[] = {0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 5, 0, 6, 0, 1, 0, 7, 0, 0, 0, (uint8_t)(12 + len), 0, 2, 0, 2, 0, 0, 0, (uint8_t)len};
    memcpy(b + n, mid, sizeof mid), n += sizeof mid;
    memcpy(b + n, code, len), n += len;
    memset(b + n, 0, 6), n += 6;
    memset(r, 0, sizeof *r);
    qs_buf c = {b, n};
    QS_CHECK(qs_java_class(r, c, 0, 0) == QS_RC_OK);
}
#define RUN(want_bad, want_calls, want_unknown, ...) do { \
        const uint8_t code_[] = {__VA_ARGS__}; qs_java r_; \
        run_code(code_, (uint32_t)sizeof code_, &r_); \
        QS_CHECK(r_.undecodable == (want_bad) && r_.calls == (want_calls) && r_.unknown == (want_unknown)); \
        qs_java_free(&r_); } while (0)
static void other(const char *k, const char *n, const char *d, const char *t) { g_class = k, g_name = n, g_desc = d, g_text = t; }
static void bytecode(void) {
    other("java/security/Signature", "getInstance", "(Ljava/lang/String;)Ljava/security/Signature;", "SHA1withRSA");
    RUN(0, 0, 1, 18, 15, 76, 9, 55, 0, 43, 184, 0, 14, 177);       /* a long stored over the variable */
    qs_java u;
    const uint8_t null_call[] = {1, 184, 0, 14, 177};
    run_code(null_call, sizeof null_call, &u);                     /* the name stays when nothing calls the algorithm */
    qs_java_done(&u);
    QS_CHECK(u.n_rows == 1 && strcmp(u.rows[0].calls, "\"SHA1withRSA\"") == 0 && strcmp(u.rows[0].where, "T") == 0);
    qs_java_free(&u);
    RUN(0, 1, 0, 18, 15, 184, 0, 14, 177);                         /* ldc, invokestatic, return */
    RUN(0, 1, 0, 19, 0, 15, 184, 0, 14, 177);                      /* ldc_w */
    RUN(0, 0, 1, 1, 184, 0, 14, 177);                              /* null */
    RUN(0, 0, 1, 184, 0, 14, 177);                                 /* nothing before it */
    RUN(0, 1, 0, 18, 15, 75, 42, 184, 0, 14, 177);                 /* through a variable */
    RUN(0, 0, 1, 18, 15, 75, 1, 75, 42, 184, 0, 14, 177);          /* that is set twice */
    RUN(0, 1, 0, 18, 15, 196, 58, 0, 9, 18, 15, 184, 0, 14, 177);  /* wide astore */
    RUN(0, 1, 0, 170, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 24, 0, 0, 0, 24, 18, 15, 184, 0, 14, 177); /* tableswitch at 0: pads 1..3 */
    RUN(0, 1, 0, 3, 171, 0, 0, 0, 0, 0, 19, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 19, 18, 15, 184, 0, 14, 177); /* lookupswitch at 1 */
    RUN(1, 0, 0, 170, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 2, 0, 0, 0, 0, 177);   /* high < low */
    RUN(1, 0, 0, 171, 0, 0, 0, 0, 0, 0, 16, 0x7F, 0xFF, 0xFF, 0xFF, 177);   /* more pairs than code */
    RUN(1, 0, 0, 202, 177);                                        /* no such instruction */
    RUN(1, 0, 0, 177, 17, 1);                                      /* cut off */
    RUN(1, 0, 0, 167, 0, 90, 177);                                 /* jump out of the code */
    RUN(0, 1, 1, 167, 0, 5, 18, 15, 184, 0, 14, 177);              /* one path brings the constant, another does not */
    RUN(0, 1, 0, 200, 0, 0, 0, 5, 18, 15, 184, 0, 14, 177);        /* goto_w */
    RUN(1, 0, 0, 200, 0, 1, 0, 0, 177);
    RUN(0, 0, 1, 18, 15, 4, 77, 45, 184, 0, 14, 177);              /* istore_2, aload_3: not the constant */
    /* BouncyCastle, also inside a renamed copy */
    static const struct { const char *cls; uint32_t calls; } B[] = {{"org/bouncycastle/crypto/engines/RSAEngine", 1}, {"my/copy/org/bouncycastle/crypto/engines/RSAEngine", 1},
        {"bouncycastle/crypto/engines/RSAEngine", 1}, {"org/xbouncycastle/crypto/engines/RSAEngine", 0}, {"org/bouncycastle/crypto/engines/AESEngine", 0},
        {"org/bouncycastle/crypto/engines/RSAEngineX", 0}};
    for (size_t i = 0; i < sizeof B / sizeof *B; i++) {
        other(B[i].cls, "<init>", "()V", "x");
        RUN(0, B[i].calls, 0, 187, 0, 10, 89, 183, 0, 14, 177);
        other(B[i].cls, "init", "()V", "x");
        RUN(0, 0, 0, 1, 182, 0, 14, 177);
    }
    static const struct { const char *curve; uint32_t bits; } C[] = {{"c2pnb163v1", 163}, {"brainpoolP512r1", 512}, {"P-521", 521}, {"x9999", 0}, {"X25519", 0}};
    const uint8_t new_curve[] = {187, 0, 10, 89, 18, 15, 183, 0, 14, 177};
    for (size_t i = 0; i < sizeof C / sizeof *C; i++) {
        other("java/security/spec/ECGenParameterSpec", "<init>", "(Ljava/lang/String;)V", C[i].curve);
        run_code(new_curve, sizeof new_curve, &u);
        int ok = 0;
        for (uint32_t k = 0; k < u.n_rows; k++) ok |= !qs_java_is_name(u.rows[k].calls) && u.rows[k].bits == C[i].bits;
        QS_CHECK(u.calls == 1 && ok);
        qs_java_free(&u);
    }
}

QS_TEST_MAIN(QS_T(known_answers), QS_T(algorithm_names), QS_T(texts), QS_T(bytecode), QS_T(hostile))
