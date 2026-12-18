/* T9: CNG ECDSA P-384, OID DER encoding, signed DB container + loader (SPEC §7). */
#include "qs_test.h"
#include "qs/model.h"
#include "qs/sigdb.h"

#include <windows.h>
#include <string.h>

static uint8_t g_priv[2][QS_P384_PRIV_BLOB], g_pub[2][QS_P384_PUB_BLOB];
static qs_trusted_key g_keys[2];
static const char *SIGNER0 = "test-signer-0", *SIGNER1 = "test-signer-1";

#define T_CREATED 1000u
#define T_EXPIRY 5000u
#define T_NOW 2000u
#define T_VERSION 7u

static void keys(void) {
    static int done;
    if (done) return;
    for (int i = 0; i < 2; i++) {
        QS_REQUIRE(qs_p384_generate(g_priv[i], g_pub[i]) == QS_RC_OK);
        g_keys[i].sig_alg = QS_SIGALG_ECDSA_P384_SHA384;
        g_keys[i].signer = i ? SIGNER1 : SIGNER0;
        memcpy(g_keys[i].pub, g_pub[i], QS_P384_PUB_BLOB);
    }
    done = 1;
}

/* ---- the encoding experiment (sources.md §8 TODO-VERIFY) ---- */
static void ecdsa_encoding(void) {
    keys();
    static const uint8_t msg[] = "abc";
    uint8_t sig[256];
    size_t sl = 0;
    QS_REQUIRE(qs_p384_sign(g_priv[0], msg, 3, sig, sizeof sig, &sl) == QS_RC_OK);
    fprintf(stdout, "    CNG ECDSA P-384 signature length: %zu bytes (2 x cbKey = %u)\n", sl, 2 * QS_P384_COORD);
    QS_CHECK_EQ_U64(sl, QS_P384_SIG);
    QS_CHECK_EQ_U64(qs_p384_verify(g_pub[0], msg, 3, sig, sl), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_p384_verify(g_pub[1], msg, 3, sig, sl), QS_RC_CRYPTO); /* other key */
    QS_CHECK_EQ_U64(qs_p384_verify(g_pub[0], msg, 2, sig, sl), QS_RC_CRYPTO); /* other message */
    uint32_t flips = 0, accepted = 0;
    for (size_t bit = 0; bit < sl * 8; bit++) {
        sig[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        accepted += qs_p384_verify(g_pub[0], msg, 3, sig, sl) == QS_RC_OK;
        sig[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        flips++;
    }
    QS_CHECK_EQ_U64(accepted, 0);
    /* the same (r, s) as DER SEQUENCE { INTEGER r, INTEGER s } */
    uint8_t der[120];
    size_t n = 2;
    for (int h = 0; h < 2; h++) {
        const uint8_t *v = sig + 48 * h;
        size_t skip = 0;
        while (skip < 47 && v[skip] == 0 && !(v[skip + 1] & 0x80)) skip++;
        int pad = (v[skip] & 0x80) != 0;
        der[n++] = 0x02;
        der[n++] = (uint8_t)(48 - skip + pad);
        if (pad) der[n++] = 0;
        memcpy(der + n, v + skip, 48 - skip);
        n += 48 - skip;
    }
    der[0] = 0x30;
    der[1] = (uint8_t)(n - 2);
    int der_ok = qs_p384_verify(g_pub[0], msg, 3, der, n) == QS_RC_OK;
    fprintf(stdout, "    raw r||s verifies; %u single-bit flips all rejected; DER-encoded (%zu bytes) %s\n", flips, n,
            der_ok ? "ACCEPTED" : "rejected");
    QS_CHECK(!der_ok);
    QS_CHECK(!qs_p384_pub_blob_ok(g_priv[0]));
    QS_CHECK(qs_p384_priv_blob_ok(g_priv[0]));
}

/* ---- OID DER ---- */
static void oid_der(void) {
    uint8_t o[64];
    /* RFC 8017 App. C prints pkcs-1 as DER prefix 06 08 2A 86 48 86 F7 0D 01 01 (sources.md §7) */
    static const uint8_t pkcs1[] = {0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01};
    QS_CHECK_EQ_U64(qs_oid_der("1.2.840.113549.1.1", o, sizeof o), sizeof pkcs1);
    QS_CHECK_MEM_EQ(o, pkcs1, sizeof pkcs1);
    static const uint8_t rsa[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
    QS_CHECK_EQ_U64(qs_oid_der("1.2.840.113549.1.1.1", o, sizeof o), sizeof rsa);
    QS_CHECK_MEM_EQ(o, rsa, sizeof rsa);
    /* id-Ed25519 1.3.101.112: 40*1+3 = 0x2B, 101 = 0x65, 112 = 0x70 */
    static const uint8_t ed[] = {0x06, 0x03, 0x2B, 0x65, 0x70};
    QS_CHECK_EQ_U64(qs_oid_der("1.3.101.112", o, sizeof o), sizeof ed);
    QS_CHECK_MEM_EQ(o, ed, sizeof ed);
    /* 2.999 => first subidentifier 1079 = 0x88 0x37 (X.690 example) */
    static const uint8_t big[] = {0x06, 0x02, 0x88, 0x37};
    QS_CHECK_EQ_U64(qs_oid_der("2.999", o, sizeof o), sizeof big);
    QS_CHECK_MEM_EQ(o, big, sizeof big);
    static const char *bad[] = {"", "1", "3.1", "1.40", "1..2", "01.2", "1.2.", ".1.2", "a.b", "1.2 ", "1.2.-3"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) QS_CHECK_EQ_U64(qs_oid_der(bad[i], o, sizeof o), 0);
    QS_CHECK_EQ_U64(qs_oid_der("1.2.840.113549.1.1.1", o, 5), 0); /* does not fit */
}

/* ---- container ---- */

static const uint8_t P_RSA[] = {'R', 'S', 'A'};
static const uint8_t P_ECDH[] = {'E', 0, 'C', 0, 'D', 0, 'H', 0};
static const uint8_t P_OID[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};

static void add3(qs_db_builder *b) {
    qs_dbb_pattern(b, 10, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, QS_PATF_WHOLE_STRING, P_RSA, 3, "src-a", 5);
    qs_dbb_pattern(b, 20, QS_PK_UTF16LE, QS_STR_MODERATE, QS_ALG_ECDH, QS_PATF_WHOLE_STRING, P_ECDH, 8, "src-b", 5);
    qs_dbb_pattern(b, 30, QS_PK_OID_DER, QS_STR_STRONG, QS_ALG_RSA, 0, P_OID, sizeof P_OID, "src-c", 5);
}

static void finish1(qs_db_builder *b, int key) {
    QS_REQUIRE(qs_dbb_seal(b) == QS_RC_OK);
    qs_dbb_sig_count(b, 1);
    QS_REQUIRE(qs_dbb_sign_p384(b, g_priv[key], key ? SIGNER1 : SIGNER0) == QS_RC_OK);
}

static void good_db(qs_db_builder *b) {
    keys();
    qs_dbb_init(b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(b);
    finish1(b, 0);
}

static qs_sigdb_rc load(const qs_db_builder *b, uint64_t now, uint64_t last_seen) {
    qs_sigdb db;
    qs_sigdb_rc rc = qs_sigdb_load(b->buf, b->len, g_keys, 2, now, last_seen, &db);
    if (rc != QS_DB_OK) QS_CHECK(db.bytes == NULL && db.n == 0);
    qs_sigdb_free(&db);
    return rc;
}

/* A bare OID value (the 9 content bytes of rsaEncryption) loads as OID_VALUE. */
static void oid_value_ok(void) {
    keys();
    qs_db_builder b;
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    qs_dbb_pattern(&b, 1, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_RSA, 0, P_OID + 2, sizeof P_OID - 2, "s", 1);
    finish1(&b, 0);
    qs_sigdb db;
    QS_REQUIRE(qs_sigdb_load(b.buf, b.len, g_keys, 2, T_NOW, 0, &db) == QS_DB_OK);
    QS_CHECK_EQ_U64(db.entries[0].kind, QS_PK_OID_VALUE);
    QS_CHECK_STR_EQ(qs_pat_kind_name(db.entries[0].kind), "OID_VALUE");
    qs_sigdb_free(&db);
    qs_dbb_free(&b);
}

static void good(void) {
    qs_db_builder b;
    good_db(&b);
    qs_sigdb db;
    QS_REQUIRE(qs_sigdb_load(b.buf, b.len, g_keys, 2, T_NOW, T_VERSION, &db) == QS_DB_OK);
    QS_CHECK_EQ_U64(db.n, 3);
    QS_CHECK_EQ_U64(db.db_version, T_VERSION);
    QS_CHECK_EQ_U64(db.expiry, T_EXPIRY);
    QS_CHECK_STR_EQ(db.signer, SIGNER0);
    QS_CHECK_EQ_U64(db.entries[1].id, 20);
    QS_CHECK_EQ_U64(db.entries[1].kind, QS_PK_UTF16LE);
    QS_CHECK_MEM_EQ(db.entries[2].pattern, P_OID, sizeof P_OID);
    QS_CHECK_MEM_EQ(db.entries[2].source, "src-c", 5);
    /* the scanner view works: find the OID in a buffer */
    uint8_t buf[40] = {0};
    memcpy(buf + 17, P_OID, sizeof P_OID);
    const qs_scan_impl *im;
    QS_REQUIRE(qs_select_impl(QS_IMPL_AUTO, &im) == QS_DONE);
    qs_cursor cur;
    qs_cursor_init(&cur, sizeof buf, &db.scan);
    qs_match m[4];
    uint32_t cnt = 0, req = 0;
    QS_CHECK_EQ_U64(qs_scan(im, buf, sizeof buf, &db.scan, &cur, m, 4, &cnt, UINT64_MAX, &req), QS_DONE);
    QS_CHECK_EQ_U64(cnt, 1);
    QS_CHECK(m[0].offset == 17 && m[0].id == 30);
    /* the loaded copy is independent of the input */
    memset(b.buf, 0, (size_t)b.len);
    QS_CHECK_MEM_EQ(db.entries[0].pattern, P_RSA, 3);
    qs_sigdb_free(&db);
    qs_dbb_free(&b);
}

static void truncation_and_flips(void) {
    qs_db_builder b;
    good_db(&b);
    uint32_t cut_ok = 0;
    for (uint64_t n = 0; n < b.len; n++) {
        qs_sigdb db;
        cut_ok += qs_sigdb_load(b.buf, n, g_keys, 2, T_NOW, 0, &db) == QS_DB_OK;
        qs_sigdb_free(&db);
    }
    uint32_t flip_ok = 0, by_rc[QS_DB_COUNT_] = {0};
    for (uint64_t bit = 0; bit < b.len * 8; bit++) {
        b.buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
        qs_sigdb_rc rc = load(&b, T_NOW, 0);
        flip_ok += rc == QS_DB_OK;
        if ((unsigned)rc < QS_DB_COUNT_) by_rc[rc]++;
        b.buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
    fprintf(stdout, "    %llu-byte DB: %llu truncations, %u loaded; %llu bit flips, %u loaded\n",
            (unsigned long long)b.len, (unsigned long long)b.len, cut_ok, (unsigned long long)b.len * 8, flip_ok);
    fprintf(stdout, "    flip outcomes:");
    for (int i = 1; i < QS_DB_COUNT_; i++)
        if (by_rc[i]) fprintf(stdout, " %s=%u", qs_sigdb_rc_name((qs_sigdb_rc)i), by_rc[i]);
    fprintf(stdout, "\n");
    QS_CHECK_EQ_U64(cut_ok, 0);
    QS_CHECK_EQ_U64(flip_ok, 0);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_OK); /* restored */
    qs_dbb_free(&b);
}

static void refusals(void) {
    keys();
    qs_db_builder b;
    /* bad magic */
    good_db(&b);
    b.buf[0] = 'X';
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_BAD_MAGIC);
    qs_dbb_free(&b);
    /* wrong key: signed by key 1 but claims signer 0 */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 1);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[1], SIGNER0) == QS_RC_OK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_SIG_INVALID);
    qs_dbb_free(&b);
    /* unknown signer */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 1);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], "someone-else") == QS_RC_OK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_SIG_UNKNOWN_SIGNER);
    qs_dbb_free(&b);
    /* no trusted keys at all */
    good_db(&b);
    qs_sigdb db;
    QS_CHECK_EQ_U64(qs_sigdb_load(b.buf, b.len, NULL, 0, T_NOW, 0, &db), QS_DB_SIG_UNKNOWN_SIGNER);
    /* expiry: now == expiry is expired; one second before is fine */
    QS_CHECK_EQ_U64(load(&b, T_EXPIRY, 0), QS_DB_EXPIRED);
    QS_CHECK_EQ_U64(load(&b, T_EXPIRY - 1, 0), QS_DB_OK);
    /* rollback: last_seen above db_version refuses; equal is fine */
    QS_CHECK_EQ_U64(load(&b, T_NOW, T_VERSION + 1), QS_DB_ROLLBACK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, T_VERSION), QS_DB_OK);
    /* trailing byte */
    uint8_t *x = (uint8_t *)malloc((size_t)b.len + 1);
    QS_REQUIRE(x != NULL);
    memcpy(x, b.buf, (size_t)b.len);
    x[b.len] = 0;
    QS_CHECK_EQ_U64(qs_sigdb_load(x, b.len + 1, g_keys, 2, T_NOW, 0, &db), QS_DB_BAD_LAYOUT);
    /* payload_len beyond the limit (checked before any signature work) */
    memcpy(x, b.buf, (size_t)b.len);
    uint64_t huge = QS_SIGDB_MAX_PAYLOAD + 1ull;
    memcpy(x + 40, &huge, 8);
    QS_CHECK_EQ_U64(qs_sigdb_load(x, b.len, g_keys, 2, T_NOW, 0, &db), QS_DB_TOO_LARGE);
    /* format version 2 */
    memcpy(x, b.buf, (size_t)b.len);
    x[8] = 2;
    QS_CHECK_EQ_U64(qs_sigdb_load(x, b.len, g_keys, 2, T_NOW, 0, &db), QS_DB_BAD_FORMAT);
    free(x);
    qs_dbb_free(&b);
    /* created >= expiry */
    qs_dbb_init(&b, T_VERSION, T_EXPIRY, T_EXPIRY);
    add3(&b);
    finish1(&b, 0);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_BAD_LAYOUT);
    qs_dbb_free(&b);
    /* zero signatures */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 0);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_SIG_MISSING);
    qs_dbb_free(&b);
    /* signature too long for the format */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 1);
    static uint8_t longsig[QS_SIGDB_MAX_SIGLEN + 1];
    qs_dbb_sig(&b, QS_SIGALG_ECDSA_P384_SHA384, SIGNER0, longsig, sizeof longsig);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_BAD_LAYOUT);
    qs_dbb_free(&b);
    /* payload hash wrong but correctly signed (the signer signed a broken DB) */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    b.buf[48] ^= 1;
    qs_dbb_sig_count(&b, 1);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], SIGNER0) == QS_RC_OK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_PAYLOAD_HASH);
    qs_dbb_free(&b);
}

static void multi_sig(void) {
    keys();
    qs_db_builder b;
    uint8_t dummy[96] = {1};
    /* two valid signatures from two trusted keys */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 2);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], SIGNER0) == QS_RC_OK);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[1], SIGNER1) == QS_RC_OK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_OK);
    qs_dbb_free(&b);
    /* one valid + one unknown algorithm => refused (all signatures must verify) */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 2);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], SIGNER0) == QS_RC_OK);
    qs_dbb_sig(&b, 2, "future-pqc", dummy, sizeof dummy);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_SIG_UNKNOWN_ALG);
    qs_dbb_free(&b);
    /* one valid + one invalid from a trusted signer => refused */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 2);
    QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], SIGNER0) == QS_RC_OK);
    qs_dbb_sig(&b, QS_SIGALG_ECDSA_P384_SHA384, SIGNER1, dummy, sizeof dummy);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_SIG_INVALID);
    qs_dbb_free(&b);
    /* more than the maximum number of signatures */
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    add3(&b);
    QS_REQUIRE(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, QS_SIGDB_MAX_SIGS + 1);
    for (uint32_t i = 0; i <= QS_SIGDB_MAX_SIGS; i++) QS_REQUIRE(qs_dbb_sign_p384(&b, g_priv[0], SIGNER0) == QS_RC_OK);
    QS_CHECK_EQ_U64(load(&b, T_NOW, 0), QS_DB_BAD_LAYOUT);
    qs_dbb_free(&b);
}

typedef void (*rec_fn)(qs_db_builder *);
static void r_dup_bytes(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "s", 1);
    qs_dbb_pattern(b, 2, QS_PK_BYTES, QS_STR_WEAK, QS_ALG_DSA, 0, P_RSA, 3, "s", 1); /* same bytes, other kind */
}
static void r_dup_id(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "s", 1);
    qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, (const uint8_t *)"DSA", 3, "s", 1);
}
static void r_long(qs_db_builder *b) {
    static uint8_t big[QS_SCAN_MAX_PATTERN_LEN + 1];
    qs_dbb_pattern(b, 1, QS_PK_BYTES, QS_STR_WEAK, QS_ALG_RSA, 0, big, sizeof big, "s", 1);
}
static void r_no_source(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "", 0); }
static void r_kind(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_COUNT_, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "s", 1); }
static void r_strength(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_ANSI, 0, QS_ALG_RSA, 0, P_RSA, 3, "s", 1); }
static void r_alg(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_COUNT_, 0, P_RSA, 3, "s", 1); }
static void r_flags(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0x80, P_RSA, 3, "s", 1); }
static void r_whole_oid(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_OID_DER, QS_STR_WEAK, QS_ALG_RSA, QS_PATF_WHOLE_STRING, P_OID, sizeof P_OID, "s", 1);
}
static void r_odd_utf16(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_UTF16LE, QS_STR_WEAK, QS_ALG_RSA, 0, P_ECDH, 7, "s", 1); }
static void r_bad_oid(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_OID_DER, QS_STR_WEAK, QS_ALG_RSA, 0, P_OID, 10, "s", 1); }
static void r_type(qs_db_builder *b) { qs_dbb_record(b, 9, P_RSA, 3); }
/* OID_VALUE policy: >= 5 bytes, last byte bit 7 clear, never whole-string */
static void r_oidval_short(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_X25519, 0, P_OID + 2, 4, "s", 1); }
static void r_oidval_open(qs_db_builder *b) {
    static const uint8_t v[] = {0x2A, 0x86, 0x48, 0x86, 0xF7}; /* ends inside an arc */
    qs_dbb_pattern(b, 1, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_RSA, 0, v, sizeof v, "s", 1);
}
static void r_oidval_whole(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_OID_VALUE, QS_STR_WEAK, QS_ALG_RSA, QS_PATF_WHOLE_STRING, P_OID + 2, sizeof P_OID - 2, "s", 1);
}
static void r_reserved(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "s", 1);
    b->buf[QS_SIGDB_HEADER + 2] = 1;
}
static void r_len_mismatch(qs_db_builder *b) {
    uint8_t v[16] = {1, 0, 0, 0, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, 3, 0, 1, 0, 'R', 'S', 'A', 's'};
    qs_dbb_record(b, QS_REC_PATTERN, v, 15); /* one byte short of 12 + 3 + 1 */
}
static void r_empty(qs_db_builder *b) { (void)b; }
/* IMMEDIATE policy (SPEC D23): exactly 8 bytes, >= 3 significant bytes, at most 64 per DB */
static const uint8_t IMM_121666[8] = {0x42, 0xDB, 0x01, 0, 0, 0, 0, 0};
static void r_imm_len(qs_db_builder *b) { qs_dbb_pattern(b, 1, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, IMM_121666, 4, "s", 1); }
static void r_imm_small(qs_db_builder *b) {
    static const uint8_t v[8] = {0xFF, 0xFF, 0, 0, 0, 0, 0, 0}; /* 65535: two significant bytes */
    qs_dbb_pattern(b, 1, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, v, 8, "s", 1);
}
static void r_imm_whole(qs_db_builder *b) {
    qs_dbb_pattern(b, 1, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, QS_PATF_WHOLE_STRING, IMM_121666, 8, "s", 1);
}
static void r_imm_many(qs_db_builder *b) {
    for (uint32_t i = 0; i <= QS_SIGDB_MAX_IMMEDIATES; i++) {
        uint8_t v[8] = {0, 0, 1, 0, 0, 0, 0, 0};
        v[0] = (uint8_t)i;
        qs_dbb_pattern(b, i + 1, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, v, 8, "s", 1);
    }
}

static void records(void) {
    keys();
    static const struct { const char *name; rec_fn f; qs_sigdb_rc want; } t[] = {
        {"duplicate bytes", r_dup_bytes, QS_DB_DUPLICATE}, {"duplicate id", r_dup_id, QS_DB_BAD_RECORD},
        {"pattern too long", r_long, QS_DB_BAD_RECORD},    {"no source", r_no_source, QS_DB_BAD_RECORD},
        {"unknown kind", r_kind, QS_DB_BAD_RECORD},        {"strength 0", r_strength, QS_DB_BAD_RECORD},
        {"unknown algorithm", r_alg, QS_DB_BAD_RECORD},    {"unknown flag", r_flags, QS_DB_BAD_RECORD},
        {"whole-string OID", r_whole_oid, QS_DB_BAD_RECORD}, {"odd UTF-16", r_odd_utf16, QS_DB_BAD_RECORD},
        {"OID length", r_bad_oid, QS_DB_BAD_RECORD},       {"unknown record type", r_type, QS_DB_BAD_RECORD},
        {"reserved != 0", r_reserved, QS_DB_BAD_RECORD},   {"value length", r_len_mismatch, QS_DB_BAD_RECORD},
        {"empty payload", r_empty, QS_DB_BAD_RECORD},      {"OID value < 5 bytes", r_oidval_short, QS_DB_BAD_RECORD},
        {"OID value open arc", r_oidval_open, QS_DB_BAD_RECORD}, {"whole-string OID value", r_oidval_whole, QS_DB_BAD_RECORD},
        {"immediate not 8 bytes", r_imm_len, QS_DB_BAD_RECORD}, {"immediate < 3 bytes", r_imm_small, QS_DB_BAD_RECORD},
        {"whole-string immediate", r_imm_whole, QS_DB_BAD_RECORD}, {"65 immediates", r_imm_many, QS_DB_TOO_LARGE}};
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        qs_db_builder b;
        qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
        t[i].f(&b);
        finish1(&b, 0);
        qs_sigdb_rc got = load(&b, T_NOW, 0);
        if (got != t[i].want) fprintf(stderr, "    %s: got %s\n", t[i].name, qs_sigdb_rc_name(got));
        QS_CHECK_EQ_U64(got, t[i].want);
        qs_dbb_free(&b);
    }
    fprintf(stdout, "    %zu record-level refusals checked\n", sizeof t / sizeof t[0]);
}

/* IMMEDIATE entries load but stay out of the byte scanner: the value bytes in a buffer give no match */
static void immediate_ok(void) {
    keys();
    qs_db_builder b;
    qs_dbb_init(&b, T_VERSION, T_CREATED, T_EXPIRY);
    qs_dbb_pattern(&b, 5, QS_PK_ANSI, QS_STR_WEAK, QS_ALG_RSA, 0, P_RSA, 3, "s", 1);
    qs_dbb_pattern(&b, 6, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, IMM_121666, 8, "s", 1);
    static const uint8_t v64[8] = {0, 0, 0, 0, 0, 0, 0, 0x80}; /* 2^63: significant bytes high up */
    qs_dbb_pattern(&b, 7, QS_PK_IMMEDIATE, QS_STR_WEAK, QS_ALG_X25519, 0, v64, 8, "s", 1);
    finish1(&b, 0);
    qs_sigdb db;
    QS_REQUIRE(qs_sigdb_load(b.buf, b.len, g_keys, 2, T_NOW, 0, &db) == QS_DB_OK);
    QS_CHECK_EQ_U64(db.n, 3);
    QS_CHECK_EQ_U64(db.n_pats, 1);
    QS_CHECK_EQ_U64(db.pats[0].id, 5);
    QS_CHECK_STR_EQ(qs_pat_kind_name(db.entries[1].kind), "IMMEDIATE");
    uint8_t buf[32] = {0};
    memcpy(buf + 4, IMM_121666, 8);
    memcpy(buf + 20, P_RSA, 3);
    const qs_scan_impl *im;
    QS_REQUIRE(qs_select_impl(QS_IMPL_AUTO, &im) == QS_DONE);
    qs_cursor cur;
    qs_cursor_init(&cur, sizeof buf, &db.scan);
    qs_match m[4];
    uint32_t cnt = 0, req = 0;
    QS_CHECK_EQ_U64(qs_scan(im, buf, sizeof buf, &db.scan, &cur, m, 4, &cnt, UINT64_MAX, &req), QS_DONE);
    QS_CHECK_EQ_U64(cnt, 1);
    QS_CHECK(m[0].offset == 20 && m[0].id == 5);
    qs_sigdb_free(&db);
    qs_dbb_free(&b);
}

QS_TEST_MAIN(QS_T(ecdsa_encoding), QS_T(oid_der), QS_T(good), QS_T(truncation_and_flips), QS_T(refusals),
             QS_T(multi_sig), QS_T(records), QS_T(oid_value_ok), QS_T(immediate_ok))
