/* SPEC D33: the .NET TypeRef reader on clr_basic.bin (tools/make_test_pe.py clr_pe, layout there)
 * and on copies with one field broken. Real files are compared with Microsoft's reader by
 * tools/check_clr.py. File offsets: CLI header 400, metadata root 450, #~ 490, #Strings 4D4. */
#include "qs_test.h"
#include "qs/pe_clr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MD 0x450u
#define TB (MD + 64u)

static uint8_t g_f[0x600];
static qs_pe g_pe;

static int load(void) {
    FILE *f = NULL;
    if (fopen_s(&f, QS_PE_TESTDATA_DIR "/clr_basic.bin", "rb") || !f) return 0;
    size_t n = fread(g_f, 1, sizeof g_f, f);
    fclose(f);
    return n == sizeof g_f;
}

static void parse(qs_pe_clr *c) {
    qs_buf f = {g_f, sizeof g_f};
    QS_REQUIRE(qs_pe_parse(f, &g_pe) == QS_RC_OK && g_pe.outcome == QS_PE_VALID);
    QS_REQUIRE(qs_pe_clr_parse(f, &g_pe, c) == QS_RC_OK);
}

static int row_is(const qs_pe_clr *c, uint32_t i, const char *ns, const char *name) {
    qs_buf f = {g_f, sizeof g_f};
    qs_clr_typeref r;
    qs_pe_clr_row(f, c, i, &r);
    return r.row == TB + 42u + 6u * i && r.ns_len == strlen(ns) && r.name_len == strlen(name) &&
           memcmp(g_f + r.ns, ns, r.ns_len) == 0 && memcmp(g_f + r.name, name, r.name_len) == 0;
}

static void basic(void) {
    QS_REQUIRE(load());
    qs_pe_clr c;
    parse(&c);
    QS_CHECK(c.info.status == QS_TBL_ANALYZED && c.info.reason == QS_TR_NONE);
    QS_CHECK_EQ_U64(c.rows, 4);
    QS_CHECK_EQ_U64(c.row_size, 6);
    QS_CHECK_EQ_U64(c.cli_flags, 1);
    QS_CHECK(row_is(&c, 0, "System.Security.Cryptography", "RSA"));
    QS_CHECK(row_is(&c, 1, "System.Security.Cryptography", "ECDiffieHellmanCng"));
    QS_CHECK(row_is(&c, 2, "System", "String"));
    qs_clr_typeref r;
    qs_pe_clr_row((qs_buf){g_f, sizeof g_f}, &c, 3, &r); /* name index FFF0 is outside the heap */
    QS_CHECK(r.name_len == QS_CLR_BAD_NAME && r.ns_len == 0);
}

static void broken(void) {
    static const struct { uint32_t at; uint32_t v; uint8_t n; uint8_t status; uint16_t reason; } T[] = {
        {0x408, 0x9000, 4, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED},           /* metadata RVA */
        {0x40C, 0x10000, 4, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED},          /* metadata size */
        {0x40C, 19, 4, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED},
        {0x40C, 62, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},               /* cuts the last stream name */
        {MD, 0, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},                   /* signature */
        {MD + 12, 0xFFFFFFFC, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},     /* version length */
        {MD + 30, 65, 2, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},             /* stream count */
        {MD + 30, 0, 2, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},            /* no streams */
        {MD + 32, 0xFFFFFFFF, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},     /* #~ offset */
        {MD + 36, 0xFFFFFFFF, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},     /* #~ size */
        {MD + 36, 23, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},
        {MD + 36, 31, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},           /* cuts the Rows array */
        {MD + 36, 65, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},           /* one byte short of row 3 */
        {MD + 36, 66, 4, QS_TBL_ANALYZED, QS_TR_NONE},                      /* exactly the rows */
        {MD + 40, 0x00002D23, 4, QS_TBL_UNSUPPORTED, QS_TR_CLR_UNKNOWN_LAYOUT}, /* "#-" */
        {MD + 52, 0x00007E23, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT},     /* a second "#~" (misplaced) */
        {TB + 6, 8, 1, QS_TBL_UNSUPPORTED, QS_TR_CLR_UNKNOWN_LAYOUT},       /* undefined heap bit */
        {TB + 6, 1, 1, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},             /* 4-byte strings: rows do not fit */
        {TB + 6, 2, 1, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},             /* 4-byte GUIDs: Module row grows */
        {TB + 28, 0x40000000, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},   /* TypeRef row count */
        {TB + 24, 0xFFFFFFFF, 4, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES},   /* Module row count */
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        QS_REQUIRE(load());
        memcpy(g_f + T[i].at, &T[i].v, T[i].n);
        qs_pe_clr c;
        parse(&c);
        if (c.info.status != T[i].status || c.info.reason != T[i].reason)
            printf("  case %zu: %s %s\n", i, qs_tbl_status_name((qs_tbl_status)c.info.status),
                   qs_tbl_reason_name((qs_tbl_reason)c.info.reason));
        QS_CHECK(c.info.status == T[i].status && c.info.reason == T[i].reason);
        QS_CHECK_EQ_U64(c.rows, T[i].status == QS_TBL_ANALYZED ? 4 : 0);
    }
    QS_REQUIRE(load()); /* an unterminated string: the heap ends right after "RSA" */
    uint32_t n = 1 + 6 + 29 + 3;
    memcpy(g_f + MD + 48, &n, 4);
    qs_pe_clr c;
    parse(&c);
    QS_CHECK(c.info.status == QS_TBL_ANALYZED);
    qs_clr_typeref r;
    qs_pe_clr_row((qs_buf){g_f, sizeof g_f}, &c, 0, &r);
    QS_CHECK(r.name_len == QS_CLR_BAD_NAME && r.ns_len == 28);
}

/* Bounds at the very end: the metadata is stretched to the end of the file, so an unchecked read
 * leaves the buffer (seen by the ASan build) as well as giving the wrong outcome. */
static void bounds(void) {
    qs_pe_clr c;
    uint32_t len, v;
    QS_REQUIRE(load());
    memcpy(&len, g_f + 0x40C, 4);
    v = len - 63; /* #~ starts at 64: one byte past the metadata */
    memcpy(g_f + MD + 36, &v, 4);
    parse(&c);
    QS_CHECK(c.info.status == QS_TBL_MALFORMED && c.info.reason == QS_TR_CLR_BAD_ROOT);

    static const uint32_t cut[] = {10, 26, 27};
    for (int i = 0; i < 3; i++) {
        QS_REQUIRE(load());
        len = sizeof g_f - MD;
        memcpy(g_f + 0x40C, &len, 4);
        v = len - cut[i];
        memcpy(g_f + MD + 32, &v, 4);
        memcpy(g_f + MD + 36, &cut[i], 4);
        if (cut[i] > 24) g_f[MD + v + 8] = 3; /* Valid: Module and TypeRef, but no room for the row counts */
        parse(&c);
        QS_CHECK(c.info.status == QS_TBL_MALFORMED && c.info.reason == QS_TR_CLR_BAD_TABLES);
    }

    QS_REQUIRE(load()); /* a name index just past the heap; zero bytes follow it in the file */
    memcpy(&v, g_f + MD + 48, 4);
    uint16_t idx = (uint16_t)(v + 5);
    memcpy(g_f + TB + 42 + 6 * 2 + 2, &idx, 2);
    parse(&c);
    QS_REQUIRE(c.info.status == QS_TBL_ANALYZED);
    qs_clr_typeref r;
    qs_pe_clr_row((qs_buf){g_f, sizeof g_f}, &c, 2, &r);
    QS_CHECK(r.name_len == QS_CLR_BAD_NAME && r.ns_len == 6);
}

static void absent(void) {
    QS_REQUIRE(load());
    memset(g_f + 0x80 + 24 + 96 + 8 * 14, 0, 8);
    qs_pe_clr c;
    parse(&c);
    QS_CHECK(c.info.status == QS_TBL_ABSENT && c.rows == 0);
    QS_CHECK(qs_pe_clr_parse((qs_buf){g_f, sizeof g_f}, NULL, &c) == QS_RC_BAD_ARG);
}

QS_TEST_MAIN(QS_T(basic), QS_T(broken), QS_T(bounds), QS_T(absent))
