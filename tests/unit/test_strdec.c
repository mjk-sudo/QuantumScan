/* Names built by code (SPEC D53). Hand-assembled functions; larger programs: corpus/strings, tools/check_strings.py. */
#include "qs_test.h"
#include "qs/strdec.h"

#include <stdlib.h>
#include <string.h>

static uint8_t g_f[0x2000];
static qs_pe g_pe;
static qs_pe_tables g_t;
static qs_imp_entry g_imp;
static qs_db_entry g_e[4];
static qs_sigdb g_db;
static uint32_t g_at;

static void setup(int is64) {
    memset(g_f, 0, sizeof g_f), memset(&g_pe, 0, sizeof g_pe), memset(&g_t, 0, sizeof g_t), memset(&g_imp, 0, sizeof g_imp);
    memset(&g_db, 0, sizeof g_db), memset(g_e, 0, sizeof g_e);
    g_pe.outcome = QS_PE_VALID, g_pe.machine = is64 ? 0x8664 : 0x14C, g_pe.magic = is64 ? 0x20B : 0x10B;
    g_pe.image_base = 0x400000, g_pe.size_of_image = 0x3000, g_pe.num_sections = 1;
    g_pe.sections[0].va = 0x1000, g_pe.sections[0].backed = 0x2000, g_pe.sections[0].file_lo = 0, g_pe.sections[0].vsize = 0x2000;
    g_imp.flags = QS_EF_BY_ORDINAL, g_imp.slot_loc.rva = 0x2000, g_imp.slot_loc.validity = QS_LOC_HAS_RVA;
    g_t.entries = &g_imp, g_t.num_entries = 1;
    static const uint8_t p0[] = "ECDH_P256", p1[] = "D\0H\0X\0Y\0", p2[] = "RSA";
    g_e[0].id = 1, g_e[0].kind = QS_PK_ANSI, g_e[0].pattern = p0, g_e[0].pattern_len = 9;
    g_e[1].id = 2, g_e[1].kind = QS_PK_UTF16LE, g_e[1].pattern = p1, g_e[1].pattern_len = 8;
    g_e[2].id = 3, g_e[2].kind = QS_PK_ANSI, g_e[2].pattern = p2, g_e[2].pattern_len = 3; /* too short to look for */
    g_e[3].id = 4, g_e[3].kind = QS_PK_OID_DER, g_e[3].pattern = p0, g_e[3].pattern_len = 9; /* not a name */
    g_db.n = 4, g_db.entries = g_e;
}
static void at(uint32_t rva) { g_at = rva; }
static void b(const void *s, uint32_t n) { memcpy(g_f + g_at - 0x1000, s, n), g_at += n; }
static void d32(uint32_t v) { b(&v, 4); }
static void data(uint32_t rva, const char *s, uint32_t n, uint8_t key) {
    for (uint32_t i = 0; i < n; i++) g_f[rva - 0x1000 + i] = (uint8_t)(s[i] ^ key);
}
/* for (i = 0; i < n; i++) [dst + i] = [src + i] ^ key; image addresses, both modes */
static void loop(int is64, uint32_t src, uint32_t dst, uint8_t n, uint8_t key) {
    (void)is64;
    b("\x31\xC9", 2);                                  /* xor ecx, ecx */
    b("\x8A\x81", 2), d32(0x400000 + src);             /* l: mov al, [ecx + src] */
    b("\x34", 1), b(&key, 1);                          /* xor al, key */
    b("\x88\x81", 2), d32(0x400000 + dst);             /* mov [ecx + dst], al */
    b("\x83\xC1\x01\x83\xF9", 5), b(&n, 1);            /* add ecx, 1; cmp ecx, n */
    b("\x75\xEA", 2);                                  /* jne l */
}
static uint32_t go(const uint32_t *s, uint32_t n, const uint8_t *skip, uint64_t max, qs_sd_result *r) {
    QS_CHECK(qs_sd_run((qs_buf){g_f, sizeof g_f}, &g_pe, &g_t, s, n, &g_db, skip, max, r) == QS_RC_OK);
    return r->n;
}

static void decoded_name(void) {
    for (int m = 0; m < 2; m++) {
        setup(m);
        at(0x1100), data(0x1800, "ECDH_P256", 10, 0x5A);
        loop(m, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
        at(0x1200), b("\xC3", 1);
        uint32_t s[] = {0x1100, 0x1200};
        qs_sd_result r;
        QS_CHECK(go(s, 2, NULL, 0, &r) == 1 && r.v[0].func_rva == 0x1100 && r.v[0].entry == 0 && !r.v[0].wide && r.functions == 2 && r.started == 2);
        qs_sd_free(&r);
        uint8_t skip[4] = {1, 0, 0, 0};
        QS_CHECK(go(s, 2, skip, 0, &r) == 0);
        qs_sd_free(&r);
        QS_CHECK(go(s, 2, NULL, 10, &r) == 1 && r.started == 1); /* the limit stops before the second function */
        qs_sd_free(&r);
        QS_CHECK(g_f[0x900] == 0); /* the input is not changed */
    }
}

static void whole_and_written(void) {
    static const struct { const char *s; uint8_t n; int hit; } T[] = {
        {"ECDH_P256", 10, 1}, {"ECDH_P256X", 11, 0}, {"XECDH_P256", 11, 0}, {"\1ECDH_P256", 11, 1}, {"ECDH_P25", 9, 0}, {"RSA", 4, 0},
        {"D\0H\0X\0Y\0\0", 10, 1}, {"D\0H\0X\0Y\0\0\1", 11, 0}, {"M\0D\0H\0X\0Y\0\0", 12, 0}, {"D\0H\0X\0Y\0Z\0\0", 12, 0}};
    for (uint32_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        setup(0);
        at(0x1100), data(0x1800, T[i].s, T[i].n, 0x5A), loop(0, 0x1800, 0x1900, T[i].n, 0x5A), b("\xC3", 1);
        uint32_t s[] = {0x1100};
        qs_sd_result r;
        QS_CHECK(go(s, 1, NULL, 0, &r) == (uint32_t)T[i].hit);
        qs_sd_free(&r);
    }
    setup(0); /* a name that is there already and only its end is written: not built by the code */
    at(0x1100), data(0x1900, "ECDH_P256", 10, 0), loop(0, 0x1905, 0x1905, 4, 0), b("\xC3", 1);
    uint32_t s[] = {0x1100};
    qs_sd_result r;
    QS_CHECK(go(s, 1, NULL, 0, &r) == 0);
    qs_sd_free(&r);
}

static void each_function_starts_fresh(void) {
    setup(0); /* the first function spoils the bytes the second one decodes in place */
    data(0x1900, "ECDH_P256", 10, 0x5A);
    at(0x1100), loop(0, 0x1900, 0x1900, 10, 0x77), b("\xC3", 1);
    at(0x1200), loop(0, 0x1900, 0x1900, 10, 0x5A), b("\xC3", 1);
    uint32_t s[] = {0x1100, 0x1200};
    qs_sd_result r;
    QS_CHECK(go(s, 2, NULL, 0, &r) == 1 && r.v[0].func_rva == 0x1200);
    qs_sd_free(&r);
}

static void calls_and_erased_names(void) {
    for (int m = 0; m < 2; m++) { /* decode, call Windows, erase: seen at the call */
        setup(m);
        at(0x1100), data(0x1800, "ECDH_P256", 10, 0x5A), loop(m, 0x1800, 0x1900, 10, 0x5A);
        if (m) b("\x48\x83\xEC\x28\xFF\x15", 6), d32(0x2000 - (g_at + 4)), b("\x48\x83\xC4\x28", 4);
        else b("\x6A\0\x6A\0\xFF\x15", 6), d32(0x402000);
        loop(m, 0x1A00, 0x1900, 10, 0), b("\xC3", 1);
        uint32_t s[] = {0x1100};
        qs_sd_result r;
        QS_CHECK(go(s, 1, NULL, 0, &r) == 1);
        qs_sd_free(&r);
    }
    /* x86: after an import that removes its own two arguments, and one whose caller does, RET must return */
    for (int own = 0; own < 2; own++) {
        setup(0), data(0x1800, "ECDH_P256", 10, 0x5A);
        at(0x1200), b("\x6A\0\x6A\0\xFF\x15", 6), d32(0x402000);
        if (own) b("\x83\xC4\x08", 3);
        b("\xC3", 1);
        at(0x1100), b("\xE8", 1), d32(0x1200 - (g_at + 4)), loop(0, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
        uint32_t s[] = {0x1100};
        qs_sd_result r;
        QS_CHECK(go(s, 1, NULL, 0, &r) == 1);
        qs_sd_free(&r);
    }
}

static void how_it_is_written(void) {
    uint32_t s[] = {0x1100, 0x1200};
    qs_sd_result r;
    setup(0); /* text of the program in front of the written name is not part of it */
    data(0x18FF, "X", 1, 0), data(0x1800, "ECDH_P256", 10, 0x5A);
    at(0x1100), loop(0, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
    QS_CHECK(go(s, 1, NULL, 0, &r) == 1);
    qs_sd_free(&r);
    setup(0); /* first half, a call (searched there), second half; no RET at the end */
    data(0x1800, "ECDH_P256", 10, 0x5A);
    at(0x1100), loop(0, 0x1800, 0x1900, 4, 0x5A), b("\xFF\x15", 2), d32(0x402000), loop(0, 0x1804, 0x1904, 6, 0x5A), b("\x0F\x0B", 2);
    QS_CHECK(go(s, 1, NULL, 0, &r) == 1);
    qs_sd_free(&r);
    setup(0); /* two functions with the same name: one hit, the first */
    data(0x1800, "ECDH_P256", 10, 0x5A);
    at(0x1100), loop(0, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
    at(0x1200), loop(0, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
    QS_CHECK(go(s, 2, NULL, 0, &r) == 1 && r.v[0].func_rva == 0x1100);
    qs_sd_free(&r);
    setup(0); /* the first function's writes do not count for the second: it writes only the last byte */
    data(0x1900, "ECDH_P256", 10, 0);
    at(0x1100), loop(0, 0x1900, 0x1900, 8, 0), b("\xC6\x05", 2), d32(0x401908), b("X\xC3", 2);
    at(0x1200), b("\xC6\x05", 2), d32(0x401908), b("6\xC3", 2);
    QS_CHECK(go(s, 2, NULL, 0, &r) == 0);
    qs_sd_free(&r);
    setup(0); /* a section that starts behind the image is not loaded */
    g_pe.num_sections = 2, g_pe.sections[1].va = 0x70000000, g_pe.sections[1].backed = 0x1000;
    at(0x1100), b("\xC3", 1);
    QS_CHECK(go(s, 1, NULL, 0, &r) == 0);
    qs_sd_free(&r);
}

static void hostile_code_ends(void) {
    static const char *const C[] = {"\xEB\xFE", "\x90\xEB\xFD", "\x0F\x0B", "\xE8\xFB\xFF\xFF\xFF", "\xC7\x05\0\0\0\0\1\0\0\0", "\xF4"};
    static const uint8_t L[] = {2, 3, 2, 5, 10, 1};
    for (int i = 0; i < 6; i++) {
        setup(0), data(0x1800, "ECDH_P256", 10, 0x5A);
        at(0x1100), b(C[i], L[i]);
        at(0x1200), loop(0, 0x1800, 0x1900, 10, 0x5A), b("\xC3", 1);
        uint32_t s[] = {0x1100, 0x1200, 0x2FFF, 0x3000, 0xFFFFFFFF};
        qs_sd_result r;
        QS_CHECK(go(s, 5, NULL, 0, &r) == 1 && r.started == 5 && r.insns < 3 * QS_SD_FUNC_INSNS);
        qs_sd_free(&r);
    }
    qs_sd_result r;
    QS_CHECK(qs_sd_run((qs_buf){g_f, sizeof g_f}, &g_pe, NULL, NULL, 1, &g_db, NULL, 0, &r) == QS_RC_BAD_ARG);
    QS_CHECK(qs_sd_run((qs_buf){g_f, sizeof g_f}, &g_pe, NULL, NULL, 0, &g_db, NULL, 0, &r) == QS_RC_OK && r.n == 0);
    g_pe.size_of_image = QS_SD_MAX_IMAGE + 1;
    uint32_t s[] = {0x1200};
    QS_CHECK(go(s, 1, NULL, 0, &r) == 0 && r.started == 0 && r.functions == 1);
}

QS_TEST_MAIN(QS_T(decoded_name), QS_T(whole_and_written), QS_T(each_function_starts_fresh), QS_T(calls_and_erased_names), QS_T(how_it_is_written), QS_T(hostile_code_ends))
