/* SPEC D78: ARM64 code: branches, reachability, constants, addresses, call arguments. The words below are written out from the
 * encodings of the instruction table (docs/sources.md S100); tools/check_arm64_code.py compares real files with Microsoft's disassembler. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/code.h"
#include "qs_test.h"

#define BASE UINT64_C(0x140000000)
enum { TEXT = 0x1000, DATA = 0x3000, NTEXT = 64, FLEN = NTEXT * 4 + 0x40 };
static void w32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> 8 * i); }

static void mk_pe(qs_pe *pe) {
    memset(pe, 0, sizeof *pe);
    pe->outcome = QS_PE_VALID, pe->machine = QS_PE_MACHINE_ARM64, pe->magic = 0x20B, pe->image_base = BASE;
    pe->num_sections = 2, pe->size_of_image = 0x4000, pe->entry_rva = TEXT, pe->file_len = FLEN;
    pe->sections[0] = (qs_pe_section){".text", TEXT, NTEXT * 4, 0, NTEXT * 4, 0x60000020u, NTEXT * 4, NTEXT * 4, 0};
    pe->sections[1] = (qs_pe_section){".rdata", DATA, 0x40, 0, 0x40, 0x40000040u, 0x40, 0x40, NTEXT * 4};
}
static uint32_t adrp(uint32_t rd, uint32_t from, uint32_t to) { uint32_t p = (to >> 12) - (from >> 12); return 0x90000000u | (p & 3) << 29 | (p >> 2 & 0x7FFFF) << 5 | rd; }
static const uint64_t *g_watch;
static uint32_t g_entry;
static const uint64_t WATCH[] = {121666, UINT64_C(0x1122334455667788), 0xFFFFFFFE, UINT64_C(0xFFFFFFFFFFFFFFF0)};

static qs_rc run(const uint32_t *code, uint32_t n, const qs_code_limits *more, qs_code_result *r) {
    static uint8_t f[FLEN];
    memset(f, 0, sizeof f);
    for (uint32_t i = 0; i < n; i++) w32(f + 4 * i, code[i]);
    qs_pe pe;
    mk_pe(&pe);
    pe.entry_rva += g_entry;
    qs_code_limits l = more ? *more : qs_code_limits_default();
    l.imm_watch = g_watch ? g_watch : WATCH, l.n_imm_watch = 4, l.record_calls = 1, l.find_bignum = 1;
    return qs_code_analyze((qs_buf){f, FLEN}, &pe, NULL, NULL, 0, &l, r);
}
static int has_ref(const qs_code_result *r, uint32_t to, uint32_t from, int reach) {
    for (uint32_t i = 0; i < r->n_refs; i++) if (r->refs[i].target_rva == to && r->refs[i].from_rva == from) return r->refs[i].reachable == reach;
    return 0;
}

static void constants(void) {
    const uint32_t C[] = {
        0x529B6848,                                     /* 00 movz w8, #0xDB42 */
        0x72A00028,                                     /* 04 movk w8, #1, lsl 16         -> 121666 */
        0xD28EF109, 0xF2AAACC9, 0xF2C66889, 0xF2E22449, /* 08 x9 = 0x1122334455667788, whole at 14 */
        0x1280002A,                                     /* 18 movn w10, #1                -> 0xFFFFFFFE */
        0x928001EB,                                     /* 1C movn x11, #15               -> ...F0 */
        0xD65F03C0,                                     /* 20 ret */
        0x529B6848, 0x9BC97D08, 0x72A00028,             /* 24 the same constant with w8 overwritten in between: nothing */
        0x529B6848, 0xD65F03C0, 0x72A00028,             /* 30 a return in between: nothing */
        0x529B6848, 0x14000001, 0x72A00028,             /* 3C a jump in between: nothing */
    };
    qs_code_result r;
    QS_REQUIRE(run(C, sizeof C / 4, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.n_imms == 4);
    static const uint32_t AT[] = {TEXT + 4, TEXT + 0x14, TEXT + 0x18, TEXT + 0x1C};
    for (uint32_t i = 0; i < r.n_imms && i < 4; i++) QS_CHECK(r.imms[i].rva == AT[i] && r.imms[i].watch == i && r.imms[i].reachable == 1 && r.imms[i].ilen == 4);
    QS_CHECK(r.insns == sizeof C / 4 && r.insns_reachable == 9 && r.decoded_bytes == sizeof C && r.code_bytes == NTEXT * 4);
    qs_code_free(&r);
}

static void addresses(void) {
    const uint32_t C[] = {
        adrp(0, TEXT, DATA), 0x91004000,             /* 00 add x0, x0, #16         -> DATA + 16 */
        adrp(1, TEXT, DATA), 0xF9400422,             /* 08 ldr x2, [x1, #8]        -> DATA + 8 */
        0x3DC00820,                                  /* 10 ldr q0, [x1, #32]       -> DATA + 32 */
        0xA9410C24,                                  /* 14 ldp x4, x3, [x1, #16]   -> DATA + 16 */
        0x10000045,                                  /* 18 adr x5, +8              -> TEXT + 0x20 */
        0x36000060,                                  /* 1C tbz w0, #0, +12         -> 28 */
        0x91001021,                                  /* 20 add x1, x1, #4          -> DATA + 4 */
        0xD65F03C0,                                  /* 24 ret */
        0x58000040,                                  /* 28 ldr x0, +8 (literal)    -> TEXT + 0x30 */
        0x17FFFFFE,                                  /* 2C b 24 */
        0x91002021,                                  /* 30 not reached; x1 unknown here: nothing */
        adrp(1, TEXT + 0x34, DATA), 0xAA0203E1, 0x91002021, /* 34 x1 overwritten by mov: nothing */
        adrp(1, TEXT + 0x40, DATA), 0x94000001, 0x91002021, /* 40 a call in between: nothing */
        adrp(19, TEXT + 0x4C, DATA), 0x94000001, 0x91002273, /* 4C x19 survives a call: -> DATA + 8 */
    };
    qs_code_result r;
    QS_REQUIRE(run(C, sizeof C / 4, NULL, &r) == QS_RC_OK);
    QS_CHECK(has_ref(&r, DATA + 16, TEXT + 4, 1) && has_ref(&r, DATA + 8, TEXT + 0xC, 1) && has_ref(&r, DATA + 32, TEXT + 0x10, 1) && has_ref(&r, DATA + 16, TEXT + 0x14, 1));
    QS_CHECK(has_ref(&r, TEXT + 0x20, TEXT + 0x18, 1) && has_ref(&r, DATA + 4, TEXT + 0x20, 1) && has_ref(&r, TEXT + 0x30, TEXT + 0x28, 1) && has_ref(&r, DATA + 8, TEXT + 0x54, 0));
    QS_CHECK(r.n_refs == 8 && r.insns_reachable == 12 && r.n_imms == 0);
    qs_code_free(&r);
}

static void calls(void) {
    const uint32_t C[] = {
        adrp(1, TEXT, DATA), 0x91008021,             /* 00 x1 = DATA + 32 (the name) */
        0xAA1303E0,                                  /* 08 mov x0, x19 (unknown) */
        0x52810002,                                  /* 0C movz w2, #0x800 */
        adrp(8, TEXT + 0x10, DATA), 0xF9400908,      /* 10 ldr x8, [x8, #16]: the import slot */
        0xD63F0100,                                  /* 18 blr x8 */
        0x34000040,                                  /* 1C cbz w0, 24 */
        0x52808002,                                  /* 20 movz w2, #0x400 */
        0x9400000A,                                  /* 24 bl 4C: x2 is 0x400 on one way only */
        0xD63F0120,                                  /* 28 blr x9: not known */
        0xD65F03C0, 0, 0, 0, 0, 0, 0, 0,
        adrp(16, TEXT + 0x4C, DATA), 0xF9400A10, 0xD61F0200, /* 4C the thunk of the import */
    };
    static const qs_df_import IMP[] = {{DATA + 16, 0}};
    qs_code_limits l = qs_code_limits_default();
    l.df_imports = IMP, l.n_df_imports = 1;
    qs_code_result r;
    QS_REQUIRE(run(C, sizeof C / 4, &l, &r) == QS_RC_OK);
    QS_REQUIRE(r.n_df == 3); /* both calls, and the jump in the thunk */
    QS_CHECK(r.df[0].rva == TEXT + 0x18 && !r.df[0].a[0].known && r.df[0].a[1].known && r.df[0].a[1].v == BASE + DATA + 32 && r.df[0].a[2].known && r.df[0].a[2].v == 0x800 && r.df[0].reachable && !r.df[0].followed);
    QS_CHECK(r.df[1].rva == TEXT + 0x24 && !r.df[1].a[1].known);
    uint32_t mem = 0, direct = 0;
    for (uint32_t i = 0; i < r.n_calls; i++) mem += r.calls[i].kind == QS_CCALL_CALL_MEM && r.calls[i].target == DATA + 16, direct += r.calls[i].kind == QS_CCALL_CALL && r.calls[i].target == TEXT + 0x4C;
    QS_CHECK(mem == 1 && direct == 1 && r.indirect == 1);
    qs_code_free(&r);
}

static void dotnet(void) { /* bytecode in the code section is not taken for ARM64 */
    static uint8_t f[FLEN];
    const uint32_t C[] = {0xD65F03C0, 0x529B6848, 0x72A00028, 0xD65F03C0};
    for (uint32_t i = 0; i < 4; i++) w32(f + 4 * i, C[i]);
    qs_pe pe;
    mk_pe(&pe);
    for (int k = 0; k < 3; k++) {
        const int net = k > 0;
        pe.num_dirs = 16, pe.dirs[14].va = k == 1 ? DATA : 0, pe.hybrid = k == 2; /* a hybrid file: likewise */
        qs_code_limits l = qs_code_limits_default();
        l.imm_watch = WATCH, l.n_imm_watch = 4;
        qs_code_result r;
        QS_REQUIRE(qs_code_analyze((qs_buf){f, FLEN}, &pe, NULL, NULL, 0, &l, &r) == QS_RC_OK);
        QS_CHECK(r.n_imms == (net ? 0u : 1u) && r.insns == (net ? 1u : 4u));
        qs_code_free(&r);
    }
}

static void bignum(void) {
    const uint32_t C[] = {
        0x9BC97D0A, 0x9B097D0B, 0xBA0C016B, 0x9A1F014A, 0xBA0D016B, /* 00 umulh, mul, adcs, adc, adcs */
        0xF1000463, 0x54FFFF41, 0xD65F03C0,                         /* 14 subs x3; b.ne 00; ret */
        0x9B097D0B, 0x8B0C016B, 0xF1000463, 0x54FFFFA1, 0xD65F03C0, /* 20 an ordinary loop */
    };
    qs_code_result r;
    QS_REQUIRE(run(C, sizeof C / 4, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.bn.n == 1 && r.bn.v[0].rva == TEXT && r.bn.v[0].kind == QS_BN_K_LOOP && r.bn.v[0].reachable);
    qs_code_free(&r);
}

/* each row: up to 8 words, and the references that they make: "target<-word", in hexadecimal, sorted by target */
static void forms(void) {
    static const struct { uint32_t c[8]; const char *want; const char *what; } F[] = {
        {{0xD0000000, 0x91400400}, "4000", "past the image: no reference"},
        {{0xB0000000, 0x91400400}, "3000<-1", "add, lsl 12"},
        {{0xD0000000, 0x91008000, 0xD1002000}, "3018<-2 3020<-1", "sub"},
        {{0xD0000000, 0xAA0003E3, 0x91001063}, "3004<-2", "mov keeps an address"},
        {{0xD0000000, 0x2A0003E3, 0x91001063}, "", "a 32-bit mov does not"},
        {{0xD0000001, 0xA8C10C24, 0x91001021}, "3000<-1", "ldp with the offset added afterwards"},
        {{0xD0000004, 0xA9400FE4, 0x91001084}, "", "ldp writes its registers"},
        {{0xD0000001, 0xF8408422, 0x91001021}, "3000<-1", "ldr with the offset added afterwards"},
        {{0xD0000001, 0xF8408022}, "3008<-1", "ldur"},
        {{0xD0000001, 0xF84083E1, 0x91001021}, "", "ldur writes its register"},
        {{0xD0000001, 0xF80083E1, 0x91001021}, "3004<-2", "stur does not"},
        {{0xD0000001, 0xC89FFC3F, 0x91001021}, "3004<-2", "stlr leaves the base"},
    };
    for (uint32_t i = 0; i < sizeof F / sizeof *F; i++) {
        uint32_t n = 0;
        while (n < 8 && F[i].c[n]) n++;
        qs_code_result r;
        char got[200] = "";
        QS_REQUIRE(run(F[i].c, n, NULL, &r) == QS_RC_OK);
        for (uint32_t k = 0; k < r.n_refs; k++) snprintf(got + strlen(got), sizeof got - strlen(got), "%s%X<-%u", k ? " " : "", r.refs[k].target_rva, (r.refs[k].from_rva - TEXT) / 4);
        int ok = strcmp(got, i ? F[i].want : "") == 0;
        if (!ok) printf("  %s: %s\n", F[i].what, got);
        QS_CHECK(ok);
        qs_code_free(&r);
    }
}

static void flow(void) {
    qs_code_result r;
    /* BRK ends the function: nothing behind it is reached, and w8 is unknown there */
    static const uint32_t B[] = {0x529B6848, 0xD4200000, 0x72A00028};
    QS_REQUIRE(run(B, 3, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.n_imms == 0 && r.insns == 3 && r.insns_reachable == 2);
    qs_code_free(&r);
    /* a word that is no instruction */
    static const uint32_t U[] = {0xD503201F, 0, 0xD503201F};
    QS_REQUIRE(run(U, 3, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.insns == 2 && r.insns_reachable == 1 && r.stop_invalid == 1);
    qs_code_free(&r);
    /* an entry point between two instructions */
    g_entry = 2;
    QS_REQUIRE(run(B, 3, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.insns_reachable == 0);
    qs_code_free(&r);
    /* only the finished constant counts, not a half of it */
    static const uint64_t HALF[4] = {0x7788, 0x55667788, UINT64_C(0x334455667788), UINT64_C(0x1122334455667788)};
    static const uint32_t C[] = {0xD28EF109, 0xF2AAACC9, 0xF2C66889, 0xF2E22449};
    g_entry = 0, g_watch = HALF;
    QS_REQUIRE(run(C, 4, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.n_imms == 1 && r.imms[0].watch == 3);
    qs_code_free(&r);
    g_watch = NULL;
    /* the entry point, at 20, builds the address of 10, which builds the address of 0: found in the second round */
    static const uint32_t A[] = {0xD503201F, 0xD65F03C0, 0, 0, 0x10FFFF80, 0xD65F03C0, 0, 0, 0x10FFFF80, 0xD65F03C0};
    qs_code_limits l = qs_code_limits_default();
    l.follow_addresses = 1, g_entry = 0x20;
    QS_REQUIRE(run(A, 10, &l, &r) == QS_RC_OK);
    QS_CHECK(r.insns == 6 && r.insns_reachable == 6);
    qs_code_free(&r);
    g_entry = 0;
    l = qs_code_limits_default(), l.max_insns = 2;
    QS_REQUIRE(run(C, 4, &l, &r) == QS_RC_OK);
    QS_CHECK(r.budget_hit && r.insns == 2);
    qs_code_free(&r);
}

static void call_forms(void) {
    static const qs_df_import IMP[] = {{DATA + 16, 0}};
    qs_code_limits l = qs_code_limits_default();
    l.df_imports = IMP, l.n_df_imports = 1;
    /* x1 is set, a jump leads to a place behind it, then the call: the value holds on one path only */
    const uint32_t J[] = {adrp(1, TEXT, DATA), 0x91008021, 0x34000040, 0xD503201F, 0x94000003, 0xD65F03C0, 0, adrp(16, TEXT, DATA), 0xF9400A10, 0xD61F0200};
    qs_code_result r;
    QS_REQUIRE(run(J, 10, &l, &r) == QS_RC_OK);
    QS_CHECK(r.n_df == 2 && r.df[0].rva == TEXT + 0x10 && r.df[0].a[1].known && r.df[0].followed && r.df[0].partial);
    qs_code_free(&r);
    /* not calls of the import: LDR into x17, BR x17, another slot, a byte loaded from the slot */
    static const uint32_t T[][3] = {{0xD0000010, 0xF9400A11, 0xD61F0200}, {0xD0000010, 0xF9400A10, 0xD61F0220}, {0xD0000010, 0xF9400E10, 0xD61F0200}, {0xD0000010, 0x39404210, 0xD61F0200}};
    for (uint32_t i = 0; i < 4; i++) {
        const uint32_t C[] = {0x94000002, 0xD65F03C0, T[i][0], T[i][1], T[i][2]};
        QS_REQUIRE(run(C, 5, &l, &r) == QS_RC_OK);
        QS_CHECK(r.n_df == 0 && r.indirect == (i == 2 ? 0u : 1u));
        qs_code_free(&r);
    }
}

/* every word in every place of a buffer that ends at a page that cannot be read: branches out of the section, odd section sizes */
static void hostile(void) {
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(FLEN, &g) == 0);
    uint32_t x = 2463534242u;
    for (uint32_t round = 0; round < 4000; round++) {
        uint32_t len = round % 61;
        uint8_t *p = qs_gp_trailing(&g, len);
        for (uint32_t i = 0; i < len; i++) x ^= x << 13, x ^= x >> 17, x ^= x << 5, p[i] = (uint8_t)x;
        for (uint32_t i = 3; i < len && round & 1; i += 4) p[i] = (const uint8_t[]){0x14, 0x94, 0x54, 0x90, 0x91, 0xF9, 0xD6, 0x17}[p[i] & 7];
        qs_pe pe;
        mk_pe(&pe);
        pe.num_sections = 1, pe.file_len = len, pe.sections[0].va = TEXT + round % 5, pe.sections[0].vext = pe.sections[0].backed = len;
        qs_code_limits l = qs_code_limits_default();
        l.imm_watch = WATCH, l.n_imm_watch = 4, l.record_calls = 1, l.find_bignum = 1, l.follow_addresses = (int)(round >> 1 & 1);
        qs_code_result r;
        QS_REQUIRE(qs_code_analyze((qs_buf){p, len}, &pe, NULL, NULL, 0, &l, &r) == QS_RC_OK);
        QS_CHECK(r.decoded_bytes <= len);
        qs_code_free(&r);
    }
    qs_gp_free(&g);
}

QS_TEST_MAIN(QS_T(constants), QS_T(addresses), QS_T(calls), QS_T(forms), QS_T(flow), QS_T(call_forms), QS_T(dotnet), QS_T(bignum), QS_T(hostile))
