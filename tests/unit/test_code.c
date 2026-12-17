/* M3: recursive descent + reference index (src/core/code.c) on a hand-built PE whose every
 * instruction, path and expected count is worked out below by hand (field offsets as in
 * tools/make_test_pe.py, PE Format S1).
 *
 *   .text  va 0x1000 (filled with CC = INT3)
 *     1000  E8 1B 00 00 00        call 1020            entry root
 *     1005  C3                    ret
 *     1020  48 8D 05 D9 0F 00 00  lea rax,[rip+0FD9]   -> 2000   (reachable)
 *     1027  74 02                 je 102B
 *     1029  FF E0                 jmp rax              indirect: stops, counted
 *     102B  C3                    ret
 *     1040  48 8B 05 C9 0F 00 00  mov rax,[rip+0FC9]   -> 2010   (.pdata start only)
 *     1047  C3                    ret
 *     1060  48 8D 05 B9 0F 00 00  lea rax,[rip+0FB9]   -> 2020   (no root reaches it)
 *     1067  C3                    ret
 *   .data  va 0x2000: slot 2030 = VA 140002040 (DIR64 relocated), slot 2038 = 1 (relocated, not
 *          an image address: ignored)
 *   .reloc va 0x3000: one block, page 2000, entries A030, A038, 0000, 0000 (16 bytes)
 *
 * Expected: 8 instructions (6 from the entry root), 1 indirect, refs = {CODE 2000 from 1020
 * reachable, CODE 2010 from 1040 not reachable, DATA 2040 from 2030}, nothing at 2020. */
#include "qs_test.h"
#include "qs/code.h"
#include "qs/x86.h"

#define SC_TEXT 0x60000020u
#define SC_DATA 0xC0000040u
#define SC_RDATA 0x40000040u
#define FILE_SIZE 0xA00u

static uint8_t g_file[FILE_SIZE];
static qs_pe g_pe;

static void u16(uint32_t o, uint16_t v) { memcpy(g_file + o, &v, 2); }
static void u32(uint32_t o, uint32_t v) { memcpy(g_file + o, &v, 4); }
static void u64(uint32_t o, uint64_t v) { memcpy(g_file + o, &v, 8); }

static void section(int i, const char *name, uint32_t va, uint32_t raw, uint32_t chars) {
    uint32_t t = 0x80 + 4 + 20 + 240 + 40u * (uint32_t)i;
    memcpy(g_file + t, name, strlen(name));
    u32(t + 8, 0x200);  /* VirtualSize */
    u32(t + 12, va);
    u32(t + 16, 0x200); /* SizeOfRawData */
    u32(t + 20, raw);
    u32(t + 36, chars);
}

static void build(uint32_t reloc_block_size) {
    memset(g_file, 0, sizeof g_file);
    g_file[0] = 'M', g_file[1] = 'Z';
    u32(0x3C, 0x80);
    memcpy(g_file + 0x80, "PE\0\0", 4);
    uint32_t coff = 0x84, opt = coff + 20;
    u16(coff, 0x8664);
    u16(coff + 2, 3);
    u16(coff + 16, 240);
    u16(coff + 18, 0x0022);
    u16(opt, 0x20B);
    u32(opt + 16, 0x1000);            /* AddressOfEntryPoint */
    u64(opt + 24, 0x140000000ull);    /* ImageBase */
    u32(opt + 32, 0x1000);
    u32(opt + 36, 0x200);
    u32(opt + 56, 0x4000);            /* SizeOfImage */
    u32(opt + 60, 0x400);             /* SizeOfHeaders */
    u32(opt + 108, 16);
    u32(opt + 112 + 8 * 5, 0x3000);   /* BASERELOC */
    u32(opt + 112 + 8 * 5 + 4, 16);
    section(0, ".text", 0x1000, 0x400, SC_TEXT);
    section(1, ".data", 0x2000, 0x600, SC_DATA);
    section(2, ".reloc", 0x3000, 0x800, SC_RDATA);
    memset(g_file + 0x400, 0xCC, 0x200);
    static const uint8_t c1000[] = {0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3};
    static const uint8_t c1020[] = {0x48, 0x8D, 0x05, 0xD9, 0x0F, 0x00, 0x00, 0x74, 0x02, 0xFF, 0xE0, 0xC3};
    static const uint8_t c1040[] = {0x48, 0x8B, 0x05, 0xC9, 0x0F, 0x00, 0x00, 0xC3};
    static const uint8_t c1060[] = {0x48, 0x8D, 0x05, 0xB9, 0x0F, 0x00, 0x00, 0xC3};
    memcpy(g_file + 0x400 + 0x00, c1000, sizeof c1000);
    memcpy(g_file + 0x400 + 0x20, c1020, sizeof c1020);
    memcpy(g_file + 0x400 + 0x40, c1040, sizeof c1040);
    memcpy(g_file + 0x400 + 0x60, c1060, sizeof c1060);
    u64(0x600 + 0x30, 0x140002040ull);
    u64(0x600 + 0x38, 1);
    u32(0x800, 0x2000);
    u32(0x804, reloc_block_size);
    u16(0x808, 0xA030);
    u16(0x80A, 0xA038);
}

static qs_rf_entry g_rf[2];
static qs_pe_pdata g_pd;

static int parse(void) {
    qs_buf f = {g_file, sizeof g_file};
    if (qs_pe_parse(f, &g_pe) != QS_RC_OK || g_pe.outcome != QS_PE_VALID) return -1;
    memset(&g_pd, 0, sizeof g_pd);
    memset(g_rf, 0, sizeof g_rf);
    g_rf[0].begin = 0x1020, g_rf[0].end = 0x102C;
    g_rf[1].begin = 0x1040, g_rf[1].end = 0x1048;
    g_pd.v = g_rf;
    g_pd.n = 2;
    return 0;
}

static void descent_and_references(void) {
    build(16);
    QS_CHECK(parse() == 0);
    for (int use_asm = 0; use_asm < 2; use_asm++) {
        qs_code_result r;
        QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, use_asm, NULL, &r) == QS_RC_OK);
        QS_CHECK(r.insns == 8);
        QS_CHECK(r.insns_reachable == 6);
        QS_CHECK(r.indirect == 1);
        QS_CHECK(r.stop_invalid == 0);
        QS_CHECK(r.roots_entry == 1 && r.roots_pdata == 2);
        QS_CHECK(r.relocs_dir64 == 2 && r.relocs_other == 0);
        QS_CHECK(r.reloc_status == QS_TBL_ANALYZED);
        QS_CHECK(!r.budget_hit);
        QS_CHECK(r.code_bytes == 0x200);
        QS_CHECK(r.decoded_bytes == 6 + 12 + 8);
        QS_CHECK(r.n_refs == 3);
        if (r.n_refs == 3) {
            QS_CHECK(r.refs[0].target_rva == 0x2000 && r.refs[0].from_rva == 0x1020 &&
                     r.refs[0].kind == QS_CREF_CODE_RIP && r.refs[0].reachable == 1 && r.refs[0].ilen == 7);
            QS_CHECK(r.refs[1].target_rva == 0x2010 && r.refs[1].from_rva == 0x1040 &&
                     r.refs[1].kind == QS_CREF_CODE_RIP && r.refs[1].reachable == 0);
            QS_CHECK(r.refs[2].target_rva == 0x2040 && r.refs[2].from_rva == 0x2030 &&
                     r.refs[2].kind == QS_CREF_DATA_PTR && r.refs[2].reachable == 0);
        }
        uint32_t first = 99;
        QS_CHECK(qs_code_refs_in(&r, 0x2000, 1, &first) == 1 && first == 0);
        QS_CHECK(qs_code_refs_in(&r, 0x2001, 0xF, &first) == 0);
        QS_CHECK(qs_code_refs_in(&r, 0x2020, 0x10, &first) == 0); /* only unreached code points here */
        QS_CHECK(qs_code_refs_in(&r, 0x2000, 0x41, &first) == 3 && first == 0);
        QS_CHECK(qs_code_refs_in(&r, 0x2041, 0xFFFFFFFFull, &first) == 0);
        qs_code_free(&r);
        QS_CHECK(r.refs == NULL && r.n_refs == 0);
    }
}

static void without_pdata_only_entry_code(void) {
    build(16);
    QS_CHECK(parse() == 0);
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, NULL, 1, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.insns == 6 && r.insns_reachable == 6 && r.roots_pdata == 0);
    QS_CHECK(r.n_refs == 2); /* 2000 (code) and 2040 (data pointer) */
    qs_code_free(&r);
}

static void budgets(void) {
    build(16);
    QS_CHECK(parse() == 0);
    qs_code_limits lim = qs_code_limits_default();
    lim.max_insns = 3;
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, 1, &lim, &r) == QS_RC_OK);
    QS_CHECK(r.budget_hit && r.insns == 3);
    qs_code_free(&r);
    lim = qs_code_limits_default();
    lim.max_relocs = 1;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, 1, &lim, &r) == QS_RC_OK);
    QS_CHECK(r.reloc_status == QS_TBL_PARTIAL && r.relocs_dir64 == 1);
    qs_code_free(&r);
    lim = qs_code_limits_default();
    lim.max_refs = 1;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, 1, &lim, &r) == QS_RC_OK);
    QS_CHECK(r.budget_hit && r.n_refs == 1);
    qs_code_free(&r);
}

static void hostile_relocations(void) {
    /* block sizes that are too small, odd, or larger than the directory: MALFORMED, no refs */
    static const uint32_t bad[] = {0, 4, 7, 15, 17, 0xFFFFFFFFu};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        build(bad[i]);
        QS_CHECK(parse() == 0);
        qs_code_result r;
        QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, 1, NULL, &r) == QS_RC_OK);
        QS_CHECK(r.reloc_status == QS_TBL_MALFORMED);
        QS_CHECK(r.relocs_dir64 == 0);
        QS_CHECK(r.n_refs == 2); /* the two code references stay */
        qs_code_free(&r);
    }
}

static void hostile_targets(void) {
    /* a call to far outside the image, and a jump into the zero-fill-free end of .text */
    build(16);
    static const uint8_t far_call[] = {0xE8, 0xFF, 0xFF, 0xFF, 0x7F, 0xE9, 0xF0, 0x01, 0x00, 0x00};
    memcpy(g_file + 0x400, far_call, sizeof far_call); /* call 0x80001004; jmp 0x11FA (in .text) */
    QS_CHECK(parse() == 0);
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, NULL, 1, NULL, &r) == QS_RC_OK);
    /* 1000 call, 1005 jmp -> 11FA: INT3 (stop) */
    QS_CHECK(r.insns == 3 && r.insns_reachable == 3);
    qs_code_free(&r);
}

static void bad_args(void) {
    qs_code_result r;
    qs_pe empty;
    memset(&empty, 0, sizeof empty);
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &empty, NULL, NULL, 1, NULL, &r) == QS_RC_BAD_ARG);
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, NULL, NULL, NULL, 1, NULL, &r) == QS_RC_BAD_ARG);
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, NULL, 1, NULL, NULL) == QS_RC_BAD_ARG);
    qs_code_free(NULL);
}

QS_TEST_MAIN(QS_T(descent_and_references), QS_T(without_pdata_only_entry_code), QS_T(budgets),
             QS_T(hostile_relocations), QS_T(hostile_targets), QS_T(bad_args))
