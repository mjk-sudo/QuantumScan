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
#include <windows.h> /* GetTickCount64 */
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

/* Switch tables. .text is rewritten (CC fill); four .pdata functions:
 *   1000  E8 7B 00 00 00 call 1080 ; 1005 C3                      entry root
 *   fn1 [1080,10C0)  1080 FF E0 jmp rax (reachable); table @1084 = 10A0 10A8 10B0
 *        10A0 lea ->2050, ret   10A8 lea ->2060, ret   10B0 lea ->2070, ret
 *   fn2 [10C0,1100)  10C0 FF E1 jmp rcx (pdata only); table @10C4 = 10E0 10E8 10F0
 *        10E0 lea ->2080, ret   10E8 ret   10F0 ret
 *   fn3 [1100,1140)  1100 FF E0; only 2 entries @1104 = 1120 1128, then 0: no table
 *        1120 lea ->2090, ret                                       (must stay unseen)
 *   fn4 [1140,1180)  1140 lea rax,[rip+0]; 1147 FF E0; @114C = 1141 1160 1168: 1141 is
 *        inside the lea: the run is rejected; 1160 lea ->20B0, ret   (must stay unseen)
 *   fn5 [1180,11C0)  table bytes that decoded code covers: 1180 66 90; 1182 48 B8 imm64
 *        (imm = 000011920000 11A0: dwords @1184 = 11A0, @1188 = 1192); 118C 94 (xchg);
 *        118D 11 00 (adc); 118F 00 C0 (add); 1191-1193 90; 1194 C3. Dwords 1184/1188/118C
 *        (118C = 94 11 00 00 = 1194) are in-function RVAs but covered: no table;
 *        11A0 lea ->20C0, ret                                       (must stay unseen)
 *   fn6 [1010,1030)  1010 FF E0; @1014 = 1120 1128 1130: targets in ANOTHER function (fn3):
 *        no table (2090 must stay unseen)
 *   fn7 [11C0,11C2) 11C0 FF E0 + chained fragment [11E0,1200) (primary 11C0); table in the
 *        gap after the first fragment @11C4 = 11E0 11E8 11F0; 11E0 lea ->20D0, ret (a .pdata
 *        root), 11E8 ret, 11F0 ret: a table, 2 new targets
 *   fn8 [1040,1080)  1040 FF E0; @1044 = 1060 1048 1068: 1048 points into the run: no table;
 *        1060 lea ->20E0, ret                                       (must stay unseen)
 * Expected: 3 tables, 8 targets; 33 instructions, 9 from the entry root; 7 indirect;
 * refs 2050/2060/2070 reachable, 2080 and 20D0 not, none at 2090, 20B0, 20C0, 20E0. */
static void put32(uint32_t rva, uint32_t v) { u32(0x400 + rva - 0x1000, v); }
static void putb(uint32_t rva, const uint8_t *b, size_t n) { memcpy(g_file + 0x400 + rva - 0x1000, b, n); }
static void lea_to(uint32_t rva, uint32_t target) {
    uint8_t b[8] = {0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3};
    uint32_t d = target - (rva + 7);
    memcpy(b + 3, &d, 4);
    putb(rva, b, 8);
}

static void switch_tables(void) {
    build(16);
    memset(g_file + 0x400, 0xCC, 0x200);
    static const uint8_t entry[] = {0xE8, 0x7B, 0x00, 0x00, 0x00, 0xC3}, jrax[] = {0xFF, 0xE0}, jrcx[] = {0xFF, 0xE1},
                         ret[] = {0xC3}, lea0[] = {0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00};
    putb(0x1000, entry, sizeof entry);
    putb(0x1080, jrax, 2);
    put32(0x1084, 0x10A0), put32(0x1088, 0x10A8), put32(0x108C, 0x10B0);
    lea_to(0x10A0, 0x2050), lea_to(0x10A8, 0x2060), lea_to(0x10B0, 0x2070);
    putb(0x10C0, jrcx, 2);
    put32(0x10C4, 0x10E0), put32(0x10C8, 0x10E8), put32(0x10CC, 0x10F0);
    lea_to(0x10E0, 0x2080), putb(0x10E8, ret, 1), putb(0x10F0, ret, 1);
    putb(0x1100, jrax, 2);
    put32(0x1104, 0x1120), put32(0x1108, 0x1128), put32(0x110C, 0);
    lea_to(0x1120, 0x2090);
    putb(0x1140, lea0, sizeof lea0), putb(0x1147, jrax, 2);
    put32(0x114C, 0x1141), put32(0x1150, 0x1160), put32(0x1154, 0x1168);
    lea_to(0x1160, 0x20B0);
    static const uint8_t fn5[] = {0x66, 0x90, 0x48, 0xB8, 0xA0, 0x11, 0x00, 0x00, 0x92, 0x11, 0x00, 0x00,
                                  0x94, 0x11, 0x00, 0x00, 0xC0, 0x90, 0x90, 0x90, 0xC3};
    putb(0x1180, fn5, sizeof fn5);
    lea_to(0x11A0, 0x20C0);
    putb(0x1010, jrax, 2);
    put32(0x1014, 0x1120), put32(0x1018, 0x1128), put32(0x101C, 0x1130);
    putb(0x11C0, jrax, 2);
    put32(0x11C4, 0x11E0), put32(0x11C8, 0x11E8), put32(0x11CC, 0x11F0);
    lea_to(0x11E0, 0x20D0), putb(0x11E8, ret, 1), putb(0x11F0, ret, 1);
    putb(0x1040, jrax, 2);
    put32(0x1044, 0x1060), put32(0x1048, 0x1048), put32(0x104C, 0x1068);
    lea_to(0x1060, 0x20E0);
    QS_CHECK(parse() == 0);
    qs_rf_entry rf[9];
    memset(rf, 0, sizeof rf);
    for (int i = 0; i < 5; i++) rf[i].begin = 0x1080u + 0x40u * (uint32_t)i, rf[i].end = rf[i].begin + 0x40u;
    rf[5].begin = 0x1010, rf[5].end = 0x1030;
    rf[6].begin = 0x11C0, rf[6].end = 0x11C2;
    rf[7].begin = 0x11E0, rf[7].end = 0x1200, rf[7].flags = QS_RF_CHAINED, rf[7].primary_begin = 0x11C0;
    rf[8].begin = 0x1040, rf[8].end = 0x1080;
    qs_pe_pdata pd;
    memset(&pd, 0, sizeof pd);
    pd.v = rf;
    pd.n = 9;
    for (int use_asm = 0; use_asm < 2; use_asm++) {
        qs_code_result r;
        QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &pd, use_asm, NULL, &r) == QS_RC_OK);
        QS_CHECK_EQ_U64(r.jump_tables, 3);
        QS_CHECK_EQ_U64(r.jump_targets, 8);
        QS_CHECK_EQ_U64(r.insns, 33);
        QS_CHECK_EQ_U64(r.insns_reachable, 9);
        QS_CHECK_EQ_U64(r.indirect, 7);
        QS_CHECK(r.table_rva[0] == 0x1084 && r.table_rva[1] == 0x10C4 && r.table_rva[2] == 0x11C4);
        uint32_t first;
        static const uint32_t reach_t[] = {0x2050, 0x2060, 0x2070};
        for (int k = 0; k < 3; k++) {
            QS_CHECK(qs_code_refs_in(&r, reach_t[k], 1, &first) == 1);
            QS_CHECK(r.refs[first].kind == QS_CREF_CODE_RIP && r.refs[first].reachable == 1);
        }
        QS_CHECK(qs_code_refs_in(&r, 0x2080, 1, &first) == 1);
        QS_CHECK(r.refs[first].reachable == 0);
        QS_CHECK(qs_code_refs_in(&r, 0x20D0, 1, &first) == 1);
        QS_CHECK(r.refs[first].reachable == 0);
        QS_CHECK(qs_code_refs_in(&r, 0x20C0, 1, &first) == 0); /* table bytes covered by code */
        QS_CHECK(qs_code_refs_in(&r, 0x20E0, 1, &first) == 0); /* a target inside the table */
        QS_CHECK(qs_code_refs_in(&r, 0x2090, 1, &first) == 0); /* two entries are not a table */
        QS_CHECK(qs_code_refs_in(&r, 0x20B0, 1, &first) == 0); /* a target inside an instruction */
        qs_code_free(&r);
    }
    /* without .pdata there are no function ranges, so no tables */
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, NULL, 1, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.jump_tables == 0 && r.insns == 3);
    qs_code_free(&r);
}

/* Hostile .pdata: the parser's budget (1 << 20) of identical entries covering all of .text.
 * The table search must read each byte at most once per round, not once per entry (that would
 * be 2^20 x 128 dwords here, and 2^20 x megabytes in a real file). Same result as one entry. */
static void many_overlapping_fragments(void) {
    build(16);
    memset(g_file + 0x400, 0xCC, 0x200);
    static const uint8_t jrax[] = {0xFF, 0xE0};
    putb(0x1000, jrax, 2);
    put32(0x1004, 0x1020), put32(0x1008, 0x1028), put32(0x100C, 0x1030);
    lea_to(0x1020, 0x2050);
    QS_CHECK(parse() == 0);
    const uint32_t n = 1u << 20;
    qs_rf_entry *rf = (qs_rf_entry *)calloc(n, sizeof *rf);
    QS_CHECK(rf != NULL);
    if (!rf) return;
    for (uint32_t i = 0; i < n; i++) rf[i].begin = 0x1000, rf[i].end = 0x1200;
    qs_pe_pdata pd;
    memset(&pd, 0, sizeof pd);
    pd.v = rf;
    pd.n = n;
    ULONGLONG t0 = GetTickCount64();
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &pd, 1, NULL, &r) == QS_RC_OK);
    ULONGLONG ms = GetTickCount64() - t0;
    printf("    %u overlapping entries: %llu ms\n", n, (unsigned long long)ms);
    QS_CHECK_EQ_U64(r.jump_tables, 1);
    QS_CHECK_EQ_U64(r.jump_targets, 3);
    uint32_t first;
    QS_CHECK(qs_code_refs_in(&r, 0x2050, 1, &first) == 1);
    QS_CHECK(ms < 5000); /* linear: well under a second; quadratic: minutes */
    qs_code_free(&r);
    free(rf);
}

/* SPEC D23: watched immediates. Hand-encoded (Intel SDM operand encodings; each also checked by
 * the Zydis cross-check of the decoder):
 *   1000  E8 1B 00 00 00                 call 1020          entry root
 *   1005  C3
 *   1020  69 C1 42 DB 01 00              imul eax,ecx,121666   imm +2, 4 bytes   reachable
 *   1026  BA 41 DB 01 00                 mov edx,121665        imm +1, 4 bytes   reachable
 *   102B  48 B8 42 DB 01 00 00 00 00 00  mov rax,121666 (imm64) imm +2, 8 bytes  reachable
 *   1035  48 C7 C0 42 DB 01 00           mov rax,121666 (imm32) imm +3, 4 bytes  reachable
 *   103C  6A 42                          push 42h              1-byte immediate: never compared
 *   103E  C3
 *   1040  05 42 DB 01 00                 add eax,121666        .pdata start only: not reachable
 *   1045  E8 42 DB 01 00                 call rel32 = 121666   a displacement, not an operand
 *   104A  C3
 *   1060  BA 42 DB 01 00 C3              mov edx,121666        no root reaches it: not decoded
 *   .data 2000: 42 DB 01 00              data bytes: never compared */
static void watched_immediates(void) {
    build(16);
    memset(g_file + 0x400, 0xCC, 0x200);
    static const uint8_t c1000[] = {0xE8, 0x1B, 0x00, 0x00, 0x00, 0xC3};
    static const uint8_t c1020[] = {0x69, 0xC1, 0x42, 0xDB, 0x01, 0x00, 0xBA, 0x41, 0xDB, 0x01, 0x00,
                                    0x48, 0xB8, 0x42, 0xDB, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x48, 0xC7, 0xC0, 0x42, 0xDB, 0x01, 0x00, 0x6A, 0x42, 0xC3};
    static const uint8_t c1040[] = {0x05, 0x42, 0xDB, 0x01, 0x00, 0xE8, 0x42, 0xDB, 0x01, 0x00, 0xC3};
    static const uint8_t c1060[] = {0xBA, 0x42, 0xDB, 0x01, 0x00, 0xC3};
    putb(0x1000, c1000, sizeof c1000);
    putb(0x1020, c1020, sizeof c1020);
    putb(0x1040, c1040, sizeof c1040);
    putb(0x1060, c1060, sizeof c1060);
    u32(0x600, 121666);
    QS_CHECK(parse() == 0);
    g_rf[0].begin = 0x1040, g_rf[0].end = 0x104B;
    g_pd.n = 1;
    static const uint64_t watch[] = {121665, 121666, 0x42};
    for (int use_asm = 0; use_asm < 2; use_asm++) {
        qs_code_limits lim = qs_code_limits_default();
        lim.imm_watch = watch;
        lim.n_imm_watch = 3;
        qs_code_result r;
        QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, use_asm, &lim, &r) == QS_RC_OK);
        QS_CHECK_EQ_U64(r.n_imms, 5);
        QS_CHECK(!r.imm_budget_hit);
        static const qs_code_imm want[5] = {{0x1020, 1, 1, 6, 2, 4}, {0x1026, 0, 1, 5, 1, 4}, {0x102B, 1, 1, 10, 2, 8},
                                            {0x1035, 1, 1, 7, 3, 4}, {0x1040, 1, 0, 5, 1, 4}};
        for (uint32_t i = 0; i < 5 && i < r.n_imms; i++) {
            const qs_code_imm *h = &r.imms[i];
            QS_CHECK_EQ_U64(h->rva, want[i].rva);
            QS_CHECK_EQ_U64(h->watch, want[i].watch);
            QS_CHECK_EQ_U64(h->reachable, want[i].reachable);
            QS_CHECK_EQ_U64(h->ilen, want[i].ilen);
            QS_CHECK_EQ_U64(h->imm_off, want[i].imm_off);
            QS_CHECK_EQ_U64(h->imm_size, want[i].imm_size);
        }
        qs_code_free(&r);
        QS_CHECK(r.imms == NULL && r.n_imms == 0);
        /* no watch list: nothing recorded, the rest unchanged */
        QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, use_asm, NULL, &r) == QS_RC_OK);
        QS_CHECK_EQ_U64(r.n_imms, 0);
        QS_CHECK_EQ_U64(r.insns, 11); /* 2 + 6 + 3 */
        qs_code_free(&r);
    }
}

/* SPEC D27: decoded bytes per file bin; a file byte two executable sections map counts once */
static void heat_bins(void) {
    uint64_t a[256] = {0}, b[256] = {0}, sa = 0, sb = 0;
    build(16);
    QS_CHECK(parse() == 0);
    qs_code_limits l = qs_code_limits_default();
    l.heat_decoded = a, l.heat_bin_size = 10, l.heat_bins = 256;
    qs_code_result r;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, NULL, 1, &l, &r) == QS_RC_OK);
    for (int i = 0; i < 256; i++) {
        sa += a[i];
        QS_CHECK(a[i] <= 10);
    }
    QS_CHECK(sa == r.decoded_bytes && sa > 0 && a[0x400 / 10] > 0); /* one section: same total */
    qs_code_free(&r);
    /* second executable section over the same file bytes, decoded again from a pdata root */
    build(16);
    section(1, ".alias", 0x2000, 0x400, SC_TEXT);
    QS_CHECK(parse() == 0);
    qs_rf_entry rf = {0};
    rf.begin = 0x2000, rf.end = 0x2006;
    g_pd.v = &rf, g_pd.n = 1;
    l.heat_decoded = b;
    QS_CHECK(qs_code_analyze((qs_buf){g_file, sizeof g_file}, &g_pe, NULL, &g_pd, 1, &l, &r) == QS_RC_OK);
    for (int i = 0; i < 256; i++) sb += b[i];
    QS_CHECK(r.decoded_bytes == 2 * sa); /* per section */
    QS_CHECK(sb == sa && memcmp(a, b, sizeof a) == 0); /* per file byte */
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

/* ---- 32-bit image (SPEC D32): the same file layout with a PE32 header, ImageBase 400000 ----
 *   1000  E8 1B 00 00 00        call 1020                 entry root
 *   1005  C3                    ret
 *   1020  8B 0D 00 20 40 00     mov ecx,[402000]          reloc 1022
 *   1026  FF 24 85 10 20 40 00  jmp [eax*4+402010]        reloc 1029: switch table at 2010
 *   1040  FF 15 20 20 40 00     call [402020]             reloc 1042: import-style slot
 *   1046  C3                    ret
 *   1048  68 60 10 40 00        push 401060               reloc 1049: function pointer
 *   104D  EB F1                 jmp 1040
 *   104F  90                    (nop, starts right after a JMP; data 203C points here)
 *   1050  C3                    ret
 *   1060  BA 28 20 40 00        mov edx,402028            reloc 1061; entered only through the pointer
 *   1065  C3                    ret
 *   1070  33 C0 C3              xor eax,eax / ret         entered only through data 2030
 *   2010  1040, 1048 (relocated table), 2018 not relocated: the table ends there
 *   2030  1070, 2034: 1023 (inside an instruction), 2038: 2010 (a table, not code), 203C: 104F */
static void build32(int with_relocs) {
    build(16);
    uint32_t coff = 0x84, opt = coff + 20;
    memset(g_file + opt, 0, 240 + 0);
    u16(coff, 0x14C);
    u16(opt, 0x10B);
    u32(opt + 16, 0x1000);
    u32(opt + 28, 0x400000); /* ImageBase */
    u32(opt + 32, 0x1000);
    u32(opt + 36, 0x200);
    u32(opt + 56, 0x4000);
    u32(opt + 60, 0x400);
    u32(opt + 92, 16);
    if (with_relocs) u32(opt + 96 + 8 * 5, 0x3000), u32(opt + 96 + 8 * 5 + 4, 20 + 20);
    memset(g_file + 0x400, 0xCC, 0x200);
    memset(g_file + 0x600, 0, 0x400);
    static const uint8_t c1000[] = {0xE8, 0x1B, 0, 0, 0, 0xC3};
    static const uint8_t c1020[] = {0x8B, 0x0D, 0, 0x20, 0x40, 0, 0xFF, 0x24, 0x85, 0x10, 0x20, 0x40, 0};
    static const uint8_t c1040[] = {0xFF, 0x15, 0x20, 0x20, 0x40, 0, 0xC3};
    static const uint8_t c1048[] = {0x68, 0x60, 0x10, 0x40, 0, 0xEB, 0xF1, 0x90, 0xC3};
    static const uint8_t c1060[] = {0xBA, 0x28, 0x20, 0x40, 0, 0xC3};
    static const uint8_t c1070[] = {0x33, 0xC0, 0xC3};
    memcpy(g_file + 0x400, c1000, sizeof c1000);
    memcpy(g_file + 0x420, c1020, sizeof c1020);
    memcpy(g_file + 0x440, c1040, sizeof c1040);
    memcpy(g_file + 0x448, c1048, sizeof c1048);
    memcpy(g_file + 0x460, c1060, sizeof c1060);
    memcpy(g_file + 0x470, c1070, sizeof c1070);
    u32(0x610, 0x401040), u32(0x614, 0x401048);
    u32(0x630, 0x401070), u32(0x634, 0x401023), u32(0x638, 0x402010), u32(0x63C, 0x40104F);
    static const uint16_t r1[] = {0x3022, 0x3029, 0x3042, 0x3049, 0x3061, 0};
    static const uint16_t r2[] = {0x3010, 0x3014, 0x3030, 0x3034, 0x3038, 0x303C};
    u32(0x800, 0x1000), u32(0x804, 20);
    memcpy(g_file + 0x808, r1, sizeof r1);
    u32(0x814, 0x2000), u32(0x818, 20);
    memcpy(g_file + 0x81C, r2, sizeof r2);
}

static int has_ref(const qs_code_result *r, uint32_t target, uint32_t from, uint8_t kind, uint8_t reachable) {
    for (uint32_t i = 0; i < r->n_refs; i++)
        if (r->refs[i].target_rva == target && r->refs[i].from_rva == from && r->refs[i].kind == kind &&
            r->refs[i].reachable == reachable)
            return 1;
    return 0;
}

static void image32(void) {
    build32(1);
    qs_buf f = {g_file, sizeof g_file};
    QS_REQUIRE(qs_pe_parse(f, &g_pe) == QS_RC_OK && g_pe.outcome == QS_PE_VALID);
    qs_code_result r;
    qs_code_limits lim = qs_code_limits_default();
    lim.record_calls = 1;
    QS_REQUIRE(qs_code_analyze(f, &g_pe, NULL, NULL, 1, &lim, &r) == QS_RC_OK);
    QS_CHECK(r.is32 && !r.relocs_stripped && !r.budget_hit);
    QS_CHECK_EQ_U64(r.insns_reachable, 8);  /* 1000 1005 1020 1026 1040 1046 1048 104D */
    QS_CHECK_EQ_U64(r.insns, 14);           /* and 104F 1050, 1060 1065, 1070 1072 */
    QS_CHECK_EQ_U64(r.decoded_bytes, 6 + 13 + 7 + 9 + 6 + 3);
    QS_CHECK_EQ_U64(r.jump_tables, 1);
    QS_CHECK_EQ_U64(r.jump_targets, 2);
    QS_CHECK_EQ_U64(r.relocs_dir64, 11);
    QS_CHECK_EQ_U64(r.n_refs, 5 + 6);
    QS_CHECK(has_ref(&r, 0x2000, 0x1020, QS_CREF_CODE_RIP, 1));
    QS_CHECK(has_ref(&r, 0x2010, 0x1026, QS_CREF_CODE_RIP, 1));
    QS_CHECK(has_ref(&r, 0x2020, 0x1040, QS_CREF_CODE_RIP, 1));
    QS_CHECK(has_ref(&r, 0x1060, 0x1048, QS_CREF_CODE_RIP, 1));
    QS_CHECK(has_ref(&r, 0x2028, 0x1060, QS_CREF_CODE_RIP, 0));
    QS_CHECK(has_ref(&r, 0x1070, 0x2030, QS_CREF_DATA_PTR, 0));
    QS_CHECK(has_ref(&r, 0x1023, 0x2034, QS_CREF_DATA_PTR, 0));
    QS_CHECK(r.n_code_ptrs == 3 && r.code_ptrs[0] == 0x104F && r.code_ptrs[1] == 0x1060 && r.code_ptrs[2] == 0x1070);
    int slot_call = 0;
    for (uint32_t i = 0; i < r.n_calls; i++)
        slot_call += r.calls[i].kind == QS_CCALL_CALL_MEM && r.calls[i].target == 0x2020 && r.calls[i].from == 0x1040;
    QS_CHECK_EQ_U64(slot_call, 1);
    qs_code_free(&r);

    build32(0); /* no relocation table (linked /FIXED): operands and tables still work; words in data that can
                 only be function pointers are followed, but reported as no reference */
    QS_REQUIRE(qs_pe_parse(f, &g_pe) == QS_RC_OK && g_pe.outcome == QS_PE_VALID);
    QS_REQUIRE(qs_code_analyze(f, &g_pe, NULL, NULL, 1, NULL, &r) == QS_RC_OK);
    QS_CHECK(r.is32 && r.relocs_stripped);
    QS_CHECK_EQ_U64(r.insns_reachable, 8);
    QS_CHECK_EQ_U64(r.insns, 14);
    QS_CHECK(r.n_code_ptrs == 3);
    QS_CHECK_EQ_U64(r.jump_targets, 2);
    QS_CHECK_EQ_U64(r.n_refs, 5);
    qs_code_free(&r);
}

QS_TEST_MAIN(QS_T(image32), QS_T(heat_bins), QS_T(descent_and_references), QS_T(without_pdata_only_entry_code), QS_T(budgets),
             QS_T(hostile_relocations), QS_T(hostile_targets), QS_T(switch_tables), QS_T(many_overlapping_fragments),
             QS_T(watched_immediates), QS_T(bad_args))
