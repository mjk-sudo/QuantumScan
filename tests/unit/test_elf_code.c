/* SPEC D69: layout, function list and code of x86-64 ELF files. */
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/code.h"
#include "qs/elf_code.h"
#include "qs_test.h"

static void le(uint8_t *p, uint64_t v, int n) { for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/* File: 0 headers, 0x40 program headers, 0x200 .eh_frame_hdr, 0x240 unwind records, 0x280 symbols, 0x300 strings, 0x340 section
 * table, 0x400 code. Addresses: BASE + file offset for the first segment, BASE + 0x1000 + offset for the code segment. */
#define BASE UINT64_C(0x400000)
#define CODE 0x1400u /* RVA of the code */
enum { FLEN = 0x480, PH = 0x40 };
static const uint8_t TEXT[] = {
    /* 00 start: lea rdi,[rip+main]; call helper; ret */ 0x48, 0x8D, 0x3D, 0x0E, 0, 0, 0, 0xE8, 0x04, 0, 0, 0, 0xC3, 0xCC, 0xCC, 0xCC,
    /* 10 helper: xor eax,eax; ret; pad */ 0x31, 0xC0, 0xC3, 0xCC, 0xCC,
    /* 15 main: mov eax,111111; ret; pad */ 0xB8, 0x07, 0xB2, 0x01, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    /* 20 listed: jmp rax; then a case only the table knows: mov ecx,222222; ret */ 0xFF, 0xE0, 0xB9, 0x0E, 0x64, 0x03, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    /* 30 exported: mov edx,333333; ret; pad */ 0xBA, 0x15, 0x16, 0x05, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    /* 40 nobody knows this: mov ebx,444444; ret */ 0xBB, 0x1C, 0xC8, 0x06, 0x00, 0xC3};

static void ph(uint8_t *b, int i, uint32_t type, uint32_t fl, uint64_t off, uint64_t va, uint64_t fs, uint64_t ms) {
    uint8_t *p = b + PH + 56 * i;
    le(p, type, 4), le(p + 4, fl, 4), le(p + 8, off, 8), le(p + 16, va, 8), le(p + 32, fs, 8), le(p + 40, ms, 8);
}

static void mk(uint8_t *b) {
    memset(b, 0, FLEN);
    memcpy(b, "\x7f" "ELF", 4);
    b[4] = 2, b[5] = 1, le(b + 18, 62, 2);
    le(b + 24, BASE + CODE, 8), le(b + 32, PH, 8), le(b + 40, 0x340, 8);
    le(b + 54, 56, 2), le(b + 56, 3, 2), le(b + 58, 64, 2), le(b + 60, 3, 2);
    ph(b, 0, 1, 4, 0, BASE, 0x400, 0x400);
    ph(b, 1, 0x6474E550, 4, 0x200, BASE + 0x200, 0x20, 0x20);
    ph(b, 2, 1, 5, 0x400, BASE + CODE, FLEN - 0x400, 0x100);
    /* unwind table: two functions, start and listed; records at 0x240 and 0x260 */
    b[0x200] = 1, b[0x201] = 0x1B, b[0x202] = 0x03, b[0x203] = 0x3B, le(b + 0x208, 2, 4);
    static const struct { uint32_t code, len, rec; } F[2] = {{0x00, 13, 0x240}, {0x20, 8, 0x260}};
    for (int i = 0; i < 2; i++) {
        le(b + 0x20C + 8 * i, CODE + F[i].code - 0x200, 4), le(b + 0x210 + 8 * i, F[i].rec - 0x200, 4);
        le(b + F[i].rec, 0x14, 4), le(b + F[i].rec + 4, 0x18, 4);
        le(b + F[i].rec + 8, CODE + F[i].code - (F[i].rec + 8), 4), le(b + F[i].rec + 12, F[i].len, 4);
    }
    /* .dynsym: null, exported (a function here), an import, a data object at a code address */
    static const struct { uint8_t info; uint16_t sec; uint32_t at, size; } Y[4] = {{0, 0, 0, 0}, {0x12, 1, 0x30, 6}, {0x12, 0, 0, 0}, {0x11, 1, 0x40, 6}};
    for (int i = 0; i < 4; i++) {
        uint8_t *s = b + 0x280 + 24 * i;
        le(s, 1, 4), s[4] = Y[i].info, le(s + 6, Y[i].sec, 2);
        if (Y[i].sec) le(s + 8, BASE + CODE + Y[i].at, 8), le(s + 16, Y[i].size, 8);
    }
    memcpy(b + 0x300, "\0f", 3);
    uint8_t *s = b + 0x340 + 64, *t = s + 64;
    le(s + 4, 11, 4), le(s + 24, 0x280, 8), le(s + 32, 96, 8), le(s + 40, 2, 4), le(s + 56, 24, 8);
    le(t + 4, 3, 4), le(t + 24, 0x300, 8), le(t + 32, 3, 8);
    memset(b + 0x400, 0xCC, FLEN - 0x400);
    memcpy(b + 0x400, TEXT, sizeof TEXT);
}

static int open_it(qs_buf f, qs_pe *pe, qs_elf_code *c) {
    qs_elf e;
    memset(c, 0, sizeof *c);
    return qs_elf_parse(f, &e) == QS_ELF_OK ? qs_elf_code_open(f, &e, pe, c) : 0;
}

/* the watched values that the decoder meets, as bits */
static unsigned met(qs_buf f, const qs_pe *pe, const qs_elf_code *c, int use_asm, qs_code_result *out) {
    static const uint64_t W[4] = {111111, 222222, 333333, 444444};
    qs_code_limits l = qs_code_limits_default();
    l.imm_watch = W, l.n_imm_watch = 4, l.find_bignum = 1, l.roots = c->roots, l.n_roots = c->n_roots, l.follow_addresses = 1;
    QS_CHECK(qs_code_analyze(f, pe, NULL, &c->funcs, use_asm, &l, out) == QS_RC_OK);
    unsigned m = 0;
    for (uint32_t i = 0; i < out->n_imms; i++) m |= 1u << (out->imms[i].watch + (out->imms[i].reachable ? 4 : 0));
    return m;
}

static void layout_and_code(void) {
    uint8_t b[FLEN];
    mk(b);
    qs_buf f = {b, FLEN};
    qs_pe pe;
    qs_elf_code c;
#ifdef QS_TEST_OUT_DIR
    FILE *fp;
    if (fopen_s(&fp, QS_TEST_OUT_DIR "/other_elf_code.bin", "wb") == 0 && fp) fwrite(b, 1, FLEN, fp), fclose(fp); /* fuzz seeds */
#endif
    QS_REQUIRE(open_it(f, &pe, &c) == 1);
    QS_CHECK(pe.num_sections == 2 && pe.entry_rva == CODE && pe.image_base == BASE);
    QS_CHECK(pe.sections[1].va == CODE && pe.sections[1].backed == FLEN - 0x400 && pe.sections[1].vext == 0x100 && pe.sections[1].file_lo == 0x400);
    QS_CHECK(!(pe.sections[0].characteristics & 0x20000000u) && (pe.sections[1].characteristics & 0x20000000u));
    QS_REQUIRE(c.funcs.n == 3 && c.n_roots == 1 && c.unwind_table);
    QS_CHECK(c.funcs.v[0].begin == CODE && c.funcs.v[0].end == CODE + 13);
    QS_CHECK(c.funcs.v[1].begin == CODE + 0x20 && c.funcs.v[1].end == CODE + 0x28);
    QS_CHECK(c.funcs.v[2].begin == CODE + 0x30 && c.funcs.v[2].end == CODE + 0x36 && c.roots[0] == CODE + 0x30);
    for (int a = 0; a < 2; a++) {
        qs_code_result r;
        /* main (address taken) and exported from the roots; the switch case from the function list; the unknown bytes not at all */
        QS_CHECK(met(f, &pe, &c, a, &r) == (1u << 4 | 1u << 6 | 1u << 1));
        QS_CHECK(r.code_bytes == FLEN - 0x400 && r.indirect == 1);
        qs_code_free(&r);
    }
    qs_elf_code_free(&c);
}

/* one field changed: what must still work, and what must be refused */
static void changed(void) {
    uint8_t b[FLEN];
    qs_buf f = {b, FLEN};
    qs_pe pe;
    qs_elf_code c;
#define SHAPE(expr, want) do { mk(b); expr; QS_CHECK(open_it(f, &pe, &c) == (want)); } while (0)
    SHAPE(le(b + 18, 183, 2), 1);                    /* ARM64 (D78) */
    SHAPE(le(b + 18, 243, 2), 0);                    /* RISC-V */
    SHAPE(le(b + 54, 32, 2), 0);                     /* odd program header size */
    SHAPE(le(b + 32, FLEN - 100, 8), 0);             /* headers past the end */
    SHAPE(le(b + PH + 112 + 4, 4, 4), 0);            /* nothing executable */
    SHAPE(le(b + PH + 112 + 32, FLEN, 8), 0);        /* more file bytes than memory bytes */
    SHAPE(le(b + PH + 112 + 8, 0x401, 8), 0);        /* segment runs past the end of the file */
    SHAPE(le(b + PH + 112 + 16, BASE + 0x100, 8), 0); /* segments overlap */
    SHAPE(le(b + PH + 112 + 16, BASE - 0x1000, 8), 0); /* below the first one */
    SHAPE(le(b + PH + 112 + 16, BASE + UINT64_C(0x100000000), 8), 0);
    SHAPE(le(b + 24, 0x10, 8), 1); /* no entry point inside the code: not fatal */
    QS_CHECK(pe.entry_rva == 0); qs_elf_code_free(&c);
    SHAPE(le(b + 24, BASE + 0x300, 8), 1); /* an entry point in the data segment */
    QS_CHECK(pe.entry_rva == 0); qs_elf_code_free(&c);
    SHAPE(le(b + PH + 112 + 40, 0x40, 8), 0); /* fewer memory bytes than file bytes */
    SHAPE(le(b + PH + 16, BASE + 0x10, 8), 1); /* addresses count from the page, as the loader maps them */
    QS_CHECK(pe.image_base == BASE && pe.entry_rva == CODE); qs_elf_code_free(&c);
    SHAPE((ph(b, 1, 1, 4, 0, 0, 0, 0)), 1); /* an empty segment does not count */
    QS_CHECK(pe.num_sections == 2); qs_elf_code_free(&c);
    SHAPE(le(b + 0x280 + 48 + 8, BASE + CODE + 0x10, 8), 1); /* an imported function's stub address is no function here */
    QS_CHECK(c.funcs.n == 3 && c.n_roots == 1); qs_elf_code_free(&c);
    SHAPE(le(b + 0x280 + 24 + 16, 0x10000, 8), 1); /* a symbol longer than the segment */
    QS_CHECK(c.funcs.v[2].end == CODE + 0x31); qs_elf_code_free(&c);
    SHAPE(b[0x340 + 64 + 4] = 2, 1); /* .symtab: known here, but not callable from outside */
    QS_CHECK(c.funcs.n == 3 && c.n_roots == 0); qs_elf_code_free(&c);
    static const int BAD[][2] = {{0x200, 2}, {0x201, 0x03}, {0x202, 0x04}, {0x203, 0x1B}, {0x20B, 0x7F}, {0x20A, 0x01}};
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) { /* a table that cannot be read: the symbols remain */
        SHAPE(b[BAD[i][0]] = (uint8_t)BAD[i][1], 1);
        QS_CHECK(!c.unwind_table && c.funcs.n == 1 && c.n_roots == 1); qs_elf_code_free(&c);
    }
    SHAPE(b[0x268]++, 1); /* a record that belongs to another function: its length is not taken */
    QS_CHECK(c.funcs.n == 3 && c.funcs.v[1].end == CODE + 0x21); qs_elf_code_free(&c);
    SHAPE(le(b + 0x26C, 0x1000, 4), 1); /* longer than the segment */
    QS_CHECK(c.funcs.v[1].end == CODE + 0x21); qs_elf_code_free(&c);
    SHAPE(le(b + 0x20C, 0x10, 4), 1); /* a start in the data segment */
    QS_CHECK(c.funcs.n == 2); qs_elf_code_free(&c);
    SHAPE(le(b + 0x280 + 24 + 8, BASE + CODE, 8), 1); /* the symbol names a function of the table: one entry, the longer range */
    QS_CHECK(c.funcs.n == 2 && c.funcs.v[0].end == CODE + 13); qs_elf_code_free(&c);
}

static void walk(qs_buf f) {
    qs_pe pe;
    qs_elf_code c;
    if (open_it(f, &pe, &c) == 1) {
        qs_code_result r;
        (void)met(f, &pe, &c, 0, &r);
        QS_CHECK(r.decoded_bytes <= r.code_bytes);
        qs_code_free(&r);
        qs_elf_code_free(&c);
    }
}

/* every cut, and every byte set to extreme values, right against an unreadable page */
static void hostile(void) {
    uint8_t b[FLEN];
    static const uint8_t V[] = {0, 1, 0x7F, 0x80, 0xFF};
    mk(b);
    qs_gp_region g;
    QS_REQUIRE(qs_gp_alloc(FLEN, &g) == 0);
    for (size_t c = 0; c <= FLEN; c++) {
        uint8_t *p = qs_gp_trailing(&g, c);
        memcpy(p, b, c);
        walk((qs_buf){p, c});
    }
    uint8_t *p = qs_gp_trailing(&g, FLEN);
    memcpy(p, b, FLEN);
    for (size_t i = 0; i < FLEN; i++)
        for (size_t v = 0; v < sizeof V; v++) p[i] = V[v], walk((qs_buf){p, FLEN}), p[i] = b[i];
    qs_gp_free(&g);
}

QS_TEST_MAIN(QS_T(layout_and_code), QS_T(changed), QS_T(hostile))
