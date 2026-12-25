/* SPEC D77: Mach-O headers, symbols, layout, function list, universal files. */
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/code.h"
#include "qs/elf_code.h"
#include "qs/macho.h"
#include "qs_test.h"

static void le(uint8_t *p, uint64_t v, int n) { for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void be(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i)); }

/* 0 header, 0x20 commands, 0x400 code, 0x440 data, 0x480 function starts, 0x490 symbols, 0x500 names, 0x560 signature */
enum { FLEN = 0x580, CODE = 0x400 };
#define BASE UINT64_C(0x100000000)
static const uint8_t TEXT[] = {
    /* 00 main: mov eax,111111; ret */ 0xB8, 0x07, 0xB2, 0x01, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    /* 10 listed only: mov ecx,222222; ret */ 0xB9, 0x0E, 0x64, 0x03, 0x00, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
    /* 20 exported: mov edx,333333; ret */ 0xBA, 0x15, 0x16, 0x05, 0x00, 0xC3, 0xCC, 0xCC};

static uint32_t mk(uint8_t *b, uint32_t cpu) { /* returns the end of the commands */
    memset(b, 0, FLEN);
    le(b, 0xFEEDFACF, 4), le(b + 4, cpu, 4), le(b + 12, 2, 4), le(b + 16, 7, 4);
    uint8_t *c = b + 0x20;
    le(c, 0x19, 4), le(c + 4, 72, 4), memcpy(c + 8, "__PAGEZERO", 10), le(c + 32, BASE, 8), c += 72;
    le(c, 0x19, 4), le(c + 4, 72 + 3 * 80, 4), memcpy(c + 8, "__TEXT", 6), le(c + 24, BASE, 8), le(c + 32, 0x1000, 8), le(c + 48, FLEN, 8), le(c + 60, 5, 4), le(c + 64, 3, 4);
    static const struct { uint32_t at, n, flags; } S[3] = {{CODE, sizeof TEXT, 0x80000400}, {0x440, 0x20, 0}, {0x800, 0x100, 1}};
    for (int i = 0; i < 3; i++) {
        uint8_t *s = c + 72 + 80 * i;
        memcpy(s, "__sect", 6), le(s + 32, BASE + S[i].at, 8), le(s + 40, S[i].n, 8), le(s + 48, i == 2 ? 0 : S[i].at, 4), le(s + 64, S[i].flags, 4);
    }
    c += 72 + 3 * 80;
    le(c, 2, 4), le(c + 4, 24, 4), le(c + 8, 0x490, 4), le(c + 12, 7, 4), le(c + 16, 0x500, 4), le(c + 20, 0x40, 4), c += 24;
    le(c, 0x26, 4), le(c + 4, 16, 4), le(c + 8, 0x480, 4), le(c + 12, 8, 4), c += 16;
    le(c, 0x1D, 4), le(c + 4, 16, 4), le(c + 8, 0x560, 4), le(c + 12, 0x20, 4), c += 16;
    le(c, 0x80000028, 4), le(c + 4, 24, 4), le(c + 8, CODE, 8), c += 24;
    le(c, 0x2C, 4), le(c + 4, 24, 4), c += 24; /* not encrypted: cryptid 0 */
    uint32_t end = (uint32_t)(c - b);
    le(b + 20, end - 0x20, 4);
    memcpy(b + CODE, TEXT, sizeof TEXT);
    static const uint8_t START[] = {0x80, 0x08, 0x10, 0}; /* 0x400, then 0x10 further; the function at 0x20 is known by its name only */
    memcpy(b + 0x480, START, sizeof START);
    /* wanted, exported, private to the library, local, data, common variable, debugger entry */
    static const struct { uint8_t type, sect; uint32_t name, val; } Y[7] = {{1, 0, 1, 0}, {0xF, 1, 12, 0x420}, {0x1F, 1, 22, 0x410}, {0xE, 1, 30, 0x400}, {0xF, 2, 40, 0x440}, {1, 0, 40, 8}, {0x24, 1, 12, 0x400}};
    for (int i = 0; i < 7; i++) {
        uint8_t *s = b + 0x490 + 16 * i;
        le(s, Y[i].name, 4), s[4] = Y[i].type, s[5] = Y[i].sect, le(s + 8, Y[i].val ? (i == 5 ? 0 : BASE) + Y[i].val : 0, 8);
    }
    memcpy(b + 0x501, "_RSA_sign", 9), memcpy(b + 0x50C, "_exported", 9), memcpy(b + 0x516, "hidden", 6), memcpy(b + 0x51E, "_main", 5), memcpy(b + 0x528, "_data", 5);
    return end;
}

static void fields(void) {
    uint8_t b[FLEN];
    mk(b, QS_MACHO_CPU_X86_64);
    qs_buf f = {b, FLEN};
    static qs_macho m;
    QS_REQUIRE(qs_macho_parse(f, &m) == QS_MACHO_OK);
    QS_CHECK(m.is64 && m.base == BASE && m.n_sections == 3 && !m.partial && !m.encrypted && m.entry == CODE && m.has_symbols);
    QS_CHECK(m.n_named == 3 && m.n_wanted == 1 && m.sig_off == 0x560 && m.sig_len == 0x20);
    static const struct { int kind, global; const char *name; } W[7] = {{2, 1, "RSA_sign"}, {1, 1, "exported"}, {1, 0, "hidden"}, {1, 0, "main"}, {0, 0, ""}, {0, 0, ""}, {0, 0, ""}};
    for (uint32_t i = 0; i < 8; i++) {
        const uint8_t *s;
        uint32_t n;
        uint64_t off, addr;
        int g, k = qs_macho_symbol(f, &m, i, &s, &n, &off, &addr, &g);
        if (i == 7) { QS_CHECK(k == 0); break; }
        QS_CHECK(k == W[i].kind);
        if (k) QS_CHECK(n == strlen(W[i].name) && memcmp(s, W[i].name, n) == 0 && g == W[i].global && off == 0x490 + 16 * i);
    }
    /* the encrypted mark, a big-endian file, a Java class, a 32-bit header that is cut */
    uint32_t end = mk(b, QS_MACHO_CPU_X86_64);
    le(b + end - 8, 1, 4);
    QS_CHECK(qs_macho_parse(f, &m) == QS_MACHO_OK && m.encrypted);
    be(b, 0xFEEDFACF);
    QS_CHECK(qs_macho_parse(f, &m) == QS_MACHO_UNSUPPORTED);
    be(b, 0xCAFEBABE);
    QS_CHECK(qs_macho_parse(f, &m) == QS_MACHO_NO);
    le(b, 0xFEEDFACE, 4);
    QS_CHECK(qs_macho_parse((qs_buf){b, 31}, &m) == QS_MACHO_UNSUPPORTED);
}

static void code(void) {
    uint8_t b[FLEN];
    static qs_macho m;
    qs_buf f = {b, FLEN};
    for (int arm = 0; arm < 2; arm++) {
        mk(b, arm ? QS_MACHO_CPU_ARM64 : QS_MACHO_CPU_X86_64);
        QS_REQUIRE(qs_macho_parse(f, &m) == QS_MACHO_OK);
        qs_elf e;
        memset(&e, 0, sizeof e);
        e.mac = &m, e.is64 = 1, e.dyn.n = e.sym.n = m.n_sym;
        qs_pe pe;
        qs_elf_code c;
        QS_REQUIRE(qs_elf_code_open(f, &e, &pe, &c) == 1);
        QS_CHECK(pe.machine == (arm ? QS_PE_MACHINE_ARM64 : QS_PE_MACHINE_AMD64) && pe.num_sections == 2 && pe.entry_rva == CODE);
        QS_CHECK(c.unwind_table && c.funcs.n == 3 && c.n_roots == 1 && c.roots[0] == 0x420);
        if (c.funcs.n == 3) QS_CHECK(c.funcs.v[0].begin == 0x400 && c.funcs.v[0].end == 0x410 && c.funcs.v[1].begin == 0x410 && c.funcs.v[2].begin == 0x420);
        const uint8_t *s;
        uint32_t n;
        uint64_t off;
        QS_CHECK(qs_elf_symbol(f, &e, &e.dyn, 0, &s, &n, &off) == 2 && qs_elf_symbol(f, &e, &e.sym, 0, &s, &n, &off) == 0);
        QS_CHECK(qs_elf_symbol(f, &e, &e.dyn, 1, &s, &n, &off) == 1 && qs_elf_symbol(f, &e, &e.sym, 1, &s, &n, &off) == 0);
        QS_CHECK(qs_elf_symbol(f, &e, &e.dyn, 2, &s, &n, &off) == 0 && qs_elf_symbol(f, &e, &e.sym, 2, &s, &n, &off) == 1);
        if (!arm)
            for (int use_asm = 0; use_asm < 2; use_asm++) {
                static const uint64_t W[3] = {111111, 222222, 333333};
                qs_code_limits lim = qs_code_limits_default();
                lim.imm_watch = W, lim.n_imm_watch = 3;
                lim.roots = c.roots, lim.n_roots = c.n_roots;
                qs_code_result r;
                memset(&r, 0, sizeof r);
                QS_REQUIRE(qs_code_analyze(f, &pe, NULL, &c.funcs, use_asm, &lim, &r) == QS_RC_OK);
                QS_CHECK(r.n_imms == 3);
                qs_code_free(&r);
            }
        qs_elf_code_free(&c);
    }
}

/* shapes that have no usable layout, and symbols that are none */
static void odd(void) {
    uint8_t b[FLEN];
    static qs_macho m;
    static qs_pe pe;
    qs_buf f = {b, FLEN};
    const uint32_t S0 = 0x20 + 72 + 72; /* the first section's header */
    for (int i = 0; i < 6; i++) {
        mk(b, QS_MACHO_CPU_X86_64);
        if (i == 1) le(b + S0 + 80 + 32, BASE + CODE + 8, 8);  /* overlaps the code */
        if (i == 2) le(b + S0 + 80 + 32, BASE - 0x100, 8);     /* before the image */
        if (i == 3) le(b + S0 + 80 + 32, BASE + 0xFFFF0001, 8); /* too far */
        if (i == 4) le(b + S0 + 64, 0, 4);                     /* no code */
        if (i == 5) le(b + S0 + 48, FLEN - 4, 4);              /* the code is cut: then there is none */
        QS_REQUIRE(qs_macho_parse(f, &m) == QS_MACHO_OK);
        QS_CHECK(qs_macho_layout(f, &m, &pe) == (i == 0) && m.partial == (i == 5));
    }
    mk(b, QS_MACHO_CPU_X86_64);
    b[0x490 + 16 * 3 + 4] = 0x2E;                                               /* a debugger entry with the bits of a symbol */
    le(b + 0x490 + 16 * 2, 0x60, 4), memcpy(b + 0x560, "_late", 6);             /* a name behind the names */
    QS_REQUIRE(qs_macho_parse(f, &m) == QS_MACHO_OK);
    QS_CHECK(m.n_named == 1 && m.n_wanted == 1);
    /* more sections than are kept */
    const uint32_t n = QS_MACHO_MAX_SECTIONS + 1, len = 32 + 72 + n * 80;
    uint8_t *big = (uint8_t *)calloc(len, 1);
    QS_REQUIRE(big != NULL);
    le(big, 0xFEEDFACF, 4), le(big + 4, QS_MACHO_CPU_ARM64, 4), le(big + 16, 1, 4), le(big + 20, len - 32, 4);
    le(big + 32, 0x19, 4), le(big + 36, len - 32, 4), le(big + 32 + 64, n, 4);
    QS_CHECK(qs_macho_parse((qs_buf){big, len}, &m) == QS_MACHO_OK && m.n_sections == QS_MACHO_MAX_SECTIONS && m.partial);
    free(big);
    /* universal files: two parts for one processor, a part that covers the header */
    static uint8_t fat[48 + 64];
    be(fat, 0xCAFEBABE), be(fat + 4, 2);
    for (int i = 0; i < 2; i++) be(fat + 8 + 20 * i, QS_MACHO_CPU_X86_64), be(fat + 16 + 20 * i, 48), be(fat + 20 + 20 * i, 64);
    qs_zip z;
    f = (qs_buf){fat, sizeof fat};
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.n == 2 && !z.damaged && memcmp(qs_zip_name(f, &z, 1), "x86_64-1", 9) == 0);
    qs_zip_free(&z);
    be(fat + 16, 47);
    QS_REQUIRE(qs_zip_open(f, &z) == QS_RC_OK);
    QS_CHECK(z.n == 1 && z.damaged);
    qs_zip_free(&z);
}

/* no file, however cut or changed, makes the reader leave the buffer (it ends at a page that cannot be read) */
static void hostile(void) {
    qs_gp_region g;
    uint8_t *q;
    QS_REQUIRE(qs_gp_alloc(sizeof(uint8_t[8 + 2 * 20 + FLEN]), &g) == 0);
    static qs_macho m;
    static qs_pe pe;
    static uint8_t b[FLEN], fat[8 + 2 * 20 + FLEN];
    uint32_t end = mk(b, QS_MACHO_CPU_X86_64);
    static const uint8_t V[] = {0, 1, 0x7F, 0x80, 0xFF};
    for (uint32_t at = 0; at < end * (uint32_t)sizeof V + FLEN; at++) {
        uint32_t len = at < end * sizeof V ? FLEN : at - end * (uint32_t)sizeof V;
        q = qs_gp_trailing(&g, len);
        memcpy(q, b, len);
        if (len == FLEN) q[at / sizeof V] = V[at % sizeof V];
        qs_buf f = {q, len};
        if (qs_macho_parse(f, &m) == QS_MACHO_OK) {
            qs_elf e;
            memset(&e, 0, sizeof e);
            e.mac = &m, e.is64 = m.is64, e.dyn.n = e.sym.n = m.n_sym;
            qs_elf_code c;
            if (qs_elf_code_open(f, &e, &pe, &c) == 1) {
                for (uint32_t i = 0; i < pe.num_sections; i++) QS_CHECK(qs_range_ok(len, pe.sections[i].file_lo, pe.sections[i].backed));
                qs_elf_code_free(&c);
            }
        }
    }
    memset(fat, 0, sizeof fat);
    be(fat, 0xCAFEBABE), be(fat + 4, 2);
    be(fat + 8, QS_MACHO_CPU_X86_64), be(fat + 16, 48), be(fat + 20, FLEN), be(fat + 28, QS_MACHO_CPU_ARM64), be(fat + 32, 0x80000002), be(fat + 36, 48), be(fat + 40, 0x500);
    memcpy(fat + 48, b, FLEN);
    qs_zip z;
    QS_REQUIRE(qs_zip_is((qs_buf){fat, sizeof fat}) && qs_zip_open((qs_buf){fat, sizeof fat}, &z) == QS_RC_OK);
    QS_CHECK(z.format == QS_AF_UNIVERSAL && z.n == 2 && z.files == 2 && !z.damaged);
    QS_CHECK(z.n == 2 && memcmp(qs_zip_name((qs_buf){fat, sizeof fat}, &z, 0), "x86_64", 7) == 0 && memcmp(qs_zip_name((qs_buf){fat, sizeof fat}, &z, 1), "arm64e", 7) == 0);
    uint8_t *o;
    uint64_t n;
    QS_CHECK(qs_zip_extract((qs_buf){fat, sizeof fat}, &z, 0, &o, &n) == QS_RC_OK && n == FLEN && memcmp(o, b, FLEN) == 0);
    free(o);
    qs_zip_free(&z);
    for (uint32_t len = 8; len < sizeof fat; len++) {
        q = qs_gp_trailing(&g, len);
        memcpy(q, fat, len);
        QS_REQUIRE(qs_zip_open((qs_buf){q, len}, &z) == QS_RC_OK);
        QS_CHECK(z.damaged);
        qs_zip_free(&z);
    }
    qs_gp_free(&g);
    be(fat + 4, 52); /* Java 8 */
    QS_CHECK(!qs_macho_universal(fat, sizeof fat));
}

QS_TEST_MAIN(QS_T(fields), QS_T(code), QS_T(odd), QS_T(hostile))
