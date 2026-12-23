/* Unpacking by emulation (SPEC D39). The packed files are built here from hand-assembled stubs; no
 * real packed program is stored. The arithmetic of the interpreter is compared with the real CPU by
 * tools/emucheck; this file covers control flow, the imitated Windows calls and the rebuilt file. */
#include "qs_test.h"
#include "emu/cpu.h"
#include "qs/analyze.h"
#include "qs/emu.h"
#include "qs/pe_tables.h"
#include "qs/report_check.h"
#include "qs/sigdb.h"

#include <stdlib.h>
#include <string.h>

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v), w16(p + 2, v >> 16); }
static uint32_t r32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd(const uint8_t *p, uint32_t w) { return w == 8 ? r32(p) | (uint64_t)r32(p + 4) << 32 : r32(p); }

/* ---- a packed file: .a 1000 (the program, XORed), .b 3000 (stub, imports, strings) ---- */

typedef struct opt {
    int is64, two, callback, ordinal, stripped, ret, dll, clr;
    int self;             /* the stub also patches one of its own bytes and a header byte */
    int heap;             /* the stub writes code into the memory it allocated and jumps there */
    int bad_reloc;        /* the file's relocation block is longer than its directory */
    int long_name;
    uint32_t size;        /* for VirtualAlloc; 0 = 2000 */
    const char *api;      /* third import, called once by the stub; called twice; results at 11C0 */
    uint32_t args;
    const uint8_t *first; /* bytes that replace the stub's start */
    uint32_t n_first;
    int tls;              /* two TLS callbacks: one writes a marker, one cannot be called */
    int own;              /* x86: the stub opens and reads its own file */
    uint32_t fill;        /* the stub writes this many bytes at 1400 */
} opt;

#define PLAIN 0x400u
#define F_LEN 0x1000u
static uint8_t g_im[0x4000], g_plain[PLAIN], g_f[F_LEN + 0x40];
typedef struct as { uint32_t at, bx; int is64; } as;

static void eb(as *a, const void *s, uint32_t n) { memcpy(g_im + a->at, s, n), a->at += n; }
static void e4(as *a, uint32_t v) { w32(g_im + a->at, v), a->at += 4; }
static void base_reg(as *a) { /* x86: EBX = address of the POP */
    if (!a->is64) eb(a, "\xE8\0\0\0\0", 5), a->bx = a->at, eb(a, "\x5B", 1);
}
static void mref(as *a, uint8_t op, uint32_t reg, uint32_t rva) { /* op reg, [rva]; 64-bit operands on x64 */
    uint8_t b[3] = {0x48, op, (uint8_t)((a->is64 ? 5u : 0x83u) | reg << 3)};
    if (a->is64) eb(a, b, 3), e4(a, rva - (a->at + 4));
    else eb(a, b + 1, 2), e4(a, rva - a->bx);
}
static void rel(as *a, const char *op, uint32_t rva) { eb(a, op, 1), e4(a, rva - (a->at + 4)); }
static void xor_loop(as *a, uint32_t rva, uint32_t n, uint8_t key) {
    mref(a, 0x8D, 6, rva);
    eb(a, "\xB9", 1), e4(a, n);
    uint8_t x[3] = {0x80, 0x36, key};
    eb(a, x, 3);
    if (a->is64) eb(a, "\x48\xFF\xC6\xFF\xC9\x75\xF6", 7);
    else eb(a, "\x46\x49\x75\xF9", 4);
}

static void resolve(as *a, uint32_t dll, uint32_t fn, uint32_t slot) { /* slot = GetProcAddress(LoadLibraryA(dll), fn) */
    uint32_t w = a->is64 ? 8 : 4;
    if (a->is64) {
        mref(a, 0x8D, 1, dll), mref(a, 0xFF, 2, 0x3400);
        eb(a, "\x48\x89\xC1", 3);
        if (fn < 0x1000) eb(a, "\xBA", 1), e4(a, fn);
        else mref(a, 0x8D, 2, fn);
    } else {
        mref(a, 0x8D, 0, dll), eb(a, "\x50", 1), mref(a, 0xFF, 2, 0x3400);
        if (fn < 0x1000) eb(a, "\x68", 1), e4(a, fn);
        else mref(a, 0x8D, 1, fn), eb(a, "\x51", 1);
        eb(a, "\x50", 1);
    }
    mref(a, 0xFF, 2, 0x3400 + w);
    mref(a, 0x89, 0, slot);
}

static uint32_t build(const opt *o) {
    uint32_t w = o->is64 ? 8 : 4;
    memset(g_im, 0, sizeof g_im), memset(g_f, 0, sizeof g_f);
    /* the program */
    as p = {0x1010, 0, o->is64};
    base_reg(&p);
    if (o->two) {
        xor_loop(&p, 0x1200, 0x40, 0x33);
        rel(&p, "\xE9", 0x1200);
        p.at = 0x1200;
        base_reg(&p);
    }
    mref(&p, 0xFF, 2, 0x3400 + 3 * w); /* a call of its own that comes back */
    rel(&p, "\xE8", 0x33F0);          /* and one into the stub's section */
    mref(&p, 0xFF, 2, 0x1180);                     /* the import the stub resolved: not imitated */
    if (o->two) for (uint32_t i = 0; i < 0x40; i++) g_im[0x1200 + i] ^= 0x33;
    g_im[0x1040] = 0xC3;
    memcpy(g_im + 0x107F, "\0RSA", 5);
    w32(g_im + 0x1100, 0x1080); /* RVA; the stub adds the base */
    memcpy(g_plain, g_im + 0x1000, PLAIN);
    for (uint32_t i = 0; i < PLAIN; i++) g_im[0x1000 + i] ^= 0x5A;
    /* the stub */
    as s = {0x3000, 0, o->is64};
    if (o->first) eb(&s, o->first, o->n_first);
    base_reg(&s);
    xor_loop(&s, 0x1000, PLAIN, 0x5A);
    if (o->is64) eb(&s, "\x48\x83\xEC\x28", 4);
    resolve(&s, 0x3540, o->ordinal ? 7 : 0x3550, 0x1180);
    resolve(&s, 0x35C0, 0x35E0, 0x1180 + w);
    resolve(&s, 0x35D0, 0x35E0, 0x1180 + 2 * w); /* the first DLL again, under another spelling */
    uint32_t size = o->size ? o->size : 0x2000;
    for (uint32_t k = 0; o->api && k < 2; k++) {
        if (o->is64) eb(&s, "\x31\xC9\xBA", 3), e4(&s, size), eb(&s, "\x4D\x31\xC9", 3); /* rcx 0, edx size, r9 0 */
        else
            for (uint32_t i = o->args; i-- > 0;) eb(&s, "\x68", 1), e4(&s, i == 1 ? size : 0);
        mref(&s, 0xFF, 2, 0x3400 + 2 * w);
        mref(&s, 0x89, 0, 0x11C0 + k * w);
    }
    if (o->own) {
        resolve(&s, 0x34E8, 0x3640, 0x3680), resolve(&s, 0x34E8, 0x3654, 0x3684), resolve(&s, 0x34E8, 0x3660, 0x3688);
        eb(&s, "\x68\x04\x01\0\0", 5), mref(&s, 0x8D, 0, 0x1600), eb(&s, "\x50\x6A\0", 3), mref(&s, 0xFF, 2, 0x3680);
        eb(&s, "\x6A\0\x6A\0\x6A\3\x6A\0\x6A\1\x68\0\0\0\x80", 15), mref(&s, 0x8D, 0, 0x1600), eb(&s, "\x50", 1), mref(&s, 0xFF, 2, 0x3684);
        eb(&s, "\x6A\0", 2), mref(&s, 0x8D, 1, 0x1700), eb(&s, "\x51\x6A\x40", 3), mref(&s, 0x8D, 1, 0x1800), eb(&s, "\x51\x89\xC6\x56", 4), mref(&s, 0xFF, 2, 0x3688);
        eb(&s, "\x6A\0", 2), mref(&s, 0x8D, 1, 0x1704), eb(&s, "\x51\x68\0\x16\0\0", 6), mref(&s, 0x8D, 1, 0x1900), eb(&s, "\x51\x56", 2), mref(&s, 0xFF, 2, 0x3688);
        eb(&s, "\x6A\0\x6A\0\x6A\3\x6A\0\x6A\1\x68\0\0\0\x80", 15), mref(&s, 0x8D, 0, 0x3540), eb(&s, "\x50", 1), mref(&s, 0xFF, 2, 0x3684), mref(&s, 0x89, 0, 0x1708);
    }
    if (o->fill) mref(&s, 0x8D, 7, 0x1400), eb(&s, "\xB9", 1), e4(&s, o->fill), eb(&s, "\xB0\x77\xF3\xAA", 4);
    if (o->heap) eb(&s, "\x66\xC7\0\x0F\x0B\xFF\xE0", 7); /* mov word [rax], UD2; jmp rax */
    if (o->self) {
        eb(&s, "\xB0\x90", 2);
        mref(&s, 0x88, 0, 0x90);
        mref(&s, 0x88, 0, s.at + (o->is64 ? 7 : 6));
        eb(&s, "\x90", 1);
    }
    mref(&s, 0x8D, 0, 0), mref(&s, 0x01, 0, 0x1100), mref(&s, 0x01, 0, 0x1110), mref(&s, 0x01, 0, 0x1110); /* twice: no pointer */
    if (o->is64) eb(&s, "\x48\x83\xC4\x28", 4);
    if (o->callback) rel(&s, "\xE8", 0x1040);
    if (o->ret) eb(&s, "\xC3", 1);
    else mref(&s, 0xFF, 4, 0x3700); /* jmp [pointer that the loader relocates] */
    uint64_t base = o->is64 ? UINT64_C(0x140000000) : 0x400000, ep = base + 0x1010;
    memcpy(g_im + 0x3700, &ep, w);
    w32(g_im + 0x3720, 0x3000), w32(g_im + 0x3724, 12), w16(g_im + 0x3728, 0);
    w32(g_im + 0x372C, 0x3000), w32(g_im + 0x3730, o->bad_reloc ? 14 : 12), w16(g_im + 0x3734, (o->is64 ? 10u : 3u) << 12 | 0x700);
    g_im[0x33F0] = 0xC3;
    memcpy(g_im + 0x3640, "GetModuleFileNameA", 19), memcpy(g_im + 0x3654, "CreateFileA", 12), memcpy(g_im + 0x3660, "ReadFile", 9);
    if (o->tls) {
        uint64_t v = base + 0x37D0;
        memcpy(g_im + 0x37A0 + 3 * w, &v, w);
        v = base + 0x36A0, memcpy(g_im + 0x37D0, &v, w), v = 0x10, memcpy(g_im + 0x37D0 + w, &v, w);
        as t = {0x36A0, 0, o->is64};
        if (o->is64) eb(&t, "\xC7\x05", 2), e4(&t, 0x1500 - (t.at + 8)), e4(&t, 0x12345678), eb(&t, "\xC3", 1);
        else base_reg(&t), eb(&t, "\xC7\x83", 2), e4(&t, 0x1500 - t.bx), e4(&t, 0x12345678), eb(&t, "\xC2\x0C\0", 3);
    }
    const char *fn[4] = {"LoadLibraryA", "GetProcAddress", o->api ? o->api : "GetTickCount", "GetTickCount"};
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t at = 0x3480 + 0x18 * i;
        w32(g_im + 0x3400 + i * w, at), w32(g_im + 0x3440 + i * w, at);
        memcpy(g_im + at + 2, fn[i], strlen(fn[i]) + 1);
    }
    memcpy(g_im + 0x34E8, "KERNEL32.dll", 13);
    w32(g_im + 0x3500, 0x3440), w32(g_im + 0x350C, 0x34E8), w32(g_im + 0x3510, 0x3400);
    memcpy(g_im + 0x3540, "ALPHA.dll", 10), memcpy(g_im + 0x3550, "BetaFn", 7);
    if (o->long_name) memset(g_im + 0x3556, 'x', 90);
    memcpy(g_im + 0x35C0, "BETA.dll", 9), memcpy(g_im + 0x35D0, "alpha", 6), memcpy(g_im + 0x35E0, "GammaFn", 8);
    /* headers */
    uint8_t *f = g_f, *h = f + 0x80;
    uint32_t opt_n = o->is64 ? 240 : 224;
    memcpy(f, "MZ", 2), w32(f + 0x3C, 0x80), memcpy(h, "PE", 2);
    w16(h + 4, o->is64 ? 0x8664 : 0x14C), w16(h + 6, 2), w16(h + 20, opt_n);
    w16(h + 22, 2u | (o->is64 ? 0x20u : 0x100u) | (o->stripped ? 1u : 0) | (o->dll ? 0x2000u : 0));
    w16(h + 24, o->is64 ? 0x20B : 0x10B);
    w32(h + 40, 0x3000), w32(h + 44, 0x1000);
    if (o->is64) memcpy(h + 48, &base, 8);
    else w32(h + 52, (uint32_t)base);
    w32(h + 56, 0x1000), w32(h + 60, 0x200), w32(h + 80, 0x4000), w32(h + 84, 0x400), w16(h + 92, 3);
    uint8_t *dd = h + 24 + opt_n - 128, *sh = h + 24 + opt_n;
    w32(dd - 4, 16);
    w32(dd + 8, 0x3500), w32(dd + 12, 40);
    w32(dd + 32, 0x900), w32(dd + 36, 8); /* a signature: not part of the result */
    w32(dd + 40, 0x3720), w32(dd + 44, 24);
    w32(dd + 24, 0x3780), w32(dd + 28, 12), w32(dd + 72, 0x37A0), w32(dd + 76, o->is64 ? 40 : 24);
    if (o->clr) w32(dd + 112, 0x3000), w32(dd + 116, 72);
    memcpy(sh, ".a", 2), w32(sh + 8, 0x2000), w32(sh + 12, 0x1000), w32(sh + 16, PLAIN), w32(sh + 20, 0x400), w32(sh + 36, 0xE0000060);
    memcpy(sh + 40, ".b", 2), w32(sh + 48, 0x1000), w32(sh + 52, 0x3000), w32(sh + 56, 0x800), w32(sh + 60, 0x800), w32(sh + 76, 0xE0000060);
    memcpy(f + 0x400, g_im + 0x1000, PLAIN), memcpy(f + 0x800, g_im + 0x3000, 0x800);
    return F_LEN;
}

static qs_pe g_pe, g_pe2;
static qs_rc unpack(const opt *o, uint64_t limit, qs_emu *e) {
    qs_buf f = {g_f, build(o)};
    memset(e, 0, sizeof *e);
    QS_CHECK(qs_pe_parse(f, &g_pe) == QS_RC_OK && g_pe.outcome == QS_PE_VALID);
    return qs_emu_unpack(f, &g_pe, limit, e);
}

static void rebuilt(void) {
    for (int k = 0; k < 18; k++) {
        opt o = {0};
        o.is64 = k & 1, o.two = k >> 1 == 1, o.callback = k >> 1 == 2, o.ordinal = k >> 1 == 3, o.stripped = k >> 1 == 4, o.dll = k >> 1 == 5;
        if (k >> 1 == 6) o.api = "GetModuleHandleA", o.args = 1;
        if (k >> 1 == 7) o.api = "VirtualAlloc", o.args = 4;
        o.self = k >> 1 == 8;
        uint32_t w = o.is64 ? 8 : 4;
        uint64_t base = o.is64 ? UINT64_C(0x140000000) : 0x400000;
        qs_emu e;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK);
        QS_CHECK(e.stop == QS_EMU_STOP_API && strcmp(e.stop_api, o.ordinal ? "" : "BetaFn") == 0);
        QS_CHECK(e.layers == (o.two || o.self ? 2u : 1u) && e.entry_rva == 0x1010 && e.n_imports == 7 && e.image != NULL);
        QS_CHECK(e.stop_rva > (o.two ? 0x1200u : 0x1010u) && e.stop_rva < (o.two ? 0x1220u : 0x1030u));
        if (e.image == NULL) continue;
        QS_CHECK(e.image_len > 0x4000 && e.image_len < 0x4400);
        const uint8_t *im = e.image;
        /* the program's bytes, except what the stub and the program changed after decrypting them */
        for (uint32_t i = 0; i < PLAIN; i++) {
            if ((i >= 0x100 && i < 0x100 + w) || (i >= 0x110 && i < 0x110 + w) || (i >= 0x180 && i < 0x180 + 3 * w) || (i >= 0x1C0 && i < 0x1C0 + 2 * w) || (o.two && i >= 0x200 && i < 0x240)) continue;
            if (im[0x1000 + i] != g_plain[i]) { QS_CHECK(im[0x1000 + i] == g_plain[i]); break; }
        }
        if (o.two) QS_CHECK(im[0x1200] == (o.is64 ? 0x48 : 0xE8));
        QS_CHECK(rd(im + 0x1100, w) == base + 0x1080);
        if (o.args == 1) QS_CHECK(rd(im + 0x11C0, w) == base);
        if (o.args == 4) QS_CHECK(rd(im + 0x11C0, w) != 0 && (rd(im + 0x11C0, w) & 0xFFF) == 0 && rd(im + 0x11C0 + w, w) == rd(im + 0x11C0, w) + 0x2000);
        QS_CHECK(im[0x90] == g_f[0x90] && rd(im + 0x1110, w) == 2 * base);
        qs_buf f = {im, e.image_len};
        QS_CHECK(qs_pe_parse(f, &g_pe2) == QS_RC_OK && g_pe2.outcome == QS_PE_VALID);
        QS_CHECK(g_pe2.entry_rva == 0x1010 && g_pe2.num_sections == 2 && g_pe2.dirs[4].va == 0 && g_pe2.dirs[3].va == 0x3780 && g_pe2.dirs[9].va == 0x37A0 && g_pe2.dirs[1].size == 100 && g_pe2.size_of_image == 0x5000);
        QS_CHECK(g_pe2.sections[0].file_lo == 0x1000 && g_pe2.sections[0].backed == 0x2000 && g_pe2.sections[1].file_lo == 0x3000);
        qs_pe_tables t;
        memset(&t, 0, sizeof t);
        QS_CHECK(qs_pe_tables_parse(f, &g_pe2, NULL, &t) == QS_RC_OK && t.num_entries == 7);
        int found = 0, kernel = 0;
        for (uint32_t i = 0; i < t.num_entries; i++) {
            const qs_imp_entry *x = &t.entries[i];
            const char *m = qs_pe_str(&t, t.modules[x->module].name), *n = x->flags & QS_EF_BY_ORDINAL ? NULL : qs_pe_str(&t, x->name);
            uint64_t at = x->slot_loc.rva;
            if (at == 0x1180) found += m && strcmp(m, "ALPHA.dll") == 0 && (o.ordinal ? n == NULL && x->ordinal == 7 : n && strcmp(n, "BetaFn") == 0);
            else if (at < 0x3000) found += m && n && strcmp(n, "GammaFn") == 0 && strcmp(m, at == 0x1180 + w ? "BETA.dll" : at == 0x1180 + 2 * w ? "ALPHA.dll" : "?") == 0;
            else kernel += m && rd(im + at, w) == x->thunk && strcmp(m, "KERNEL32.dll") == 0 && n && x->slot_loc.rva == 0x3400 + (uint64_t)kernel * w;
        }
        QS_CHECK(found == 3 && kernel == 4);
        qs_pe_tables_free(&t);
        /* relocations: the two pointers (and the module handle), nothing else */
        if (o.stripped) QS_CHECK(e.reloc_bytes == 0 && g_pe2.dirs[5].va == 0);
        else {
            uint32_t ty = (w == 8 ? 10u : 3u) << 12, extra = o.args == 1;
            QS_CHECK(e.reloc_bytes == 24u + extra * 4u && g_pe2.dirs[5].size == e.reloc_bytes && g_pe2.dirs[5].va + (uint64_t)e.reloc_bytes == e.image_len);
            const uint8_t *r = im + g_pe2.dirs[5].va;
            QS_CHECK(r32(r) == 0x1000 && r32(r + 4) == 12 + 4 * extra && r32(r + 8) == ((ty | 0x100u) | (extra ? (ty | 0x1C0u) << 16 : 0)));
            if (extra) QS_CHECK(r32(r + 12) == (ty | (0x1C0 + w)));
            r += 4 * extra;
            QS_CHECK(r32(r + 12) == 0x3000 && r32(r + 16) == 12 && r32(r + 20) == (ty | 0x700u));
        }
        /* the same input gives the same result; one instruction too few leaves out the second run */
        uint64_t n1 = e.insns, len1 = e.image_len;
        uint8_t *copy = e.image;
        e.image = NULL;
        qs_emu b;
        QS_CHECK(unpack(&o, 0, &b) == QS_RC_OK && b.insns == n1 && b.image_len == len1 && b.image && memcmp(b.image, copy, (size_t)len1) == 0);
        qs_emu_free(&b);
        QS_CHECK(unpack(&o, n1 + 5, &b) == QS_RC_OK && b.stop == QS_EMU_STOP_API && b.image && b.reloc_bytes == 0);
        qs_emu_free(&b);
        free(copy);
#ifdef QS_TEST_OUT_DIR
        char path[512];
        FILE *fp = NULL;
        snprintf(path, sizeof path, "%s/emu_%d.bin", QS_TEST_OUT_DIR, k); /* fuzz seeds */
        if (fopen_s(&fp, path, "wb") == 0 && fp) fwrite(g_f, 1, F_LEN, fp), fclose(fp);
#endif
    }
}

static void zero_bytes(void) { /* a jump into empty memory, with EAX on the stack so that nothing faults */
    static const char *const b[2] = {"\x89\xE0\xE9\xF9\xE3\xFF\xFF", "\x48\x89\xE0\xE9\xF8\xE3\xFF\xFF"}; /* to RVA 1400 */
    for (int is64 = 0; is64 < 2; is64++) {
        qs_emu e;
        opt o = {0};
        o.is64 = is64, o.first = (const uint8_t *)b[is64], o.n_first = 7u + (uint32_t)is64;
        QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_MEMORY && e.insns == 258 && e.stop_rva == 0x1400 + 510);
        qs_emu_free(&e);
    }
}

static void stops(void) {
    static const struct { const char *b; uint32_t n; qs_emu_stop stop; } S[] = {
        {"\x0F\x0B", 2, QS_EMU_STOP_TRAP}, {"\xCC", 1, QS_EMU_STOP_TRAP}, {"\x8B\x04\x25\0\0\0\0", 7, QS_EMU_STOP_MEMORY},
        {"\xD9\0", 2, QS_EMU_STOP_UNSUPPORTED}, {"\xC3", 1, QS_EMU_STOP_EXIT}, {"\xEB\xFE", 2, QS_EMU_STOP_LIMIT}};
    for (int is64 = 0; is64 < 2; is64++) {
        qs_emu e;
        for (uint32_t i = 0; i < sizeof S / sizeof S[0]; i++) {
            opt o = {0};
            o.is64 = is64, o.first = (const uint8_t *)S[i].b, o.n_first = S[i].n;
            QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == S[i].stop && e.layers == 0 && e.image == NULL);
            QS_CHECK(e.insns < 10 && e.stop_rva == 0x3000);
            qs_emu_free(&e);
        }
        opt o = {0};
        o.is64 = is64;
        QS_CHECK(unpack(&o, 50, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_LIMIT && e.insns == 50 && e.image == NULL);
        o.ret = 1; /* the stack is balanced after the imitated calls, or this RET goes astray */
        o.api = "VirtualAlloc", o.args = 4;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_EXIT && e.layers == 0 && e.image == NULL);
        o.api = "Exotic", o.args = 0;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API && strcmp(e.stop_api, "Exotic") == 0 && e.image == NULL);
        o.api = "ExitProcess", o.args = 1, o.ret = 0;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_EXIT && e.image == NULL);
        opt h = {0}; /* unpacked outside the image: nothing to rebuild */
        h.is64 = is64, h.heap = 1, h.api = "VirtualAlloc", h.args = 4;
        QS_CHECK(unpack(&h, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_TRAP && e.layers == 1 && e.entry_rva == 0 && e.image == NULL);
        h.size = 0x5000000; /* more than the guest may have: the call fails, and the stub writes to 0 */
        QS_CHECK(unpack(&h, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_MEMORY && e.layers == 0);
        opt br = {0};
        br.is64 = is64, br.bad_reloc = 1, br.long_name = 1;
        QS_CHECK(unpack(&br, 0, &e) == QS_RC_OK && e.image && e.reloc_bytes == 0 && strlen(e.stop_api) == 63);
        qs_emu_free(&e);
        opt c = {0};
        c.is64 = is64, c.clr = 1;
        QS_CHECK(unpack(&c, 0, &e) == QS_RC_OK && e.stop == QS_EMU_NOT_RUN && e.insns == 0);
    }
    qs_emu e;
    qs_buf f = {g_f, F_LEN}, none = {NULL, 0};
    QS_CHECK(qs_emu_unpack(f, NULL, 0, &e) == QS_RC_BAD_ARG && qs_emu_unpack(f, &g_pe, 0, NULL) == QS_RC_BAD_ARG && qs_emu_unpack(none, &g_pe, 0, &e) == QS_RC_BAD_ARG);
    QS_CHECK(strcmp(qs_emu_stop_name(QS_EMU_STOP_TRAP), "TRAP") == 0 && strcmp(qs_emu_stop_name(99), "?") == 0);
    qs_emu_free(NULL);
}

/* ---- what a stub can ask of Windows ---- */

/* x86: two handlers; the inner one declines, the outer one checks the code and steps over the instruction */
static uint32_t seh_stub(uint8_t *b, uint32_t code, uint8_t add, const char *f, uint32_t nf) {
    static const uint8_t outer[] = {0xE8, 0x25, 0, 0, 0, 0x8B, 0x54, 0x24, 4, 0x81, 0x3A, 0, 0, 0, 0, 0x8B, 0x44, 0x24, 12, 0x75, 20, 0x8B, 0x4A, 12, 0x3B, 0x88, 0xB8, 0, 0, 0, 0x75, 9, 0x83, 0x80, 0xB8, 0, 0, 0, 0, 0x31, 0xC0, 0xC3};
    static const uint8_t reg[] = {0x64, 0xFF, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0}, inner[] = {0xE8, 6, 0, 0, 0, 0xB8, 1, 0, 0, 0, 0xC3};
    static const uint8_t undo[] = {0x64, 0x8F, 5, 0, 0, 0, 0, 0x58};
    uint32_t n = 0;
    memcpy(b, outer, sizeof outer), w32(b + 11, code), b[38] = add, n += sizeof outer;
    memcpy(b + n, reg, sizeof reg), n += sizeof reg;
    memcpy(b + n, inner, sizeof inner), n += sizeof inner;
    memcpy(b + n, reg, sizeof reg), n += sizeof reg;
    memcpy(b + n, "\x31\xC0", 2), n += 2;
    memcpy(b + n, f, nf), n += nf;
    memcpy(b + n, undo, sizeof undo), n += sizeof undo;
    memcpy(b + n, undo, sizeof undo), n += sizeof undo;
    return n;
}

static void windows(void) {
    /* codes and addresses as tools/winprobe prints them */
    static const struct { uint32_t code; uint8_t add; const char *b; uint32_t n; } X[] = {
        {0xC0000005, 2, "\x8B\0", 2}, {0xC0000005, 2, "\x89\x08", 2}, {0x80000003, 1, "\xCC", 1}, {0x80000003, 1, "\xCD\3", 2}, {0x80000004, 0, "\xF1", 1},
        {0xC0000094, 2, "\xF7\xF0", 2}, {0xC000001D, 2, "\x0F\x0B", 2}, {0xC0000096, 1, "\xF4", 1}, {0xC0000005, 2, "\xCD\x20", 2},
        {0x80000004, 0, "\x9C\x81\x0C\x24\0\1\0\0\x9D\x90", 10}};
    uint8_t b[256];
    qs_emu e;
    for (uint32_t i = 0; i < sizeof X / sizeof X[0]; i++)
        for (int wrong = 0; wrong < 2; wrong++) {
            opt o = {0};
            o.first = b, o.n_first = seh_stub(b, X[i].code + (uint32_t)wrong, X[i].add, X[i].b, X[i].n);
            QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK);
            if (wrong) QS_CHECK(e.stop == QS_EMU_STOP_TRAP && e.image == NULL);
            else QS_CHECK(e.stop == QS_EMU_STOP_API && e.entry_rva == 0x1010 && e.image != NULL && e.insns > 2000);
            if (!wrong && e.image == NULL) printf("exception case %u: %s\n", i, qs_emu_stop_name(e.stop));
            qs_emu_free(&e);
        }
    { /* a handler that repeats the fault for ever ends at the limit */
        opt o = {0};
        o.first = b, o.n_first = seh_stub(b, 0xC0000005, 0, "\x8B\0", 2);
        QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_LIMIT && e.image == NULL);
    }
    { /* registration records that Windows would not use: one that points at itself, one outside the stack */
        static const char loop[] = "\xE8\6\0\0\0\xB8\1\0\0\0\xC3\x89\xE0\x83\xE8\4\x50\x64\x89\x25\0\0\0\0\x31\xC0\x8B\0", away[] = "\xE8\x08\0\0\0\xFF\xFF\xFF\xFF\xF0\x33\x40\0\x58\x64\xA3\0\0\0\0\x31\xC0\x8B\0";
        opt o = {0};
        o.first = (const uint8_t *)loop, o.n_first = sizeof loop - 1;
        QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_TRAP);
        o.first = (const uint8_t *)away, o.n_first = sizeof away - 1;
        QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_MEMORY);
        /* a record at an odd address: Windows does not use it, although the handler in it (a RET) could run */
        static const char odd[] = "\x83\xEC\x10\xC7\x44\x24\5\xF0\x33\x40\0\x8D\x44\x24\1\x64\xA3\0\0\0\0\x31\xC0\x8B\0";
        o.first = (const uint8_t *)odd, o.n_first = sizeof odd - 1;
        QS_CHECK(unpack(&o, 100000, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_MEMORY);
        static const char regs[] = "\x64\xA1\x30\0\0\0\x39\xD8\x75\x0A\x81\xF9\0\x30\x40\0\x75\2\xEB\2\x0F\x0B"; /* EBX = PEB, ECX = entry point */
        o.stripped = 1, o.first = (const uint8_t *)regs, o.n_first = sizeof regs - 1;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API);
        qs_emu_free(&e);
        opt t = {0}; /* callbacks, then a stub that fails: started once */
        t.tls = 1, t.stripped = 1, t.first = (const uint8_t *)"\xCC", t.n_first = 1;
        QS_CHECK(unpack(&t, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_TRAP && e.insns < 100);
    }
    /* the module list leads to kernel32's export table, whose first name is BlockInput (they are sorted) */
#define FIRST_NAME "\x8B\x54\x08\x20\x8B\x14\x10\x81\x3C\x10\x42\x6C\x6F\x63\x74\2\x0F\x0B"
    static const char walk32[] = "\x64\xA1\x30\0\0\0\x8B\x40\x0C\x8B\x40\x14\x8B\0\x8B\0\x8B\x40\x10\x66\x81\x38\x4D\x5A\x74\2\x0F\x0B\x8B\x48\x3C\x8B\x4C\x08\x78\x83\x7C\x08\x18\x10\x73\2\x0F\x0B" FIRST_NAME;
    static const char walk64[] = "\x65\x48\x8B\x04\x25\x60\0\0\0\x48\x8B\x40\x18\x48\x8B\x40\x20\x48\x8B\0\x48\x8B\0\x48\x8B\x40\x20\x66\x81\x38\x4D\x5A\x74\2\x0F\x0B\x8B\x48\x3C"
                                 "\x8B\x8C\x08\x88\0\0\0\x83\x7C\x08\x18\x10\x73\2\x0F\x0B" FIRST_NAME;
    for (int is64 = 0; is64 < 2; is64++) {
        opt o = {0};
        o.is64 = is64, o.first = (const uint8_t *)(is64 ? walk64 : walk32), o.n_first = is64 ? sizeof walk64 - 1 : sizeof walk32 - 1;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API && e.entry_rva == 0x1010 && e.image);
        qs_emu_free(&e);
        opt t = {0};
        t.is64 = is64, t.tls = 1, t.stripped = 1;
        QS_CHECK(unpack(&t, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API && e.entry_rva == 0x1010 && e.image && r32(e.image + 0x1500) == 0x12345678);
        qs_emu_free(&e);
        /* the program was written but never reached: kept if it is large, with no entry point */
        opt w = {0};
        w.is64 = is64, w.ret = 1, w.fill = 0x1000;
        QS_CHECK(unpack(&w, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_EXIT && e.layers == 0 && e.entry_rva == 0 && e.image && e.image[0x1400] == 0x77);
        if (e.image) QS_CHECK(qs_pe_parse((qs_buf){e.image, e.image_len}, &g_pe2) == QS_RC_OK && g_pe2.outcome == QS_PE_VALID && g_pe2.entry_rva == 0x3000);
        qs_emu_free(&e);
        w.fill = 0xE00;
        QS_CHECK(unpack(&w, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_EXIT && e.image == NULL);
    }
    { /* its own file is the one file there is */
        opt o = {0};
        o.own = 1;
        QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API && e.image);
        if (e.image) QS_CHECK(strcmp((char *)e.image + 0x1600, "C:\\packed.exe") == 0 && r32(e.image + 0x1700) == 0x40 && memcmp(e.image + 0x1800, g_f, 0x40) == 0 && e.image[0x1840] == 0 &&
                              r32(e.image + 0x1704) == F_LEN - 0x40 && memcmp(e.image + 0x1900, g_f + 0x40, F_LEN - 0x40) == 0 && r32(e.image + 0x1708) == 0xFFFFFFFF);
        qs_emu_free(&e);
    }
    /* results, and a balanced stack (or the RET goes astray) */
    static const struct { const char *name; uint32_t args; uint32_t r1, r2; } A[] = {
        {"GetCurrentProcess", 0, 0xFFFFFFFF, 0xFFFFFFFF}, {"GetCurrentThread", 0, 0xFFFFFFFE, 0xFFFFFFFE}, {"MessageBoxA", 4, 1, 1}, {"LeaveCriticalSection", 1, 0, 0},
        {"CreateFileA", 7, 0xFFFFFFFF, 0xFFFFFFFF}, {"SetFilePointer", 4, 0xFFFFFFFF, 0xFFFFFFFF}, {"ReadFile", 5, 0, 0}, {"CloseHandle", 1, 1, 1}, {"CreateFileMappingA", 6, 0, 0},
        {"MapViewOfFile", 5, 0, 0}, {"UnmapViewOfFile", 1, 1, 1}, {"GetModuleFileNameA", 3, 0, 0}, {"lstrlenA", 1, 0, 0}, {"TlsAlloc", 0, 0, 1}, {"TlsGetValue", 1, 0, 0}, {"TlsSetValue", 2, 1, 1},
        {"GetVersion", 0, 0x23F00206, 0x23F00206}, {"EnterCriticalSection", 1, 0, 0}, {"HeapCreate", 3, 1, 1}, {"GetForegroundWindow", 0, 0, 0}, {"FindWindowA", 2, 0, 0}, {"GetFileAttributesExA", 3, 0, 0}};
    for (uint32_t i = 0; i < sizeof A / sizeof A[0]; i++)
        for (int is64 = 0; is64 < (A[i].args < 3 ? 2 : 1); is64++) {
            opt o = {0};
            o.is64 = is64, o.api = A[i].name, o.args = A[i].args, o.ret = 1;
            QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_EXIT);
            o.ret = 0;
            QS_CHECK(unpack(&o, 0, &e) == QS_RC_OK && e.stop == QS_EMU_STOP_API && e.image);
            if (e.image && (r32(e.image + 0x11C0) != A[i].r1 || r32(e.image + 0x11C0 + (is64 ? 8 : 4)) != A[i].r2)) {
                QS_CHECK(!A[i].name);
                printf("%s %X %X\n", A[i].name, r32(e.image + 0x11C0), r32(e.image + 0x11C0 + (is64 ? 8 : 4)));
            }
            qs_emu_free(&e);
        }
}

/* ---- control flow, which tools/emucheck does not run natively ---- */

static uint8_t g_code[0x1000];
static int step(qs_cpu *c, int is64, const void *b, uint32_t n, uint32_t fl, uint64_t cx) {
    memset(c, 0, sizeof *c);
    memset(g_code, 0, sizeof g_code);
    memcpy(g_code + 0x100, b, n);
    w32(g_code + 0x800, 0x1234), w32(g_code + 0x808, 0x5678);
    c->is64 = is64, c->ip = 0x10100, c->fl = fl, c->r[1] = cx, c->r[0] = 0x10300, c->r[4] = 0x10800, c->r[5] = 0x10808, c->limit = 100;
    c->n_regions = 1, c->reg[0].base = 0x10000, c->reg[0].size = sizeof g_code, c->reg[0].p = g_code;
    return qs_cpu_step(c);
}

static void control_flow(void) {
    qs_cpu c;
    for (int is64 = 0; is64 < 2; is64++) {
        uint32_t w = is64 ? 8 : 4;
        for (uint32_t cc = 0; cc < 16; cc++)
            for (uint32_t m = 0; m < 32; m++) {
                int cf = m & 1, pf = m >> 1 & 1, zf = m >> 2 & 1, sf = m >> 3 & 1, of = m >> 4 & 1;
                int t[8] = {of, cf, zf, cf || zf, sf, pf, sf != of, zf || sf != of}, take = t[cc >> 1] ^ (int)(cc & 1);
                uint32_t fl = (cf ? QS_FL_CF : 0) | (pf ? QS_FL_PF : 0) | (zf ? QS_FL_ZF : 0) | (sf ? QS_FL_SF : 0) | (of ? QS_FL_OF : 0);
                uint8_t s[2] = {(uint8_t)(0x70 | cc), 0xF0}, n[6] = {0x0F, (uint8_t)(0x80 | cc), 0, 2, 0, 0};
                QS_CHECK(step(&c, is64, s, 2, fl, 0) == QS_CPU_OK && c.ip == (take ? 0x100F2u : 0x10102u) && c.fl == fl);
                QS_CHECK(step(&c, is64, n, 6, fl, 0) == QS_CPU_OK && c.ip == (take ? 0x10306u : 0x10106u));
            }
        static const struct { const char *b; uint32_t n, fl; uint64_t cx, cx2; uint32_t ip; } L[] = {
            {"\xE2\x10", 2, 0, 2, 1, 0x10112}, {"\xE2\x10", 2, 0, 1, 0, 0x10102}, {"\xE1\x10", 2, QS_FL_ZF, 2, 1, 0x10112}, {"\xE1\x10", 2, 0, 2, 1, 0x10102},
            {"\xE0\x10", 2, 0, 2, 1, 0x10112}, {"\xE0\x10", 2, QS_FL_ZF, 2, 1, 0x10102}, {"\xE3\x10", 2, 0, 0, 0, 0x10112}, {"\xE3\x10", 2, 0, 1, 1, 0x10102},
            {"\xEB\xF0", 2, 0, 0, 0, 0x100F2}, {"\xE9\0\2\0\0", 5, 0, 0, 0, 0x10305}, {"\xFF\xE0", 2, 0, 0, 0, 0x10300}};
        for (uint32_t i = 0; i < sizeof L / sizeof L[0]; i++)
            QS_CHECK(step(&c, is64, L[i].b, L[i].n, L[i].fl, L[i].cx) == QS_CPU_OK && c.ip == L[i].ip && c.r[1] == L[i].cx2 && c.r[4] == 0x10800 && c.ilen == (int)L[i].n);
        QS_CHECK(step(&c, is64, "\xE8\0\2\0\0", 5, 0, 0) == QS_CPU_OK && c.ip == 0x10305 && c.r[4] == 0x10800 - w && rd(g_code + 0x800 - w, w) == 0x10105);
        QS_CHECK(step(&c, is64, "\xFF\xD0", 2, 0, 0) == QS_CPU_OK && c.ip == 0x10300 && c.r[4] == 0x10800 - w && rd(g_code + 0x800 - w, w) == 0x10102);
        QS_CHECK(step(&c, is64, "\xC3", 1, 0, 0) == QS_CPU_OK && c.ip == 0x1234 && c.r[4] == 0x10800 + w);
        QS_CHECK(step(&c, is64, "\xC2\x10\0", 3, 0, 0) == QS_CPU_OK && c.ip == 0x1234 && c.r[4] == 0x10810 + w);
        QS_CHECK(step(&c, is64, "\xC9", 1, 0, 0) == QS_CPU_OK && c.r[5] == 0x5678 && c.r[4] == 0x10808 + w);
        /* a repeated string instruction stops at the limit and goes on from there */
        QS_CHECK(step(&c, is64, "\x90", 1, 0, 0) == QS_CPU_OK);
        g_code[0x100] = 0xF3, g_code[0x101] = 0xAA;
        c.r[7] = 0x10200, c.r[1] = 500, c.ip = 0x10100, c.insns = 0;
        QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && c.ip == 0x10100 && c.insns == 101 && c.r[1] == 400 && c.r[7] == 0x10264);
        static const struct { const char *b; uint32_t n; int rc; } B[] = {{"\xCC", 1, QS_CPU_TRAP}, {"\xF4", 1, QS_CPU_TRAP}, {"\x0F\x0B", 2, QS_CPU_TRAP},
            {"\xCD\x2D", 2, QS_CPU_TRAP}, {"\xF7\xF1", 2, QS_CPU_TRAP}, {"\xD9\0", 2, QS_CPU_UNSUPPORTED}, {"\x8B\x01", 2, QS_CPU_BAD_MEMORY}, {"\x88\x01", 2, QS_CPU_BAD_MEMORY}};
        for (uint32_t i = 0; i < sizeof B / sizeof B[0]; i++) QS_CHECK(step(&c, is64, B[i].b, B[i].n, 0, 0) == B[i].rc && c.ip == 0x10100);
        QS_CHECK(step(&c, is64, "\x8B\x01", 2, 0, 0x55) == QS_CPU_BAD_MEMORY && c.xcode == 0xC0000005 && c.xparams == 2 && c.xinfo[0] == 0 && c.xinfo[1] == 0x55);
        QS_CHECK(step(&c, is64, "\x88\x01", 2, 0, 0x55) == QS_CPU_BAD_MEMORY && c.xinfo[0] == 1 && c.xinfo[1] == 0x55);
        QS_CHECK(step(&c, is64, "\xCD\x2D", 2, 0, 0) == QS_CPU_TRAP && c.xcode == 0);
        QS_CHECK(step(&c, is64, "\x0F\5", 2, 0, 0) == QS_CPU_TRAP && c.xcode == 0); /* SYSCALL */
        c.ip = 0x50000;
        QS_CHECK(qs_cpu_step(&c) == QS_CPU_BAD_MEMORY && c.xinfo[0] == 8 && c.xinfo[1] == 0x50000);
        QS_CHECK(step(&c, is64, "\x82\xC1\2", 3, 0, 5) == (is64 ? QS_CPU_UNSUPPORTED : QS_CPU_OK) && c.r[1] == (is64 ? 5u : 7u));
        QS_CHECK(step(&c, is64, "\x0F\xA2", 2, 0, 0) == QS_CPU_OK && c.r[0] == 0); /* CPUID, leaf 10300 */
        c.r[0] = 0, c.ip = 0x10100;
        QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && c.r[0] == 1 && c.r[3] == 0x756E6547 && c.r[2] == 0x49656E69 && c.r[1] == 0x6C65746E);
        if (!is64) { /* 67: CX and 16-bit addresses */
            QS_CHECK(step(&c, 0, "\x67\xE3\x10", 3, 0, 0x50000) == QS_CPU_OK && c.ip == 0x10113 && c.r[1] == 0x50000);
            QS_CHECK(step(&c, 0, "\x67\xE2\x10", 3, 0, 0x50000) == QS_CPU_OK && c.ip == 0x10113 && c.r[1] == 0x5FFFF);
            QS_CHECK(step(&c, 0, "\x67\xA1\0\x08", 4, 0, 0) != QS_CPU_OK);
            step(&c, 0, "\x64\x67\x8B\x0E\4\x08", 6, 0, 0);
            c.seg_base = 0x10000, c.ip = 0x10100, w32(g_code + 0x804, 0x99);
            QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && c.r[1] == 0x99 && c.ip == 0x10106);
            step(&c, 0, "\x67\x8D\x47\x10", 4, 0, 0); /* LEA EAX, [BX+10] */
            c.r[3] = 0x5FFFF, c.ip = 0x10100;
            QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && c.r[0] == 0xF);
            step(&c, 0, "\xD4\x0A", 2, 0, 0);
            c.r[0] = 0x12FF2F, c.ip = 0x10100;
            QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && c.r[0] == 0x120407);
            QS_CHECK(step(&c, 0, "\xD4\0", 2, 0, 0) == QS_CPU_TRAP && c.xcode == 0xC0000094);
            QS_CHECK(step(&c, 0, "\xCE", 1, 0, 0) == QS_CPU_OK && step(&c, 0, "\xCE", 1, QS_FL_OF, 0) == QS_CPU_TRAP);
        } else {
            QS_CHECK(step(&c, 1, "\xD4\x0A", 2, 0, 0) == QS_CPU_UNSUPPORTED && step(&c, 1, "\x27", 1, 0, 0) == QS_CPU_UNSUPPORTED && step(&c, 1, "\xCE", 1, 0, 0) == QS_CPU_UNSUPPORTED);
        }
        /* absolute addresses: 8 bytes on x64, 4 on x86; 67 on x64 makes them 4 */
        uint32_t an = is64 ? 9 : 5;
        QS_CHECK(step(&c, is64, "\xA1\0\x08\1\0\0\0\0\0", an, 0, 0) == QS_CPU_OK && c.r[0] == 0x1234 && c.ip == 0x10100 + an);
        QS_CHECK(step(&c, is64, "\xA2\0\x09\1\0\0\0\0\0", an, 0, 0) == QS_CPU_OK && g_code[0x900] == 0 && c.ip == 0x10100 + an);
        c.r[0] = 0x77, c.ip = 0x10100;
        QS_CHECK(qs_cpu_step(&c) == QS_CPU_OK && g_code[0x900] == 0x77 && g_code[0x901] == 0);
        if (is64) QS_CHECK(step(&c, 1, "\x67\xA0\0\x08\1\0", 6, 0, 0) == QS_CPU_OK && (c.r[0] & 0xFF) == 0x34 && c.ip == 0x10106);
        /* RIP-relative operands count from the end of the instruction, immediate included */
        if (is64) {
            static const struct { const char *b; uint32_t n, at; uint8_t v; } P[] = {
                {"\xC6\x05\xF9\7\0\0\x5C", 7, 0x900, 0x5C}, {"\xC7\x05\xF6\7\0\0\x5D\0\0\0", 10, 0x900, 0x5D}, {"\x66\xC7\x05\xF7\7\0\0\x5E\0", 9, 0x900, 0x5E},
                {"\x80\x05\xF9\7\0\0\x11", 7, 0x900, 0x11}, {"\x81\x05\xF6\7\0\0\x12\0\0\0", 10, 0x900, 0x12}, {"\x83\x05\xF9\7\0\0\x13", 7, 0x900, 0x13},
                {"\xF6\x15\xFA\7\0\0", 6, 0x900, 0xFF}, {"\xC0\x2D\xF9\6\0\0\2", 7, 0x800, 0x34 >> 2}};
            for (uint32_t i = 0; i < sizeof P / sizeof P[0]; i++)
                QS_CHECK(step(&c, 1, P[i].b, P[i].n, 0, 0) == QS_CPU_OK && g_code[P[i].at] == P[i].v && c.ip == 0x10100 + P[i].n);
            QS_CHECK(step(&c, 1, "\x6B\x0D\xF9\6\0\0\2", 7, 0, 0) == QS_CPU_OK && c.r[1] == 0x2468);
            QS_CHECK(step(&c, 1, "\x69\x0D\xF6\6\0\0\3\0\0\0", 10, 0, 0) == QS_CPU_OK && c.r[1] == 0x369C);
            QS_CHECK(step(&c, 1, "\xF7\x05\xF6\6\0\0\xCB\xED\0\0", 10, 0, 0) == QS_CPU_OK && (c.fl & QS_FL_ZF));
        }
        /* encodings that do not exist, and LOCK where it is not allowed */
        QS_CHECK(step(&c, is64, "\xC6\xC9\0", 3, 0, 0) == QS_CPU_UNSUPPORTED && step(&c, is64, "\xF0\x89\0", 3, 0, 0) != QS_CPU_OK);
        QS_CHECK(step(&c, is64, "\xF0\xF7\x10", 3, 0, 0) == QS_CPU_OK && step(&c, is64, "\xF0\xF7\x20", 3, 0, 0) != QS_CPU_OK);
        /* a region's last bytes: an access over the end, and an instruction cut off by it */
        QS_CHECK(step(&c, is64, "\x8B\x01", 2, 0, 0x10FFC) == QS_CPU_OK && step(&c, is64, "\x8B\x01", 2, 0, 0x10FFD) == QS_CPU_BAD_MEMORY);
        step(&c, is64, "\x90", 1, 0, 0);
        g_code[0xFFF] = 0xE9, c.ip = 0x10FFF;
        QS_CHECK(qs_cpu_step(&c) != QS_CPU_OK && c.ip == 0x10FFF);
    }
}

/* ---- in the scanner ---- */

static void report(void) {
    uint8_t priv[QS_P384_PRIV_BLOB], pub[QS_P384_PUB_BLOB];
    qs_trusted_key key;
    qs_db_builder b;
    qs_sigdb db;
    QS_CHECK(qs_p384_generate(priv, pub) == QS_RC_OK);
    key.sig_alg = QS_SIGALG_ECDSA_P384_SHA384, key.signer = "t";
    memcpy(key.pub, pub, sizeof pub);
    qs_dbb_init(&b, 1, 1000, 5000);
    qs_dbb_pattern(&b, 10, QS_PK_ANSI, QS_STR_MODERATE, QS_ALG_RSA, QS_PATF_WHOLE_STRING, (const uint8_t *)"RSA", 3, "t", 1);
    QS_CHECK(qs_dbb_seal(&b) == QS_RC_OK);
    qs_dbb_sig_count(&b, 1);
    QS_CHECK(qs_dbb_sign_p384(&b, priv, "t") == QS_RC_OK && qs_sigdb_load(b.buf, b.len, &key, 1, 2000, 0, &db) == QS_DB_OK);
    qs_dbb_free(&b);
    const qs_scan_impl *impl = NULL;
    QS_CHECK(qs_select_impl(QS_IMPL_SCALAR_ASM, &impl) == QS_DONE);
    qs_analysis *a = (qs_analysis *)calloc(1, sizeof *a);
    if (!a) return;
    for (int mode = 0; mode < 6; mode++) { /* 0 unpacked, 1 also a finding in the file's own bytes, 2 the stub fails, 3 written but not reached, 4 more findings in the file, 5 the name only in a leftover signature */
        opt o = {0};
        o.is64 = 1;
        if (mode == 2) o.first = (const uint8_t *)"\xCC", o.n_first = 1;
        uint32_t len = build(&o);
        if (mode == 3) o.ret = 1, o.fill = 0x1000, len = build(&o);
        if (mode == 4) o.fill = 0x1000, o.ret = 1, len = build(&o), g_f[0x400 + 0x80] ^= 1, memcpy(g_f + 0x300, "\0RSA", 5);
        if (mode == 5) {
            static const uint8_t cert[16] = {16, 0, 0, 0, 0, 2, 2, 0, 0x30, 6, 0, 'R', 'S', 'A', 0, 0};
            o.first = (const uint8_t *)"\xCC", o.n_first = 1, len = build(&o);
            memset(g_f + 0x80 + 24 + 240 - 128 + 32, 0, 8);
            memcpy(g_f + F_LEN, cert, 16), len += 16;
        }
        if (mode == 1) memcpy(g_f + 0x60, "\0RSA", 5);
        qs_input in;
        QS_CHECK(qs_input_from_memory(g_f, len, 0, &in) == QS_RC_OK);
        QS_CHECK(qs_analyze(&in, NULL, &db, impl, a) == QS_RC_OK);
        const qs_coverage *pc = NULL;
        for (uint32_t i = 0; i < a->m.n_cov; i++)
            if (a->m.cov[i].stage == QS_STAGE_PACKING) pc = &a->m.cov[i];
        const char *text = pc && pc->text != QS_NO_TEXT ? qs_model_text(&a->m, pc->text) : "";
        QS_CHECK(a->input_size == len && memcmp(a->input_sha256, in.sha256, 32) == 0 && pc && pc->status == QS_COV_PARTIAL && a->result == QS_FILE_PARTIAL);
        if (mode == 3) QS_CHECK(a->unpacked.present && a->unpacked.layers == 0 && a->unpacked.entry_rva == 0 && a->m.n_hyp == 1 && strstr(text, "before the program started"));
        else if (mode == 4) QS_CHECK(a->m.n_hyp == 1 && !a->unpacked.present);
        else if (mode == 5) QS_CHECK(a->m.n_hyp == 0 && a->m.n_ev > 0 && !a->unpacked.present);
        else if (mode < 2) {
            QS_CHECK(a->unpacked.present && a->unpacked.emulated && a->unpacked.layers == 1 && a->unpacked.entry_rva == 0x1010 && a->unpacked.size > 0x4000);
            QS_CHECK(memcmp(a->unpacked.sha256, in.sha256, 32) != 0 && strcmp(a->unpacked.stop, "UNKNOWN_API") == 0);
            QS_CHECK(a->m.n_hyp == 1 && a->m.hyp[0].algorithm == QS_ALG_RSA);
            int at = 0;
            for (uint32_t i = 0; i < a->m.n_ev; i++) at |= a->m.ev[i].loc.rva == 0x1080 && a->m.ev[i].loc.file_offset == 0x1080;
            QS_CHECK(at && strstr(text, mode ? "hold 1 finding(s)" : "hold 0 finding(s)") && strstr(text, "UNKNOWN_API"));
        } else QS_CHECK(!a->unpacked.present && a->m.n_hyp == 0);
        qs_report_info info;
        qs_analysis_info(a, &db, &info);
        qs_json j;
        qs_json_init(&j, 0, 0);
        QS_CHECK(qs_report_write(&j, &a->m, &info, 1) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
        qs_report_view v;
        const char *why = NULL;
        QS_CHECK(qs_report_check(j.buf, j.len, &v, &why) == 0);
        if (why) printf("why: %s\n", why);
        QS_CHECK((v.unpacked != 0) == (mode < 2 || mode == 3));
        qs_report_view_free(&v);
        if (mode == 0) { /* tampered worker reports */
            static const char *const tam[][2] = {{"\"packer\":\"UNKNOWN\"", "\"packer\":\"UNKNOWM\""}, {"\"method\":\"EMULATION\"", "\"method\":\"EMULATIOM\""},
                {"\"layers\":1", "\"layers\":0"}, {"\"entry_rva\":4112,\"stop\"", "\"entry_rva\":\"41\",\"stop\""}, {"\"stop\":\"UNKNOWN_API\"", "\"stop\":\"UNKNOWN_APX\""},
                {"\"instructions\":", "\"instructionz\":"}, {"\"stage\":\"PACKING\",\"status\":\"PARTIAL\"", "\"stage\":\"HEADERS\""}};
            for (size_t i = 0; i < sizeof tam / sizeof tam[0]; i++) {
                char *c = _strdup(j.buf), *p = c ? strstr(c, tam[i][0]) : NULL;
                QS_CHECK(p != NULL);
                if (p == NULL) printf("no text %s\n", tam[i][0]);
                else memcpy(p, tam[i][1], strlen(tam[i][1]));
                QS_CHECK(c && qs_report_check(c, j.len, &v, &why) != 0);
                free(c);
            }
            char *more = (char *)malloc(j.len + 16), *u = strstr(j.buf, "\"unpacked\":{"); /* one member too many */
            QS_CHECK(more && u);
            if (more && u) {
                size_t n = (size_t)(u - j.buf) + 12;
                memcpy(more, j.buf, n), memcpy(more + n, "\"x\":1,", 6), memcpy(more + n + 6, j.buf + n, j.len - n);
                QS_CHECK(qs_report_check(more, j.len + 6, &v, &why) != 0);
            }
            free(more);
#ifdef QS_TEST_OUT_DIR
            FILE *fp = NULL; /* for tools/validate_reports.py */
            if (fopen_s(&fp, QS_TEST_OUT_DIR "/report_emulated.json", "wb") == 0 && fp) fwrite(j.buf, 1, j.len, fp), fclose(fp);
#endif
        }
        qs_json_free(&j);
        qs_analysis_free(a);
        qs_input_free(&in);
    }
    free(a);
    qs_sigdb_free(&db);
}

QS_TEST_MAIN(QS_T(rebuilt), QS_T(stops), QS_T(zero_bytes), QS_T(windows), QS_T(control_flow), QS_T(report))
