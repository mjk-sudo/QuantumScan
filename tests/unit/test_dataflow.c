/* Constant arguments of crypto calls (SPEC D42). The register tracker is compared with the interpreter
 * of src/emu/cpu.c, which itself was compared with the real CPU (tools/emucheck). */
#include "qs_test.h"
#include "emu/cpu.h"
#include "qs/model.h" /* before pe_tables.h: both define QS_STR_NONE */
#include "qs/dataflow.h"
#include "qs/code.h"
#include "qs/report.h"
#include "qs/report_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MEM 0x4000u
#define BASE 0x10000000u
static uint64_t g_seed = 0x9E3779B97F4A7C15u;
static uint64_t rnd(void) { g_seed ^= g_seed << 13, g_seed ^= g_seed >> 7, g_seed ^= g_seed << 17; return g_seed; }

static const uint8_t k_common[] = {0x01, 0x03, 0x05, 0x09, 0x0B, 0x0D, 0x21, 0x23, 0x25, 0x29, 0x2B, 0x2D, 0x31, 0x33, 0x35, 0x39, 0x3B, 0x50,
    0x51, 0x55, 0x58, 0x5B, 0x63, 0x68, 0x6A, 0x69, 0x6B, 0x80, 0x81, 0x83, 0x85, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x90, 0x91, 0x98, 0x99,
    0xB0, 0xB4, 0xB8, 0xBB, 0xC1, 0xC6, 0xC7, 0xD1, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF, 0x0F, 0x0F, 0x0F, 0x0F, 0xA1, 0xA3, 0xA4, 0xAB, 0xC9, 0x9C};

/* Runs of random instructions. The unknowns of the tracker are given the CPU's actual values: base k holds
 * whatever makes base + offset right when it first appears, so a wrong constant, offset or slot shows up. */
static uint32_t fuzz_step(int is32, uint32_t runs, uint32_t *constants, uint32_t *slots) {
    static uint8_t mem[MEM];
    uint32_t bad = 0, steps = 0;
    enum { NB = 4096 };
    static uint64_t val[NB];
    static uint8_t have[NB];
    uint32_t nreg = is32 ? 8 : 16;
    uint64_t m = is32 ? 0xFFFFFFFFu : ~UINT64_C(0);
    for (uint32_t run = 0; run < runs; run++) {
        for (uint32_t i = 0; i < MEM; i++) mem[i] = (uint8_t)rnd();
        qs_cpu c;
        memset(&c, 0, sizeof c);
        c.is64 = !is32, c.fl = 2, c.limit = ~UINT64_C(0), c.n_regions = 1;
        c.reg[0] = (qs_cpu_region){BASE, MEM, mem, NULL};
        for (uint32_t i = 0; i < nreg; i++) c.r[i] = BASE + 0x800 + (rnd() % 0x200) * 8;
        c.r[4] = BASE + 0x2000;
        qs_df d;
        qs_df_init(&d, is32, (qs_buf){NULL, 0}, NULL);
        memset(have, 0, sizeof have);
        for (uint32_t i = 0; i < nreg; i++) have[d.r[i].base] = 1, val[d.r[i].base] = c.r[i];
        for (uint32_t s = 0; s < 14 && d.next < NB - 64; s++) {
            uint8_t ins[16];
            for (int i = 0; i < 16; i++) ins[i] = (uint8_t)rnd();
            uint32_t o = 0;
            uint64_t q = rnd();
            if (q % 23 == 0) ins[o++] = 0x66;
            if (!is32 && (q >> 8) % 2) ins[o++] = (uint8_t)(0x40 | (q >> 16 & 15));
            ins[o++] = k_common[(q >> 24) % sizeof k_common];
            if (ins[o - 1] == 0x0F && (q >> 34) % 4) ins[o++] = (uint8_t[]){0x44, 0x94, 0xAF, 0xB6, 0xBE, 0x1F, 0xC8, 0xBA, 0xAB, 0xB1, 0xC1, 0x7F, 0x57, 0x11, 0x6E, 0x7E}[(q >> 40) & 15];
            if ((q >> 48) % 4 == 0) ins[o] = (uint8_t)((ins[o] & 0x38) | 0x44), ins[o + 1] = 0x24, ins[o + 2] &= 0x78; /* [rsp+disp8] */
            else if ((q >> 48) % 4 == 1) ins[o] = (uint8_t)((ins[o] & 0x3F) | 0x40), ins[o + 1] &= 0x7F;
            uint64_t ip = BASE + 0x3F00;
            memcpy(mem + 0x3F00, ins, 16);
            qs_x86_job j;
            memset(&j, 0, sizeof j);
            j.p = ins, j.len = 16;
            if ((is32 ? qs_x86_decode32_c(&j) : qs_x86_decode_c(&j)) != QS_X86_OK || j.kind != QS_X86_K_NONE) continue;
            qs_cpu before = c;
            c.ip = ip;
            if (qs_cpu_step(&c) != QS_CPU_OK || c.ilen != j.ilen || (c.fl & QS_FL_DF)) { c = before; continue; }
            qs_df_step(&d, &j, ins, ip + j.ilen);
            steps++;
            for (uint32_t i = 0; i < nreg; i++) {
                qs_df_val v = d.r[i];
                uint64_t real = c.r[i] & m;
                if (!v.base) { bad += v.v != real; ++*constants; continue; }
                if (!have[v.base]) have[v.base] = 1, val[v.base] = (real - v.v) & m;
                else bad += ((val[v.base] + v.v) & m) != real;
            }
            for (uint32_t i = 0; i < d.nm; i++) {
                qs_df_slot *t = &d.m[i];
                uint64_t real = 0;
                if (t->weak || !t->at.base || !have[t->at.base] || (t->val.base && !have[t->val.base])) continue;
                if (qs_cpu_read(&c, (val[t->at.base] + t->at.v) & m, t->size, &real) != QS_CPU_OK) { c.fault = 0; continue; }
                uint64_t want = (t->val.base ? val[t->val.base] : 0) + t->val.v, w = t->size == 8 ? ~UINT64_C(0) : (UINT64_C(1) << (8 * t->size)) - 1;
                bad += ((want ^ real) & w & (t->val.base ? m : ~UINT64_C(0))) != 0;
                if (bad == 1) printf("  slot #%u%+lld size %u: tracker #%u%+lld = %llX, memory %llX\n", t->at.base, (long long)t->at.v, t->size, t->val.base,
                                     (long long)t->val.v, (unsigned long long)want, (unsigned long long)real);
                ++*slots;
            }
            if (bad) {
                printf("  step differs (%d-bit):", is32 ? 32 : 64);
                for (int i = 0; i < j.ilen; i++) printf(" %02X", ins[i]);
                printf("\n");
                return bad;
            }
        }
    }
    printf("  %d-bit: %u steps, %u constants, %u slots compared\n", is32 ? 32 : 64, steps, *constants, *slots);
    return 0;
}

static void against_interpreter(void) {
    for (int is32 = 0; is32 < 2; is32++) {
        uint32_t k = 0, s = 0;
        QS_CHECK(fuzz_step(is32, 60000, &k, &s) == 0);
        QS_CHECK(k > 50000 && s > 50000); /* the comparison is not empty */
    }
}

/* ---- arguments ---- */
static const char k_ro[] = "R\0S\0A\0\0\0L\0e\0n\0g\0t\0h\0\0\0\0\x08\0\0D\0H\0P\0U\0B\0L\0I\0C\0B\0L\0O\0B\0\0\0A\0E\0S\0\0\0K\0e\0y\0L\0e\0n\0g\0t\0h\0\0";
enum { S_RSA = 0, S_LENGTH = 8, S_2048 = 22, S_DHBLOB = 26, S_AES = 52, S_KEYLENGTH = 60 };
static qs_pe g_pe;
static qs_buf g_f;

static void image(int is32) {
    memset(&g_pe, 0, sizeof g_pe);
    g_pe.image_base = is32 ? 0x400000 : 0x140000000;
    g_pe.size_of_image = 0x4000;
    g_pe.num_sections = 1;
    g_pe.sections[0].va = 0x2000, g_pe.sections[0].backed = sizeof k_ro, g_pe.sections[0].characteristics = 0x40000040;
    g_f = (qs_buf){(const uint8_t *)k_ro, sizeof k_ro};
}

static qs_df_call run(int is32, const char *hex, uint8_t api, int tail) {
    uint8_t b[200];
    uint32_t n = 0;
    for (const char *p = hex; *p;) {
        if (*p == ' ') { p++; continue; }
        if (*p == 'R' || *p == 'V') { /* Rnn: rel32 at the end of an instruction, Vnn: address, of k_ro + nn */
            uint32_t off = (uint32_t)(p[1] - '0') * 10u + (uint32_t)(p[2] - '0');
            uint32_t v = *p == 'R' ? 0x2000 + off - (0x1000 + n + 4) : (uint32_t)g_pe.image_base + 0x2000 + off;
            for (int i = 0; i < 4; i++) b[n++] = (uint8_t)(v >> (8 * i));
            p += 3;
            continue;
        }
        const char h[3] = {p[0], p[1], 0};
        b[n++] = (uint8_t)strtoul(h, NULL, 16), p += 2;
    }
    qs_df d;
    qs_df_init(&d, is32, g_f, &g_pe);
    qs_x86_job j;
    for (uint32_t at = 0; at < n; at += j.ilen) {
        memset(&j, 0, sizeof j);
        j.p = b, j.len = n, j.pos = at;
        if ((is32 ? qs_x86_decode32_c(&j) : qs_x86_decode_c(&j)) != QS_X86_OK) { QS_CHECK(!"test code"); break; }
        qs_df_step(&d, &j, b + at, g_pe.image_base + 0x1000 + at + j.ilen);
    }
    qs_df_call c;
    memset(&c, 0, sizeof c);
    c.api = api;
    qs_df_args(&d, tail, &c);
    return c;
}
static uint8_t api(const char *name) {
    for (uint32_t i = 0; qs_df_api_name(i); i++)
        if (strcmp(qs_df_api_name(i), name) == 0) return (uint8_t)i;
    QS_CHECK(!"api name");
    return 0;
}
static void expect(int is32, const char *hex, const char *name, int tail, int cls, uint32_t alg, uint32_t bits) {
    qs_df_call c = run(is32, hex, api(name), tail);
    qs_df_fact r = qs_df_meaning(g_f, &g_pe, &c);
    if (r.cls != cls || r.algorithm != alg || r.bits != bits) printf("  %s [%s]: class %u, algorithm %u, %u bits\n", name, hex, r.cls, r.algorithm, r.bits);
    QS_CHECK(r.cls == cls && r.algorithm == alg && r.bits == bits);
}

static void meaning64(void) {
    image(0);
    const char *open = "BCryptOpenAlgorithmProvider", *gen = "BCryptGenerateKeyPair", *prop = "NCryptSetProperty", *capi = "CryptGenKey";
    expect(0, "488D15R00", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);               /* lea rdx,"RSA" */
    expect(0, "488D15R52", open, 0, QS_DF_OTHER, 0, 0);                             /* "AES" */
    expect(0, "488D05R00 488BD0 4533C9", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0); /* through rax */
    expect(0, "488BD6", open, 0, QS_DF_UNDETERMINED, 0, 0);
    expect(0, "488D15R00 FFD0", open, 0, QS_DF_UNDETERMINED, 0, 0);                 /* a call in between */
    expect(0, "488D1DR00 FFD0 488BD3", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);   /* rbx survives it */
    expect(0, "4C8D1DR00 FFD0 498BD3", open, 0, QS_DF_UNDETERMINED, 0, 0);          /* r11 does not */
    expect(0, "65488D15R00", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);             /* LEA has no segment */
    expect(0, "40488D15R00", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);             /* the last REX prefix counts */
    expect(0, "488D15R00 480F44D0", open, 0, QS_DF_UNDETERMINED, 0, 0);             /* cmove rdx,rax */
    expect(0, "488D15R00 C5F877", open, 0, QS_DF_UNDETERMINED, 0, 0);               /* not modelled: nothing is known */
    expect(0, "B9E1000000 41B8000C0000", gen, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 3072);
    expect(0, "B9A1020000 41B800010000", gen, 0, QS_DF_PUBLIC_KEY, QS_ALG_ECDH, 256);
    expect(0, "41B800080000", gen, 0, QS_DF_KEY_SIZE_ONLY, 0, 2048);
    expect(0, "41B805000000", gen, 0, QS_DF_UNDETERMINED, 0, 0);                    /* no key has 5 bits */
    expect(0, "4C8D05R26", "BCryptImportKeyPair", 0, QS_DF_PUBLIC_KEY, QS_ALG_FFDH, 0);
    expect(0, "B9E1000000 4C8D05R52", "BCryptImportKeyPair", 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);
    expect(0, "B9E1000000 4C8D05R26", "BCryptImportKeyPair", 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0); /* the handle decides */
    expect(0, "4C8D05R26", "NCryptImportKey", 0, QS_DF_PUBLIC_KEY, QS_ALG_FFDH, 0);
    /* mov dword [rsp+40h],1000h; lea r8,[rsp+40h]; lea rdx,"Length"; mov r9d,4 */
    expect(0, "C744244000100000 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_KEY_SIZE_ONLY, 0, 4096);
    expect(0, "C744244000100000 4C8D442440 488D15R08 41B908000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* 8 bytes */
    expect(0, "65C744244000100000 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* gs: another address */
    expect(0, "C744244000100000 FFD0 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* the callee may write it */
    expect(0, "C744244000100000 0FAB4C2450 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* bts reaches far */
    expect(0, "C744244000100000 890B 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* mov [rbx],ecx may hit it */
    expect(0, "C744244000100000 88442442 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* overlaps */
    expect(0, "C744244000100000 88442444 4C8D442440 488D15R08 41B904000000", prop, 0, QS_DF_KEY_SIZE_ONLY, 0, 4096); /* next to it */
    expect(0, "4C8D05R22 488D15R08 41B904000000", prop, 0, QS_DF_KEY_SIZE_ONLY, 0, 2048); /* a constant in the file */
    expect(0, "4C8D05R22 488D15R60 41B904000000", prop, 0, QS_DF_SKIP, 0, 0);       /* "KeyLength" is BCrypt's */
    expect(0, "4C8D05R22 488D15R60 41B904000000", "BCryptSetProperty", 0, QS_DF_KEY_SIZE_ONLY, 0, 2048);
    expect(0, "4C8D05R22 41B904000000", prop, 0, QS_DF_SKIP, 0, 0);
    expect(0, "BA00A40000 41B801000008", capi, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 2048);
    expect(0, "BA00A40000 458BC1", capi, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);
    expect(0, "BA02000000 41B801000008", capi, 0, QS_DF_KEY_SIZE_ONLY, 0, 2048);    /* AT_SIGNATURE */
    expect(0, "BA01000000 4533C0", capi, 0, QS_DF_UNDETERMINED, 0, 0);
    expect(0, "BA10660000 4533C0", capi, 0, QS_DF_OTHER, 0, 0);
    g_pe.sections[0].characteristics |= 0x80000000u; /* a writable string can change */
    qs_df_call w = run(0, "488D15R00", api(open), 0);
    qs_df_fact r = qs_df_meaning(g_f, &g_pe, &w);
    QS_CHECK(r.cls == QS_DF_PUBLIC_KEY && r.algorithm == QS_ALG_RSA && r.writable);
    expect(0, "4C8D05R22 488D15R08 41B904000000", prop, 0, QS_DF_UNDETERMINED, 0, 0); /* a size there is a variable */
}

static void meaning32(void) {
    image(1);
    const char *open = "BCryptOpenAlgorithmProvider", *prop = "NCryptSetProperty", *capi = "CryptGenKey";
    expect(1, "6A00 6A00 68V00 8D45FC 50", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);
    expect(1, "6A00 6A00 68V00 8D45FC 50 6A00", open, 1, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0); /* a tail jump: return address first */
    expect(1, "6A00 6A00 68V00 FFD0 8D45FC 50", open, 0, QS_DF_UNDETERMINED, 0, 0);
    expect(1, "8D7424F4 FFD0 6A00 6A00 68V00 50 891E", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0); /* esp after a call is a new unknown */
    expect(1, "6A00 6A00 BEV00 890F 56 8D45FC 50", open, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 0);
    expect(1, "C745FC000C0000 6A00 6A04 8D45FC 50 68V08 53", prop, 0, QS_DF_KEY_SIZE_ONLY, 0, 3072);
    expect(1, "57 6801000010 6800240000 53", capi, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 4096);
    expect(1, "83EC10 C744240800000004 C744240400A40000 C7042400000000", capi, 0, QS_DF_PUBLIC_KEY, QS_ALG_RSA, 1024);
}

/* ---- finding the calls ---- */
/* Code at 1000 with "RSA" ... at 2000 and one watched import slot at 3000. S: rel32 to the slot; Rnn: to k_ro + nn;
 * Tnn: to code offset nn. Returns the calls found. */
static uint32_t flow(const char *hex, uint32_t nops, qs_df_call *first) {
    static uint8_t img[0x800];
    memset(img, 0xCC, sizeof img);
    memcpy(img + 0x600, k_ro, sizeof k_ro);
    uint32_t n = 0;
    for (const char *p = hex; *p;) {
        if (*p == ' ') { p++; continue; }
        if (*p == 'N') { while (nops) img[n++] = 0x90, nops--; p++; continue; }
        if (*p == 'S' || *p == 'R' || *p == 'T') {
            uint32_t to = 0x3000;
            if (*p != 'S') to = (*p == 'R' ? 0x2000u : 0x1000u) + (uint32_t)(p[1] - '0') * 10u + (uint32_t)(p[2] - '0');
            p += *p == 'S' ? 1 : 3;
            uint32_t v = to - (0x1000 + n + 4);
            for (int i = 0; i < 4; i++) img[n++] = (uint8_t)(v >> (8 * i));
            continue;
        }
        const char h[3] = {p[0], p[1], 0};
        img[n++] = (uint8_t)strtoul(h, NULL, 16), p += 2;
    }
    image(0);
    g_f = (qs_buf){img, sizeof img};
    g_pe.outcome = QS_PE_VALID, g_pe.machine = QS_PE_MACHINE_AMD64, g_pe.magic = 0x20B, g_pe.entry_rva = 0x1000;
    g_pe.num_sections = 2;
    g_pe.sections[0].file_lo = 0x600;
    g_pe.sections[1].va = 0x1000, g_pe.sections[1].backed = 0x600, g_pe.sections[1].characteristics = 0x60000020;
    qs_df_import im = {0x3000, api("BCryptOpenAlgorithmProvider")};
    qs_code_limits lim = qs_code_limits_default();
    lim.df_imports = &im, lim.n_df_imports = 1;
    uint32_t got = 0;
    for (int use_asm = 0; use_asm < 2; use_asm++) {
        qs_code_result r;
        if (qs_code_analyze(g_f, &g_pe, NULL, NULL, use_asm, &lim, &r) != QS_RC_OK) { QS_CHECK(!"analysis"); return 0; }
        got = r.n_df;
        if (got) *first = r.df[0];
        qs_code_free(&r);
    }
    return got;
}
static void one(const char *hex, uint32_t nops, uint32_t calls, int cls, uint32_t rva) {
    qs_df_call c;
    memset(&c, 0, sizeof c);
    uint32_t n = flow(hex, nops, &c);
    qs_df_fact m = qs_df_meaning(g_f, &g_pe, &c);
    if (n != calls || (n && (m.cls != cls || c.rva != rva))) printf("  [%s] %u calls, class %u at %X\n", hex, n, m.cls, c.rva);
    QS_CHECK(n == calls);
    if (n) QS_CHECK(m.cls == cls && c.rva == rva && c.reachable);
}
static void call_sites(void) {
    one("488D15R00 FF15S C3", 0, 1, QS_DF_PUBLIC_KEY, 0x1007);
    one("488D15R00 E8T13 C3 FF25S", 0, 1, QS_DF_PUBLIC_KEY, 0x1007);           /* through an import thunk */
    one("488D15R00 FF25S", 0, 1, QS_DF_PUBLIC_KEY, 0x1007);                    /* a tail jump */
    one("FF25S", 0, 0, 0, 0);                                                 /* only the thunk */
    one("488D15R52 85C0 7507 488D15R00 FF15S C3", 0, 1, QS_DF_UNDETERMINED, 0x1012); /* two values meet at the call */
    one("488D15R00 85C0 7506 FF15S C3", 0, 1, QS_DF_PUBLIC_KEY, 0x100B);       /* a branch away changes nothing */
    one("488D15R00 FF15S 488D05T07 C3", 0, 1, QS_DF_UNDETERMINED, 0x1007);     /* the address of the call is taken */
    one("488D15R00 N FF15S C3", QS_DF_MAX_BACK - 1, 1, QS_DF_PUBLIC_KEY, 0x1007 + QS_DF_MAX_BACK - 1);
    one("488D15R00 N FF15S C3", QS_DF_MAX_BACK, 1, QS_DF_UNDETERMINED, 0x1007 + QS_DF_MAX_BACK);
    one("488D15R00 FF15S FF15S C3", 0, 2, QS_DF_PUBLIC_KEY, 0x1007);
    one("E9T12 FF15S C3 FF15S E9T05", 0, 2, QS_DF_UNDETERMINED, 0x1005); /* decoded in the other order */
    one("488BCA C3", 0, 0, 0, 0);
}

/* ---- the report ---- */
static const char *check(const char *cc, qs_report_view *v) {
    static char s[4000];
    snprintf(s, sizeof s,
             "{\"schema\":\"%s\",\"canonical\":{\"result\":\"COMPLETE\",\"coverage\":[],\"evidence\":["
             "{\"kind\":\"CALL_ARGUMENT\",\"location\":{\"rva\":4096}},{\"kind\":\"STRING_UTF16\",\"location\":{\"rva\":4200}}],\"findings\":[],"
             "\"crypto_calls\":%s,\"summary\":{\"exit_class\":0}}}", QS_REPORT_SCHEMA, cc);
    const char *why = NULL;
    if (qs_report_check(s, strlen(s), v, &why) == 0) { qs_report_view_free(v); return NULL; }
    return why ? why : "?";
}
#define CC(n, pk, ks, ot, un, l) "{\"calls\":" #n ",\"public_key\":" #pk ",\"key_size_only\":" #ks ",\"other_algorithm\":" #ot \
    ",\"undetermined\":" #un ",\"truncated\":false,\"listed\":[" l "]}"
#define C1 "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"key_bits\":2048,\"reachable\":true}"
#define C2 "{\"rva\":4200,\"api\":\"NCryptSetProperty\",\"key_bits\":2048,\"reachable\":false}"
#define C3 "{\"rva\":4300,\"api\":\"NCryptImportKey\",\"reachable\":false}"
static void report_check(void) {
    qs_report_view v;
    const char *w = check(CC(5, 1, 1, 2, 1, C1 "," C2 "," C3), &v);
    if (w) printf("  %s\n", w);
    QS_CHECK(w == NULL);
    QS_CHECK(check(CC(2, 0, 0, 2, 0, ""), &v) == NULL);
    static const char *const bad[] = {
        "[]", CC(5, 1, 1, 2, 2, C1 "," C2 "," C3), CC(4, 1, 1, 2, 1, C1 "," C2 "," C3), CC(5, 1, 1, 2, 1, C1 "," C2), CC(5, 2, 0, 2, 1, C1 "," C2 "," C3),
        CC(5, 0, 2, 2, 1, C1 "," C2 "," C3), CC(5, 1, 0, 2, 2, C1 "," C2 "," C3), CC(5, 1, 1, 2, 1, C2 "," C1 "," C3),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"system\",\"algorithm\":\"RSA\",\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"ROT13\",\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":1}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"key_bits\":127,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"key_bits\":65536,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"x\":1,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4097,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":true}"),  /* no evidence there */
        CC(1, 1, 0, 0, 0, "{\"rva\":4200,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":true}"), /* other evidence */
        CC(20000, 0, 0, 20000, 0, ""), CC(2, 0, 0, 0, 2, C3 "," C3)};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        w = check(bad[i], &v);
        if (!w || strncmp(w, "crypto_calls", 12) != 0) printf("  case %zu: %s\n", i, w ? w : "accepted");
        QS_CHECK(w && strncmp(w, "crypto_calls", 12) == 0);
    }
}

QS_TEST_MAIN(QS_T(against_interpreter), QS_T(meaning64), QS_T(meaning32), QS_T(call_sites), QS_T(report_check))
