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
    0xB0, 0xB4, 0xB8, 0xBB, 0xC1, 0xC6, 0xC7, 0xD1, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF, 0x0F, 0x0F, 0x0F, 0x0F, 0xA1, 0xA3, 0xA4, 0xAB, 0x19, 0x1B, 0xC9, 0x9C};

/* Runs of random instructions. The unknowns of the tracker are given the CPU's actual values: base k holds
 * whatever makes base + offset right when it first appears, so a wrong constant, offset or slot shows up. */
static uint32_t fuzz_step(int is32, uint32_t runs, uint32_t *constants, uint32_t *slots, uint32_t *pairs) {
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
                for (uint32_t g = 0; g < d.norg && g < 16; g++) { /* SPEC D87: is it really one of the two? */
                    const qs_df_val a = d.org[g].at, b = d.org[g].or_;
                    if (d.org[g].id != v.base || d.org[g].kind != QS_DF_O_EITHER || (a.base && !have[a.base]) || (b.base && !have[b.base])) continue;
                    const uint64_t x = ((a.base ? val[a.base] : 0) + a.v + v.v) & m, y = ((b.base ? val[b.base] : 0) + b.v + v.v) & m;
                    bad += x != real && y != real, ++*pairs;
                }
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
    printf("  %d-bit: %u steps, %u constants, %u slots, %u pairs compared\n", is32 ? 32 : 64, steps, *constants, *slots, *pairs);
    return 0;
}

static void against_interpreter(void) {
    for (int is32 = 0; is32 < 2; is32++) {
        uint32_t k = 0, s = 0, p = 0;
        QS_CHECK(fuzz_step(is32, 60000, &k, &s, &p) == 0);
        QS_CHECK(k > 50000 && s > 50000 && p > 1000); /* the comparison is not empty */
    }
}

/* ---- arguments ---- */
static const char k_ro[] = "R\0S\0A\0\0\0L\0e\0n\0g\0t\0h\0\0\0\0\x08\0\0D\0H\0P\0U\0B\0L\0I\0C\0B\0L\0O\0B\0\0\0A\0E\0S\0\0\0K\0e\0y\0L\0e\0n\0g\0t\0h\0\0\0D\0S\0A\0\0\0E\0C\0C\0P\0U\0B\0L\0I\0C\0B\0L\0O\0B\0\0";
enum { S_RSA = 0, S_LENGTH = 8, S_2048 = 22, S_DHBLOB = 26, S_AES = 52, S_KEYLENGTH = 60, S_DSA = 80, S_ECCBLOB = 88 };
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

static void openssl(void) { /* SPEC D80 */
    image(0);
    const int PK = QS_DF_PUBLIC_KEY;
    expect(0, "BA00080000", "RSA_generate_key_ex", 0, PK, QS_ALG_RSA, 2048);
    expect(0, "B900100000", "RSA_generate_key", 0, PK, QS_ALG_RSA, 4096);
    expect(0, "8BD1", "RSA_generate_key_ex", 0, PK, QS_ALG_RSA, 0); /* RSA whatever the size is */
    expect(0, "BA02000000", "RSA_generate_key_ex", 0, PK, QS_ALG_RSA, 0);
    expect(0, "BA000C0000", "EVP_PKEY_CTX_set_rsa_keygen_bits", 0, PK, QS_ALG_RSA, 3072);
    expect(0, "BA00080000", "DH_generate_parameters_ex", 0, PK, QS_ALG_FFDH, 2048);
    expect(0, "BA00040000", "DSA_generate_parameters_ex", 0, PK, QS_ALG_DSA, 1024);
    expect(0, "B99F010000", "EC_KEY_new_by_curve_name", 0, PK, QS_ALG_EC_UNSPECIFIED, 256);
    expect(0, "B9CC020000", "EC_GROUP_new_by_curve_name", 0, PK, QS_ALG_EC_UNSPECIFIED, 521);
    expect(0, "41B8CB020000", "EC_KEY_new_by_curve_name_ex", 0, PK, QS_ALG_EC_UNSPECIFIED, 384);
    expect(0, "BAC9020000", "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", 0, PK, QS_ALG_EC_UNSPECIFIED, 224);
    expect(0, "B901000000", "EC_KEY_new_by_curve_name", 0, PK, QS_ALG_EC_UNSPECIFIED, 0); /* another curve */
    expect(0, "B906000000", "EVP_PKEY_CTX_new_id", 0, PK, QS_ALG_RSA, 0);
    expect(0, "B90A040000", "EVP_PKEY_CTX_new_id", 0, PK, QS_ALG_X25519, 0);
    expect(0, "B93F040000", "EVP_PKEY_new_raw_public_key", 0, PK, QS_ALG_ED25519, 0);
    expect(0, "B957030000", "EVP_PKEY_CTX_new_id", 0, QS_DF_OTHER, 0, 0); /* HMAC */
    expect(0, "8BCA", "EVP_PKEY_CTX_new_id", 0, QS_DF_UNDETERMINED, 0, 0);
    static uint8_t t[] = "ed25519\0RSA\0HMAC\0";
    g_f = (qs_buf){t, sizeof t}, g_pe.sections[0].backed = sizeof t;
    expect(0, "488D15R00", "EVP_PKEY_CTX_new_from_name", 0, PK, QS_ALG_ED25519, 0);
    expect(0, "488D15R12", "EVP_PKEY_CTX_new_from_name", 0, QS_DF_OTHER, 0, 0);
    expect(0, "4C8D05R08 41B900080000", "EVP_PKEY_Q_keygen", 0, PK, QS_ALG_RSA, 2048);
    expect(0, "4C8D05R00 41B900080000", "EVP_PKEY_Q_keygen", 0, PK, QS_ALG_ED25519, 0); /* a size belongs to RSA only */
    uint8_t p[2];
    QS_CHECK(qs_df_wanted(api("RSA_generate_key_ex"), p) == 2 && p[0] == 1); /* the size: each value on its own */
    image(1);
    expect(1, "6A00 57 6800080000 56", "RSA_generate_key_ex", 0, PK, QS_ALG_RSA, 2048);
    expect(1, "689F010000", "EC_KEY_new_by_curve_name", 0, PK, QS_ALG_EC_UNSPECIFIED, 256);
}

/* which DLL exports a function decides whether an import of that name is watched */
static void imports(void) {
    static const struct { const char *dll, *fn; int watched; } I[] = {
        {"libcrypto-3-x64.dll", "RSA_generate_key_ex", 1}, {"LIBEAY32.dll", "RSA_generate_key_ex", 1}, {"msys-crypto-3.dll", "EVP_PKEY_CTX_new_id", 1}, {"other.dll", "RSA_generate_key_ex", 0},
        {"bcrypt.dll", "RSA_generate_key_ex", 0}, {"bcrypt.dll", "BCryptOpenAlgorithmProvider", 1}, {"libcrypto-3-x64.dll", "BCryptOpenAlgorithmProvider", 0}, {"libcrypto-3-x64.dll", "RSA_new", 0}};
    enum { N = sizeof I / sizeof *I };
    static char pool[1024];
    static qs_imp_module mod[N];
    static qs_imp_entry ent[N];
    qs_pe_tables t;
    memset(&t, 0, sizeof t);
    t.pool = pool, t.pool_len = 1, t.modules = mod, t.entries = ent, t.num_modules = t.num_entries = N;
    for (uint32_t i = 0; i < N; i++) {
        const char *s[2] = {I[i].dll, I[i].fn};
        qs_str *to[2] = {&mod[i].name, &ent[i].name};
        for (int k = 0; k < 2; k++) to[k]->off = t.pool_len, to[k]->len = (uint32_t)strlen(s[k]), memcpy(pool + t.pool_len, s[k], strlen(s[k]) + 1), t.pool_len += to[k]->len + 1;
        ent[i].module = i, ent[i].slot_loc.validity = QS_LOC_HAS_RVA, ent[i].slot_loc.rva = 0x3000 + 8 * i;
    }
    qs_df_import *v;
    uint32_t n, k = 0;
    QS_REQUIRE(qs_df_imports(&t, &v, &n) == QS_RC_OK);
    for (uint32_t i = 0; i < N; i++) {
        int there = k < n && v[k].slot_rva == 0x3000 + 8 * i;
        QS_CHECK(there == I[i].watched);
        if (!there) continue;
        QS_CHECK(strcmp(qs_df_api_name(v[k].api), I[i].fn) == 0);
        k++;
    }
    QS_CHECK(k == n);
    free(v);
}

/* ---- finding the calls ---- */
/* Code at 1000 with "RSA" ... at 2000 and one watched import slot at 3000. S: rel32 to the slot; Rnn: to k_ro + nn;
 * Tnn: to code offset nn; U: to a slot of BCryptOpenAlgorithmProvider; G, H: to global variables. Returns the calls found. */
static const char *g_api = "BCryptOpenAlgorithmProvider";
static int g_two; /* the slot U is watched too */
static char g_all[200]; /* every entry: * followed, ? partial, the algorithm; "|" between values of one call */
static uint32_t flow(const char *hex, uint32_t nops, qs_df_call *first) {
    static uint8_t img[0x800];
    memset(img, 0xCC, sizeof img);
    memcpy(img + 0x600, k_ro, sizeof k_ro);
    uint32_t n = 0;
    for (const char *p = hex; *p;) {
        if (*p == ' ') { p++; continue; }
        if (*p == 'N') { while (nops) img[n++] = 0x90, nops--; p++; continue; }
        if (*p == 'S' || *p == 'R' || *p == 'T' || *p == 'U' || *p == 'G' || *p == 'H') {
            uint32_t to = *p == 'U' ? 0x3008 : *p == 'G' ? 0x3100 : *p == 'H' ? 0x3108 : 0x3000;
            const int plain = *p != 'R' && *p != 'T';
            if (!plain) to = (*p == 'R' ? 0x2000u : 0x1000u) + (uint32_t)(p[1] - '0') * 10u + (uint32_t)(p[2] - '0');
            p += plain ? 1 : 3;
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
    const qs_df_import im[2] = {{0x3000, api(g_api)}, {0x3008, api("BCryptOpenAlgorithmProvider")}};
    qs_code_limits lim = qs_code_limits_default();
    lim.df_imports = im, lim.n_df_imports = g_two ? 2 : 1;
    uint32_t got = 0;
    for (int use_asm = 0; use_asm < 2; use_asm++) {
        qs_code_result r;
        if (qs_code_analyze(g_f, &g_pe, NULL, NULL, use_asm, &lim, &r) != QS_RC_OK) { QS_CHECK(!"analysis"); return 0; }
        got = r.n_df;
        if (got) *first = r.df[0];
        char all[200] = "";
        for (uint32_t i = 0; i < got && i < 8; i++) {
            qs_df_fact w = qs_df_meaning(g_f, &g_pe, &r.df[i]);
            snprintf(all + strlen(all), sizeof all - strlen(all), "%s%s%s%s", i ? r.df[i].alt ? "|" : " " : "", r.df[i].followed ? "*" : "",
                     r.df[i].partial ? "?" : "", w.cls == QS_DF_PUBLIC_KEY ? qs_algorithm_name(w.algorithm) : w.cls == QS_DF_OTHER ? "other" : "-");
            if (w.bits) snprintf(all + strlen(all), sizeof all - strlen(all), ":%u", w.bits);
        }
        if (use_asm) QS_CHECK(strcmp(all, g_all) == 0);
        snprintf(g_all, sizeof g_all, "%s", all);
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
    one("488D15R52 85C0 7507 488D15R00 FF15S C3", 0, 2, QS_DF_PUBLIC_KEY, 0x1012); /* two values meet at the call */
    one("488D15R00 85C0 7506 FF15S C3", 0, 1, QS_DF_PUBLIC_KEY, 0x100B);       /* a branch away changes nothing */
    one("488D15R00 FF15S 488D05T07 C3", 0, 1, QS_DF_PUBLIC_KEY, 0x1007);       /* the address of the call is taken */
    one("488D15R00 N FF15S C3", QS_DF_MAX_BACK - 1, 1, QS_DF_PUBLIC_KEY, 0x1007 + QS_DF_MAX_BACK - 1);
    one("488D15R00 N FF15S C3", QS_DF_MAX_BACK, 1, QS_DF_PUBLIC_KEY, 0x1007 + QS_DF_MAX_BACK);
    one("488D15R00 FF15S FF15S C3", 0, 2, QS_DF_PUBLIC_KEY, 0x1007);
    one("E9T12 FF15S C3 FF15S E9T05", 0, 2, QS_DF_UNDETERMINED, 0x1005); /* decoded in the other order */
    one("488BCA C3", 0, 0, 0, 0);
}

/* SPEC D45: values from before a jump and from callers. The function under test is at code offset 20 (0x14). */
static void way(const char *hex, const char *want) {
    qs_df_call c;
    flow(hex, 0, &c);
    if (strcmp(g_all, want) != 0) printf("  [%s] got '%s', want '%s'\n", hex, g_all, want);
    QS_CHECK(strcmp(g_all, want) == 0);
}
#define PAD "CCCCCCCCCCCCCC"
static void paths(void) {
    way("488D15R80 85C0 7507 488D15R00 FF15S C3", "*RSA|*DSA");
    way("488D15R52 85C0 7507 488D15R00 FF15S C3", "*RSA|*other");
    way("488D15R00 85C0 7507 488D15R00 FF15S C3", "*RSA");                                    /* the same on both ways */
    way("488D15R00 85C0 7502 FFD0 FF15S C3", "*?RSA");                                        /* a call destroys it on one way */
    way("488D15R00 85C0 9090 75FA FF15S C3", "*RSA");                                         /* a loop */
    way("488D15R00 85C0 4883C201 75F8 FF15S C3", "*?-|*?other|*?-|*?other|*?-|*?-");            /* a loop that moves the pointer on: stops, says so */
    way("4883EC28 FF15S C3", "-");                                                            /* from outside: the entry point */
    way("488D15R00 E8T20 C3 " PAD " 4883EC28 FF15S C3", "*RSA");                              /* a parameter */
    way("488D15R00 E9T20 C3 " PAD " 4883EC28 FF15S C3", "*RSA");                              /* a tail call */
    way("488D15R00 E8T30 488D15R52 E8T30 C3 CCCCCCCCCC 4883EC28 FF15S C3", "*RSA|*other");    /* two callers */
    way("488D15R00 E8T20 C3 " PAD " 4883EC28 FFD0 FF15S C3", "-");                            /* gone after a call */
    way("488D15R00 E8T20 C3 " PAD " 53 488BDA 85C0 7402 9090 488BD3 FF15S 5B C3", "*RSA");    /* kept in another register */
    way("488D15R00 E8T27 488D0DT27 C3 " PAD " 4883EC28 FF15S C3", "*?RSA");                   /* its address is taken: other callers */
    /* a stack slot across a jump */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 488B542420 FF15S C3", "*RSA");
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 488901 488B542420 FF15S C3", "*RSA");   /* its address was never made: no other pointer reaches it (SPEC D87) */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 4889442424 488B542420 FF15S C3", "-");  /* half of it overwritten */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 C644242000 488B542420 FF15S C3", "-");  /* a byte of it */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 FFD0 488B542420 FF15S C3", "*RSA");     /* nor does a called function */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 4889442428 488B542420 FF15S C3", "*RSA"); /* the slot beside it */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 488901 4889442430 488B542420 FF15S C3", "*RSA");
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 4889442424 4889442428 488B542420 FF15S C3", "-"); /* half, then that half's record goes */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 488944241C 488B542420 FF15S C3", "-");  /* the other half */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 0F11442420 488B542420 FF15S C3", "-");  /* an XMM register */
    way("4883EC28 488D05R00 4889442420 85C9 7402 9090 CD29 488B542420 FF15S C3", "-");        /* does not go on */
    /* 32-bit copies: the constant is cut, so it is no address any more */
    way("488D15R00 E8T20 C3 " PAD " 8BC2 85C9 7402 9090 8BD0 FF15S C3", "*-");
    way("488D15R00 E8T20 C3 " PAD " 8BC2 8BD0 FF15S C3", "*-");
    way("488D15R00 E8T20 C3 " PAD " 8BC2 4883C001 488BD0 FF15S C3", "-");                     /* cut, then added to: not followed */
    way("488D15R00 E8T40 E8T30 C3 CCCCCCCCCCCCCCCCCCCCCCCC C3 CCCCCCCCCCCCCCCCCC FF15S C3", "*RSA"); /* calls to falling addresses */
    /* a key size belongs to one way: not reported beside two algorithms */
    g_api = "BCryptGenerateKeyPair";
    way("B9E1000000 85C0 7505 B9D1020000 41B800080000 FF15S C3", "*DSA|*RSA");
    way("41B800080000 85C0 7506 41B800080000 B9E1000000 FF15S C3", "*RSA:2048");
    way("41B800080000 85C0 7506 41B8000C0000 B9E1000000 FF15S C3", "RSA");                    /* two sizes: none is named */
    g_api = "BCryptOpenAlgorithmProvider";
    /* a slot of the caller */
    way("488D05R00 4889442428 E8T24 C3 CCCCCCCCCCCC 488B542430 FF15S C3", "*RSA");
}

/* SPEC D81: results of called functions, handles, sizes behind a pointer. The called function is at code offset 15. */
static void results(void) {
    const char *const call = "E8T15 488BD0 FF15S C3 ";
    static const struct { const char *callee, *want; } C[] = {
        {"488D05R00 C3", "*RSA"},
        {"85C9 7408 488D05R00 C3 488D05R80 C3", "*RSA|*DSA"},
        {"85C9 7408 488D05R00 C3 33C0 C3", "*RSA"},                /* NULL: then the call fails */
        {"85C9 7408 488D05R00 C3 488D05R52 C3", "*RSA|*other"},
        {"488BC1 C3", "-"},                                        /* its own parameter */
        {"85C9 7408 488D05R00 C3 488BC1 C3", "*?RSA"},
        {"85C9 7406 E8T15 C3 488D05R00 C3", "*RSA"},               /* calls itself */
        {"E9T21 CC 488D05R00 C3", "*RSA"},                         /* goes on in another function */
        {"FFE0", "-"}, {"CC", "-"}, {"85C9 7402 FFE0 488D05R00 C3", "*?RSA"},
        {"488D05R00 FFD1 C3", "-"},                                /* what it returns comes from an unknown function */
        {"53 488D1DR00 FFD1 488BC3 5B C3", "*RSA"}};
    for (size_t i = 0; i < sizeof C / sizeof C[0]; i++) {
        char hex[200];
        snprintf(hex, sizeof hex, "%s%s", call, C[i].callee);
        way(hex, C[i].want);
    }
    way("E8T15 8BD0 FF15S C3 CC 488D05R00 C3", "-"); /* only half of the address */
    g_two = 1, g_api = "BCryptGenerateKeyPair";
#define OPEN(alg) "4883EC38 488D15" alg " 488D4C2430 FF15U "
#define GEN "41B800080000 FF15S C3"
    way(OPEN("R00") "488B4C2430 " GEN, "RSA *RSA:2048");
    way(OPEN("R52") "488B4C2430 " GEN, "other *other");
    way(OPEN("R00") "85C0 7502 9090 488B4C2430 " GEN, "RSA *RSA:2048");
    way(OPEN("R00") "488B4C2428 " GEN, "RSA -:2048");       /* another variable */
    way(OPEN("R00") "FFD0 488B4C2430 " GEN, "RSA -:2048");  /* a call may change it */
    way(OPEN("R00") "488B4C2430 4883C101 " GEN, "RSA -:2048");
    way("4883EC38 488BD6 488D4C2430 FF15U 488B4C2430 " GEN, "- -:2048"); /* opened for an unknown algorithm */
    way("4883EC38 85DB 7415 488D15R00 488D4C2430 FF15U EB14 9090 488D15R80 488D4C2430 FF15U 9090 488B4C2430 " GEN, "RSA DSA *DSA|*RSA");
    way("488D15R00 488D0DG FF15U FFD0 488B0DG " GEN, "RSA *?RSA:2048"); /* a global variable: other code may write it */
    way("488D15R00 488D0DG FF15U 488D15R80 488D0DG FF15U 488B0DG " GEN, "RSA DSA *?RSA|*?DSA");
    way("488D15R00 488D0DG FF15U 488B0DG " GEN, "RSA *?RSA:2048");
    way("488D15R00 488D0DG FF15U 488D15R80 488D0DH FF15U 488B0DH " GEN, "RSA DSA *?DSA:2048");
    way("4883EC38 85DB 7415 488D15R00 488D4C2430 FF15U EB11 9090 90 488BD6 488D4C2430 FF15U 9090 90 488B4C2430 " GEN, "RSA - *?RSA:2048"); /* one name is unknown */
    way("FFD0 488B0DG " GEN, "-:2048");
    g_api = "BCryptImportKeyPair";
    way(OPEN("R00") "488B4C2430 4C8D05R26 FF15S C3", "RSA FFDH"); /* the format names the algorithm */
    way(OPEN("R00") "488B4C2430 4C8BC6 FF15S C3", "RSA *RSA");
    way(OPEN("R52") "488B4C2430 4C8D05R88 FF15S C3", "other *other");
    way("488D15R00 488D0DG FF15U 488B0DG 4C8D05R88 FF15S C3", "RSA EC_UNSPECIFIED"); /* the format says more than a variable others may write */
    g_two = 0, g_api = "BCryptOpenAlgorithmProvider";
    way("85DB 7409 488D15R00 EB07 488B15G FF15S C3", "*?RSA"); /* a name, or what a variable holds */
    g_api = "NCryptSetProperty";
#define SIZE "4C8D442430 488D15R08 41B904000000 FF15S C3"
    way("4883EC38 C744243000080000 85C0 7502 9090 " SIZE, "*-:2048");
    way("4883EC38 C744243000080000 85C0 7508 C7442430000C0000 " SIZE, "-");  /* two sizes: none is named */
    way("4883EC38 C744243000080000 85C0 7502 FFD0 " SIZE, "*-:2048");     /* its address is made after the call only (SPEC D87) */
    way("4883EC38 488D4C2430 C744243000080000 85C0 7502 FFD0 " SIZE, "-");
    way("4883EC38 C744243000080000 85C0 7505 C644243101 " SIZE, "-");       /* a byte of it changes */
    way("4883EC38 C744243000080000 85C0 7504 85DB 7405 C644243101 " SIZE, "-");
    way("4883EC38 C744243000080000 FFD0 " SIZE, "-");
    g_api = "BCryptOpenAlgorithmProvider";
}

/* SPEC D87: slots whose address may be known elsewhere when a call or a store comes; one of two values. */
static void frames(void) {
#define KEEP(before, after) "4883EC48 488D05R00 4889442438 " before " 85C9 7402 9090 " after " 488B542438 FF15S C3"
    way(KEEP("", "FFD0"), "*RSA");
    way(KEEP("488D4C2438", "FFD0"), "-");             /* its address is an argument */
    way(KEEP("488D4C2430", "FFD0"), "-");             /* what starts below may reach over it */
    way(KEEP("488D4C2440", "FFD0"), "*RSA");          /* what starts above does not */
    way(KEEP("488D4C2440 4883E908", "FFD0"), "-");    /* ... unless it is moved down */
    way(KEEP("4889E1", "FFD0"), "-");                 /* RSP itself */
    way(KEEP("488922", "FFD0"), "-");                 /* ... stored in memory */
    way(KEEP("48890CCC", "FFD0"), "-");               /* an array that is written with an unknown index */
    way(KEEP("488B4CCC40", "FFD0"), "*RSA");          /* one above */
    way(KEEP("488B4C8C40", "FFD0"), "*RSA");
    way(KEEP("488B4CCC30", "FFD0"), "-");
    way(KEEP("488D4C2438", "488901"), "-");           /* a store through a pointer */
    way(KEEP("", "488D4C2438 FFD0"), "-");
    way(KEEP("", "FFD0 488D4C2438"), "*RSA");         /* too late to matter */
    way(KEEP("", "F348AB"), "*RSA");                  /* REP STOSQ through some pointer */
    way(KEEP("488D7C2430", "F348AB"), "-");
    way(KEEP("", "4883EC08 85C9 7500 4883C408 FFD0"), "-"); /* RSP is not the same everywhere: the frame is not understood */
    way("4883EC48 488D05R00 4889442438 FFD0 488D4C2438 85C9 75F5 488B542438 FF15S C3", "-");  /* a loop: made before the next call */
    way("4883EC48 488D05R00 4889442438 85C9 7502 FFD0 488B542438 FF15S 488D4C2438 FFD0 C3", "*RSA"); /* passed on after the last use */
    way("4883EC48 488D05R00 4889442438 85C9 7405 488D4C2438 FFD0 488B542438 FF15S C3", "-"); /* on one way: that counts */
    way("4883EC48 488D05R00 4889442418 85C9 7502 FFD0 488B542418 FF15S C3", "*?RSA"); /* the called function may use that place for itself */
    /* another name for the entry's RSP */
    way("488BC4 4883EC48 488D0DR00 488948F0 85C9 7402 FFD0 488B542438 FF15S C3", "*RSA"); /* the same slot */
    way("488BC4 4883EC48 488D0DR00 48894C2438 85C9 7404 488D48F0 9090 FFD0 488B542438 FF15S C3", "-");
    way("488BC4 4883EC48 488D0DR00 48894C2438 85C9 7404 90909090 9090 FFD0 488B542438 FF15S C3", "*RSA");
    /* RBP as a second name; as a pointer that moves */
    way("55 488D6C24E0 4881ECA0000000 488D05R00 48894510 85C9 7402 FFD0 488B5510 FF15S C3", "*RSA");
    way("55 488D6C24E0 4881ECA0000000 488D05R00 48894510 85C9 7404 488D4D10 9090 FFD0 488B5510 FF15S C3", "-");
    way("55 488D6C24E0 4881ECA0000000 488D05R00 48894510 85C9 7404 4883C508 9090 FFD0 488B5510 FF15S C3", "-");
    way("55 488D6C24E0 4881ECA0000000 488D05R00 48894510 48894C2910 85C9 7402 FFD0 488B5510 FF15S C3", "-"); /* RBP as the index */
    way(KEEP("48890CCC", ""), "-");                   /* the array store itself may hit it */
    way(KEEP("", "48890CCC"), "-");
    way(KEEP("48890CCC 4889442438", ""), "*RSA");     /* written again after it */
    way("55 488D6C24E0 4881ECA0000000 488D05R00 48894510 85C9 7402 9090 4883C508 FFD0 488B5510 FF15S C3", "-");
    way(KEEP("", "488D6C2438 FFD0"), "-");            /* RBP is no name for the frame here */
    /* the caller's side of the entry's RSP */
    way("488D05R00 4889442408 4883EC28 85C9 7402 FFD0 488B542430 FF15S C3", "*RSA");
    way("488D05R00 4889442408 488D4C2408 4883EC28 85C9 7402 FFD0 488B542430 FF15S C3", "*?RSA"); /* the way around the call */
    /* the entry's RSP in a register, used in a later run */
    way("488BC4 4883EC48 488D0DR00 48894C2438 85C9 7402 9090 488D48F0 FFD0 488B542438 FF15S C3", "-");
    way("488BC4 4883EC48 488D0DR00 48894C2438 85C9 7402 9090 488958F0 FFD0 488B542438 FF15S C3", "-");
    way("488BDC 4883EC48 488D0DR00 48894C2438 85C9 7402 9090 488D4BF0 FFD0 488B542438 FF15S C3", "-");
    /* what is not one clear function */
    way("4883EC48 488D05R00 4889442438 85C9 7402 FFE1 FFD0 488B542438 FF15S C3", "-");                  /* a jump to unknown places */
    way("4883EC48 488D05R00 4889442438 488D0DT25 FFD0 488B542438 FF15S C3", "-");                       /* entered in the middle, its address is taken */
    way("4883EC48 488D05R00 4889442438 E8T35 FFD0 488B542438 FF15S C3 4883EC48 E9T23", "-");             /* another function jumps in */
    way("4883EC48 488D05R00 4889442438 E8T47 85C9 7402 FFD0 488B542438 FF15S 4883C448 E9T47 C3", "*RSA"); /* ends in a tail call */
    way("4883EC48 488D05R00 4889442438 85C9 7514 85C0 7502 9090 FFD0 488B542438 FF15S C3 488D4C2438 EBE5", "-"); /* made further down, two runs before the call */
    way("488D0DR00 F348AB 488BD1 FF15S C3", "-");                                                       /* REP counts RCX down */
    /* one of two values */
    way("488D15R00 488D05R80 480F44D0 8BD2 FF15S C3", "-");
    way("488D15R00 488D05R80 85C9 480F44D0 FF15S C3", "*RSA|*DSA");
    way("488D15R00 480F44D1 FF15S C3", "*?RSA");
    way("488D15R00 488D05R00 480F44D0 FF15S C3", "RSA");
    way("488D15R00 488D05R80 480F44D0 4883C200 FFD1 FF15S C3", "-");
    way("53 488D1DR00 488D05R80 480F44D8 FFD1 488BD3 FF15S 5B C3", "*RSA|*DSA");
    way("488D15R00 488D05R80 0F44D0 FF15S C3", "*-|*-"); /* half of an address */
    way("488D15R00 488D05R80 480F44D0 488D05R52 480F45D0 FF15S C3", "*RSA|*DSA|*other");
    g_api = "CryptGenKey";
    way("1BD2 81E200800000 81CA00240000 FF15S C3", "*RSA|*RSA");               /* CALG_RSA_SIGN or CALG_RSA_KEYX */
    way("81E200800000 81CA00240000 FF15S C3", "*RSA|*RSA");
    way("81E200880000 81CA00240000 FF15S C3", "-");                       /* two bits: four values */
    way("33D2 85C9 0F95C2 C1E20F 81CA00220000 FF15S C3", "*DSA|*other"); /* 0x2200 or 0xA200 */
    way("1BD1 81E200800000 81CA00240000 FF15S C3", "*RSA|*RSA");
    way("1BD1 81CA00240000 FF15S C3", "-");
    g_api = "BCryptOpenAlgorithmProvider";
}

/* the counts and the list for calls with several values */
static void written(void) {
    static const uint8_t alg[] = {S_RSA, S_RSA, S_DSA, S_AES, S_AES, S_LENGTH};
    /* calls: {RSA, RSA, DSA, AES}, {AES}, {AES, partial}, {AES, no constant string} */
    qs_df_call v[8];
    memset(v, 0, sizeof v);
    image(0);
    for (int i = 0; i < 8; i++) {
        v[i].api = api("BCryptOpenAlgorithmProvider"), v[i].followed = i != 4, v[i].a[1].known = 1;
        v[i].rva = i < 4 ? 1 : (uint32_t)(i < 7 ? i : 6);
        v[i].alt = (uint8_t)(i < 4 ? i : i == 7);
        v[i].a[1].v = 0x140002000u + (i < 4 ? alg[i] : i == 7 ? 0u - 0x2000u : S_AES);
    }
    v[5].partial = 1;
    qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_df_write(&j, g_f, &g_pe, v, 8, 0) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    static const char want[] = "{\"calls\":4,\"public_key\":1,\"key_size_only\":0,\"other_algorithm\":1,\"undetermined\":2,\"any_format\":0,\"truncated\":false,\"listed\":["
        "{\"rva\":1,\"api\":\"BCryptOpenAlgorithmProvider\",\"algorithm\":\"RSA\",\"followed\":true,\"reachable\":false},"
        "{\"rva\":1,\"api\":\"BCryptOpenAlgorithmProvider\",\"algorithm\":\"DSA\",\"followed\":true,\"reachable\":false},"
        "{\"rva\":5,\"api\":\"BCryptOpenAlgorithmProvider\",\"reachable\":false},{\"rva\":6,\"api\":\"BCryptOpenAlgorithmProvider\",\"reachable\":false}]}";
    if (strcmp(j.buf, want) != 0) printf("  %s\n", j.buf);
    QS_CHECK(strcmp(j.buf, want) == 0);
    qs_json_free(&j);
}

/* ---- the report ---- */
static void any_format(void) {
    static const uint8_t blob[] = "P\0U\0B\0L\0I\0C\0B\0L\0O\0B\0\0";
    image(0);
    g_f = (qs_buf){blob, sizeof blob}, g_pe.sections[0].backed = sizeof blob;
    qs_df_call v[2];
    memset(v, 0, sizeof v);
    v[0].api = v[1].api = api("NCryptImportKey"), v[0].rva = 1, v[1].rva = 2, v[0].a[2].known = 1, v[0].a[2].v = 0x140002000u;
    qs_json j;
    qs_json_init(&j, 0, 0);
    QS_CHECK(qs_df_write(&j, g_f, &g_pe, v, 2, 0) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
    QS_CHECK(strstr(j.buf, "\"undetermined\":2,\"any_format\":1,") != NULL);
    qs_json_free(&j);
}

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
#define F1 "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"followed\":true,\"reachable\":true}"
#define F2 "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"DSA\",\"followed\":true,\"reachable\":true}"
#define F0 "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"DSA\",\"reachable\":true}"
#define C3 "{\"rva\":4300,\"api\":\"NCryptImportKey\",\"reachable\":false}"
static void report_check(void) {
    qs_report_view v;
    const char *w = check(CC(5, 1, 1, 2, 1, C1 "," C2 "," C3), &v);
    if (w) printf("  %s\n", w);
    QS_CHECK(w == NULL);
    QS_CHECK(check(CC(2, 0, 0, 2, 0, ""), &v) == NULL);
    QS_CHECK(check(CC(1, 1, 0, 0, 0, F1 "," F2), &v) == NULL); /* one call, two algorithms */
#define AF(n, more) "{\"calls\":1,\"public_key\":0,\"key_size_only\":0,\"other_algorithm\":0,\"undetermined\":1,\"any_format\":" #n more ",\"truncated\":false,\"listed\":[" C3 "]}"
    QS_CHECK(check(AF(1, ""), &v) == NULL);
    static const char *const bad[] = {
        AF(2, ""), AF(true, ""), AF(1, ",\"x\":1"), "[]", CC(5, 1, 1, 2, 2, C1 "," C2 "," C3), CC(4, 1, 1, 2, 1, C1 "," C2 "," C3), CC(5, 1, 1, 2, 1, C1 "," C2), CC(5, 2, 0, 2, 1, C1 "," C2 "," C3),
        CC(5, 0, 2, 2, 1, C1 "," C2 "," C3), CC(5, 1, 0, 2, 2, C1 "," C2 "," C3), CC(5, 1, 1, 2, 1, C2 "," C1 "," C3),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"system\",\"algorithm\":\"RSA\",\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"ROT13\",\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":1}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"key_bits\":127,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"key_bits\":65536,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"x\":1,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4097,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":true}"),  /* no evidence there */
        CC(1, 1, 0, 0, 0, "{\"rva\":4200,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"reachable\":true}"), /* other evidence */
        CC(2, 2, 0, 0, 0, F1 "," F2), CC(1, 1, 0, 0, 0, F1 "," F1), CC(1, 1, 0, 0, 0, F1 "," F0), CC(1, 1, 0, 0, 0, C1 "," F2),
        CC(1, 0, 0, 0, 1, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"followed\":true,\"reachable\":true}"),
        CC(1, 1, 0, 0, 0, "{\"rva\":4096,\"api\":\"CryptGenKey\",\"algorithm\":\"RSA\",\"followed\":false,\"reachable\":true}"),
        CC(20000, 0, 0, 20000, 0, ""), CC(2, 0, 0, 0, 2, C3 "," C3)};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        w = check(bad[i], &v);
        if (!w || strncmp(w, "crypto_calls", 12) != 0) printf("  case %zu: %s\n", i, w ? w : "accepted");
        QS_CHECK(w && strncmp(w, "crypto_calls", 12) == 0);
    }
}

QS_TEST_MAIN(QS_T(against_interpreter), QS_T(meaning64), QS_T(meaning32), QS_T(openssl), QS_T(imports), QS_T(call_sites), QS_T(paths), QS_T(results), QS_T(frames), QS_T(written), QS_T(any_format), QS_T(report_check))
