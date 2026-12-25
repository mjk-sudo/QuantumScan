/* SPEC D46: .NET method bodies. A small metadata image is built here (ECMA-335 II.22, II.24.2) around the IL
 * under test. Real files are compared with Microsoft's readers by tools/check_il.py. */
#include "qs_test.h"
#include "qs/model.h"
#include "qs/pe_il.h"
#include "qs/report.h"
#include "qs/report_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t g_f[0x40000];
static uint32_t g_n;
static qs_pe g_pe;
static uint32_t g_rows[64], g_row_at[64]; /* file offset of each table's rows */
static uint32_t g_method_size, g_tables, g_heads; /* offsets: #~ stream, first stream header */
#define VA 0x1000u
#define BODY 0x1000u /* file offset of the first body */

static void w16(uint32_t v) { g_f[g_n++] = (uint8_t)v, g_f[g_n++] = (uint8_t)(v >> 8); }
static void w32(uint32_t v) { w16(v & 0xFFFF), w16(v >> 16); }
static void wx(uint32_t v, int wide) { if (wide) w32(v); else w16(v); }

static char g_str[4096];
static uint32_t g_str_n;
static uint32_t str(const char *s) {
    uint32_t at = g_str_n;
    memcpy(g_str + at, s, strlen(s) + 1);
    g_str_n += (uint32_t)strlen(s) + 1;
    return at;
}

/* TypeRef rows from 1 */
enum { T_RSA = 1, T_CSP, T_CNGALG, T_ASYM, T_CONFIG, T_CURVE, T_NAMED, T_OTHER, T_FAKE, T_FAKE_CNG, T_NOT_CURVES, T_RSA_CURVES, T_LOOSE,
       T_STRENGTH, T_RSA_STRENGTH, T_RSA_PAIR, T_GEN_U, T_SIGN_U, T_CIPH_U, T_AGREE_U, T_FAKE_U, T_FAKE_STRENGTH, T_STR_NS, T_STR_NAME, T_SIGN_NS, T_BIG, T_REF, T_N = T_REF };
static const uint8_t k_alg[T_N] = {[0] = QS_ALG_RSA, [T_RSA_STRENGTH - 1] = QS_ALG_RSA, [T_RSA_PAIR - 1] = QS_ALG_RSA};
/* signatures: offsets in the #Blob heap built below */
enum { S_NONE = 1, S_I = 5, S_IC = 10, S_S = 17, S_SO = 22, S_FIELD = 29, S_STATIC_I = 32, S_STATIC_S = 38, S_LONG = 44, S_CI = 52, S_CCII = 59, S_C = 69 };
static const uint8_t k_blob[] = {0, 3, 0x20, 0, 1, 4, 0x20, 1, 1, 8, 6, 0x20, 2, 1, 8, 0x12, 9, 4, 0x20, 1, 1, 0x0E, 6, 0, 2, 0x1C, 0x0E, 0x1D, 0x1C, 2, 6, 8,
                                 5, 0, 1, 0x12, 5, 8, 5, 0, 1, 0x12, 5, 0x0E, 7, 0x20, 4, 1, 8, 8, 8, 8,
                                 6, 0x20, 2, 1, 0x12, 5, 8, 9, 0x20, 4, 1, 0x12, 5, 0x12, 5, 8, 8, 5, 0x20, 1, 1, 0x12, 5};
/* MemberRef rows from 1 */
static const struct { uint32_t type, tag; const char *name; uint32_t sig; } k_mem[] = {
    {T_RSA, 1, ".ctor", S_I}, {T_RSA, 1, "Create", S_STATIC_I}, {T_RSA, 1, ".ctor", S_IC}, {T_CSP, 1, ".ctor", S_NONE},                  /* 1-4 */
    {T_ASYM, 1, "Create", S_STATIC_S}, {T_CONFIG, 1, "CreateFromName", S_SO}, {T_CNGALG, 1, ".ctor", S_S}, {T_CNGALG, 1, "get_ECDsaP256", S_NONE}, /* 5-8 */
    {T_NAMED, 1, "get_nistP384", S_NONE}, {T_RSA, 1, "Field", S_FIELD}, {T_RSA, 0, ".ctor", S_I}, {T_RSA, 1, "Sign", S_I},                /* 9-12 */
    {T_RSA, 1, ".ctor", S_LONG}, {T_OTHER, 1, ".ctor", S_NONE}, {T_FAKE, 1, "get_nistP384", S_NONE}, {T_CNGALG, 1, "get_Sha256", S_NONE},  /* 13-16 */
    {T_CSP, 1, ".ctor", S_I}, {T_NAMED, 1, "get_nistP999", S_NONE}, {T_RSA, 1, "Create", 200}, {T_RSA, 1, "set_KeySize", S_I},             /* 17-20 */
    {T_FAKE_CNG, 1, "get_ECDsaP256", S_NONE}, {T_NOT_CURVES, 1, "get_nistP384", S_NONE}, {T_RSA_CURVES, 1, "get_nistP384", S_NONE}, {T_LOOSE, 1, "get_nistP384", S_NONE}, /* 21-24 */
    {T_GEN_U, 1, "GetKeyPairGenerator", S_STATIC_S}, {T_SIGN_U, 1, "GetSigner", S_STATIC_S}, {T_CIPH_U, 1, "GetCipher", S_STATIC_S},      /* 25-27 */
    {T_AGREE_U, 1, "GetBasicAgreement", S_STATIC_S}, {T_FAKE_U, 1, "GetKeyPairGenerator", S_STATIC_S}, {T_STRENGTH, 1, ".ctor", S_CI},    /* 28-30 */
    {T_RSA_STRENGTH, 1, ".ctor", S_CCII}, {T_RSA_PAIR, 1, "Init", S_C}, {T_FAKE_STRENGTH, 1, ".ctor", S_CI}, {T_RSA_PAIR, 1, "Other", S_C}, /* 31-34 */
    {T_RSA_PAIR, 1, ".ctor", S_I}, {T_STR_NS, 1, ".ctor", S_CI}, {T_STR_NAME, 1, ".ctor", S_CI}, {T_STRENGTH, 1, ".ctor", S_IC},
    {T_RSA_STRENGTH, 1, ".ctor", S_LONG}, {T_SIGN_U, 1, "GetOther", S_STATIC_S}, {T_CIPH_U, 1, "GetSigner", S_STATIC_S}, {T_SIGN_NS, 1, "GetSigner", S_STATIC_S},
    {T_BIG, 1, "op_Multiply", S_NONE}, {T_BIG, 1, "DivRem", S_NONE}, {T_BIG, 1, "Parse", S_NONE}}; /* 43-45 */                                                                                                      /* 35 */
#define N_MEM (sizeof k_mem / sizeof k_mem[0])
/* #US: "RSA" 1, "DH" 9, "AES" 15, "ECDSA_P384" 23, "ECDsa" 45, "R\u0153A" 57, "RSA" with a 2-byte length 65, without its last byte 74 */
static const char k_us[] = "\0\7R\0S\0A\0\0\5D\0H\0\0\7A\0E\0S\0\0\x15" "E\0C\0D\0S\0A\0_\0P\0" "3\0" "8\0" "4\0\0\x0B" "E\0C\0D\0s\0a\0\0\7R\0\x53\1A\0\1\x80\7R\0S\0A\0\0"
    "\x15" "r\0" "s\0" "a\0" "/\0" "N\0" "o\0" "n\0" "e\0" "/\0" "X\0\0" "\x1d" "S\0" "H\0" "A\0" "-\0" "2\0" "5\0" "6\0" "w\0" "i\0" "t\0" "h\0" "R\0" "S\0" "A\0\0" "\x1f" "s\0" "h\0" "a\0" "2\0" "5\0" "6\0" "w\0" "i\0" "t\0" "h\0" "e\0" "c\0" "d\0" "s\0" "a\0\0" "\x17" "S\0" "H\0" "A\0" "1\0" "w\0" "i\0" "t\0" "h\0" "D\0" "S\0" "A\0\0" "\x0f" "E\0" "d\0" "2\0" "5\0" "5\0" "1\0" "9\0\0" "\x13" "M\0" "L\0" "-\0" "D\0" "S\0" "A\0" "-\0" "6\0" "5\0\0" "\x05" "E\0" "C\0\0" "\x0d" "x\0" "2\0" "5\0" "5\0" "1\0" "9\0\0" "\x09" "R\0" "S\0" "A\0" "X\0\0" "\6R\0S\0A"; /* the last string moved to 248 */

typedef struct shape { int wide_str, wide_blob, bad_table, fields; } shape;

/* methods: hex IL, each with a tiny header if under 64 bytes, else a fat one */
static void image(const char *const *il, uint32_t n, shape s) {
    static const char *const type[T_N][2] = {{"RSA", "System.Security.Cryptography"}, {"CspParameters", "System.Security.Cryptography"},
        {"CngAlgorithm", "System.Security.Cryptography"}, {"AsymmetricAlgorithm", "System.Security.Cryptography"}, {"CryptoConfig", "System.Security.Cryptography"},
        {"ECCurve", "System.Security.Cryptography"}, {"NamedCurves", ""}, {"Object", "System"}, {"NamedCurves", ""},
        {"CngAlgorithm", "My.Space"}, {"NotCurves", ""}, {"NamedCurves", ""}, {"NamedCurves", ""},
        {"KeyGenerationParameters", "Org.BouncyCastle.Crypto"}, {"RsaKeyGenerationParameters", "Org.BouncyCastle.Crypto.Parameters"},
        {"RsaKeyPairGenerator", "Org.BouncyCastle.Crypto.Generators"}, {"GeneratorUtilities", "Org.BouncyCastle.Security"}, {"SignerUtilities", "Org.BouncyCastle.Security"},
        {"CipherUtilities", "Org.BouncyCastle.Security"}, {"AgreementUtilities", "Org.BouncyCastle.Security"}, {"GeneratorUtilities", "My.Space"}, {"KeyGenerationParameters", "My.Space"},
        {"KeyGenerationParameters", "Org.BouncyCastle.Other"}, {"OtherParameters", "Org.BouncyCastle.Crypto"}, {"SignerUtilities", "Org.BouncyCastle.Other"}, {"BigInteger", "System.Numerics"},
        {"ReferenceAssemblyAttribut_", "System.Runtime.CompilerServices"}}; /* patched to the real name by empty_bodies() */
    static const uint16_t scope[T_N] = {2, 2, 2, 2, 2, 2, T_CURVE << 2 | 3, 2, T_OTHER << 2 | 3, 2, T_CURVE << 2 | 3, T_RSA << 2 | 3, T_CURVE << 2 | 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2};
    uint32_t sn[T_N], ss[T_N], mn[N_MEM], rva[64], at = BODY;
    memset(g_f, 0, sizeof g_f);
    memset(g_rows, 0, sizeof g_rows);
    g_str_n = 1;
    for (uint32_t i = 0; i < T_N; i++) sn[i] = str(type[i][0]), ss[i] = type[i][1][0] ? str(type[i][1]) : 0;
    for (uint32_t i = 0; i < N_MEM; i++) mn[i] = str(k_mem[i].name);
    uint32_t s_t1 = str("App"), s_t2 = str("Other"), s_ns = str("My.Space"), s_m = str("Run");
    for (uint32_t i = 0; i < n; i++) {
        uint32_t len = il[i] ? (uint32_t)strlen(il[i]) / 2 : 0;
        rva[i] = il[i] ? VA + at : 0;
        if (!il[i]) continue;
        if (len < 64) g_f[at++] = (uint8_t)(len << 2 | 2);
        else { at = (at + 3) & ~3u, rva[i] = VA + at; g_f[at] = 0x13, g_f[at + 1] = 0x30, g_f[at + 4] = (uint8_t)len, g_f[at + 5] = (uint8_t)(len >> 8), g_f[at + 6] = (uint8_t)(len >> 16); at += 12; }
        for (uint32_t k = 0; k < len; k++) {
            const char h[3] = {il[i][2 * k], il[i][2 * k + 1], 0};
            g_f[at++] = (uint8_t)strtoul(h, NULL, 16);
        }
    }
    memset(&g_pe, 0, sizeof g_pe);
    g_pe.outcome = QS_PE_VALID, g_pe.num_sections = 1, g_pe.num_dirs = 16;
    g_pe.sections[0].va = VA, g_pe.sections[0].backed = g_pe.sections[0].vext = sizeof g_f, g_pe.size_of_image = VA + sizeof g_f;
    g_pe.dirs[14].va = VA, g_pe.dirs[14].size = 72;
    /* tables from 0x100 */
    g_n = g_tables = 0x100;
    g_rows[0] = 1, g_rows[1] = T_N, g_rows[2] = 2, g_rows[4] = (uint32_t)s.fields, g_rows[6] = n, g_rows[0x0A] = N_MEM;
    if (s.bad_table) g_rows[s.bad_table] = 1;
    w32(0), w16(2), g_f[g_n++] = (uint8_t)((s.wide_str ? 1 : 0) | (s.wide_blob ? 4 : 0)), g_f[g_n++] = 1;
    uint64_t valid = 0;
    for (int i = 0; i < 64; i++) valid |= (uint64_t)(g_rows[i] != 0) << i;
    w32((uint32_t)valid), w32((uint32_t)(valid >> 32)), w32(0), w32(0);
    for (int i = 0; i < 64; i++) if (g_rows[i]) w32(g_rows[i]);
    g_row_at[0] = g_n, w16(0), wx(0, s.wide_str), w16(0), w16(0), w16(0);
    g_row_at[1] = g_n;
    for (uint32_t i = 0; i < T_N; i++) w16(scope[i]), wx(sn[i], s.wide_str), wx(ss[i], s.wide_str);
    g_row_at[2] = g_n;
    w32(0), wx(s_t1, s.wide_str), wx(s_ns, s.wide_str), w16(0), w16(1), w16(1);
    w32(0), wx(s_t2, s.wide_str), wx(0, s.wide_str), w16(0), w16(1), w16(2);
    for (int i = 0; i < s.fields; i++) w16(0), wx(0, s.wide_str), wx(0, s.wide_blob);
    g_row_at[6] = g_n;
    for (uint32_t i = 0; i < n; i++) w32(rva[i]), w16(0), w16(0), wx(s_m, s.wide_str), wx(S_NONE, s.wide_blob), w16(1);
    g_method_size = n ? (g_n - g_row_at[6]) / n : 0;
    g_row_at[0x0A] = g_n;
    for (uint32_t i = 0; i < N_MEM; i++) w16(k_mem[i].type << 3 | k_mem[i].tag), wx(mn[i], s.wide_str), wx(k_mem[i].sig, s.wide_blob);
    uint32_t t_end = g_n, st = (g_n + 3) & ~3u, bl, us, end;
    memcpy(g_f + st, g_str, g_str_n);
    bl = (st + g_str_n + 3) & ~3u, memcpy(g_f + bl, k_blob, sizeof k_blob);
    us = (bl + (uint32_t)sizeof k_blob + 3) & ~3u, memcpy(g_f + us, k_us, sizeof k_us - 1);
    end = us + (uint32_t)sizeof k_us - 1;
    /* CLI header at 0, metadata root at 72 */
    g_n = 0, w32(72), w16(2), w16(5), w32(VA + 72), w32(end - 72), w32(1);
    g_n = 72, w32(0x424A5342), w16(1), w16(1), w32(0), w32(4), w32('v'), w16(0), w16(4);
    g_heads = g_n;
    w32(0x100 - 72), w32(t_end - 0x100), memcpy(g_f + g_n, "#~\0", 4), g_n += 4;
    w32(st - 72), w32(g_str_n), memcpy(g_f + g_n, "#Strings\0\0\0", 12), g_n += 12;
    w32(bl - 72), w32((uint32_t)sizeof k_blob), memcpy(g_f + g_n, "#Blob\0\0", 8), g_n += 8;
    w32(us - 72), w32((uint32_t)sizeof k_us - 1), memcpy(g_f + g_n, "#US", 4), g_n += 4;
}

/* scans g_f; got: one word per call: "RSA::.ctor=RSA:2048@Type::Method" */
static qs_il_result g_r;
static char g_got[4096];
static void scan(void) {
    qs_pe_clr c;
    qs_buf f = {g_f, sizeof g_f};
    g_got[0] = 0;
    qs_il_free(&g_r);
    QS_REQUIRE(qs_pe_clr_parse(f, &g_pe, &c) == QS_RC_OK);
    if (c.info.status != QS_TBL_ANALYZED) printf("  metadata: %s\n", qs_tbl_reason_name((qs_tbl_reason)c.info.reason));
    QS_REQUIRE(c.info.status == QS_TBL_ANALYZED);
    QS_REQUIRE(qs_il_scan(f, &g_pe, &c, k_alg, NULL, 0, &g_r) == QS_RC_OK);
    for (uint32_t i = 0; i < g_r.n_calls && strlen(g_got) < 3000; i++) {
        char a[QS_IL_NAME], b[QS_IL_NAME];
        const qs_il_call *k = &g_r.calls[i];
        qs_il_member_name(f, &c, k->member, a);
        qs_il_method_name(f, &c, k->method, b);
        QS_CHECK(k->ilen == (g_f[k->rva - VA] == 0xFE ? 6 : 5));
        snprintf(g_got + strlen(g_got), sizeof g_got - strlen(g_got), "%s%s=%s:%u@%s", i ? " " : "", a, qs_algorithm_name(k->algorithm), k->bits, b);
    }
}
static void one(const char *il, const char *want) { /* the calls of one body, without the method name */
    char w[600];
    image(&il, 1, (shape){0});
    scan();
    snprintf(w, sizeof w, "%s%s", want, want[0] ? "@My.Space.App::Run" : "");
    if (strcmp(g_got, w) != 0) printf("  [%s] got '%s', want '%s'\n", il, g_got, w);
    QS_CHECK(strcmp(g_got, w) == 0 && g_r.bodies == 1 && g_r.undecodable == 0);
}

/* SPEC D84: could the code be public-key arithmetic? */
static void patch(const char *from, const char *to) { /* a name in the #Strings heap */
    size_t n = strlen(from) + 1;
    for (size_t i = 0; i + n < sizeof g_f; i++)
        if (memcmp(g_f + i, from, n) == 0 && (i == 0 || g_f[i - 1] == 0)) { memcpy(g_f + i, to, strlen(to) + 1); return; }
    QS_CHECK(!"name not found");
}
/* SPEC D85: a reference assembly has no code by design; empty bodies alone, or the mark alone, say nothing */
static void empty_bodies(void) {
    static const struct { const char *a, *b; int mark, ns; uint8_t stripped; uint32_t bad; } T[] = {
        {"", "", 1, 1, 1, 0}, {"", NULL, 1, 1, 1, 0}, {"", "", 0, 1, 0, 2}, {"", "2A", 1, 1, 0, 1}, {"2A", "2A", 1, 1, 0, 0}, {"", "24", 1, 1, 0, 2}, {"", "", 1, 0, 0, 2}, {NULL, NULL, 1, 1, 0, 0}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        const char *il[2] = {T[i].a, T[i].b};
        image(il, 2, (shape){0});
        if (T[i].mark) patch("ReferenceAssemblyAttribut_", "ReferenceAssemblyAttribute");
        if (!T[i].ns) patch("System.Runtime.CompilerServices", "My.Runtime.CompilerServices");
        scan();
        if (g_r.stripped != T[i].stripped || g_r.undecodable != T[i].bad) printf("  case %u: stripped %u, undecodable %u\n", (unsigned)i, g_r.stripped, g_r.undecodable);
        QS_CHECK(g_r.stripped == T[i].stripped && g_r.undecodable == T[i].bad);
    }
}
static void arithmetic(void) {
    static const struct { const char *il, *il2; uint8_t math; } T[] = {
        {"2A", NULL, 0}, {"0203" "5A" "2A", NULL, 0},                        /* a product of 32-bit values */
        {"026E" "036E" "5A" "2A", NULL, 1}, {"026A" "036A" "5A" "2A", NULL, 1}, /* (ulong)a * (ulong)b; long */
        {"020396" "0304" "D8" "2A", NULL, 1}, {"024C" "03" "D9" "2A", NULL, 1}, /* from an array of 64-bit limbs, by address; mul.ovf */
        {"026E" "1F0A" "5A" "2A", NULL, 0}, {"026E" "1F0A6E" "5A" "2A", NULL, 0}, {"026E" "1F0A6A" "00" "5A" "2A", NULL, 0}, /* by 10 */
        {"026E" "210202020202000000" "5A" "2A", NULL, 0}, {"026A" "230000000000001440" "5A" "2A", NULL, 0}, {"1F13" "026E" "5A" "2A", NULL, 1},
        {"026E" "2A", "02035A2A", 0},                                         /* in different methods */
        {"0203" "5A" "1F1064" "9D" "2A", NULL, 1}, {"0203" "5A" "1F1063" "53" "2A", NULL, 1}, {"0203" "5A" "9D" "2A", NULL, 0}, /* 16-bit limbs */
        {"0203" "5A" "1F1064" "2A", NULL, 0}, {"021F0A" "5A" "1F1064" "9D" "2A", NULL, 0},
        {"026E" "2B02" "1F0A" "036E" "5A" "2A", NULL, 1},
        {"282B00000A" "2A", "282C00000A" "2A", 1}, {"282B00000A" "2A", NULL, 0}, {"282C00000A" "2A", NULL, 0}, {"282B00000A" "282C00000A" "2A", NULL, 1}, {"282B00000A" "282D00000A" "2A", NULL, 0}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        const char *il[2] = {T[i].il, T[i].il2};
        image(il, T[i].il2 ? 2 : 1, (shape){0});
        scan();
        if (g_r.math != T[i].math || g_r.undecodable) printf("  [%s] math %u, want %u, undecodable %u\n", T[i].il, g_r.math, T[i].math, g_r.undecodable);
        QS_CHECK(g_r.math == T[i].math && g_r.undecodable == 0);
    }
    static const struct { const char *from, *to; uint8_t math; } N[] = {
        {"op_Multiply", "op_Modulus", 1}, {"op_Multiply", "ModPow", 1}, {"op_Multiply", "Remainder", 1}, {"op_Multiply", "BigMul", 1}, {"op_Multiply", "op_Addition", 0},
        {"op_Multiply", "\x01", 1}, {"System.Numerics", "My.Numerics", 1}, {"BigInteger", "BigThing", 0}};
    for (size_t i = 0; i < sizeof N / sizeof N[0]; i++) {
        const char *il = "2A";
        image(&il, 1, (shape){0});
        patch(N[i].from, N[i].to);
        scan();
        if (g_r.math != N[i].math) printf("  %s for %s: math %u\n", N[i].to, N[i].from, g_r.math);
        QS_CHECK_EQ_U64(g_r.math, N[i].math);
    }
}

#define K2048 "2000080000"
static void sizes(void) {
    one(K2048 "730100000A2A", "RSA::.ctor=RSA:2048");
    QS_CHECK_EQ_U64(g_r.calls[0].rva, VA + BODY + 1 + 5);
    one(K2048 "280200000A2A", "RSA::Create=RSA:2048");
    one(K2048 "6F1400000A2A", "RSA::set_KeySize=RSA:2048");
    one(K2048 "730C00000A2A", "RSA::Sign=RSA:0");             /* a number, but not a size */
    one(K2048 "730D00000A2A", "RSA::.ctor=RSA:0");            /* four parameters */
    one(K2048 "281300000A2A", "");                            /* no readable signature */
    one(K2048 "00730100000A2A", "RSA::.ctor=RSA:2048");       /* nop between */
    one(K2048 "14730300000A2A", "RSA::.ctor=RSA:2048");       /* ldnull for the CspParameters */
    one(K2048 "730400000A730300000A2A", "RSA::.ctor=RSA:2048"); /* new CspParameters() */
    one(K2048 "731100000A730300000A2A", "RSA::.ctor=RSA:0");  /* that constructor takes the number itself */
    one(K2048 "25730300000A2A", "RSA::.ctor=RSA:0");          /* dup */
    one(K2048 "730300000A2A", "RSA::.ctor=RSA:0");            /* the number is the second argument */
    one("7E01000004730100000A2A", "RSA::.ctor=RSA:0");        /* a static field */
    one("1F7F730100000A2A", "RSA::.ctor=RSA:0");              /* 127 */
    one("2080000000730100000A2A", "RSA::.ctor=RSA:128");
    one("20FFFF0000730100000A2A", "RSA::.ctor=RSA:65535");
    one("2000000100730100000A2A", "RSA::.ctor=RSA:0");        /* 65536 */
    one("1FFF730100000A2A", "RSA::.ctor=RSA:0");              /* -1 */
    one("1E730100000A2A", "RSA::.ctor=RSA:0");
    /* two ways to the call: b ? 1024 : 2048, with and without a nop at the join */
    one("022D07" K2048 "2B05" "2000040000" "730100000A2A", "RSA::.ctor=RSA:0");
    one("022D07" K2048 "2B05" "2000040000" "00730100000A2A", "RSA::.ctor=RSA:0");
    one("0239070000002000080000" "2B05" "2000040000" "730100000A2A", "RSA::.ctor=RSA:0");
    one("0245010000000700000020000800002B05" "2000040000" "730100000A2A", "RSA::.ctor=RSA:0"); /* switch */
    one("022D05" "2600000000" K2048 "730100000A2A", "RSA::.ctor=RSA:2048");       /* a target at the constant itself is fine */
    one("0245020000000000000005000000" K2048 "730100000A2A", "RSA::.ctor=RSA:0"); /* the second way of a switch */
    one(K2048 "7E01000004" "730300000A2A", "RSA::.ctor=RSA:2048"); /* a static field as CspParameters */
    one("DE00" K2048 "730100000A2A", "RSA::.ctor=RSA:2048");  /* leave.s */
    one(K2048 "DE00" "730100000A2A", "RSA::.ctor=RSA:0");
    one(K2048 "DD00000000" "730100000A2A", "RSA::.ctor=RSA:0");
}

static void names(void) {
    one("7201000070280500000A2A", "AsymmetricAlgorithm::Create=RSA:0");
    one("722D000070280500000A2A", "AsymmetricAlgorithm::Create=ECDSA:0");
    one("720F000070280500000A2A", "");                        /* AES */
    one("7217000070280500000A2A", "");                        /* a CNG name is not one of these */
    one("7239000070280500000A2A", "");                        /* not ASCII */
    one("72FF000070280500000A2A", "");                        /* outside the heap */
    one("02280500000A2A", "");                                /* not a constant */
    one("720100007014280600000A2A", "CryptoConfig::CreateFromName=RSA:0");
    one("7201000070280600000A2A", "");
    one("7209000070730700000A2A", "CngAlgorithm::.ctor=FFDH:0");
    one("7217000070730700000A2A", "CngAlgorithm::.ctor=ECDSA:384");
    one("280800000A2A", "CngAlgorithm::get_ECDsaP256=ECDSA:256");
    one("281000000A2A", "");                                  /* get_Sha256 */
    one("280900000A2A", "NamedCurves::get_nistP384=EC_UNSPECIFIED:384");
    one("280F00000A2A", "");                                  /* another type's NamedCurves */
    one("281200000A2A", "");                                  /* no such size */
    one("280A00000A2A", "");                                  /* a field */
    one("280B00000A2A", "");                                  /* parent is a TypeDef */
    one("280E00000A2A", "");                                  /* System.Object */
    one("280100000B2A", "");                                  /* another table */
    one("281500000A2A", "");                                  /* My.Space.CngAlgorithm */
    one("281600000A2A", "");                                  /* ECCurve.NotCurves */
    one("281700000A2A", "");                                  /* RSA.NamedCurves */
    one("281800000A2A", "");                                  /* a NamedCurves outside any type */
    one("7241000070280500000A2A", "AsymmetricAlgorithm::Create=RSA:0");
    one("72F8000070280500000A2A", "");
    one("7E01000070280500000A2A", "");                        /* ldsfld */
    one("720100007025280600000A2A", "");                      /* dup */
    one(K2048 "FE060200000A2A", "RSA::Create=RSA:0");         /* its address, not a call */
    one("281900000A2A", "");                                  /* past the MemberRef rows */
    one("FE060200000A2A", "RSA::Create=RSA:0");               /* ldftn */
    one(K2048 "7B0100000A2A", "");                            /* ldfld */
}

static void bouncy(void) {
    one("72DA000070281900000A2A", "GeneratorUtilities::GetKeyPairGenerator=EC_UNSPECIFIED:0");
    one("72E0000070281900000A2A", "GeneratorUtilities::GetKeyPairGenerator=X25519:0");
    one("72C6000070281900000A2A", "");
    one("7260000070281900000A2A", ""); /* a signer name */
    one("7260000070281A00000A2A", "SignerUtilities::GetSigner=RSA:0");
    one("727E000070281A00000A2A", "SignerUtilities::GetSigner=ECDSA:0");
    one("729E000070281A00000A2A", "SignerUtilities::GetSigner=DSA:0");
    one("72B6000070281A00000A2A", "SignerUtilities::GetSigner=ED25519:0");
    one("72C6000070281A00000A2A", "");
    one("724A000070281B00000A2A", "CipherUtilities::GetCipher=RSA:0");
    one("72EE000070281B00000A2A", "");
    one("7260000070281B00000A2A", "");
    one("72E0000070281C00000A2A", "AgreementUtilities::GetBasicAgreement=X25519:0");
    one("72DA000070281C00000A2A", "");
    one("7209000070281C00000A2A", "AgreementUtilities::GetBasicAgreement=FFDH:0");
    one("72DA000070281D00000A2A", ""); /* the same names in My.Space */
    one(K2048 "731E00000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:2048"); /* new KeyGenerationParameters(r, 2048) */
    one(K2048 "731E00000A00" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:2048");
    one(K2048 "731E00000A" "14" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* not directly before */
    one(K2048 "731E00000A" "26" "6F2000000A" "2A", "RsaKeyPairGenerator::Init=RSA:0");
    one(K2048 "732100000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* My.Space.KeyGenerationParameters */
    one(K2048 "731E00000A" "2B00" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* a branch target between */
    one("02" "731E00000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0");
    one(K2048 "731E00000A" "6F2200000A2A", "RsaKeyPairGenerator::Other=RSA:0");
    one(K2048 "1F64" "731F00000A2A", "RsaKeyGenerationParameters::.ctor=RSA:2048");
    one(K2048 "02" "731F00000A2A", "RsaKeyGenerationParameters::.ctor=RSA:0");
    one(K2048 "732300000A2A", "RsaKeyPairGenerator::.ctor=RSA:0"); /* one number, but not a documented size */
    one(K2048 "732400000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* KeyGenerationParameters of another namespace */
    one(K2048 "732500000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* another class */
    one(K2048 "732600000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* other parameters */
    one(K2048 K2048 "732700000A2A", "RsaKeyGenerationParameters::.ctor=RSA:0"); /* other parameters */
    one("022D0A" K2048 "731E00000A" "6F2000000A2A", "RsaKeyPairGenerator::Init=RSA:0"); /* Init is also reached without the constructor */
    one("7260000070282800000A2A", ""); /* GetOther */
    one("7260000070282900000A2A", ""); /* CipherUtilities.GetSigner */
    one("7260000070282A00000A2A", ""); /* SignerUtilities elsewhere */
    /* the file's own types: who uses their methods */
    static const struct { const char *il[3]; int app, other; } k[] = {{{"28020000062A", "2A", NULL}, 0, 1}, {{"28010000062A", "2A", NULL}, 0, 0},
        {{"2A", "FE06010000062A", NULL}, 1, 0}, {{"2A", "73010000062A", NULL}, 1, 0}, {{"2A", "28030000062A", NULL}, 0, 0}, {{"28030000062A", "2A", NULL}, 0, 0},
        {{"2A", "280100000A2A", NULL}, 0, 0}, {{"2A", "7F010000062A", NULL}, 0, 0}, {{"2A", NULL, NULL}, 0, 0}};
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        qs_pe_clr c;
        qs_il_def d[3];
        const char *ns, *name;
        qs_buf f = {g_f, sizeof g_f};
        image(k[i].il, 2, (shape){0});
        QS_REQUIRE(qs_pe_clr_parse(f, &g_pe, &c) == QS_RC_OK);
        QS_CHECK(qs_il_type_def(f, &c, 0, &ns, &name) && strcmp(ns, "My.Space") == 0 && strcmp(name, "App") == 0);
        QS_CHECK(qs_il_type_def(f, &c, 1, &ns, &name) && ns[0] == 0 && strcmp(name, "Other") == 0 && !qs_il_type_def(f, &c, 2, &ns, &name));
        qs_il_def_methods(f, &c, 0, &d[0]), qs_il_def_methods(f, &c, 1, &d[1]), qs_il_def_methods(f, &c, 2, &d[2]);
        QS_CHECK(d[0].first == 1 && d[0].end == 2 && d[0].has_body && d[1].first == 2 && d[1].end == 3 && d[1].has_body == (k[i].il[1] != NULL) && d[2].end == 0);
        qs_il_free(&g_r);
        QS_REQUIRE(qs_il_scan(f, &g_pe, &c, k_alg, d, 2, &g_r) == QS_RC_OK);
        if (d[0].called != k[i].app || d[1].called != k[i].other) printf("  case %zu: %d %d\n", i, d[0].called, d[1].called);
        QS_CHECK(d[0].called == k[i].app && d[1].called == k[i].other);
        memset(g_f + g_row_at[2] + 12, 0xFF, 2); /* App's MethodList: out of range */
        qs_il_def_methods(f, &c, 0, &d[0]);
        QS_CHECK(d[0].first == d[0].end && !d[0].has_body);
        memset(g_f + g_row_at[2] + 26, 0xFF, 2);
        qs_il_def_methods(f, &c, 1, &d[1]);
        QS_CHECK(d[1].first == d[1].end && d[1].end == 3);
        qs_il_free(&g_r);
        QS_CHECK(qs_il_scan(f, &g_pe, &c, k_alg, NULL, 1, &g_r) == QS_RC_BAD_ARG && qs_il_scan(f, &g_pe, &c, k_alg, d, 255, &g_r) == QS_RC_BAD_ARG);
    }
}

static void bodies(void) {
    static const struct { const char *il; uint32_t bad; const char *want; } T[] = {
        {"24", 1, ""}, {"FE", 1, ""}, {"FE08", 1, ""}, {"FEFF", 1, ""}, {"20000000", 1, ""}, {"2B01", 1, ""}, {"2BFD", 1, ""}, {"2BFE", 0, ""},
        {"3800000000", 1, ""}, {"38FAFFFFFF", 1, ""}, {"38FBFFFFFF", 0, ""}, {"4501000000", 1, ""}, {"45FFFFFFFF", 1, ""}, {"450100000001000000" "2A", 1, ""},
        {"450200000000000000000000", 1, ""}, {"45020000000000000001000000" "002A", 0, ""}, {"DE01", 1, ""}, {"DD01000000", 1, ""}, {"", 1, ""},
        {K2048 "730100000A24", 1, "RSA::.ctor=RSA:0@My.Space.App::Run"}, /* read up to the error; branches are not known: no size */
        {"2100000000000000002A", 0, ""}, {"2200000000" "2300000000000000002A", 0, ""}, {"FE1900" "FE1201" "FE0901002A", 0, ""}};
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        image(&T[i].il, 1, (shape){0});
        scan();
        if (g_r.undecodable != T[i].bad || strcmp(g_got, T[i].want)) printf("  [%s] bad=%u '%s'\n", T[i].il, g_r.undecodable, g_got);
        QS_CHECK(g_r.bodies == 1 && g_r.undecodable == T[i].bad && strcmp(g_got, T[i].want) == 0);
    }
    /* every one-byte opcode: defined ones take exactly their operand (two nops would end elsewhere) */
    char big[2 * 90 + 40] = "";
    for (int i = 0; i < 80; i++) strcat_s(big, sizeof big, "00");
    strcat_s(big, sizeof big, K2048 "730100000A2A");
    const char *two[3] = {big, NULL, K2048 "730100000A2A"};
    image(two, 3, (shape){0}); /* a fat body, a method without one, a second type */
    scan();
    QS_CHECK(strcmp(g_got, "RSA::.ctor=RSA:2048@My.Space.App::Run RSA::.ctor=RSA:2048@Other::Run") == 0);
    QS_CHECK(g_r.bodies == 2 && g_r.undecodable == 0 && g_r.il_bytes == 91 + 11 && g_r.native == 0);
    uint32_t fat = 0x1000;
    QS_CHECK_EQ_U64(g_r.calls[0].rva, VA + fat + 12 + 85);
    g_f[fat + 1] = 0x20, g_f[fat + 4] = 40; /* header of 2 dwords, before nops only */
    scan();
    QS_CHECK(g_r.undecodable == 1 && g_r.n_calls == 1);
    g_f[fat + 4] = 91;
    g_f[fat + 1] = 0x30, g_f[fat + 7] = 0xFF; /* code size past the section */
    scan();
    QS_CHECK(g_r.undecodable == 1 && g_r.n_calls == 1);
    g_f[fat + 7] = 0, g_f[fat] = 0x10; /* neither tiny nor fat */
    scan();
    QS_CHECK(g_r.undecodable == 1 && g_r.n_calls == 1);
    g_f[fat] = 0x13, g_f[g_row_at[6] + 4] = 1; /* machine code (native) */
    scan();
    QS_CHECK(g_r.native == 1 && g_r.bodies == 1 && g_r.n_calls == 1);
    g_f[g_row_at[6] + 4] = 0, g_f[g_row_at[6] + 3] = 0x7F; /* RVA outside */
    scan();
    QS_CHECK(g_r.undecodable == 1 && g_r.bodies == 2 && g_r.n_calls == 1);
}

static void layouts(void) {
    /* a branch target of one body is not one of the next */
    const char *pair[2] = {"2B03" "000000" "2A", K2048 "730100000A2A"};
    image(pair, 2, (shape){0});
    scan();
    QS_CHECK(strcmp(g_got, "RSA::.ctor=RSA:2048@Other::Run") == 0);
    const char *il = K2048 "730100000A2A";
    const shape S[] = {{1, 0, 0, 0}, {0, 1, 0, 0}, {1, 1, 0, 3}, {0, 0, 0, 7}};
    for (int i = 0; i < 4; i++) {
        image(&il, 1, S[i]);
        scan();
        QS_CHECK(strcmp(g_got, "RSA::.ctor=RSA:2048@My.Space.App::Run") == 0);
    }
    for (int t = 3; t <= 7; t += 2) { /* FieldPtr, MethodPtr, ParamPtr */
        image(&il, 1, (shape){0, 0, t, 0});
        scan();
        QS_CHECK(!g_r.layout_ok && g_r.bodies == 0);
    }
    image(&il, 1, (shape){0});
    uint32_t size = 0;
    memcpy(&size, g_f + g_heads + 4, 4);
    size -= 1; /* the last MemberRef row is cut */
    memcpy(g_f + g_heads + 4, &size, 4);
    scan();
    QS_CHECK(!g_r.layout_ok);
    image(&il, 1, (shape){0});
    memset(g_f + g_heads + 12 + 20 + 4, 0xFF, 4); /* #Blob size */
    scan();
    QS_CHECK(!g_r.layout_ok);
    /* names that cannot be shown */
    image(&il, 1, (shape){0});
    memset(g_f + g_row_at[6] + 8, 0xFF, 2);
    scan();
    QS_CHECK(strcmp(g_got, "RSA::.ctor=RSA:2048@") == 0);
}

static void limits(void) {
    /* 60 methods share one body: twice the file's size is the most that is read */
    static char big[2 * 0x20000 + 1];
    memset(big, '0', sizeof big - 1);
    const char *il[60];
    for (int i = 0; i < 60; i++) il[i] = NULL;
    il[0] = big;
    image(il, 60, (shape){0});
    for (uint32_t i = 1; i < 60; i++) memcpy(g_f + g_row_at[6] + i * g_method_size, g_f + g_row_at[6], 4);
    scan();
    QS_CHECK(g_r.budget_hit && g_r.il_bytes == 4 * 0x20000 && g_r.undecodable == 0);
    /* more calls than are kept */
    for (uint32_t i = 0; i < 0x20000; i++) big[2 * i] = '0', big[2 * i + 1] = '0';
    for (uint32_t i = 0; i + 5 <= 0x20000; i += 5) memcpy(big + 2 * i, "280200000A", 10);
    image(il, 3, (shape){0});
    for (uint32_t i = 1; i < 3; i++) memcpy(g_f + g_row_at[6] + i * g_method_size, g_f + g_row_at[6], 4);
    scan();
    QS_CHECK(g_r.truncated && g_r.n_calls == QS_IL_MAX_CALLS && !g_r.budget_hit);
}

/* ---- the report ---- */
static void section(void) {
    const char *il[2] = {K2048 "730100000A" "280900000A2A", "280200000A2A"};
    qs_pe_clr c;
    qs_json j;
    image(il, 2, (shape){0});
    scan();
    QS_REQUIRE(qs_pe_clr_parse((qs_buf){g_f, sizeof g_f}, &g_pe, &c) == QS_RC_OK && g_r.n_calls == 3);
    for (int skip = 0; skip < 2; skip++) { /* a call without evidence is not listed, and the list says it is not whole */
        g_r.calls[1].skip = (uint8_t)skip;
        qs_json_init(&j, 0, 0);
        QS_CHECK(qs_il_write(&j, (qs_buf){g_f, sizeof g_f}, &c, &g_r) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
        static const char *const want[2] = {
            "{\"bodies\":2,\"native\":0,\"undecodable\":0,\"il_bytes\":22,\"calls\":3,\"truncated\":false,\"listed\":["
            "{\"rva\":8198,\"calls\":\"RSA::.ctor\",\"algorithm\":\"RSA\",\"key_bits\":2048,\"method\":\"My.Space.App::Run\"},"
            "{\"rva\":8203,\"calls\":\"NamedCurves::get_nistP384\",\"algorithm\":\"EC_UNSPECIFIED\",\"key_bits\":384,\"method\":\"My.Space.App::Run\"},"
            "{\"rva\":8210,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\",\"method\":\"Other::Run\"}]}",
            "{\"bodies\":2,\"native\":0,\"undecodable\":0,\"il_bytes\":22,\"calls\":2,\"truncated\":true,\"listed\":["
            "{\"rva\":8198,\"calls\":\"RSA::.ctor\",\"algorithm\":\"RSA\",\"key_bits\":2048,\"method\":\"My.Space.App::Run\"},"
            "{\"rva\":8210,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\",\"method\":\"Other::Run\"}]}"};
        if (strcmp(j.buf, want[skip])) printf("  %s\n", j.buf);
        QS_CHECK(strcmp(j.buf, want[skip]) == 0);
        qs_json_free(&j);
    }
}

static const char *check(const char *mc) {
    static char s[4000];
    snprintf(s, sizeof s,
             "{\"schema\":\"%s\",\"canonical\":{\"result\":\"COMPLETE\",\"coverage\":[],\"evidence\":["
             "{\"kind\":\"CLR_CALL\",\"text\":\".NET code calls RSA::Create (RSA, 2048 bits)\"},{\"kind\":\"CLR_CALL\",\"text\":\".NET code calls DSA::Create (DSA)\"},"
             "{\"kind\":\"STRING_UTF16\",\"text\":\".NET code calls X::Y (RSA)\"}],\"findings\":[],"
             "\"managed_code\":%s,\"summary\":{\"exit_class\":0}}}", QS_REPORT_SCHEMA, mc);
    const char *why = NULL;
    qs_report_view v;
    if (qs_report_check(s, strlen(s), &v, &why) == 0) { int ok = v.il != 0; qs_report_view_free(&v); return ok ? NULL : "not in the view"; }
    return why ? why : "?";
}
#define MC(b, u, n, l) "{\"bodies\":" #b ",\"native\":0,\"undecodable\":" #u ",\"il_bytes\":9,\"calls\":" #n ",\"truncated\":false,\"listed\":[" l "]}"
#define I1 "{\"rva\":4096,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\",\"key_bits\":2048,\"method\":\"A::B\"}"
#define I2 "{\"rva\":4000,\"calls\":\"DSA::Create\",\"algorithm\":\"DSA\"}"
static void report_check(void) {
    const char *w = check(MC(3, 1, 2, I1 "," I2));
    if (w) printf("  %s\n", w);
    QS_CHECK(w == NULL && check(MC(0, 0, 0, "")) == NULL);
    static const char *const bad[] = {
        "[]", "{}", MC(3, 4, 2, I1 "," I2), MC(0, 0, 2, I1 "," I2), MC(3, 1, 3, I1 "," I2), MC(3, 1, 1, I1 "," I2), MC(3, 1, 70000, ""), MC(-1, 0, 0, ""),
        MC(3, 1, 1, "{\"rva\":1,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\"}"), MC(3, 1, 1, "{\"rva\":1,\"calls\":\"RSA::Create\",\"algorithm\":\"DSA\",\"key_bits\":2048}"),
        MC(3, 1, 1, "{\"rva\":1,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\",\"key_bits\":1024}"), MC(3, 1, 1, "{\"rva\":1,\"calls\":\"RSA::Create\",\"algorithm\":\"RSA\",\"key_bits\":8}"),
        MC(3, 1, 1, "{\"rva\":1,\"calls\":\"X::Y\",\"algorithm\":\"RSA\"}"), MC(3, 1, 1, "{\"rva\":1,\"calls\":\"DSA::Create\",\"algorithm\":\"ROT13\"}"),
        MC(3, 1, 1, "{\"rva\":1,\"calls\":\"DSA::Create\"}"), MC(3, 1, 1, "{\"rva\":-1,\"calls\":\"DSA::Create\",\"algorithm\":\"DSA\"}"),
        MC(3, 1, 1, "{\"rva\":1,\"calls\":\"DSA::Create\",\"algorithm\":\"DSA\",\"x\":1}"), MC(3, 1, 1, "{\"rva\":1,\"calls\":\"DSA::Create\",\"algorithm\":\"DSA\",\"method\":1}")};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        if (!check(bad[i])) printf("  accepted: %s\n", bad[i]);
        QS_CHECK(check(bad[i]) != NULL);
    }
}

/* any bytes: no crash, no read outside (ASan), and the counts hold */
static void noise(void) {
    const char *il[2] = {K2048 "730100000A2A", "7217000070730700000A2A"};
    uint32_t s = 12345;
    for (int i = 0; i < 20000; i++) {
        image(il, 2, (shape){(i & 1), (i >> 1) & 1, 0, i & 3});
        for (int k = 0; k < 1 + i % 4; k++) {
            s = s * 1103515245u + 12345u;
            uint32_t at = (s >> 8) % 1100;
            g_f[at >= 1000 ? BODY + at - 1000 : at] = (uint8_t)(s >> 3);
        }
        qs_pe_clr c;
        qs_il_result r;
        uint8_t *alg = NULL;
        QS_REQUIRE(qs_pe_clr_parse((qs_buf){g_f, sizeof g_f}, &g_pe, &c) == QS_RC_OK);
        if (c.info.status != QS_TBL_ANALYZED) continue;
        QS_REQUIRE((alg = calloc((size_t)c.rows + 1, 1)) != NULL);
        memset(alg, QS_ALG_RSA, c.rows);
        QS_CHECK(qs_il_scan((qs_buf){g_f, sizeof g_f}, &g_pe, &c, alg, NULL, 0, &r) == QS_RC_OK && r.undecodable <= r.bodies);
        qs_json j;
        qs_json_init(&j, 0, 0);
        QS_CHECK(qs_il_write(&j, (qs_buf){g_f, sizeof g_f}, &c, &r) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
        qs_json_free(&j);
        qs_il_free(&r);
        free(alg);
    }
}

QS_TEST_MAIN(QS_T(arithmetic), QS_T(empty_bodies), QS_T(sizes), QS_T(names), QS_T(bouncy), QS_T(bodies), QS_T(layouts), QS_T(limits), QS_T(section), QS_T(report_check), QS_T(noise))
