/* .NET method bodies; contract and sources: include/qs/pe_il.h. */
#include "qs/model.h" /* before pe_tables.h: both define QS_STR_NONE */
#include "qs/pe_il.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/dataflow.h"

static uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const uint8_t *p) { return rd16(p) | rd16(p + 2) << 16; }
static uint32_t rdx(const uint8_t *p, uint32_t size) { return size == 4 ? rd32(p) : rd16(p); }

/* Operand bytes per opcode (III.1.2.1 and each instruction's format): s = switch, x = undefined. */
static const char k_one[257] =
    "00000000000000111111000000000001" "4848x004440111111111111144444444"
    "44444s00000000000000000000000000" "00000000000000044444440xx4044444"
    "44000000000044040000000000000000" "000444xxxxxxxxxxxxx00000000xxxxx"
    "xx40xx4xxxxxxxxx4000000000000410" "0xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
static const char k_two[33] = "00000044x2222220x0100440010x400x"; /* FE xx */

/* ---- names and heaps ---- */
/* NUL-terminated #Strings entry of printable ASCII: its length, 0 if empty, -1 if unusable */
static int heap_name(qs_buf f, const qs_pe_clr *c, uint32_t idx, const char **s) {
    *s = "";
    if (idx >= c->str_len) return -1;
    const uint8_t *p = f.ptr + c->str_off + idx;
    uint32_t max = c->str_len - idx, k = 0;
    if (max > QS_IL_NAME) max = QS_IL_NAME;
    for (; k < max && p[k]; k++)
        if (p[k] < 0x20 || p[k] > 0x7E) return -1;
    if (k == max) return -1;
    *s = (const char *)p;
    return (int)k;
}

/* II.23.2 compressed unsigned integer at p[*i] (n bytes available); 0 when cut or not one */
static int compressed(const uint8_t *p, uint32_t n, uint32_t *i, uint32_t *v) {
    if (*i >= n) return 0;
    uint32_t b = p[*i], w = b < 0x80 ? 1 : b < 0xC0 ? 2 : b < 0xE0 ? 4 : 0;
    if (!w || n - *i < w) return 0;
    *v = w == 1 ? b : w == 2 ? (b & 0x3F) << 8 | p[*i + 1] : (b & 0x1F) << 24 | (uint32_t)p[*i + 1] << 16 | (uint32_t)p[*i + 2] << 8 | p[*i + 3];
    *i += w;
    return 1;
}
static const uint8_t *heap_blob(qs_buf f, uint64_t off, uint32_t len, uint32_t idx, uint32_t *n) {
    const uint8_t *p = f.ptr + off;
    uint32_t i = idx;
    if (!compressed(p, len, &i, n) || *n > len - i) return NULL;
    return p + i;
}

typedef struct typeref { uint32_t scope; const char *name, *ns; } typeref;
static int type_ref(qs_buf f, const qs_pe_clr *c, uint32_t row, typeref *t) { /* row from 1 */
    if (row == 0 || row > c->rows) return 0;
    const uint8_t *p = f.ptr + c->rows_off + (uint64_t)(row - 1) * c->row_size;
    t->scope = rdx(p, c->scope_size);
    p += c->scope_size;
    return heap_name(f, c, rdx(p, c->str_size), &t->name) >= 0 && heap_name(f, c, rdx(p + c->str_size, c->str_size), &t->ns) >= 0;
}

/* MemberRef row (from 1): its TypeRef row (0: another kind of parent), name and signature */
static uint32_t member_ref(qs_buf f, const qs_pe_clr *c, uint32_t row, uint32_t *name, uint32_t *sig) {
    const uint8_t *p = f.ptr + c->member_off + (uint64_t)(row - 1) * c->member_size;
    uint32_t parent = rdx(p, c->parent_size);
    *name = rdx(p + c->parent_size, c->str_size);
    *sig = rdx(p + c->parent_size + c->str_size, c->blob_size);
    return (parent & 7) == 1 ? parent >> 3 : 0; /* II.24.2.6 MemberRefParent: tag 1 = TypeRef */
}

int qs_il_member_name(qs_buf f, const qs_pe_clr *c, uint32_t member, char out[QS_IL_NAME]) {
    uint32_t name, sig;
    const char *s;
    typeref t;
    out[0] = 0;
    if (member == 0 || member > c->members) return 0;
    uint32_t row = member_ref(f, c, member, &name, &sig);
    if (!type_ref(f, c, row, &t) || heap_name(f, c, name, &s) <= 0) return 0;
    int n = snprintf(out, QS_IL_NAME, "%s::%s", t.name, s);
    if (n > 0 && n < (int)QS_IL_NAME) return 1;
    out[0] = 0;
    return 0;
}

int qs_il_method_name(qs_buf f, const qs_pe_clr *c, uint32_t method, char out[QS_IL_NAME]) {
    const char *m, *type, *ns;
    out[0] = 0;
    if (method == 0 || method > c->methods) return 0;
    if (heap_name(f, c, rdx(f.ptr + c->method_off + (uint64_t)(method - 1) * c->method_size + 8, c->str_size), &m) <= 0) return 0;
    /* II.22.37: a type owns the methods from its MethodList up to the next type's; rows are in that order */
    uint32_t lo = 0, hi = c->typedefs;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const uint8_t *p = f.ptr + c->typedef_off + (uint64_t)mid * c->typedef_size;
        if (rdx(p + c->typedef_size - c->method_idx, c->method_idx) <= method) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return 0;
    const uint8_t *p = f.ptr + c->typedef_off + (uint64_t)(lo - 1) * c->typedef_size + 4;
    if (heap_name(f, c, rdx(p, c->str_size), &type) <= 0 || heap_name(f, c, rdx(p + c->str_size, c->str_size), &ns) < 0) return 0;
    int n = snprintf(out, QS_IL_NAME, "%s%s%s::%s", ns, ns[0] ? "." : "", type, m);
    if (n > 0 && n < (int)QS_IL_NAME) return 1;
    out[0] = 0;
    return 0;
}

int qs_il_type_def(qs_buf f, const qs_pe_clr *c, uint32_t i, const char **ns, const char **name) {
    *ns = *name = "";
    if (!c->code_ok || i >= c->typedefs) return 0;
    const uint8_t *p = f.ptr + c->typedef_off + (uint64_t)i * c->typedef_size + 4;
    if (heap_name(f, c, rdx(p, c->str_size), name) < 0) *name = "";
    if (heap_name(f, c, rdx(p + c->str_size, c->str_size), ns) < 0) *ns = "";
    return 1;
}

void qs_il_def_methods(qs_buf f, const qs_pe_clr *c, uint32_t i, qs_il_def *d) {
    memset(d, 0, sizeof *d);
    if (!c->code_ok || i >= c->typedefs) return;
    const uint8_t *p = f.ptr + c->typedef_off + (uint64_t)(i + 1) * c->typedef_size - c->method_idx;
    d->first = rdx(p, c->method_idx);
    d->end = i + 1 < c->typedefs ? rdx(p + c->typedef_size, c->method_idx) : c->methods + 1;
    if (d->end > c->methods + 1) d->end = c->methods + 1;
    if (d->first == 0 || d->first > d->end) d->first = d->end;
    for (uint32_t m = d->first; m < d->end && !d->has_body; m++) {
        const uint8_t *row = f.ptr + c->method_off + (uint64_t)(m - 1) * c->method_size;
        d->has_body = rd32(row) != 0 && !(rd16(row + 4) & 3);
    }
}

/* ---- which members matter ---- */
enum { ARG_NONE = 0, ARG_SIZE, ARG_SIZE_CSP, ARG_NAME, ARG_NAME_ARGS, ARG_CNG_NAME, ARG_NEW /* a constructor without parameters */,
       ARG_STRENGTH, ARG_RSA_STRENGTH, ARG_INIT, ARG_BC_PAIR, ARG_BC_SIGNER, ARG_BC_CIPHER, ARG_BC_AGREE /* BouncyCastle, SPEC D47 */ };
typedef struct member { uint8_t alg, arg; uint16_t bits; uint8_t big; } member; /* alg 0 and arg < ARG_NAME: not of interest */

static const struct { const char *s; uint16_t alg; } k_name[] = { /* AsymmetricAlgorithm.Create(String), "algName" */
    {"RSA", QS_ALG_RSA}, {"System.Security.Cryptography.RSA", QS_ALG_RSA}, {"DSA", QS_ALG_DSA}, {"System.Security.Cryptography.DSA", QS_ALG_DSA},
    {"ECDsa", QS_ALG_ECDSA}, {"ECDsaCng", QS_ALG_ECDSA}, {"System.Security.Cryptography.ECDsaCng", QS_ALG_ECDSA}, {"ECDH", QS_ALG_ECDH},
    {"ECDiffieHellman", QS_ALG_ECDH}, {"ECDiffieHellmanCng", QS_ALG_ECDH}, {"System.Security.Cryptography.ECDiffieHellmanCng", QS_ALG_ECDH}};
static const struct { const char *s; uint16_t alg, bits; } k_getter[] = { /* CngAlgorithm properties */
    {"get_Rsa", QS_ALG_RSA, 0}, {"get_ECDsa", QS_ALG_ECDSA, 0}, {"get_ECDsaP256", QS_ALG_ECDSA, 256}, {"get_ECDsaP384", QS_ALG_ECDSA, 384},
    {"get_ECDsaP521", QS_ALG_ECDSA, 521}, {"get_ECDiffieHellman", QS_ALG_ECDH, 0}, {"get_ECDiffieHellmanP256", QS_ALG_ECDH, 256},
    {"get_ECDiffieHellmanP384", QS_ALG_ECDH, 384}, {"get_ECDiffieHellmanP521", QS_ALG_ECDH, 521}};
#define COUNT(a) (sizeof(a) / sizeof(a)[0])
static const char k_ns[] = "System.Security.Cryptography";
static const char k_bc[] = "Org.BouncyCastle.";

/* II.23.2.2 MethodRefSig: parameter types as one letter each (i int32, s string, o object[], c class), at most 3; 0 = not a method */
static int params(const uint8_t *p, uint32_t n, char out[4]) {
    uint32_t i = 1, count, v;
    memset(out, 0, 4);
    if (n < 3 || (p[0] & 0x0F) > 5 || (p[0] & 0x10)) return 0; /* 6..: field, locals, property; 0x10: generic */
    if (!compressed(p, n, &i, &count)) return 0;
    for (uint32_t k = 0; k <= count && k <= 3; k++) { /* the return type, then the parameters */
        char t = '?';
        if (i >= n) return 0;
        uint8_t e = p[i++];
        if (e == 0x08) t = 'i';
        else if (e == 0x0E) t = 's';
        else if (e == 0x1D && i < n && p[i] == 0x1C) t = 'o', i++;
        else if (e == 0x11 || e == 0x12) { t = 'c'; if (!compressed(p, n, &i, &v)) return 0; }
        else if (e > 0x0E && e != 0x18 && e != 0x19 && e != 0x1C) { if (k < 3) out[k] = '?'; return 1; } /* not needed further */
        if (k > 0) out[k - 1] = t;
        if (k == 3 && count > 3) out[0] = '?';
    }
    return 1;
}

/* SPEC D84: what this member does with big numbers. Public-key code reduces products modulo a number. System.Numerics.BigInteger:
 * BIG_MOD (ModPow, %), BIG_MUL, BIG_DIV, or nothing of that. Another big-number type, or a name that cannot be read: BIG_MOD. */
enum { BIG_MUL = 1, BIG_DIV = 2, BIG_MOD = 4 };
static int big_math(qs_buf f, const qs_pe_clr *c, uint32_t row) {
    static const struct { const char *s; int is; } k[] = {{"ModPow", BIG_MOD}, {"op_Modulus", BIG_MOD}, {"Remainder", BIG_MOD}, {"Multiply", BIG_MUL},
        {"op_Multiply", BIG_MUL}, {"Pow", BIG_MUL}, {"Divide", BIG_DIV}, {"op_Division", BIG_DIV}, {"DivRem", BIG_DIV}};
    uint32_t name, sig;
    const char *s;
    typeref r;
    uint32_t t = member_ref(f, c, row, &name, &sig);
    if (t == 0) return 0;
    if (t > c->rows || heap_name(f, c, name, &s) < 0 || !type_ref(f, c, t, &r)) return BIG_MOD;
    if (strstr(s, "BigMul") || strstr(s, "MultiplyHigh") || strstr(s, "MultiplyNoFlags")) return BIG_MOD;
    if (strcmp(r.ns, "System.Numerics") == 0 && strcmp(r.name, "BigInteger") == 0) {
        for (uint32_t i = 0; i < COUNT(k); i++)
            if (strcmp(s, k[i].s) == 0) return k[i].is;
        return 0;
    }
    return strstr(r.name, "BigInt") || strstr(r.name, "BigNum") || strstr(r.name, "Bignum") ? BIG_MOD : 0;
}

static member classify(qs_buf f, const qs_pe_clr *c, const uint8_t *type_alg, uint32_t row) {
    member m = {0, ARG_NONE, 0, 0};
    uint32_t name, sig, n;
    const char *s;
    char a[4];
    uint32_t t = member_ref(f, c, row, &name, &sig);
    if (t == 0 || t > c->rows || heap_name(f, c, name, &s) <= 0) return m;
    const uint8_t *b = heap_blob(f, c->blob_off, c->blob_len, sig, &n);
    if (!b || !params(b, n, a)) return m;
    int ctor = strcmp(s, ".ctor") == 0;
    if (ctor && a[0] == 0) m.arg = ARG_NEW;
    typeref r, outer;
    if (!type_ref(f, c, t, &r)) return m;
    if (strncmp(r.ns, k_bc, sizeof k_bc - 1) == 0) { /* sources: docs/sources.md S37 */
        const char *ns = r.ns + sizeof k_bc - 1;
        m.alg = type_alg[t - 1];
        if (ctor && strcmp(ns, "Crypto") == 0 && strcmp(r.name, "KeyGenerationParameters") == 0 && strcmp(a, "ci") == 0) m.arg = ARG_STRENGTH;
        else if (ctor && strcmp(r.name, "RsaKeyGenerationParameters") == 0 && strcmp(a, "?ci") == 0) m.arg = ARG_RSA_STRENGTH;
        else if (m.alg && strcmp(s, "Init") == 0 && strcmp(a, "c") == 0) m.arg = ARG_INIT;
        else if (strcmp(ns, "Security") == 0 && strcmp(a, "s") == 0) {
            static const struct { const char *type, *member; uint8_t arg; } k[] = {
                {"GeneratorUtilities", "GetKeyPairGenerator", ARG_BC_PAIR}, {"SignerUtilities", "GetSigner", ARG_BC_SIGNER},
                {"CipherUtilities", "GetCipher", ARG_BC_CIPHER}, {"AgreementUtilities", "GetBasicAgreement", ARG_BC_AGREE},
                {"AgreementUtilities", "GetRawAgreement", ARG_BC_AGREE}};
            for (uint32_t i = 0; i < COUNT(k); i++)
                if (strcmp(r.name, k[i].type) == 0 && strcmp(s, k[i].member) == 0) m.arg = k[i].arg;
        }
        return m;
    }
    if (type_alg[t - 1]) {
        m.alg = type_alg[t - 1];
        if ((ctor || strcmp(s, "Create") == 0) && strcmp(a, "i") == 0) m.arg = ARG_SIZE;
        else if (ctor && strcmp(a, "ic") == 0) m.arg = ARG_SIZE_CSP;
        else if (strcmp(s, "set_KeySize") == 0 && strcmp(a, "i") == 0) m.arg = ARG_SIZE;
        return m;
    }
    if (r.ns[0] == 0) { /* a nested type: ECCurve.NamedCurves (scope tag 3 = TypeRef) */
        if (strcmp(r.name, "NamedCurves") != 0 || (r.scope & 3) != 3 || !type_ref(f, c, r.scope >> 2, &outer) ||
            strcmp(outer.name, "ECCurve") != 0 || strcmp(outer.ns, k_ns) != 0)
            return m;
        const char *d = strncmp(s, "get_nistP", 9) == 0 ? s + 9 : strncmp(s, "get_brainpoolP", 14) == 0 ? s + 14 : NULL;
        unsigned long v = d ? strtoul(d, NULL, 10) : 0;
        if (v >= 160 && v <= 521) m.alg = QS_ALG_EC_UNSPECIFIED, m.bits = (uint16_t)v;
        return m;
    }
    if (strcmp(r.ns, k_ns) != 0) return m;
    if (strcmp(r.name, "CngAlgorithm") == 0) {
        if (ctor && strcmp(a, "s") == 0) m.arg = ARG_CNG_NAME;
        for (uint32_t i = 0; i < COUNT(k_getter); i++)
            if (strcmp(s, k_getter[i].s) == 0) m.alg = (uint8_t)k_getter[i].alg, m.bits = k_getter[i].bits;
    } else if (strcmp(r.name, "AsymmetricAlgorithm") == 0 && strcmp(s, "Create") == 0 && strcmp(a, "s") == 0) m.arg = ARG_NAME;
    else if (strcmp(r.name, "CryptoConfig") == 0 && strcmp(s, "CreateFromName") == 0)
        m.arg = strcmp(a, "s") == 0 ? ARG_NAME : strcmp(a, "so") == 0 ? ARG_NAME_ARGS : ARG_NONE;
    return m;
}

/* BouncyCastle's own names, compared without regard to case (its maps use OrdinalIgnoreCase and ToUpperInvariant) */
static uint16_t bc_named(char *s, int how) {
    static const struct { const char *s; uint16_t alg; } pair[] = {
        {"RSA", QS_ALG_RSA}, {"RSASSA-PSS", QS_ALG_RSA}, {"DSA", QS_ALG_DSA}, {"DH", QS_ALG_FFDH}, {"DIFFIEHELLMAN", QS_ALG_FFDH},
        {"EC", QS_ALG_EC_UNSPECIFIED}, {"ECDH", QS_ALG_ECDH}, {"ECDHC", QS_ALG_ECDH}, {"ECDSA", QS_ALG_ECDSA},
        {"ED25519", QS_ALG_ED25519}, {"X25519", QS_ALG_X25519}, {"ED448", QS_ALG_ED448}, {"X448", QS_ALG_X448}};
    for (char *c = s; *c; c++)
        if (*c >= 'a' && *c <= 'z') *c = (char)(*c - 'a' + 'A');
    if (how == ARG_BC_CIPHER) return strcmp(s, "RSA") == 0 || strncmp(s, "RSA/", 4) == 0 ? QS_ALG_RSA : 0;
    if (how == ARG_BC_SIGNER) {
        if (strcmp(s, "ED25519") == 0 || strcmp(s, "ED25519CTX") == 0 || strcmp(s, "ED25519PH") == 0) return QS_ALG_ED25519;
        if (strcmp(s, "ED448") == 0 || strcmp(s, "ED448PH") == 0) return QS_ALG_ED448;
        if (strstr(s, "ML-DSA") || strstr(s, "SLH-DSA") || strstr(s, "MLDSA") || strstr(s, "EDDSA")) return 0;
        return strstr(s, "ECDSA") ? QS_ALG_ECDSA : strstr(s, "RSA") ? QS_ALG_RSA : strstr(s, "DSA") ? QS_ALG_DSA : 0;
    }
    for (uint32_t i = 0; i < COUNT(pair); i++)
        if (strcmp(s, pair[i].s) == 0)
            return how == ARG_BC_PAIR || pair[i].alg == QS_ALG_FFDH || pair[i].alg == QS_ALG_ECDH || pair[i].alg == QS_ALG_X25519 || pair[i].alg == QS_ALG_X448 ? pair[i].alg : 0;
    return 0;
}

/* the algorithm named by a #US string (II.24.2.4: UTF-16LE and one more byte) */
static void named(qs_buf f, const qs_pe_clr *c, uint32_t token, int how, member *m) {
    int cng = how == ARG_CNG_NAME, bc = how >= ARG_BC_PAIR;
    char s[64];
    uint32_t n;
    const uint8_t *p = heap_blob(f, c->us_off, c->us_len, token & 0xFFFFFF, &n);
    if (!p || !(n & 1) || n / 2 >= sizeof s) return;
    for (uint32_t i = 0; i < n / 2; i++) {
        if (p[2 * i + 1] || p[2 * i] < 0x21 || p[2 * i] > 0x7E) return;
        s[i] = (char)p[2 * i];
    }
    s[n / 2] = 0;
    uint16_t alg = 0, bits = 0;
    if (cng) qs_df_named(s, &alg, &bits);
    if (bc) alg = bc_named(s, how);
    for (uint32_t i = 0; !cng && !bc && i < COUNT(k_name); i++)
        if (strcmp(s, k_name[i].s) == 0) alg = k_name[i].alg;
    m->alg = (uint8_t)alg, m->bits = bits;
}

/* ---- bodies ---- */
typedef struct ins { uint32_t at, op, len, v; } ins; /* op: FE xx as 0xFExx; v: the operand's low 32 bits */

static int decode(const uint8_t *p, uint32_t n, uint32_t at, ins *x) {
    uint32_t i = at;
    char k;
    x->at = at, x->op = p[i++], x->v = 0;
    if (x->op == 0xFE) {
        if (i >= n || p[i] >= 32) return 0;
        x->op = 0xFE00u | p[i];
        k = k_two[p[i++]];
    } else k = k_one[x->op];
    if (k == 'x') return 0;
    if (k == 's') { /* III.3.66 switch: a count, then that many 4-byte offsets */
        if (n - i < 4) return 0;
        x->v = rd32(p + i);
        i += 4;
        if (x->v > (n - i) / 4) return 0;
        i += 4 * x->v;
    } else {
        uint32_t w = (uint32_t)(k - '0');
        if (n - i < w) return 0;
        x->v = w == 1 ? p[i] : w == 2 ? rd16(p + i) : w >= 4 ? rd32(p + i) : 0;
        i += w;
    }
    x->len = i - at;
    return 1;
}
#define IS_LDC(x) ((x).op >= 0x15 && (x).op <= 0x23) /* III.3.40 ldc.i4, ldc.i8, ldc.r4, ldc.r8 */
static int is_const(const ins *x, uint32_t *v) { /* III.3.40 ldc.i4 */
    if (x->op >= 0x16 && x->op <= 0x1E) return *v = x->op - 0x16, 1;
    if (x->op == 0x1F || x->op == 0x20) return *v = x->op == 0x1F ? (uint32_t)(int32_t)(int8_t)x->v : x->v, 1;
    return 0;
}
/* pushes one value and takes none: ldarg, ldloc, ldnull, ldsfld, newobj without parameters */
static int is_push(const ins *x, const member *mem, uint32_t members) {
    if (x->op == 0x73 && x->v >> 24 == 0x0A && (x->v & 0xFFFFFF) <= members) return mem[x->v & 0xFFFFFF].arg == ARG_NEW;
    return (x->op >= 0x02 && x->op <= 0x09) || x->op == 0x0E || x->op == 0x11 || x->op == 0x14 || x->op == 0x7E || x->op == 0xFE09 || x->op == 0xFE0C;
}
static int mark(uint8_t *target, uint32_t n, uint64_t at) {
    if (at >= n) return 0;
    target[at >> 3] |= (uint8_t)(1u << (at & 7));
    return 1;
}
#define IS_TARGET(at) (target[(at) >> 3] >> ((at) & 7) & 1)

/* All instructions decode and all branches stay inside: 1. Marks the branch targets. */
static int targets(const uint8_t *p, uint32_t n, uint8_t *target) {
    ins x;
    for (uint32_t at = 0; at < n; at += x.len) {
        if (!decode(p, n, at, &x)) return 0;
        uint32_t next = at + x.len;
        if ((x.op >= 0x2B && x.op <= 0x37) || x.op == 0xDE) { /* br.s .. blt.un.s, leave.s */
            if (!mark(target, n, (uint64_t)((int64_t)next + (int8_t)x.v))) return 0;
        } else if ((x.op >= 0x38 && x.op <= 0x44) || x.op == 0xDD) { /* br .. blt.un, leave */
            if (!mark(target, n, (uint64_t)((int64_t)next + (int32_t)x.v))) return 0;
        } else if (x.op == 0x45)
            for (uint32_t i = 0; i < x.v; i++)
                if (!mark(target, n, (uint64_t)((int64_t)next + (int32_t)rd32(p + at + 5 + 4 * i)))) return 0;
    }
    return n != 0;
}

static int add_call(qs_il_result *o, uint32_t *cap, const qs_il_call *k) {
    if (o->n_calls == QS_IL_MAX_CALLS) return o->truncated = 1, 1;
    if (o->n_calls == *cap) {
        uint32_t nc = *cap ? *cap * 2 : 64;
        qs_il_call *v = (qs_il_call *)realloc(o->calls, (size_t)nc * sizeof *v);
        if (!v) return 0;
        o->calls = v, *cap = nc;
    }
    o->calls[o->n_calls++] = *k;
    return 1;
}

qs_rc qs_il_scan(qs_buf f, const qs_pe *pe, const qs_pe_clr *c, const uint8_t *type_alg, qs_il_def *defs, uint32_t n_defs, qs_il_result *o) {
    if (!o) return QS_RC_BAD_ARG;
    memset(o, 0, sizeof *o);
    if (!f.ptr || !pe || !c || c->info.status != QS_TBL_ANALYZED || (c->rows && !type_alg) || n_defs > QS_IL_MAX_DEFS || (n_defs && !defs)) return QS_RC_BAD_ARG;
    if (!c->code_ok) return QS_RC_OK;
    o->layout_ok = 1;
    if (c->methods == 0) return QS_RC_OK;
    member *mem = (member *)calloc((size_t)c->members + 1, sizeof *mem);
    uint8_t *target = NULL, *owner = NULL; /* owner[method]: 1 + index of the def it belongs to */
    uint32_t cap = 0, tcap = 0;
    int big = 0;
    uint32_t empty = 0; /* bodies whose code size is 0 */
    qs_rc rc = mem ? QS_RC_OK : QS_RC_NO_MEMORY;
    for (uint32_t i = 1; rc == QS_RC_OK && i <= c->members; i++) mem[i] = classify(f, c, type_alg, i), mem[i].big = (uint8_t)big_math(f, c, i), o->math |= mem[i].big == BIG_MOD;
    if (rc == QS_RC_OK && n_defs && !(owner = (uint8_t *)calloc((size_t)c->methods + 1, 1))) rc = QS_RC_NO_MEMORY;
    for (uint32_t d = 0; rc == QS_RC_OK && d < n_defs; d++)
        for (uint32_t i = defs[d].first; i > 0 && i < defs[d].end && i <= c->methods; i++) owner[i] = (uint8_t)(d + 1);
    uint64_t left = 2 * (uint64_t)f.len; /* bodies may share bytes (identical-body folding), but not endlessly */
    for (uint32_t m = 1; rc == QS_RC_OK && m <= c->methods; m++) {
        const uint8_t *row = f.ptr + c->method_off + (uint64_t)(m - 1) * c->method_size;
        uint32_t rva = rd32(row), impl = rd16(row + 4), n, head;
        if (rva == 0) continue; /* abstract, runtime or P/Invoke */
        if (impl & 3) { o->native++; continue; }
        o->bodies++;
        uint64_t off;
        if (qs_pe_rva_span(pe, rva, 1, &off) != QS_RC_OK) { o->undecodable++; continue; }
        if ((f.ptr[off] & 3) == 2) head = 1, n = f.ptr[off] >> 2; /* II.25.4.2 */
        else {
            if ((f.ptr[off] & 3) != 3 || qs_pe_rva_span(pe, rva, 12, &off) != QS_RC_OK || f.ptr[off + 1] >> 4 < 3) { o->undecodable++; continue; }
            head = 4u * (f.ptr[off + 1] >> 4), n = rd32(f.ptr + off + 4);
        }
        empty += n == 0;
        if (n == 0 || (uint64_t)head + n > 0xFFFFFFFFu || qs_pe_rva_span(pe, rva, head + n, &off) != QS_RC_OK) { o->undecodable++; continue; }
        if (n > left) { o->budget_hit = 1; break; }
        left -= n;
        o->il_bytes += n;
        if ((n >> 3) + 1 > tcap) {
            free(target);
            tcap = (n >> 3) + 1 < 4096 ? 4096 : (n >> 3) + 1;
            target = (uint8_t *)malloc(tcap);
            if (!target) { rc = QS_RC_NO_MEMORY; break; }
        }
        memset(target, 0, (n >> 3) + 1);
        const uint8_t *p = f.ptr + off + head;
        int whole = targets(p, n, target);
        if (!whole) o->undecodable++;
        int wide = 0, mul = 0, shr = 0, put = 0; /* conv.i8, conv.u8, ldelem.i8 or ldind.i8; mul; shr; a store to an array element or by address */
        uint32_t strength = 0; /* the instruction before x created KeyGenerationParameters with this constant */
        ins x, a = {0}, b = {0}; /* a: the instruction before x, b: the one before that; op 0 = nop */
        for (uint32_t at = 0; rc == QS_RC_OK && at < n && decode(p, n, at, &x); at += x.len) {
            uint32_t row_no = x.v & 0xFFFFFF, v = 0;
            if (IS_TARGET(at)) a = b = (ins){0}, strength = 0; /* two ways meet here: what stands before is only one of them */
            if (x.op == 0) continue; /* a nop between two instructions changes nothing */
            shr |= x.op == 0x63 || x.op == 0x64;
            put |= (x.op >= 0x9B && x.op <= 0xA2) || x.op == 0xA4 || (x.op >= 0x51 && x.op <= 0x57) || x.op == 0xDF || x.op == 0x81;
            wide |= x.op == 0x6A || x.op == 0x6E || x.op == 0x96 || x.op == 0x4C;
            mul |= (x.op == 0x5A || x.op == 0xD8 || x.op == 0xD9) && !IS_LDC(a) && !((a.op == 0x6A || a.op == 0x6E) && IS_LDC(b)); /* of two values: not by a constant */
            /* call, callvirt, newobj, ldftn, ldvirtftn with a MemberRef token (table 0A) */
            int call = x.op == 0x28 || x.op == 0x6F || x.op == 0x73, load = x.op == 0xFE06 || x.op == 0xFE07;
            if (owner && (call || load) && x.v >> 24 == 0x06 && row_no > 0 && row_no <= c->methods && owner[row_no] && owner[row_no] != owner[m])
                defs[owner[row_no] - 1].called = 1;
            if ((call || load) && x.v >> 24 == 0x0A && row_no > 0 && row_no <= c->members) big |= mem[row_no].big;
            uint32_t made = 0;
            if ((call || load) && x.v >> 24 == 0x0A && row_no > 0 && row_no <= c->members && (mem[row_no].alg || mem[row_no].arg)) {
                member k = mem[row_no];
                if (call && whole) {
                    int size = k.arg == ARG_SIZE ? is_const(&a, &v) : k.arg == ARG_SIZE_CSP && is_push(&a, mem, c->members) ? is_const(&b, &v) :
                               k.arg == ARG_STRENGTH ? is_const(&a, &v) : k.arg == ARG_RSA_STRENGTH && is_const(&a, &v) ? is_const(&b, &v) : 0;
                    if (k.arg == ARG_INIT && strength) size = 1, v = strength;
                    if (size && v >= 128 && v <= 65535) k.bits = (uint16_t)v;
                    if (k.arg == ARG_STRENGTH) made = k.bits;
                    if ((k.arg == ARG_NAME || k.arg == ARG_CNG_NAME || k.arg >= ARG_BC_PAIR) && a.op == 0x72) named(f, c, a.v, k.arg, &k); /* ldstr */
                    if (k.arg == ARG_NAME_ARGS && is_push(&a, mem, c->members) && b.op == 0x72) named(f, c, b.v, ARG_NAME, &k);
                }
                qs_il_call r = {rva + head + at, m, row_no, k.bits, k.alg, (uint8_t)x.len, 0};
                if (k.alg && !add_call(o, &cap, &r)) rc = QS_RC_NO_MEMORY;
            }
            strength = made;
            b = a, a = x;
        }
        if (mul && (wide || (shr && put))) o->math = 1; /* the second: limbs of 16 bits or fewer, their carry shifted down */
    }
    typeref t;
    for (uint32_t i = 1; empty && empty == o->bodies && !o->stripped && i <= c->rows; i++)
        o->stripped = type_ref(f, c, i, &t) && strcmp(t.name, "ReferenceAssemblyAttribute") == 0 && strcmp(t.ns, "System.Runtime.CompilerServices") == 0;
    if (o->stripped) o->undecodable = 0;
    if (big == (BIG_MUL | BIG_DIV)) o->math = 1; /* a product and its reduction may stand in different methods */
    free(mem);
    free(owner);
    free(target);
    return rc;
}

void qs_il_free(qs_il_result *o) {
    if (!o) return;
    free(o->calls);
    memset(o, 0, sizeof *o);
}

/* ---- the report ---- */
void qs_il_text(const char *name, uint32_t algorithm, uint32_t bits, char *out, uint32_t cap) {
    int n = snprintf(out, cap, ".NET code calls %.120s (%s", name, qs_algorithm_name(algorithm));
    if (n > 0 && (uint32_t)n < cap) snprintf(out + n, cap - (uint32_t)n, bits ? ", %u bits)" : ")", bits);
}

qs_rc qs_il_write(qs_json *j, qs_buf f, const qs_pe_clr *c, const qs_il_result *r) {
    char s[QS_IL_NAME];
    uint32_t listed = 0, usable = 0;
    for (uint32_t i = 0; i < r->n_calls; i++) usable += !r->calls[i].skip;
    qs_json_obj_begin(j);
    qs_json_ku64(j, "bodies", r->bodies);
    qs_json_ku64(j, "native", r->native);
    qs_json_ku64(j, "undecodable", r->undecodable);
    qs_json_ku64(j, "il_bytes", r->il_bytes);
    qs_json_ku64(j, "calls", usable);
    qs_json_kbool(j, "truncated", r->truncated || r->budget_hit || usable != r->n_calls);
    qs_json_key(j, "listed");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < r->n_calls && listed < QS_IL_MAX_LISTED; i++) {
        const qs_il_call *k = &r->calls[i];
        if (k->skip || !qs_il_member_name(f, c, k->member, s)) continue;
        listed++;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "rva", k->rva);
        qs_json_kstr(j, "calls", s);
        qs_json_kstr(j, "algorithm", qs_algorithm_name(k->algorithm));
        if (k->bits) qs_json_ku64(j, "key_bits", k->bits);
        if (qs_il_method_name(f, c, k->method, s)) qs_json_kstr(j, "method", s);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
    return j->err;
}
