/* Big-number code detector (SPEC D37). Encodings are the ones dumpbin shows for the corpus programs. */
#include "qs_test.h"
#include "qs/bignum.h"
#include "qs/jsonv.h"
#include "qs/report.h"
#include "qs/report_check.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLS(is32, ...) \
    qs_bn_class((const uint8_t[]){__VA_ARGS__}, (uint32_t)sizeof((const uint8_t[]){__VA_ARGS__}), is32)

static void classes64(void) {
    QS_CHECK(CLS(0, 0x48, 0xF7, 0xE3) == QS_BN_MUL);                         /* mul rbx */
    QS_CHECK(CLS(0, 0x48, 0xF7, 0x21) == QS_BN_MUL);                         /* mul [rcx] */
    QS_CHECK(CLS(0, 0xF7, 0xE3) == QS_BN_NONE);                              /* mul ebx */
    QS_CHECK(CLS(0, 0x48, 0xF7, 0xEB) == QS_BN_NONE);                        /* imul rbx */
    QS_CHECK(CLS(0, 0x48, 0xF7, 0xF3) == QS_BN_NONE);                        /* div rbx */
    QS_CHECK(CLS(0, 0xC4, 0xE2, 0xFB, 0xF6, 0xC1) == QS_BN_MUL);             /* mulx rax,rax,rcx */
    QS_CHECK(CLS(0, 0xC4, 0xE2, 0x7B, 0xF6, 0xC1) == QS_BN_NONE);            /* mulx eax,eax,ecx */
    QS_CHECK(CLS(0, 0x48, 0x83, 0xD3, 0x00) == QS_BN_CARRY);                 /* adc rbx,0 */
    QS_CHECK(CLS(0, 0x48, 0x83, 0xC3, 0x00) == QS_BN_NONE);                  /* add rbx,0 */
    QS_CHECK(CLS(0, 0x48, 0x11, 0xD8) == QS_BN_CARRY);                       /* adc rax,rbx */
    QS_CHECK(CLS(0, 0x48, 0x1B, 0xC0) == QS_BN_CARRY);                       /* sbb rax,rax */
    QS_CHECK(CLS(0, 0x48, 0x01, 0xD8) == QS_BN_NONE);                        /* add rax,rbx */
    QS_CHECK(CLS(0, 0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC1) == QS_BN_CARRY);     /* adcx rax,rcx */
    QS_CHECK(CLS(0, 0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC1) == QS_BN_CARRY);     /* adox rax,rcx */
    QS_CHECK(CLS(0, 0x4C, 0x0F, 0xAF, 0xF2) == QS_BN_IMUL);                  /* imul r14,rdx */
    QS_CHECK(CLS(0, 0x0F, 0xAF, 0xC1) == QS_BN_NONE);                        /* imul eax,ecx */
    QS_CHECK(CLS(0, 0x48, 0x6B, 0xC0, 0x13) == QS_BN_NONE);                  /* imul rax,rax,13h: indexing */
    QS_CHECK(CLS(0, 0x48, 0xC1, 0xED, 0x20) == QS_BN_SPLIT);                 /* shr rbp,32 */
    QS_CHECK(CLS(0, 0x48, 0xC1, 0xED, 0x1F) == QS_BN_NONE);                  /* shr rbp,31 */
    QS_CHECK(CLS(0, 0x48, 0xC1, 0xE5, 0x20) == QS_BN_NONE);                  /* shl rbp,32 */
    QS_CHECK(CLS(0, 0x62, 0xF2, 0xED, 0x28, 0xB4, 0xC1) == QS_BN_IFMA);      /* vpmadd52luq ymm0,ymm2,ymm1 */
    QS_CHECK(CLS(0, 0x48) == QS_BN_NONE);
    QS_CHECK(CLS(0, 0x66, 0x66) == QS_BN_NONE);
    QS_CHECK(CLS(0, 0x90) == QS_BN_NONE);
}

static void classes32(void) {
    QS_CHECK(CLS(1, 0xF7, 0x26) == QS_BN_MUL);             /* mul dword ptr [esi] */
    QS_CHECK(CLS(1, 0x66, 0xF7, 0x26) == QS_BN_NONE);      /* mul word ptr [esi] */
    QS_CHECK(CLS(1, 0x83, 0xD1, 0x00) == QS_BN_CARRY);     /* adc ecx,0 */
    QS_CHECK(CLS(1, 0x13, 0xD1) == QS_BN_CARRY);           /* adc edx,ecx */
    QS_CHECK(CLS(1, 0x48) == QS_BN_NONE);                  /* dec eax, not a REX prefix */
    QS_CHECK(CLS(1, 0x0F, 0xAF, 0xC1) == QS_BN_NONE);      /* imul eax,ecx: no 64-bit product */
    QS_CHECK(CLS(1, 0xC4, 0x02) == QS_BN_NONE);            /* les eax,[edx], not VEX */
}

/* feed count instructions of len bytes from *rva on */
static void feed(qs_bn *b, uint32_t *rva, const char *hex, uint32_t count, int is32, int reach) {
    uint8_t p[16];
    uint32_t n = 0;
    for (; hex[2 * n]; n++) { const char h[3] = {hex[2 * n], hex[2 * n + 1], 0}; p[n] = (uint8_t)strtoul(h, NULL, 16); }
    for (uint32_t i = 0; i < count; i++) {
        qs_x86_job j;
        memset(&j, 0, sizeof j);
        j.ilen = (uint8_t)n;
        if (qs_bn_add(b, &j, p, *rva, -1, is32, reach) != QS_RC_OK) QS_CHECK(!"no memory");
        *rva += n;
    }
}
static void jump(qs_bn *b, uint32_t *rva, uint32_t target, uint8_t kind, int is32) {
    qs_x86_job j;
    memset(&j, 0, sizeof j);
    j.ilen = 2, j.kind = kind;
    const uint8_t p[2] = {0x75, 0x00};
    if (qs_bn_add(b, &j, p, *rva, target, is32, 1) != QS_RC_OK) QS_CHECK(!"no memory");
    *rva += 2;
}
#define MUL "48F7E3"
#define ADC "4883D300"
#define IMUL "4C0FAFF2"
#define SHR "48C1ED20"
#define NOP1 "90"

static uint32_t loop_kind(uint32_t mul, uint32_t adc, uint32_t imul, uint32_t shr, uint32_t pad, int is32) {
    qs_bn b;
    memset(&b, 0, sizeof b);
    uint32_t r = 0x1000;
    feed(&b, &r, is32 ? "F7E3" : MUL, mul, is32, 1);
    feed(&b, &r, is32 ? "83D300" : ADC, adc, is32, 1);
    if (!is32) feed(&b, &r, IMUL, imul, 0, 1), feed(&b, &r, SHR, shr, 0, 1);
    feed(&b, &r, NOP1, pad, is32, 1);
    jump(&b, &r, 0x1000, QS_X86_K_JCC, is32);
    uint32_t k = 0;
    if (qs_bn_finish(&b, is32, 0) != QS_RC_OK) return 99;
    if (b.n) { k = b.v[0].kind; QS_CHECK(b.n == 1 && b.v[0].rva == 0x1000 && b.v[0].len == r - 0x1000); }
    qs_bn_free(&b);
    return k;
}

static void loops(void) {
    QS_CHECK(loop_kind(1, 2, 0, 0, 0, 0) == QS_BN_K_LOOP);
    QS_CHECK(loop_kind(1, 1, 0, 0, 0, 0) == 0);
    QS_CHECK(loop_kind(0, 2, 0, 0, 0, 0) == 0);
    QS_CHECK(loop_kind(1, 2, 0, 0, 96 - 13, 0) == QS_BN_K_LOOP); /* 3 + 8 + 2 bytes and padding = 96 */
    QS_CHECK(loop_kind(1, 2, 0, 0, 97 - 13, 0) == 0);
    QS_CHECK(loop_kind(0, 3, 4, 3, 0, 0) == QS_BN_K_HALVES);
    QS_CHECK(loop_kind(0, 2, 4, 3, 0, 0) == 0);
    QS_CHECK(loop_kind(0, 3, 3, 3, 0, 0) == 0);
    QS_CHECK(loop_kind(0, 3, 4, 2, 0, 0) == 0);
    QS_CHECK(loop_kind(0, 3, 4, 3, 256 - 42, 0) == QS_BN_K_HALVES);
    QS_CHECK(loop_kind(0, 3, 4, 3, 257 - 42, 0) == 0);
    QS_CHECK(loop_kind(3, 6, 0, 0, 0, 1) == QS_BN_K_LOOP);
    QS_CHECK(loop_kind(2, 6, 0, 0, 0, 1) == 0);
    QS_CHECK(loop_kind(3, 5, 0, 0, 0, 1) == 0);
}

/* SPEC D62 */
static uint32_t limb(const uint8_t *p, uint32_t n, int is32) {
    uint8_t k = 0;
    uint32_t c = qs_bn_limb(p, n, is32, &k);
    return c == QS_BN_NONE ? 0 : c * 100 + k;
}
#define L(is32, ...) limb((const uint8_t[]){__VA_ARGS__}, (uint32_t)sizeof((const uint8_t[]){__VA_ARGS__}), is32)
#define SH(k) (QS_BN_SHIFT * 100u + (k))
#define MA(k) (QS_BN_MASK * 100u + (k))
static void limbs(void) {
    QS_CHECK(L(0, 0x48, 0xC1, 0xE8, 28) == SH(28));                          /* shr rax,28 */
    QS_CHECK(L(0, 0x49, 0xC1, 0xE8, 51) == SH(51));                          /* shr r8,51 */
    QS_CHECK(L(0, 0xC1, 0xE8, 28) == 0);                                     /* shr eax,28 */
    QS_CHECK(L(0, 0x48, 0xC1, 0xE0, 28) == 0);                               /* shl rax,28 */
    for (uint32_t k = 0; k < 64; k++) {
        int used = (k >= 25 && k <= 31) || k == 51 || (k >= 54 && k <= 60);
        QS_CHECK(L(0, 0x48, 0xC1, 0xE8, (uint8_t)k) == (used ? SH(k) : 0));
        uint8_t m[10] = {0x48, 0xB8};                                        /* mov rax, 2^k - 1 */
        uint64_t v = (1ull << k) - 1;
        memcpy(m + 2, &v, 8);
        QS_CHECK(limb(m, 10, 0) == (used ? MA(k) : 0));
        m[2] ^= 2;                                                           /* a hole in the mask */
        QS_CHECK(limb(m, 10, 0) == 0);
    }
    QS_CHECK(L(1, 0x0F, 0xAC, 0xD0, 26) == SH(26));                          /* shrd eax,edx,26 */
    QS_CHECK(L(0, 0x0F, 0xAC, 0xD0, 26) == 0);
    QS_CHECK(L(0, 0x48, 0x0F, 0xAC, 0xD0, 51) == SH(51));                    /* shrd rax,rdx,51 */
    QS_CHECK(L(0, 0x81, 0xE1, 0xFF, 0xFF, 0xFF, 0x0F) == MA(28));            /* and ecx,0FFFFFFFh */
    QS_CHECK(L(0, 0x25, 0xFF, 0xFF, 0xFF, 0x03) == MA(26));                  /* and eax,3FFFFFFh */
    QS_CHECK(L(0, 0x25, 0xFE, 0xFF, 0xFF, 0x03) == 0);
    QS_CHECK(L(0, 0x25, 0xFF, 0xFF, 0xFF, 0x2F) == 0);                       /* 28 ones, a hole, a one */
    QS_CHECK(L(0, 0x0F, 0xBA, 0xF2, 31) == MA(31) && L(1, 0x0F, 0xBA, 0xF2, 31) == MA(31)); /* btr edx,31 */
    QS_CHECK(L(0, 0x0F, 0xBA, 0xF2, 30) == 0 && L(0, 0x0F, 0xBA, 0xEA, 31) == 0 && L(0, 0x48, 0x0F, 0xBA, 0xF2, 31) == 0); /* bts, 64-bit */
    QS_CHECK(L(0, 0x41, 0xC1, 0xE8, 28) == 0);                               /* shr r8d,28 */
    QS_CHECK(L(0, 0x81, 0xC1, 0xFF, 0xFF, 0xFF, 0x0F) == 0);                 /* add ecx,0FFFFFFFh */
    QS_CHECK(L(0, 0x81, 0xE1, 0xFF) == 0 && L(0, 0x48) == 0 && L(0, 0xC1) == 0);
}
/* product at 0x1000, shift at 0x1000 + ds, mask at shift + dm */
static uint32_t step(uint32_t ds, int32_t dm, uint8_t ks, uint32_t mask, int product) {
    qs_bn b;
    memset(&b, 0, sizeof b);
    uint8_t mul[] = {0x48, 0x0F, 0xAF, 0xC1}, sh[] = {0x48, 0xC1, 0xE8, ks}, an[6] = {0x81, 0xE1};
    memcpy(an + 2, &mask, 4);
    qs_x86_job j;
    memset(&j, 0, sizeof j);
    j.kind = QS_X86_K_NONE;
    uint32_t s = 0x1000 + ds, m = (uint32_t)((int32_t)s + dm);
    j.ilen = 4;
    for (int i = 0; i < product; i++) QS_CHECK(qs_bn_add(&b, &j, mul, 0x1000 + 4u * (uint32_t)i, -1, 0, 1) == QS_RC_OK);
    QS_CHECK(qs_bn_add(&b, &j, sh, s, -1, 0, 0) == QS_RC_OK);
    j.ilen = 6;
    QS_CHECK(qs_bn_add(&b, &j, an, m, -1, 0, 0) == QS_RC_OK);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n <= 1);
    uint32_t r = 0;
    if (b.n) {
        uint32_t end = (dm > 0 ? m + 6 : s + 4);
        QS_CHECK(b.v[0].kind == QS_BN_K_LIMBS && b.v[0].rva == 0x1000 + 4u * (uint32_t)(product - 1) && b.v[0].len == end - b.v[0].rva && b.v[0].reachable);
        r = 1;
    }
    qs_bn_free(&b);
    return r;
}
static void limb_steps(void) {
    QS_CHECK(step(20, 8, 28, 0x0FFFFFFF, 1) == 1);
    QS_CHECK(step(20, -8, 28, 0x0FFFFFFF, 1) == 1); /* the mask first */
    QS_CHECK(step(20, 8, 28, 0x0FFFFFFF, 0) == 0);  /* no product */
    QS_CHECK(step(20, 8, 27, 0x0FFFFFFF, 1) == 0);  /* another size */
    QS_CHECK(step(20, 8, 31, 0x7FFFFFFF, 1) == 0 && step(20, 8, 31, 0x7FFFFFFF, 2) == 1);
    QS_CHECK(step(20, 96, 28, 0x0FFFFFFF, 1) == 1 && step(20, 97, 28, 0x0FFFFFFF, 1) == 0);
    QS_CHECK(step(QS_BN_WINDOW, 8, 28, 0x0FFFFFFF, 1) == 1 && step(QS_BN_WINDOW + 1, 8, 28, 0x0FFFFFFF, 1) == 0);
}

/* SPEC D63 */
#define M(is32, ...) qs_bn_mark_of((const uint8_t[]){__VA_ARGS__}, (uint32_t)sizeof((const uint8_t[]){__VA_ARGS__}), is32)
static void marks(void) {
    QS_CHECK(M(0, 0xBA, 0xFF, 0, 0, 0) == QS_BN_M_FILL && M(1, 0xBA, 0xFF, 0, 0, 0) == 0); /* mov edx,0FFh */
    QS_CHECK(M(1, 0x68, 0xFF, 0, 0, 0) == QS_BN_M_FILL && M(0, 0x68, 0xFF, 0, 0, 0) == 0); /* push 0FFh */
    QS_CHECK(M(0, 0xB2, 0xFF) == QS_BN_M_FILL && M(0, 0xB2, 0xFE) == 0 && M(1, 0xB2, 0xFF) == 0);
    QS_CHECK(M(0, 0xBA, 0xFF, 1, 0, 0) == 0 && M(0, 0xB9, 0xFF, 0, 0, 0) == 0);
    QS_CHECK(M(0, 0x66, 0xC7, 0x07, 0, 1) == QS_BN_M_HEAD);                   /* mov word ptr [rdi],100h */
    QS_CHECK(M(0, 0x66, 0xC7, 0x07, 0, 2) == 0 && M(0, 0x66, 0xC7, 0x07, 1, 1) == 0 && M(0, 0x66, 0xC7, 0x07, 0, 3) == 0 && M(0, 0xC6, 0x03, 2) == 0);
    QS_CHECK(M(0, 0x66, 0x41, 0xC7, 0x04, 0x24, 0, 1) == QS_BN_M_HEAD);       /* [r12] */
    QS_CHECK(M(0, 0x66, 0xC7, 0x04, 0x24, 0, 1) == 0);                       /* [rsp] */
    QS_CHECK(M(1, 0x66, 0xC7, 0x04, 0x24, 0, 1) == 0);
    QS_CHECK(M(0, 0x66, 0x43, 0xC7, 0x04, 0x24, 0, 1) == 0);                 /* [r12+r12] */
    QS_CHECK(M(0, 0x66, 0xC7, 0x07, 1, 0) == 0 && M(0, 0x66, 0xC7, 0x47, 1, 0, 1) == 0);
    QS_CHECK(M(0, 0xC6, 0x03, 1) == QS_BN_M_ONE && M(0, 0xC6, 0x43, 1, 1) == QS_BN_M_HEAD); /* [rbx], [rbx+1] */
    QS_CHECK(M(0, 0xC6, 0x43, 0x30, 1) == 0 && M(0, 0xC6, 0x03, 2) == 0 && M(0, 0xC6, 0x05, 0, 0, 0, 0, 1) == 0);
    QS_CHECK(M(0, 0xC6, 0x44, 0x24, 1, 1) == 0 && M(0, 0xC6, 0x83, 1, 0, 0, 0, 1) == 0 && M(0, 0xC6, 0x0B, 1) == 0);
    QS_CHECK(M(0, 0xC6) == 0 && M(0, 0x66) == 0 && M(0, 0x41) == 0 && M(0, 0xC6, 0x03) == 0 && M(0, 0x66, 0xC7, 0x07, 0) == 0);
}
/* what follows the FILL at 0x2005: 0 a call; 1 a conditional jump, then a call; 2 other code far enough, then a call; 3 an indirect call; 4 a gap */
static int g_after;
static uint32_t pads(int32_t d1, int32_t d2, uint32_t *first) { /* FILL at 0x2000, stores at 0x2000 + d1, + d2 (0: none) */
    static const uint8_t fill[] = {0xBA, 0xFF, 0, 0, 0}, one[] = {0xC6, 0x03, 1};
    qs_bn b;
    memset(&b, 0, sizeof b);
    qs_x86_job j;
    memset(&j, 0, sizeof j);
    j.ilen = 3;
    if (d1) QS_CHECK(qs_bn_add(&b, &j, one, (uint32_t)(0x2000 + d1), -1, 0, 0) == QS_RC_OK);
    j.ilen = 5;
    QS_CHECK(qs_bn_add(&b, &j, fill, 0x2000, -1, 0, 1) == QS_RC_OK);
    static const uint8_t call[] = {0xE8, 0, 0, 0, 0}, nop[] = {0x0F, 0x1F, 0x44, 0, 0};
    uint32_t at = 0x2005;
    for (int i = 0; i < (g_after == 2 ? 10 : 1); i++) { /* the call: at + 10 or at + 55 */
        QS_CHECK(qs_bn_add(&b, &j, nop, at, -1, 0, 1) == QS_RC_OK);
        at += 5;
    }
    j.kind = QS_X86_K_JCC;
    if (g_after == 1) {
        QS_CHECK(qs_bn_add(&b, &j, call, at, 0x9100, 0, 1) == QS_RC_OK);
        at += 5;
    }
    j.kind = g_after == 3 ? QS_X86_K_CALL_IND : QS_X86_K_CALL;
    QS_CHECK(qs_bn_add(&b, &j, call, at + (g_after == 4), -1, 0, 1) == QS_RC_OK);
    j.kind = QS_X86_K_NONE;
    QS_CHECK(qs_bn_add(&b, &j, fill, 0x9000, -1, 0, 0) == QS_RC_OK);
    j.ilen = 3;
    if (d2) QS_CHECK(qs_bn_add(&b, &j, one, (uint32_t)(0x2000 + d2), -1, 0, 0) == QS_RC_OK);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK);
    uint32_t n = b.n_marks;
    *first = n ? b.marks[0].rva : 0;
    if (n) QS_CHECK(b.marks[0].reachable && b.marks[0].ilen == 5);
    qs_bn_free(&b);
    return n;
}
/* a loop [0x1000, 0x1000 + len) with a product and a shift */
static uint32_t word_loop(uint32_t len, uint8_t shift) {
    static const uint8_t mul[] = {0x48, 0x0F, 0xAF, 0xC1}, jcc[] = {0x75, 0x80};
    uint8_t sh[] = {0x48, 0xC1, 0xE8, shift};
    qs_bn b;
    memset(&b, 0, sizeof b);
    qs_x86_job j;
    memset(&j, 0, sizeof j);
    j.ilen = 4;
    QS_CHECK(qs_bn_add(&b, &j, mul, 0x1000, -1, 0, 0) == QS_RC_OK && qs_bn_add(&b, &j, sh, 0x1004, -1, 0, 0) == QS_RC_OK);
    j.ilen = 2, j.kind = QS_X86_K_JCC;
    QS_CHECK(qs_bn_add(&b, &j, jcc, 0x1000 + len - 2, 0x1000, 0, 0) == QS_RC_OK);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 0);
    uint32_t r = b.word_loops;
    qs_bn_free(&b);
    return r;
}
/* SPEC D85: is the 01 the second byte of the block? before / after: the store on that side of the FILL: 0 none, 1 at [r], 2 at [r + 1], 3 a word 00 01 */
static uint32_t head(int before, int after, int is32, const char *pushes) {
    static const uint8_t st[4][5] = {{0}, {0xC6, 0x03, 1}, {0xC6, 0x43, 1, 1}, {0x66, 0xC7, 0x07, 0, 1}}, len[4] = {0, 3, 4, 5};
    static const uint8_t f64[] = {0xBA, 0xFF, 0, 0, 0}, f32[] = {0x68, 0xFF, 0, 0, 0}, call[] = {0xE8, 0, 0, 0, 0};
    qs_bn b;
    memset(&b, 0, sizeof b);
    qs_x86_job j;
    memset(&j, 0, sizeof j);
    uint32_t at = 0x2000;
    j.ilen = len[before];
    if (before) QS_CHECK(qs_bn_add(&b, &j, st[before], at, -1, is32, 0) == QS_RC_OK);
    at += len[before], j.ilen = 5;
    QS_CHECK(qs_bn_add(&b, &j, is32 ? f32 : f64, at, -1, is32, 0) == QS_RC_OK);
    at += 5;
    for (const char *p = pushes; *p; p++) { /* r: push eax; b: push 1; d: push 100h; m: push [esi]; n: nop */
        static const uint8_t in[5][5] = {{0x50}, {0x6A, 1}, {0x68, 0, 1, 0, 0}, {0xFF, 0x36}, {0x90}}, n[5] = {1, 2, 5, 2, 1};
        int k = *p == 'r' ? 0 : *p == 'b' ? 1 : *p == 'd' ? 2 : *p == 'm' ? 3 : 4;
        j.ilen = n[k];
        QS_CHECK(qs_bn_add(&b, &j, in[k], at, -1, is32, 0) == QS_RC_OK);
        at += n[k];
    }
    j.ilen = 5, j.kind = QS_X86_K_CALL;
    QS_CHECK(qs_bn_add(&b, &j, call, at, -1, is32, 0) == QS_RC_OK);
    at += 5, j.kind = QS_X86_K_NONE, j.ilen = len[after];
    if (after) QS_CHECK(qs_bn_add(&b, &j, st[after], at, -1, is32, 0) == QS_RC_OK);
    QS_CHECK(qs_bn_finish(&b, is32, 0) == QS_RC_OK && b.n_marks <= 1);
    uint32_t r = b.n_marks ? 1u + b.marks[0].head : 0; /* 0 no padding, 1 padding, 2 with its head */
    qs_bn_free(&b);
    return r;
}
static void block_head(void) {
    static const uint32_t want[4] = {0, 1, 2, 2};
    for (int i = 0; i < 4; i++) QS_CHECK(head(i, 0, 0, "") == want[i] && head(0, i, 0, "") == want[i]);
    QS_CHECK(head(1, 2, 0, "") == 2 && head(2, 1, 0, "") == 2 && head(1, 1, 0, "") == 1);
    QS_CHECK(head(2, 0, 1, "") == 0);                                          /* memset(to, FF, size): one argument after the FF */
    for (const char *p = "rbdm"; *p; p++) QS_CHECK(head(2, 0, 1, (char[]){*p, 0}) == 2 && head(2, 0, 1, (char[]){*p, 'r', 0}) == 0);
    QS_CHECK(head(2, 0, 1, "nrn") == 2 && head(2, 0, 1, "n") == 0);
    QS_CHECK(head(2, 0, 0, "rr") == 2);                                        /* 64-bit code passes it in a register */
}
/* the arguments are counted anew for each fill: 01, then twice FF, one push, call */
static void two_fills(void) {
    static const struct { uint8_t n, call, b[5]; } I[] = {{4, 0, {0xC6, 0x43, 1, 1}}, {5, 0, {0x68, 0xFF}}, {1, 0, {0x50}}, {5, 1, {0xE8}}, {5, 0, {0x68, 0xFF}}, {1, 0, {0x50}}, {5, 1, {0xE8}}};
    qs_bn b;
    memset(&b, 0, sizeof b);
    uint32_t at = 0x2000;
    for (size_t i = 0; i < sizeof I / sizeof I[0]; at += I[i++].n) {
        qs_x86_job j;
        memset(&j, 0, sizeof j);
        j.ilen = I[i].n, j.kind = I[i].call ? QS_X86_K_CALL : QS_X86_K_NONE;
        QS_CHECK(qs_bn_add(&b, &j, I[i].b, at, -1, 1, 0) == QS_RC_OK);
    }
    QS_CHECK(qs_bn_finish(&b, 1, 0) == QS_RC_OK && b.n_marks == 2);
    qs_bn_free(&b);
}
static void padding(void) {
    uint32_t r;
    QS_CHECK(word_loop(128, 32) == 1 && word_loop(129, 32) == 0 && word_loop(128, 28) == 0);
    QS_CHECK(pads(0, 0, &r) == 0);
    QS_CHECK(pads(48, 0, &r) == 1 && r == 0x2000 && pads(49, 0, &r) == 0);
    QS_CHECK(pads(-48, 0, &r) == 1 && r == 0x2000 && pads(-49, 0, &r) == 0);
    QS_CHECK(pads(-100, 20, &r) == 1 && pads(100, -100, &r) == 0);
    for (g_after = 1; g_after < 5; g_after++) QS_CHECK(pads(-3, 0, &r) == (g_after == 3 ? 1u : 0u)); /* SPEC D83 */
    g_after = 0;
}

static void straight_line(void) {
    /* 24 products in one window, no loop; then the same with 23 */
    for (uint32_t n = 23; n <= 24; n++) {
        qs_bn b;
        memset(&b, 0, sizeof b);
        uint32_t r = 0x1000;
        feed(&b, &r, IMUL, n, 0, 0);
        QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK);
        QS_CHECK(b.n == (n == 24 ? 1u : 0u));
        if (b.n) { QS_CHECK(b.v[0].kind == QS_BN_K_PRODUCTS && b.v[0].len == 96 && !b.v[0].reachable && b.v[0].n[QS_BN_IMUL] == 24); }
        qs_bn_free(&b);
    }
    /* 8 mul + 8 adc is enough in 64-bit code, 12 mul + 18 adc in 32-bit code */
    static const struct { uint32_t mul, adc; int is32, hit; } T[] = {
        {8, 8, 0, 1}, {7, 8, 0, 0}, {8, 7, 0, 0}, {12, 18, 1, 1}, {11, 18, 1, 0}, {12, 17, 1, 0}};
    for (uint32_t t = 0; t < sizeof T / sizeof T[0]; t++) {
        qs_bn b;
        memset(&b, 0, sizeof b);
        uint32_t r = 0x1000;
        feed(&b, &r, T[t].is32 ? "F7E3" : MUL, T[t].mul, T[t].is32, 1);
        feed(&b, &r, T[t].is32 ? "83D300" : ADC, T[t].adc, T[t].is32, 1);
        QS_CHECK(qs_bn_finish(&b, T[t].is32, 0) == QS_RC_OK);
        QS_CHECK(b.n == (uint32_t)T[t].hit);
        if (b.n) { QS_CHECK(b.v[0].kind == QS_BN_K_STRAIGHT && b.v[0].reachable); }
        qs_bn_free(&b);
    }
    /* the same 16 instructions spread over more than a window */
    qs_bn b;
    memset(&b, 0, sizeof b);
    uint32_t r = 0x1000;
    feed(&b, &r, MUL, 8, 0, 1);
    r += QS_BN_WINDOW;
    feed(&b, &r, ADC, 8, 0, 1);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 0);
    qs_bn_free(&b);
    /* a long run is one region, two far runs are two, in address order whatever the decoding order */
    memset(&b, 0, sizeof b);
    r = 0x9000;
    feed(&b, &r, IMUL, 30, 0, 1);
    r = 0x1000;
    feed(&b, &r, IMUL, 400, 0, 0);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 2);
    if (b.n == 2) {
        QS_CHECK(b.v[0].rva == 0x1000 && b.v[0].len == 1600 && b.v[0].n[QS_BN_IMUL] == 400 && !b.v[0].reachable);
        QS_CHECK(b.v[1].rva == 0x9000 && b.v[1].len == 120 && b.v[1].reachable);
    }
    qs_bn_free(&b);
    memset(&b, 0, sizeof b);
    r = 0x1000;
    feed(&b, &r, "62F2ED28B4C1", 8, 0, 1);
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 1 && b.v[0].kind == QS_BN_K_IFMA);
    qs_bn_free(&b);
}

static void loop_edges(void) {
    /* nested loops join; forward jumps, calls and bodies over the limit are no loops */
    qs_bn b;
    memset(&b, 0, sizeof b);
    uint32_t r = 0x1000;
    feed(&b, &r, NOP1, 8, 0, 1);
    feed(&b, &r, MUL, 1, 0, 1);
    feed(&b, &r, ADC, 2, 0, 1);
    jump(&b, &r, 0x1008, QS_X86_K_JCC, 0);
    jump(&b, &r, 0x1000, QS_X86_K_JMP, 0);
    uint32_t end = r;
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 1);
    if (b.n) { QS_CHECK(b.v[0].rva == 0x1000 && b.v[0].len == end - 0x1000 && b.v[0].n[QS_BN_MUL] == 1); }
    qs_bn_free(&b);
    /* two loops that overlap without nesting: [1000, 100D) and [1003, 1016) */
    memset(&b, 0, sizeof b);
    r = 0x1000;
    feed(&b, &r, MUL, 1, 0, 1);
    feed(&b, &r, ADC, 2, 0, 1);
    jump(&b, &r, 0x1000, QS_X86_K_JCC, 0);
    feed(&b, &r, MUL, 1, 0, 1);
    feed(&b, &r, ADC, 1, 0, 1);
    jump(&b, &r, 0x1003, QS_X86_K_JCC, 0);
    end = r;
    QS_CHECK(qs_bn_finish(&b, 0, 0) == QS_RC_OK && b.n == 1);
    if (b.n) { QS_CHECK(b.v[0].len == end - 0x1000 && b.v[0].n[QS_BN_MUL] == 2 && b.v[0].n[QS_BN_CARRY] == 3); }
    qs_bn_free(&b);
    memset(&b, 0, sizeof b);
    r = 0x1000;
    jump(&b, &r, 0x1002, QS_X86_K_JCC, 0); /* to the next instruction: not backward */
    QS_CHECK(b.n_loops == 0);
    qs_bn_free(&b);
    for (int t = 0; t < 3; t++) {
        memset(&b, 0, sizeof b);
        r = 0x1000;
        feed(&b, &r, MUL, 60, 0, 1);
        if (t == 0) r += QS_BN_MAX_LOOP;
        jump(&b, &r, t == 1 ? 0x2000 : 0x1000, t == 2 ? QS_X86_K_CALL : QS_X86_K_JCC, 0);
        QS_CHECK(b.n_loops == 0);
        qs_bn_free(&b);
    }
}

/* the controller checks what the worker wrote */
static const char *check(const char *bn, qs_report_view *v) {
    static char s[9000];
    snprintf(s, sizeof s,
             "{\"schema\":\"%s\",\"canonical\":{\"result\":\"COMPLETE\",\"coverage\":[],\"evidence\":[],\"findings\":[],"
             "\"bignum_code\":%s,\"summary\":{\"exit_class\":0}}}", QS_REPORT_SCHEMA, bn);
    const char *why = NULL;
    int rc = qs_report_check(s, strlen(s), v, &why);
    if (rc == 0) { qs_report_view_free(v); return NULL; }
    return why ? why : "?";
}
#define R1 "{\"rva\":4096,\"length\":10,\"kind\":\"CARRY_LOOP\",\"reachable\":true}"
#define R2 "{\"rva\":4106,\"length\":5,\"kind\":\"IFMA52\",\"reachable\":false}"
static void report_check(void) {
    qs_report_view v;
    const char *w = check("{\"regions\":2,\"reachable\":1,\"truncated\":false,\"listed\":[" R1 "," R2 "]}", &v);
    if (w) printf("  %s\n", w);
    QS_CHECK(w == NULL);
    static const char *const bad[] = {
        "[]",
        "{\"regions\":1,\"reachable\":1,\"truncated\":false,\"listed\":[" R1 "," R2 "]}",
        "{\"regions\":2,\"reachable\":2,\"truncated\":false,\"listed\":[" R1 "," R2 "]}",
        "{\"regions\":2,\"reachable\":0,\"truncated\":false,\"listed\":[" R1 "," R2 "]}",
        "{\"regions\":1,\"reachable\":2,\"truncated\":false,\"listed\":[" R1 "]}",
        "{\"regions\":2,\"reachable\":1,\"truncated\":false,\"listed\":[" R2 "," R1 "]}",
        "{\"regions\":1,\"reachable\":1,\"truncated\":0,\"listed\":[" R1 "]}",
        "{\"regions\":1,\"reachable\":1,\"truncated\":false,\"listed\":[{\"rva\":1,\"length\":0,\"kind\":\"IFMA52\",\"reachable\":true}]}",
        "{\"regions\":1,\"reachable\":1,\"truncated\":false,\"listed\":[{\"rva\":1,\"length\":1,\"kind\":\"RSA\",\"reachable\":true}]}",
        "{\"regions\":1,\"reachable\":1,\"truncated\":false,\"listed\":[{\"rva\":4294967296,\"length\":1,\"kind\":\"IFMA52\",\"reachable\":true}]}"};
    /* more regions than are listed: the counts can only be compared as limits */
    for (uint32_t reach = 5; reach <= 71; reach += 33) { /* 5, 38, 71 */
        static char big[8000];
        int n = snprintf(big, sizeof big, "{\"regions\":70,\"reachable\":%u,\"truncated\":false,\"listed\":[", reach);
        for (uint32_t i = 0; i < 64; i++)
            n += snprintf(big + n, sizeof big - (size_t)n, "%s{\"rva\":%u,\"length\":4,\"kind\":\"UNROLLED\",\"reachable\":%s}",
                          i ? "," : "", 4096 + 4 * i, i < 6 ? "true" : "false");
        snprintf(big + n, sizeof big - (size_t)n, "]}");
        w = check(big, &v);
        QS_CHECK((w == NULL) == (reach == 38));
    }
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        w = check(bad[i], &v);
        if (w == NULL || strncmp(w, "bignum_code", 11) != 0) printf("  case %zu: %s\n", i, w ? w : "accepted");
        QS_CHECK(w != NULL && strncmp(w, "bignum_code", 11) == 0);
    }
}

QS_TEST_MAIN(QS_T(classes64), QS_T(classes32), QS_T(loops), QS_T(straight_line), QS_T(loop_edges), QS_T(limbs), QS_T(limb_steps), QS_T(marks), QS_T(padding), QS_T(block_head), QS_T(two_fills), QS_T(report_check))
