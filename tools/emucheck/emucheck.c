/* emucheck [SEED [COUNT]]: compares the interpreter (src/emu/cpu.c) with the real CPU.
 *
 * It runs only instructions this program makes up itself from the list below, one at a time, with
 * random registers and a private 4 KiB buffer. It takes no input file, and no analysed sample is
 * involved. Built as x64 it checks 64-bit mode, built as x86 it checks 32-bit mode.
 * Flags the CPU manual calls undefined are not compared. */
#pragma warning(disable : 4127) /* W is a constant that differs between the two builds */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "emu/cpu.h"
#include "qs/x86.h"

#ifdef _M_X64
#define NR 16
#define W 8
#else
#define NR 8
#define W 4
#endif
#define ALL 0xCD5u /* CF PF AF ZF SF DF OF */

static uint64_t g_s;
static uint32_t rnd(void) {
    g_s ^= g_s << 13, g_s ^= g_s >> 7, g_s ^= g_s << 17;
    return (uint32_t)(g_s >> 16);
}
static uint64_t rval(void) {
    static const uint64_t e[] = {0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000u, 0xFFFFFFFFu, 0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull, ~0ull};
    uint64_t v = (uint64_t)rnd() << 32 | rnd();
    switch (rnd() % 4) {
    case 0: return e[rnd() % 15];
    case 1: return v & 0xFF;
    default: return v;
    }
}

typedef struct st { uint64_t r[16], fl; uint8_t x[16][16]; } st;
static uint8_t *g_code, *g_mem, *g_n;
static st *g_in, *g_out;
static uint64_t *g_host;

static void e1(int b) { *g_n++ = (uint8_t)b; }
static void e4(uint32_t v) { memcpy(g_n, &v, 4), g_n += 4; }
static void ref(int op2, int op, int reg, void *a) { /* [REX.W] op reg, [a]  (0F op2 when op2 is set) */
#ifdef _M_X64
    if (!op2) e1(0x48 | (reg >> 3) << 2);
    else if (reg > 7) e1(0x44);
#endif
    if (op2) e1(0x0F);
    e1(op), e1((reg & 7) << 3 | 5);
#ifdef _M_X64
    e4((uint32_t)((uint8_t *)a - (g_n + 4)));
#else
    e4((uint32_t)a);
#endif
}

static void native(const uint8_t *ins, int n) {
    static const uint8_t save[] = {
#ifdef _M_X64
        0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57};
    static const uint8_t rest[] = {0xFC, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
#else
        0x53, 0x55, 0x56, 0x57};
    static const uint8_t rest[] = {0xFC, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};
#endif
    g_n = g_code;
    memcpy(g_n, save, sizeof save), g_n += sizeof save;
    ref(0, 0x89, 4, g_host);
#ifdef _M_X64
    for (int i = 6; i < 16; i++) ref(1, 0x11, i, (uint8_t *)(g_host + 2) + 16 * i);
#endif
    for (int i = 0; i < NR; i++) ref(1, 0x10, i, g_in->x[i]);
    ref(0, 0x8D, 4, &g_in->fl);
    e1(0x9D);
    for (int i = 0; i < NR; i++) ref(0, 0x8B, i, &g_in->r[i]);
    memcpy(g_n, ins, (size_t)n), g_n += n;
    for (int i = 0; i < NR; i++) ref(0, 0x89, i, &g_out->r[i]);
    ref(0, 0x8D, 4, (uint8_t *)&g_out->fl + W);
    e1(0x9C);
    for (int i = 0; i < NR; i++) ref(1, 0x11, i, g_out->x[i]);
#ifdef _M_X64
    for (int i = 6; i < 16; i++) ref(1, 0x10, i, (uint8_t *)(g_host + 2) + 16 * i);
#endif
    ref(0, 0x8B, 4, g_host);
    memcpy(g_n, rest, sizeof rest);
    FlushInstructionCache(GetCurrentProcess(), g_code, 4096);
    ((void (*)(void))(void *)g_code)();
}

/* op: opcode (0x0Fxx for two bytes); imm: 0, 1 byte, -1 = z, -2 = operand size; kind 'm' ModRM, 'r' register in the
 * opcode, '-' neither; ext: allowed /reg values as a bit mask (0 = any register); undef: flags not compared;
 * pfx: mandatory prefix; only: 0 both modes, 32, 64 */
typedef struct tpl { int op; char kind; int imm, ext; uint32_t undef; int pfx, only; } tpl;
#define A QS_FL_AF
#define O QS_FL_OF
#define LG 0u
static const tpl T[] = {
    {0x80, 'm', 1, 0xFF, 0, 0, 0}, {0x81, 'm', -1, 0xFF, 0, 0, 0}, {0x83, 'm', 1, 0xFF, 0, 0, 0},
    {0x84, 'm', 0, 0, A, 0, 0}, {0x85, 'm', 0, 0, A, 0, 0}, {0x86, 'm', 0, 0, 0, 0, 0}, {0x87, 'm', 0, 0, 0, 0, 0},
    {0x88, 'm', 0, 0, 0, 0, 0}, {0x89, 'm', 0, 0, 0, 0, 0}, {0x8A, 'm', 0, 0, 0, 0, 0}, {0x8B, 'm', 0, 0, 0, 0, 0}, {0x8D, 'm', 0, 0, 0, 0, 0},
    {0x8F, 'm', 0, 1, 0, 0, 0}, {0x63, 'm', 0, 0, 0, 0, 64}, {0x69, 'm', -1, 0, 0xD4, 0, 0}, {0x6B, 'm', 1, 0, 0xD4, 0, 0},
    {0x50, 'r', 0, 0, 0, 0, 0}, {0x58, 'r', 0, 0, 0, 0, 0}, {0x68, '-', -1, 0, 0, 0, 0}, {0x6A, '-', 1, 0, 0, 0, 0},
    {0x40, 'r', 0, 0, 0, 0, 32}, {0x48, 'r', 0, 0, 0, 0, 32}, {0x60, '-', 0, 0, 0, 0, 32}, {0x61, '-', 0, 0, 0, 0, 32},
    {0x27, '-', 0, 0, O, 0, 32}, {0x2F, '-', 0, 0, O, 0, 32}, {0x37, '-', 0, 0, 0x8C4, 0, 32}, {0x3F, '-', 0, 0, 0x8C4, 0, 32},
    {0xD4, '-', 1, 0, 0x811, 0, 32}, {0xD5, '-', 1, 0, 0x811, 0, 32}, {0x82, 'm', 1, 0xFF, 0, 0, 32}, {0xC8, 'e', 0, 0, 0, 0, 0}, {0x8D, 'a', 0, 0, 0, 0x67, 32},
    {0x90, 'r', 0, 0, 0, 0, 0}, {0x98, '-', 0, 0, 0, 0, 0}, {0x99, '-', 0, 0, 0, 0, 0}, {0x9E, '-', 0, 0, 0, 0, 0}, {0x9F, '-', 0, 0, 0, 0, 0},
    {0xA4, '-', 0, 0, 0, 0, 0}, {0xA5, '-', 0, 0, 0, 0, 0}, {0xA6, '-', 0, 0, 0, 0, 0}, {0xA7, '-', 0, 0, 0, 0, 0}, {0xAA, '-', 0, 0, 0, 0, 0},
    {0xAB, '-', 0, 0, 0, 0, 0}, {0xAC, '-', 0, 0, 0, 0, 0}, {0xAD, '-', 0, 0, 0, 0, 0}, {0xAE, '-', 0, 0, 0, 0, 0}, {0xAF, '-', 0, 0, 0, 0, 0},
    {0xA8, '-', 1, 0, A, 0, 0}, {0xA9, '-', -1, 0, A, 0, 0}, {0xB0, 'r', 1, 0, 0, 0, 0}, {0xB8, 'r', -2, 0, 0, 0, 0},
    {0xC0, 'm', 1, 0xBF, 0, 0, 0}, {0xC1, 'm', 1, 0xBF, 0, 0, 0}, {0xD0, 'm', 0, 0xBF, 0, 0, 0}, {0xD1, 'm', 0, 0xBF, 0, 0, 0},
    {0xD2, 'm', 0, 0xBF, 0, 0, 0}, {0xD3, 'm', 0, 0xBF, 0, 0, 0}, {0xC6, 'm', 1, 1, 0, 0, 0}, {0xC7, 'm', -1, 1, 0, 0, 0},
    {0xD7, '-', 0, 0, 0, 0, 0}, {0xF5, '-', 0, 0, 0, 0, 0}, {0xF6, 'm', 1, 1, A, 0, 0}, {0xF7, 'm', -1, 1, A, 0, 0},
    {0xF6, 'm', 0, 0x0C, 0, 0, 0}, {0xF7, 'm', 0, 0x0C, 0, 0, 0}, {0xF6, 'm', 0, 0x30, 0xD4, 0, 0}, {0xF7, 'm', 0, 0x30, 0xD4, 0, 0},
    {0xF6, 'm', 0, 0xC0, 0x8D5, 0, 0}, {0xF7, 'm', 0, 0xC0, 0x8D5, 0, 0}, {0xF8, '-', 0, 0, 0, 0, 0}, {0xF9, '-', 0, 0, 0, 0, 0},
    {0xFE, 'm', 0, 3, 0, 0, 0}, {0xFF, 'm', 0, 3, 0, 0, 0}, {0xFF, 'm', 0, 0x40, 0, 0, 0},
    {0x0F1F, 'm', 0, 1, 0, 0, 0}, {0x0FA3, 'm', 0, 0, 0x8D4, 0, 0}, {0x0FAB, 'm', 0, 0, 0x8D4, 0, 0}, {0x0FB3, 'm', 0, 0, 0x8D4, 0, 0},
    {0x0FBB, 'm', 0, 0, 0x8D4, 0, 0}, {0x0FBA, 'm', 1, 0xF0, 0x8D4, 0, 0}, {0x0FA4, 'm', 1, 0, A, 0, 0}, {0x0FA5, 'm', 0, 0, A, 0, 0},
    {0x0FAC, 'm', 1, 0, A, 0, 0}, {0x0FAD, 'm', 0, 0, A, 0, 0}, {0x0FAF, 'm', 0, 0, 0xD4, 0, 0}, {0x0FB0, 'm', 0, 0, 0, 0, 0}, {0x0FB1, 'm', 0, 0, 0, 0, 0},
    {0x0FB6, 'm', 0, 0, 0, 0, 0}, {0x0FB7, 'm', 0, 0, 0, 0, 0}, {0x0FBE, 'm', 0, 0, 0, 0, 0}, {0x0FBF, 'm', 0, 0, 0, 0, 0},
    {0x0FBC, 'm', 0, 0, 0x895, 0, 0}, {0x0FBD, 'm', 0, 0, 0x895, 0, 0}, {0x0FBC, 'm', 0, 0, 0x894, 0xF3, 0}, {0x0FBD, 'm', 0, 0, 0x894, 0xF3, 0},
    {0x0FB8, 'm', 0, 0, 0, 0xF3, 0}, {0x0FC0, 'm', 0, 0, 0, 0, 0}, {0x0FC1, 'm', 0, 0, 0, 0, 0}, {0x0FC8, 'r', 0, 0, 0, 0, 0},
    {0x0F10, 'm', 0, 0, 0, 0, 0}, {0x0F11, 'm', 0, 0, 0, 0, 0}, {0x0F6F, 'm', 0, 0, 0, 0xF3, 0}, {0x0F7F, 'm', 0, 0, 0, 0xF3, 0},
    {0x0F6E, 'm', 0, 0, 0, 0x66, 0}, {0x0F7E, 'm', 0, 0, 0, 0x66, 0}, {0x0F7E, 'm', 0, 0, 0, 0xF3, 0}, {0x0FD6, 'm', 0, 0, 0, 0x66, 0},
    {0x0F57, 'm', 0, 0, 0, 0, 0}, {0x0FEF, 'm', 0, 0, 0, 0x66, 0},
    {0x0F54, 'm', 0, 0, 0, 0x66, 0}, {0x0F55, 'm', 0, 0, 0, 0x66, 0}, {0x0F56, 'm', 0, 0, 0, 0x66, 0}, {0x0F60, 'm', 0, 0, 0, 0x66, 0},
    {0x0F61, 'm', 0, 0, 0, 0x66, 0}, {0x0F62, 'm', 0, 0, 0, 0x66, 0}, {0x0F63, 'm', 0, 0, 0, 0x66, 0}, {0x0F64, 'm', 0, 0, 0, 0x66, 0},
    {0x0F65, 'm', 0, 0, 0, 0x66, 0}, {0x0F66, 'm', 0, 0, 0, 0x66, 0}, {0x0F67, 'm', 0, 0, 0, 0x66, 0}, {0x0F68, 'm', 0, 0, 0, 0x66, 0},
    {0x0F69, 'm', 0, 0, 0, 0x66, 0}, {0x0F6A, 'm', 0, 0, 0, 0x66, 0}, {0x0F6B, 'm', 0, 0, 0, 0x66, 0}, {0x0F6C, 'm', 0, 0, 0, 0x66, 0},
    {0x0F6D, 'm', 0, 0, 0, 0x66, 0}, {0x0F74, 'm', 0, 0, 0, 0x66, 0}, {0x0F75, 'm', 0, 0, 0, 0x66, 0}, {0x0F76, 'm', 0, 0, 0, 0x66, 0},
    {0x0FD1, 'm', 0, 0, 0, 0x66, 0}, {0x0FD2, 'm', 0, 0, 0, 0x66, 0}, {0x0FD3, 'm', 0, 0, 0, 0x66, 0}, {0x0FD4, 'm', 0, 0, 0, 0x66, 0},
    {0x0FD5, 'm', 0, 0, 0, 0x66, 0}, {0x0FD8, 'm', 0, 0, 0, 0x66, 0}, {0x0FD9, 'm', 0, 0, 0, 0x66, 0}, {0x0FDA, 'm', 0, 0, 0, 0x66, 0},
    {0x0FDB, 'm', 0, 0, 0, 0x66, 0}, {0x0FDC, 'm', 0, 0, 0, 0x66, 0}, {0x0FDD, 'm', 0, 0, 0, 0x66, 0}, {0x0FDE, 'm', 0, 0, 0, 0x66, 0},
    {0x0FDF, 'm', 0, 0, 0, 0x66, 0}, {0x0FD7, 'm', 0, 0, 0, 0x66, 0}, {0x0FE1, 'm', 0, 0, 0, 0x66, 0}, {0x0FE2, 'm', 0, 0, 0, 0x66, 0},
    {0x0FE4, 'm', 0, 0, 0, 0x66, 0}, {0x0FE5, 'm', 0, 0, 0, 0x66, 0}, {0x0FEB, 'm', 0, 0, 0, 0x66, 0}, {0x0FF1, 'm', 0, 0, 0, 0x66, 0},
    {0x0FF2, 'm', 0, 0, 0, 0x66, 0}, {0x0FF3, 'm', 0, 0, 0, 0x66, 0}, {0x0FF4, 'm', 0, 0, 0, 0x66, 0}, {0x0FF8, 'm', 0, 0, 0, 0x66, 0},
    {0x0FF9, 'm', 0, 0, 0, 0x66, 0}, {0x0FFA, 'm', 0, 0, 0, 0x66, 0}, {0x0FFB, 'm', 0, 0, 0, 0x66, 0}, {0x0FFC, 'm', 0, 0, 0, 0x66, 0},
    {0x0FFD, 'm', 0, 0, 0, 0x66, 0}, {0x0FFE, 'm', 0, 0, 0, 0x66, 0}, {0x0F54, 'm', 0, 0, 0, 0, 0}, {0x0F55, 'm', 0, 0, 0, 0, 0},
    {0x0F56, 'm', 0, 0, 0, 0, 0}, {0x0F70, 'm', 1, 0, 0, 0x66, 0}, {0x0F70, 'm', 1, 0, 0, 0xF2, 0}, {0x0F70, 'm', 1, 0, 0, 0xF3, 0},
    {0x0F71, 'm', 1, 0x54, 0, 0x66, 0}, {0x0F72, 'm', 1, 0x54, 0, 0x66, 0}, {0x0F73, 'm', 1, 0xCC, 0, 0x66, 0}, {0x0FC4, 'm', 1, 0, 0, 0x66, 0},
    {0x0FC5, 'm', 1, 0, 0, 0x66, 0}};
#define NT ((int)(sizeof T / sizeof T[0]))

static int is_simd(int op) { /* the SSE2 integer instructions: memory operands need 16-byte alignment */
    int b = op & 0xFF;
    return op >> 8 == 0x0F && b != 0xC4 && ((b >= 0x54 && b <= 0x57) || (b >= 0x60 && b <= 0x6D) || (b >= 0x70 && b <= 0x76) ||
                               (b >= 0xD1 && b <= 0xD5) || b >= 0xD7);
}
static int reg_only(int op) { return op == 0x0FD7 || op == 0x0FC5 || (op >= 0x0F71 && op <= 0x0F73); }

int main(int argc, char **argv) {
    g_s = argc > 1 ? strtoull(argv[1], NULL, 0) * 2654435761u + 88172645463325252ull : 88172645463325252ull;
    long count = argc > 2 ? atol(argv[2]) : 1000000, bad = 0, ran = 0, declined = 0;
    static long per[NT + 64 + 32], dec[NT + 64 + 32];
    uint8_t *page = (uint8_t *)VirtualAlloc(NULL, 0x4000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!page) return 3;
    g_code = page, g_in = (st *)(page + 0x1000), g_out = (st *)(page + 0x1400), g_host = (uint64_t *)(page + 0x1800), g_mem = page + 0x2000;
    static uint8_t m0[4096], me[4096], dirty[512];
    for (long it = 0; it < count && bad < 20; it++) {
        uint8_t i[24];
        int n = 0, k = (int)(rnd() % (NT + 64 + 32)), rex = 0, p66 = 0, op, os, imm, two;
        tpl t;
        memset(&t, 0, sizeof t);
        if (k < NT) t = T[k];
        else if (k < NT + 64) { /* the eight ALU operations, all forms; undefined AF for the logic ones */
            op = k - NT;
            if ((op & 7) > 5) continue;
            t.op = op, t.kind = (op & 7) < 4 ? 'm' : '-', t.imm = (op & 7) == 4 ? 1 : (op & 7) == 5 ? -1 : 0;
            if (op >> 3 == 1 || op >> 3 == 4 || op >> 3 == 6) t.undef = A;
        } else { /* CMOVcc, SETcc */
            op = k - NT - 64;
            t.op = 0x0F00 | (op < 16 ? 0x40 : 0x90) | (op & 15), t.kind = 'm';
        }
        if (t.only && t.only != W * 8) continue;
        op = t.op, two = op >> 8 == 0x0F;
        int sse = two && ((op & 0xFF) < 0x18 || (op & 0xFF) == 0x57 || (op & 0xFF) == 0x6F || (op & 0xFF) == 0x7F || (op & 0xFF) == 0x6E ||
                          (op & 0xFF) == 0x7E || (op & 0xFF) == 0xD6 || (op & 0xFF) == 0xC4 || (op & 0xFF) == 0xC5 || is_simd(op));
        int str = !two && op >= 0xA4 && op <= 0xAF && op != 0xA8 && op != 0xA9;
        if (!t.pfx && !sse && rnd() % 4 == 0 && op != 0x60 && op != 0x61) i[n++] = 0x66, p66 = 1;
        if (t.pfx) i[n++] = (uint8_t)t.pfx, p66 = t.pfx == 0x66;
        if (str && rnd() % 2) i[n++] = rnd() % 2 ? 0xF3 : 0xF2;
        if (W == 8 && rnd() % 3) rex = 0x40 | (int)(rnd() & 15), i[n++] = (uint8_t)rex;
        os = rex & 8 ? 8 : p66 ? 2 : 4;
        if (two) i[n++] = 0x0F;
        int breg = 0;
        for (int r = 0; r < 16; r++) g_in->r[r] = W == 8 ? rval() : (uint32_t)rval();
        g_in->r[4] = (uint64_t)(uintptr_t)(g_mem + 2048);
        for (int j = 0; j < 256; j++) ((uint8_t *)g_in->x)[j] = (uint8_t)rnd();
        for (int j = 0; j < 4096; j++) m0[j] = (uint8_t)(rnd() % 3 ? rnd() : 0);
        if (t.kind == 'r') {
            int r = (int)(rnd() & 7);
            i[n++] = (uint8_t)((op & 0xFF) + r);
        } else {
            i[n++] = (uint8_t)op;
        }
        if (t.kind == 'm') {
            int reg;
            do reg = (int)(rnd() & 7);
            while (t.ext && !(t.ext >> reg & 1));
            if (!reg_only(op) && (op == 0x8D || rnd() % 2)) { /* memory: [base + disp8], [base + index*s + disp32], disp only */
                static const int bases[] = {3, 5, 6, 7};
                breg = bases[rnd() % 4];
                int form = (int)(rnd() % 3), bx = breg | (rex & 1) << 3;
                g_in->r[bx] = (uint64_t)(uintptr_t)(g_mem + 1024 + rnd() % 1024);
                if (form == 0) i[n++] = (uint8_t)(0x40 | reg << 3 | breg), i[n++] = (uint8_t)rnd();
                else if (form == 1) {
                    int ix = (int)(rnd() & 7), sc = (int)(rnd() & 3), ixx = ix | (rex & 2) << 2;
                    if (ixx == bx) ix ^= 1, ixx ^= 1;
                    if (ixx != 4) g_in->r[ixx] = rnd() % 64;
                    i[n++] = (uint8_t)(0x80 | reg << 3 | 4), i[n++] = (uint8_t)(sc << 6 | ix << 3 | breg);
                    int32_t dv = (int32_t)(rnd() % 512) - 256;
                    memcpy(i + n, &dv, 4), n += 4;
                } else i[n++] = (uint8_t)(reg << 3 | (breg == 5 ? 0x45 : breg)), (breg == 5 ? (void)(i[n++] = 0) : (void)0);
                if (is_simd(op)) g_in->r[bx] -= (g_in->r[bx] + (form == 0 ? (uint64_t)(int64_t)(int8_t)i[n - 1] : 0)) & 15;
                if (two && ((op & 0xFF) == 0xA3 || (op & 0xFF) == 0xAB || (op & 0xFF) == 0xB3 || (op & 0xFF) == 0xBB)) {
                    int rr = reg | (rex & 4) << 1; /* keep the bit offset inside the buffer */
                    if (rr != bx && rr != 4) g_in->r[rr] = (uint64_t)((int64_t)(rnd() % 4096) - 2048) & (W == 8 ? ~0ull : 0xFFFFFFFFull);
                }
            } else {
                i[n++] = (uint8_t)(0xC0 | reg << 3 | (int)(rnd() & 7));
            }
        }
        if (str || op == 0xD7) {
            g_in->r[6] = (uint64_t)(uintptr_t)(g_mem + 1024 + rnd() % 2048), g_in->r[7] = (uint64_t)(uintptr_t)(g_mem + 1024 + rnd() % 2048);
            if (rnd() % 3 == 0) g_in->r[7] = g_in->r[6] + rnd() % 8;
            g_in->r[1] = rnd() % 64;
            if (op == 0xD7) g_in->r[3] = g_in->r[6];
        }
        if (rnd() % 3 == 0 && (op == 0xD2 || op == 0xD3 || op == 0x0FA5 || op == 0x0FAD) && breg != 1) g_in->r[1] = rnd() % 70;
        if ((op == 0xF6 || op == 0xF7) && (t.ext & 0xC0) && rnd() % 3) g_in->r[2] = rnd() % 4 ? rnd() % 3 : (W == 8 ? ~0ull : 0xFFFFFFFFull);
        if (t.kind == 'a') { /* LEA with a 16-bit address: any but the register form */
            uint8_t m = (uint8_t)(rnd() % 0xC0);
            i[n++] = m;
            int dn = m >> 6 == 1 ? 1 : m >> 6 == 2 || (m & 0xC7) == 6 ? 2 : 0;
            for (int q = 0; q < dn; q++) i[n++] = (uint8_t)rnd();
        }
        if (t.kind == 'e') i[n++] = (uint8_t)rnd(), i[n++] = (uint8_t)(rnd() & 3), i[n++] = 0; /* ENTER */
        imm = t.imm == -1 ? (os == 2 ? 2 : 4) : t.imm == -2 ? os : t.imm;
        uint64_t iv = rval();
        memcpy(i + n, &iv, 8), n += imm;
        g_in->fl = 0x202 | (rnd() & (str ? ALL : ALL & ~QS_FL_DF));
        if (n > 15) continue;

        qs_cpu c;
        memset(&c, 0, sizeof c);
        memcpy(c.r, g_in->r, sizeof c.r), memcpy(c.x, g_in->x, sizeof c.x);
        c.fl = (uint32_t)g_in->fl & ALL, c.is64 = W == 8, c.limit = ~0ull;
        uint8_t code[32] = {0};
        memcpy(code, i, (size_t)n);
        memcpy(me, m0, 4096), memset(dirty, 0, sizeof dirty);
        c.n_regions = 2;
        c.reg[0].base = (uint64_t)(uintptr_t)g_mem, c.reg[0].size = 4096, c.reg[0].p = me, c.reg[0].dirty = dirty;
        c.reg[1].base = 0x1000, c.reg[1].size = 16, c.reg[1].p = code, c.ip = 0x1000;
        int rc = qs_cpu_step(&c);
        if (rc != QS_CPU_OK) { /* the emulator declines (bad address, divide error, ...): not run natively */
            declined++, dec[k]++;
            continue;
        }
        const char *why = NULL;
        qs_x86_job j;
        memset(&j, 0, sizeof j);
        j.p = code, j.len = 16;
        if ((W == 8 ? qs_x86_decode_c(&j) : qs_x86_decode32_c(&j)) != QS_X86_OK || j.ilen != n || c.ilen != n || c.ip != 0x1000 + (uint64_t)n) why = "length";
        memcpy(g_mem, m0, 4096);
        memset(g_out, 0, sizeof *g_out);
        if (!why) {
            native(i, n);
            uint32_t un = t.undef, cnt = 1, m = os == 8 ? 63 : 31, bits = 8 * (uint32_t)os;
            int sh = !two && (op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3)), dsh = op == 0x0FA4 || op == 0x0FA5 || op == 0x0FAC || op == 0x0FAD;
            if (sh || dsh) {
                cnt = op == 0xD0 || op == 0xD1 ? 1 : op == 0xD2 || op == 0xD3 || (two && (op & 1)) ? (uint32_t)g_in->r[1] : i[n - 1];
                if (sh && !(op & 1)) bits = 8;
                cnt &= m;
                if (cnt != 1) un |= O;
                if (cnt) un |= A;
                if (cnt >= bits) un |= QS_FL_CF;
                if (sh && cnt) { /* rotates leave SF ZF AF PF alone: find /reg to know */
                    int at = (p66 != 0) + (rex != 0) + 1;
                    if ((i[at] >> 3 & 7) < 4) un &= ~A, un = cnt >= bits ? un & ~QS_FL_CF : un;
                }
                if (cnt == 0) un = 0;
            }
            for (int r = 0; r < NR && !why; r++) {
                uint64_t want = W == 8 ? g_out->r[r] : (uint32_t)g_out->r[r];
                if (want != c.r[r]) why = "register";
            }
            if (!why && ((g_out->fl ^ c.fl) & (uint64_t)(ALL & ~un))) why = "flags";
            if (!why && memcmp(g_out->x, c.x, NR * 16)) why = "xmm";
            if (!why && memcmp(g_mem, me, 4096)) why = "memory";
            for (int a = 0; a < 4096 && !why; a++)
                if (m0[a] != me[a] && !(dirty[a >> 3] >> (a & 7) & 1)) why = "dirty map";
        }
        ran++, per[k]++;
        if (why) {
            bad++;
            printf("DIFF %s:", why);
            for (int q = 0; q < n; q++) printf(" %02X", i[q]);
            printf("  flags in %03llX cpu %03llX emu %03X\n", g_in->fl & ALL, g_out->fl & ALL, c.fl);
            for (int r = 0; r < NR; r++)
                if ((W == 8 ? g_out->r[r] : (uint32_t)g_out->r[r]) != c.r[r])
                    printf("   r%d in %llX cpu %llX emu %llX\n", r, g_in->r[r], g_out->r[r], c.r[r]);
        }
    }
    int never = 0;
    for (int k = 0; k < NT + 64 + 32; k++)
        if (!per[k] && dec[k]) printf("never run: template %d (declined %ld)\n", k, dec[k]), never++;
    printf("emucheck %d-bit: %ld instructions compared, %ld declined by the emulator, %ld differences%s\n", W * 8, ran, declined, bad, never ? ", some templates never ran" : "");
    return bad || never ? 1 : 0;
}
