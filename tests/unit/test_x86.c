/* Tests for the x86-64 length decoder: qs_x86_decode_asm (MASM, product) against
 * qs_x86_decode_c (C twin), against Zydis-checked vectors (tests/data/x86_vectors.txt, written
 * by tools/x86xcheck), and against guard pages. Contract: include/qs/x86.h. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/x86.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(qs_x86_job) == 48, "x86_decode.asm QS_X86_JOB is 48 bytes");
_Static_assert(offsetof(qs_x86_job, ilen) == 24 && offsetof(qs_x86_job, kind) == 25 &&
                   offsetof(qs_x86_job, disp_off) == 26 && offsetof(qs_x86_job, rel_off) == 27 &&
                   offsetof(qs_x86_job, rel_size) == 28 && offsetof(qs_x86_job, flags) == 29 &&
                   offsetof(qs_x86_job, imm_off) == 30 && offsetof(qs_x86_job, imm_size) == 31 &&
                   offsetof(qs_x86_job, disp) == 32 && offsetof(qs_x86_job, rel) == 36,
               "x86_decode.asm field offsets");

static uint32_t run(uint32_t (*fn)(qs_x86_job *), const uint8_t *p, uint64_t len, uint64_t pos, qs_x86_job *j) {
    memset(j, 0xA5, sizeof *j); /* garbage in the out fields: both twins must overwrite all */
    j->p = p;
    j->len = len;
    j->pos = pos;
    return fn(j);
}

static int same(const qs_x86_job *a, const qs_x86_job *b) {
    return a->ilen == b->ilen && a->kind == b->kind && a->disp_off == b->disp_off && a->rel_off == b->rel_off &&
           a->rel_size == b->rel_size && a->flags == b->flags && a->disp == b->disp && a->rel == b->rel &&
           a->imm_off == b->imm_off && a->imm_size == b->imm_size;
}

static uint64_t g_mismatch;
static void twins(const uint8_t *p, uint64_t len, uint64_t pos) {
    qs_x86_job a, c;
    uint32_t ra = run(qs_x86_decode_asm, p, len, pos, &a);
    uint32_t rc = run(qs_x86_decode_c, p, len, pos, &c);
    if (ra != rc || !same(&a, &c)) {
        if (g_mismatch++ < 5) {
            printf("  twin mismatch rc asm=%u c=%u len asm=%u c=%u bytes:", ra, rc, a.ilen, c.ilen);
            for (uint64_t k = pos; k < len && k < pos + 15; k++) printf(" %02X", p[k]);
            printf("\n");
        }
    }
    if (ra != QS_X86_OK) { /* failure: every out field zero */
        if (a.ilen || a.kind || a.disp_off || a.rel_off || a.rel_size || a.flags || a.disp || a.rel) g_mismatch++;
    } else if (a.ilen < 1 || a.ilen > 15 || pos + a.ilen > len) {
        g_mismatch++;
    }
}

/* Every input of 1, 2 and 3 bytes, decoded at the end of the buffer (so most are truncated
 * and every early exit is taken) and with 12 more bytes after it. */
static void twins_agree_exhaustive_3_bytes(void) {
    uint8_t buf[16];
    g_mismatch = 0;
    for (uint32_t v = 0; v < (1u << 24); v++) {
        buf[0] = (uint8_t)v;
        buf[1] = (uint8_t)(v >> 8);
        buf[2] = (uint8_t)(v >> 16);
        memset(buf + 3, (uint8_t)(v * 37u), 13);
        twins(buf, 3, 0);
        twins(buf, 15, 0);
        if (v < 65536) twins(buf, 2, 0);
        if (v < 256) twins(buf, 1, 0);
    }
    QS_CHECK_EQ_U64(g_mismatch, 0);
}

static uint64_t rng = 0x9E3779B97F4A7C15ull;
static uint8_t rnd8(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint8_t)(rng >> 24);
}

/* Random buffers biased toward prefixes and escapes, every length 1..15. */
static void twins_agree_random(void) {
    static const uint8_t interesting[] = {0x66, 0x67, 0xF2, 0xF3, 0xF0, 0x2E, 0x40, 0x48, 0x4F, 0x0F, 0x38,
                                          0x3A, 0xC4, 0xC5, 0x62, 0x8F, 0xFF, 0xE8, 0xF6, 0xF7, 0x05, 0x04, 0x25};
    uint8_t buf[32];
    g_mismatch = 0;
    for (int it = 0; it < 3000000; it++) {
        for (int k = 0; k < 32; k++) {
            uint8_t r = rnd8();
            buf[k] = (r & 1) ? interesting[rnd8() % sizeof interesting] : rnd8();
        }
        twins(buf, 1 + (uint64_t)(it % 20), 0);
        twins(buf, 32, it % 5);
    }
    QS_CHECK_EQ_U64(g_mismatch, 0);
}

/* Over-reads fault: each input sits flush against a NOACCESS page (and the start sweeps). */
static void guard_pages(void) {
    qs_gp_region r;
    QS_REQUIRE(qs_gp_alloc(64, &r) == 0);
    g_mismatch = 0;
    for (int it = 0; it < 200000; it++) {
        size_t len = 1 + (size_t)(it % 16);
        uint8_t *p = qs_gp_trailing(&r, len);
        for (size_t k = 0; k < len; k++) p[k] = (it & 1) ? rnd8() : (uint8_t[]){0x66, 0xF2, 0x48, 0x0F, 0xC4, 0x62, 0x8F, 0x05}[rnd8() & 7];
        twins(p, len, 0);
        twins(p, len, len - 1);
        uint8_t *q = qs_gp_leading(&r);
        memcpy(q, p, len);
        twins(q, len, 0);
    }
    qs_gp_free(&r);
    QS_CHECK_EQ_U64(g_mismatch, 0);
}

static int hexval(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* Zydis-checked vectors: both twins must reproduce every field. */
static void check_vectors(const char *path, int mode32) {
    FILE *f = NULL;
    QS_REQUIRE(fopen_s(&f, path, "rb") == 0 && f);
    char line[256];
    unsigned n = 0, bad = 0, seen_kind = 0, rip = 0, seen_imm = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#') continue;
        uint8_t b[16];
        int nb = 0;
        char *s = line;
        while (hexval(s[0]) >= 0 && hexval(s[1]) >= 0 && nb < 16) {
            b[nb++] = (uint8_t)(hexval(s[0]) * 16 + hexval(s[1]));
            s += 2;
        }
        unsigned len, kind, doff, roff, rsz, ioff, isz;
        int disp, rel;
        if (sscanf_s(s, " %u %u %u %d %u %u %d %u %u", &len, &kind, &doff, &disp, &roff, &rsz, &rel, &ioff, &isz) != 9)
            continue;
        n++;
        seen_kind |= 1u << kind;
        rip += doff != 0;
        seen_imm |= 1u << isz;
        for (int t = 0; t < (mode32 ? 1 : 2); t++) {
            qs_x86_job j;
            uint32_t rc = run(mode32 ? qs_x86_decode32_c : t ? qs_x86_decode_asm : qs_x86_decode_c, b, (uint64_t)nb, 0, &j);
            if (rc != QS_X86_OK || j.ilen != len || j.kind != kind || j.disp_off != doff || j.disp != disp ||
                j.rel_off != roff || j.rel_size != rsz || j.rel != rel || ((j.flags != 0) != (doff != 0)) || (!mode32 && j.flags > 1) ||
                j.imm_off != ioff || j.imm_size != isz)
                bad++;
        }
    }
    fclose(f);
    printf("  %u vectors (%u RIP-relative), kinds seen 0x%02X, immediate sizes seen 0x%03X\n", n, rip, seen_kind, seen_imm);
    QS_CHECK(n > 1000);
    QS_CHECK_EQ_U64(seen_kind, 0xFF); /* every control-flow kind is covered */
    QS_CHECK(rip > 100);
    uint32_t want_imm = mode32 ? 0x05Fu : 0x11Fu; /* none, 1, 2, 3 (ENTER), 4 and 8 (32-bit: 6, far pointer) */
    QS_CHECK_EQ_U64(seen_imm & want_imm, want_imm);
    QS_CHECK_EQ_U64(bad, 0);
}
static void zydis_vectors(void) { check_vectors(QS_X86_VECTORS, 0); }
static void zydis_vectors32(void) { check_vectors(QS_X86_VECTORS32, 1); }

/* 32-bit mode (SPEC D32), each expectation from the encoding itself */
static void mode32_rules(void) {
    static const struct { uint8_t b[12]; uint8_t n, len, kind, flags, disp_off, rel_size, imm_size; int32_t v; } T[] = {
        {{0x40, 0x90}, 2, 1, QS_X86_K_NONE, 0, 0, 0, 0, 0},                                     /* inc eax, not REX */
        {{0xA1, 1, 2, 3, 4}, 5, 5, QS_X86_K_NONE, 0, 0, 0, 0, 0},                               /* mov eax,[moffs32] */
        {{0x67, 0xA1, 1, 2, 0x90}, 5, 4, QS_X86_K_NONE, 0, 0, 0, 0, 0},                         /* moffs16 */
        {{0x8B, 0x0D, 0, 0x20, 0x40, 0}, 6, 6, QS_X86_K_NONE, QS_X86_F_ABS32, 2, 0, 0, 0x402000}, /* mov ecx,[abs] */
        {{0x8B, 0x88, 0, 0x20, 0x40, 0}, 6, 6, QS_X86_K_NONE, QS_X86_F_DISP32, 2, 0, 0, 0x402000}, /* [eax+disp32] */
        {{0xFF, 0x24, 0x85, 0, 0x20, 0x40, 0}, 7, 7, QS_X86_K_JMP_IND, QS_X86_F_DISP32, 3, 0, 0, 0x402000}, /* table */
        {{0xFF, 0x24, 0x25, 0, 0x20, 0x40, 0}, 7, 7, QS_X86_K_JMP_IND, QS_X86_F_ABS32, 3, 0, 0, 0x402000}, /* SIB, no regs */
        {{0xFF, 0x15, 0, 0x20, 0x40, 0}, 6, 6, QS_X86_K_CALL_IND, QS_X86_F_ABS32, 2, 0, 0, 0x402000},
        {{0x67, 0x8B, 0x0E, 1, 2, 0x90}, 6, 5, QS_X86_K_NONE, 0, 0, 0, 0, 0},                   /* [disp16] */
        {{0x67, 0x8B, 0x44, 1, 0x90}, 5, 4, QS_X86_K_NONE, 0, 0, 0, 0, 0},                      /* [si+disp8]: no SIB */
        {{0xC5, 0x05, 1, 2, 3, 4}, 6, 6, QS_X86_K_NONE, QS_X86_F_ABS32, 2, 0, 0, 0x04030201},   /* lds eax,[abs] */
        {{0xC5, 0xF8, 0x77}, 3, 3, QS_X86_K_NONE, 0, 0, 0, 0, 0},                               /* vzeroupper */
        {{0xE8, 1, 0, 0, 0}, 5, 5, QS_X86_K_CALL, 0, 0, 4, 4, 1},
        {{0x66, 0xE8, 0xFE, 0xFF, 0x90}, 5, 4, QS_X86_K_CALL, 0, 0, 2, 2, -2},                  /* rel16 */
        {{0x66, 0x0F, 0x84, 0xFE, 0xFF, 0x90}, 6, 5, QS_X86_K_JCC, 0, 0, 2, 2, -2},
        {{0x9A, 1, 2, 3, 4, 5, 6}, 7, 7, QS_X86_K_CALL_IND, 0, 0, 0, 6, 0},                     /* call far */
        {{0x66, 0xEA, 1, 2, 3, 4}, 6, 6, QS_X86_K_JMP_IND, 0, 0, 0, 4, 0},
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        qs_x86_job j;
        uint32_t rc = run(qs_x86_decode32_c, T[i].b, T[i].n, 0, &j);
        int ok = rc == QS_X86_OK && j.ilen == T[i].len && j.kind == T[i].kind && j.flags == T[i].flags &&
                 j.disp_off == T[i].disp_off && j.rel_size == T[i].rel_size && j.imm_size == T[i].imm_size &&
                 (j.disp_off == 0 || j.disp == T[i].v) && (j.rel_size == 0 || j.rel == T[i].v);
        if (!ok) printf("  mode32 case %zu: rc %u len %u kind %u flags %u disp_off %u rel %u/%d imm %u\n", i, rc, j.ilen,
                        j.kind, j.flags, j.disp_off, j.rel_size, j.rel, j.imm_size);
        QS_CHECK(ok);
        for (uint64_t cut = 0; cut < T[i].len; cut++) /* never OK, never a read, with fewer bytes */
            QS_CHECK(run(qs_x86_decode32_c, T[i].b, cut, 0, &j) != QS_X86_OK && j.ilen == 0);
    }
}

/* Window limits: END, TRUNCATED (buffer ended) and TOO_LONG (15-byte limit). */
static void limits(void) {
    uint8_t b[20];
    qs_x86_job j;
    for (int t = 0; t < 2; t++) {
        uint32_t (*fn)(qs_x86_job *) = t ? qs_x86_decode_asm : qs_x86_decode_c;
        memset(b, 0x2E, sizeof b); /* CS segment prefixes */
        b[14] = 0x90;
        QS_CHECK_EQ_U64(run(fn, b, 20, 0, &j), QS_X86_OK);
        QS_CHECK_EQ_U64(j.ilen, 15);
        b[14] = 0x2E;
        b[15] = 0x90;
        QS_CHECK_EQ_U64(run(fn, b, 20, 0, &j), QS_X86_TOO_LONG);
        QS_CHECK_EQ_U64(j.ilen, 0);
        QS_CHECK_EQ_U64(run(fn, b, 10, 0, &j), QS_X86_TRUNCATED);
        QS_CHECK_EQ_U64(run(fn, b, 10, 10, &j), QS_X86_END);
        QS_CHECK_EQ_U64(run(fn, b, 10, 11, &j), QS_X86_END);
        QS_CHECK_EQ_U64(run(fn, b, 0, 0, &j), QS_X86_END);
        b[0] = 0xE8; /* CALL rel32 cut after two bytes of its displacement */
        QS_CHECK_EQ_U64(run(fn, b, 3, 0, &j), QS_X86_TRUNCATED);
    }
}

QS_TEST_MAIN(
    QS_T(limits),
    QS_T(zydis_vectors), QS_T(zydis_vectors32), QS_T(mode32_rules),
    QS_T(twins_agree_exhaustive_3_bytes),
    QS_T(twins_agree_random),
    QS_T(guard_pages))
