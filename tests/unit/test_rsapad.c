/* RSA block padding in code (SPEC D86). Each shape as compilers write it (libraries named at the cases), and with one part changed. */
#include "qs_test.h"
#include "qs/rsapad.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* instructions in hex; "<N" a branch back to N bytes before its end; "+N" N bytes of other code; "!" the next ones are not reachable */
static uint32_t shape(const char *s, int is32, uint32_t *rva) {
    qs_rp r;
    memset(&r, 0, sizeof r);
    uint32_t at = 0x1000, reach = 1;
    char tok[40];
    for (;;) {
        while (*s == ' ') s++;
        size_t len = strcspn(s, " ");
        if (len == 0) break;
        if (len >= sizeof tok) return 99;
        memcpy(tok, s, len), tok[len] = 0, s += len;
        uint8_t p[16] = {0x75, 0};
        uint32_t n = 0;
        int64_t back = -1;
        if (tok[0] == '!') { reach = 0; continue; }
        if (tok[0] == '+') { at += (uint32_t)atoi(tok + 1); continue; }
        if (tok[0] == '<') n = 2, back = (int64_t)at + 2 - atoi(tok + 1);
        else for (; tok[2 * n]; n++) { const char h[3] = {tok[2 * n], tok[2 * n + 1], 0}; p[n] = (uint8_t)strtoul(h, NULL, 16); }
        QS_CHECK(qs_rp_add(&r, p, n, at, back, is32, (int)reach) == QS_RC_OK);
        at += n;
    }
    QS_CHECK(qs_rp_finish(&r) == QS_RC_OK);
    uint32_t kinds = 0;
    for (uint32_t i = 0; i < r.n_hits; i++) kinds = kinds * 10 + r.hits[i].kind;
    if (rva) *rva = r.n_hits ? r.hits[0].rva << 1 | r.hits[0].reachable : 0;
    qs_rp_free(&r);
    return kinds;
}
typedef struct row { const char *code; uint32_t want; } row;
static void rows(const row *t, size_t n, int is32) {
    for (size_t i = 0; i < n; i++) {
        uint32_t k = shape(t[i].code, is32, NULL);
        if (k != t[i].want) printf("  case %zu: %u, not %u: %s\n", i, k, t[i].want, t[i].code);
        QS_CHECK_EQ_U64(k, t[i].want);
    }
}
#define ROWS(t, is32) rows(t, sizeof t / sizeof t[0], is32)

static void writes(void) {
    static const row T[] = {
        {"C60000 C6400101 488D4802 4883EF03", 1},           /* [rax]=0 [rax+1]=1, lea rcx,[rax+2], sub rdi,3 */
        {"C60000 C6400102 488D4802 4883EF03", 1},           /* 2 */
        {"C60000 884801 488D4802 4883EF03", 1},             /* the block type in a register: hostap */
        {"8808 C6400101 488D4802 4883EF03", 1},             /* the 0 in a register */
        {"8808 884801 488D4802 4883EF03", 0},               /* both: any two bytes */
        {"C60000 C6400103 488D4802 4883EF03", 0},           /* 3 */
        {"C60001 C6400101 488D4802 4883EF03", 0},
        {"C60000 C6430101 488D4802 4883EF03", 0},           /* another register */
        {"C60000 C6400101 488D4B02 4883EF03", 0},
        {"C60000 C6400101 4883C002 4883EF03", 0},           /* add rax,2: writers of text */
        {"C60000 C6400101 488D4803 4883EF03", 0},
        {"C60000 C6400101 488D4802 4883EF04", 0},
        {"C60000 C6400101 488D4802 4883C7FD", 1},           /* add rdi,-3 */
        {"C60000 C6400101 488D4802 488D7BFD", 1},           /* lea rdi,[rbx-3] */
        {"C60000 C6400101 488D4802 488D7BF5", 1},           /* k - 11 */
        {"C60000 C6400101 488D4802 4883EF0B", 1},
        {"C60000 C6400101 488D4802 4883C7F5", 1},
        {"C60000 C6400101 488D4802 4883FF0B", 1},           /* cmp rdi,11 */
        {"C60000 C6400101 488D4802 4883FF0A", 0},
        {"66C7000001 488D4802 4883EF03", 1},                /* mov word [rax],100h: quartz.dll */
        {"66C7000002 488D4802 4883EF03", 1},
        {"66C7000100 488D4802 4883EF03", 0},                /* 01 00 */
        {"66C7000003 488D4802 4883EF03", 0},
        {"66C704080001 488D4802 4883EF03", 0},              /* with an index */
        {"C6042400 C644240101 488D442402 4883EF03", 0},     /* on the stack */
        {"C60000 +30 C6400101 488D4802 4883EF03", 0},       /* too far apart */
        {"C60000 C6400101 488D4802 +180 4883EF03", 0},
        {"4883EF03 488D4802 C6400101 C60000", 1},           /* order does not matter */
        {"41C60000 41C6400101 498D4802 4883EF03", 1},       /* r8 */
        {"C60000 41C6400101 498D4802 4883EF03", 0},         /* rax and r8 */
        /* bytes 0 of a random padding become 1: Nettle */
        {"498D410B C60002 803B00 7503 C60301", 1},
        {"498D410B C60002 803C0300 7504 C6040301", 1},      /* with an index: gcc -Os */
        {"498D410C C60002 803B00 7503 C60301", 0},
        {"4983C10B C60002 803B00 7503 C60301", 1},
        {"498D410B C60003 803B00 7503 C60301", 0},
        {"498D410B C60002 803B00 7503 C60302", 0},
        {"498D410B C60002 803B01 7503 C60301", 0},
        {"498D410B C60002 803B00 7503 C60101", 0},          /* another register */
        {"498D410B C60002 803B00 +9 C60301", 0},
        {"498D410B 803B00 7503 C60301 C60002", 0},          /* the 2 comes first */
        {"498D410B C60002 +100 803B00 7503 C60301", 0},
    };
    ROWS(T, 0);
    static const row U[] = {{"C60000 C6400101 8D4802 83EF03", 1}, {"C60000 C6400101 8D4802 83EF02", 0}, {"66C7000001 8D4802 83EF03", 1}, {"48C60000 C6400101 8D4802 83EF03", 0} /* 48 is DEC here */};
    ROWS(U, 1);
}

static void checks(void) {
    static const row T[] = {
        {"803900 80790101 803AFF 48FFC2 <8 4983F808", 2},   /* [rcx]=0, [rcx+1]=1, run of FF, at least 8 */
        {"803900 80790102 803AFF 48FFC2 <8 4983F808", 0},   /* type 2 has no FF */
        {"803900 80790102 803A00 48FFC2 <8 4983F808", 2},
        {"803900 80790102 803A00 48FFC2 <8 4983F80B", 2},
        {"803900 80790102 803A00 48FFC2 <8 4983F80C", 0},
        {"803900 80790102 803A00 48FFC2 <8 4983F807", 0},
        {"803900 80790103 803AFF 48FFC2 <8 4983F808", 0},
        {"803B00 80790101 803AFF 48FFC2 <8 4983F808", 0},   /* another register */
        {"803900 80790101 803AFF 48FFC2 4983F808", 0},      /* no loop */
        {"803900 0FB64101 83F801 4983F808", 0}, {"803900 0FB64101 83F802 803A00 4983F808", 0},
        {"803900 80790101 803AFF <12 4983F808", 0},         /* the loop starts before the block */
        {"803AFF 803900 80790101 <13 4983F808", 0},         /* the loop holds the comparison itself */
        {"803900 80790102 803A00 +59 <64 4983F808", 2}, {"803900 80790102 803A00 +61 <66 4983F808", 0}, /* libecc: 53 bytes */
        {"803900 0FB64101 83F801 803AFF 48FFC2 <8 4983F808", 2},   /* loaded, then compared */
        {"803900 0FB64101 83F901 803AFF 48FFC2 <8 4983F808", 0},   /* another register compared */
        {"803900 83F801 0FB64101 803AFF 48FFC2 <8 4983F808", 0},   /* compared before it is loaded */
        {"803900 0FB64101 83F802 803AFF 48FFC2 <8 4983F808", 0},
        {"803900 8A4101 3C02 803A00 48FFC2 <8 4983F808", 2},
        {"6681390001 803AFF 48FFC2 <8 4983F808", 2},        /* cmp word [rcx],100h */
        {"6681390002 803A00 48FFC2 <8 4983F808", 0},        /* 200h is a version number */
        {"803900 80790101 813DFF000000 803AFF 48FFC2 <8 +180 4983F808", 0},
        /* without branches: Nettle */
        {"410FB601 450FB65101 4183F202 83E80B", 2},
        {"410FB601 450FB65101 4183F201 83E80B", 2},
        {"410FB601 450FB65101 4183F203 83E80B", 0},
        {"410FB601 450FB65101 83F202 83E80B", 0},           /* another register */
        {"410FB601 450FB65101 4183F202 83E80A", 0},
        {"0FB601 450FB65101 4183F202 83E80B", 0},           /* another block */
        {"410FB601 4183F202 450FB65101 83E80B", 0},
    };
    ROWS(T, 0);
}

static void numbers_and_pss(void) {
    static const row T[] = {
        {"3D8DBB0100 83790401 83790801", 3}, {"3D8DBB0100 83790401", 0}, {"3D8DBC0100 83790401 83790801", 0}, {"3D8DBB0100 83790401 +100 83790801", 0},
        {"48B8480300008DBB0100 48B90100000001000000", 3}, {"48B88DBB010001000000 83790801", 3}, {"48B8480300008DBC0100 48B90100000001000000", 0},
        {"C64401FFBC B8FF000000 D3E8", 4}, {"C64401FFBC B0FF D3F8", 4}, {"C64401FFBB B8FF000000 D3E8", 0}, {"C64401FFBC B8FE000000 D3E8", 0}, {"C64401FFBC B8FF000000 D3E0", 0},
        {"3CBC B8FF000000 D3E8", 4}, {"807C0AFFBC B8FF000000 D3E8", 4}, {"C64401FFBC B8FF000000 +180 D3E8", 0},
        /* a mask of fixed size: Mongoose. DB is k - 33 long, the top bit of the first byte is clear */
        {"488D5ADF 807C0AFFBC 803900 7C10", 4}, {"4883EB21 807C0AFFBC F60180", 4}, {"488D5ACF 807C0AFFBC 803900", 4}, {"488D5ADE 807C0AFFBC 803900", 0},
        {"488D5ADF 807C0AFFBD 803900", 0}, {"488D5ADF 3CBC 803900", 0} /* not in memory */, {"488D5ADF 807C0AFFBC F60140", 0}, {"488D5ADF +70 807C0AFFBC 803900", 0},
    };
    ROWS(T, 0);
}

static void places(void) {
    uint32_t at;
    QS_CHECK_EQ_U64(shape("C60000 C6400101 488D4802 4883EF03", 0, &at), 1);
    QS_CHECK_EQ_U64(at, 0x1003u << 1 | 1);
    QS_CHECK_EQ_U64(shape("! C60000 C6400101 488D4802 4883EF03", 0, &at), 1);
    QS_CHECK_EQ_U64(at, 0x1003u << 1);
    QS_CHECK_EQ_U64(shape("C60000 C6400101 488D4802 4883EF03 C60000 C6400101", 0, NULL), 1); /* one place */
    QS_CHECK_EQ_U64(shape("C60000 C6400101 488D4802 4883EF03 +300 C60000 C6400101 488D4802 4883EF03", 0, NULL), 11);
}

/* every cut of every instruction, and the limit on what is kept */
static void hostile(void) {
    static const uint8_t I[][11] = {{0x66, 0x41, 0xC7, 0x84, 0x24, 1, 0, 0, 0, 0, 1}, {0x41, 0x80, 0xBC, 0x24, 1, 0, 0, 0, 0xFF}, {0x48, 0xB8, 0x48, 3, 0, 0, 0x8D, 0xBB, 1, 0}, {0x0F, 0xB6, 0x05, 1, 0, 0, 0}, {0x80, 0x3D, 1, 0, 0, 0, 0xBC}, {0x66}, {0x0F}};
    qs_rp r;
    memset(&r, 0, sizeof r);
    for (size_t i = 0; i < sizeof I / sizeof I[0]; i++)
        for (uint32_t n = 0; n <= 11; n++) {
            uint8_t *p = (uint8_t *)malloc(n ? n : 1); /* so that ASan sees a read behind the end */
            QS_REQUIRE(p != NULL);
            memcpy(p, I[i], n);
            for (int m = 0; m < 2; m++) QS_CHECK(qs_rp_add(&r, p, n, 0x1000, -1, m, 1) == QS_RC_OK);
            free(p);
        }
    QS_CHECK(qs_rp_finish(&r) == QS_RC_OK);
    QS_CHECK_EQ_U64(r.n_hits, 0);
    qs_rp_free(&r);
    static const uint8_t mark[] = {0xC6, 0x40, 1, 1};
    for (uint32_t i = 0; i < QS_RP_MAX_MARKS + 5; i++) QS_REQUIRE(qs_rp_add(&r, mark, 4, 0x1000 + 4 * i, -1, 0, 1) == QS_RC_OK);
    QS_CHECK_EQ_U64(r.n, QS_RP_MAX_MARKS);
    QS_CHECK(r.budget_hit);
    QS_CHECK(qs_rp_finish(&r) == QS_RC_OK);
    qs_rp_free(&r);
    qs_rp_free(NULL);
}

QS_TEST_MAIN(QS_T(writes), QS_T(checks), QS_T(numbers_and_pss), QS_T(places), QS_T(hostile))
