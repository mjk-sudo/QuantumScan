/* The Go function table (SPEC D54) in every layout, built by hand; real programs: tools/check_go.py. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/gotab.h"

#include <string.h>

static uint8_t g_f[0x4000];
static qs_pe g_pe;
static void w4(uint32_t o, uint32_t v) { memcpy(g_f + o, &v, 4); }
static void wp(uint32_t o, uint64_t v, uint32_t w) { memcpy(g_f + o, &v, w); }

#define T 0x1040u /* the table; its section: file 1000, RVA 2000 */
static const char *const NAMES[] = {"go:buildid", "crypto/rsa.SignPSS", "a.F[go.shape.[]uint8,go.shape.int].func1", "main.main"};
static uint32_t g_ft, g_fs, g_fd, g_nm;

static void build(uint32_t ver, int is64, int text_in_header) {
    const uint32_t w = is64 ? 8 : 4;
    memset(g_f, 0, sizeof g_f), memset(&g_pe, 0, sizeof g_pe);
    g_pe.outcome = QS_PE_VALID, g_pe.machine = is64 ? 0x8664 : 0x14C, g_pe.image_base = 0x400000, g_pe.size_of_image = 0x5000;
    g_pe.num_sections = 2;
    g_pe.sections[0].va = 0x2000, g_pe.sections[0].file_lo = 0x1000, g_pe.sections[0].backed = 0x1000;
    g_pe.sections[1].va = 0x3000, g_pe.sections[1].file_lo = 0x2000, g_pe.sections[1].backed = 0x1000;
    w4(T, ver == 12 ? 0xFFFFFFFBu : ver == 116 ? 0xFFFFFFFAu : ver == 118 ? 0xFFFFFFF0u : 0xFFFFFFF1u);
    g_f[T + 6] = 1, g_f[T + 7] = (uint8_t)w;
    wp(T + 8, 4, w);
    g_fs = ver >= 118 ? 4 : w;
    g_nm = 0x100, g_ft = 0x200, g_fd = 0x200;
    if (ver == 12) g_nm = 0, g_ft = 8 + w, g_fd = 0;
    else if (ver == 116) wp(T + 8 + 2 * w, g_nm, w), wp(T + 8 + 6 * w, g_ft, w);
    else wp(T + 8 + 3 * w, g_nm, w), wp(T + 8 + 7 * w, g_ft, w), wp(T + 8 + 2 * w, text_in_header ? 0x401000 : 0, w);
    uint32_t nm = 0x100, fd = 0x300;
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t pc = (ver >= 118 ? 0 : 0x401000u) + 0x20 * i + 0x10;
        wp(T + g_ft + 2 * i * g_fs, pc, g_fs), wp(T + g_ft + (2 * i + 1) * g_fs, fd + 0x10 * i - g_fd, g_fs);
        w4(T + fd + 0x10 * i + (ver >= 118 ? 4 : w), nm - g_nm);
        strcpy_s((char *)g_f + T + nm, 0x80, NAMES[i]), nm += (uint32_t)strlen(NAMES[i]) + 1;
    }
    if (ver >= 118 && !text_in_header) { /* moduledata in the second section */
        uint32_t m = 0x2100;
        wp(m, 0x400000 + 0x2040, w), wp(m + w, 0x400000 + 0x2040 + g_nm, w), wp(m + 20 * w, 0x401010, w), wp(m + 22 * w, 0x401000, w);
    }
}
static qs_buf g_b = {g_f, sizeof g_f};
static int open_it(qs_go_table *t) { return qs_go_find(g_b, &g_pe, t); }
/* The file ends with the first section, and that at an unreadable page: a read behind it faults. */
static int open_at_edge(qs_go_table *t, uint32_t backed) {
    qs_gp_region r;
    if (qs_gp_alloc(sizeof g_f, &r) != 0) return -1;
    uint32_t len = 0x1000 + backed;
    uint8_t *p = qs_gp_trailing(&r, len);
    memcpy(p, g_f, len);
    g_pe.sections[0].backed = backed, g_pe.num_sections = 1;
    g_b = (qs_buf){p, len};
    int ok = open_it(t);
    char n[QS_GO_MAX_NAME];
    uint64_t o;
    uint32_t rva;
    for (uint32_t i = 0; ok && i < t->n; i++) (void)qs_go_func(g_b, &g_pe, t, i, n, &o, &rva);
    g_b = (qs_buf){g_f, sizeof g_f};
    qs_gp_free(&r);
    return ok;
}
static int func(const qs_go_table *t, uint32_t i, char *n, uint32_t *rva) {
    uint64_t o;
    int r = qs_go_func(g_b, &g_pe, t, i, n, &o, rva);
    if (r) QS_CHECK(g_f[o] == (uint8_t)n[0]);
    return r;
}

static void layouts(void) {
    static const uint32_t V[] = {12, 116, 118, 120, 120};
    for (int k = 0; k < 5; k++)
        for (int m = 0; m < 2; m++) {
            build(V[k], m, k != 4);
            qs_go_table t;
            char n[QS_GO_MAX_NAME];
            uint32_t rva;
            QS_REQUIRE(open_it(&t));
            QS_CHECK(t.version == V[k] && t.n == 4 && t.at == T && t.have_text);
            QS_CHECK(func(&t, 1, n, &rva) && strcmp(n, "crypto/rsa.SignPSS") == 0 && rva == 0x1030);
            QS_CHECK(func(&t, 2, n, &rva) && strcmp(n, "a.F.func1") == 0 && rva == 0x1050);
            QS_CHECK(func(&t, 3, n, &rva) && strcmp(n, "main.main") == 0 && rva == 0x1070);
            QS_CHECK(!func(&t, 4, n, &rva));
        }
}

static void no_text_address(void) {
    qs_go_table t;
    char n[QS_GO_MAX_NAME];
    uint32_t rva;
    for (int k = 0; k < 3; k++) { /* no moduledata; one whose minpc does not fit; one with other names */
        build(120, 1, 0);
        if (k == 0) memset(g_f + 0x2100, 0, 0x100);
        else if (k == 1) wp(0x2100 + 20 * 8, 0x401011, 8);
        else wp(0x2108, 0x400000, 8);
        QS_REQUIRE(open_it(&t));
        QS_CHECK(!t.have_text && func(&t, 1, n, &rva) && rva == 0);
    }
    build(120, 1, 1), wp(T + 8 + 16, 0x400000 + 0x4FF0, 8); /* functions behind the image have no address */
    QS_CHECK(open_it(&t) && func(&t, 1, n, &rva) && rva == 0);
}

static void refused(void) {
    qs_go_table t;
    for (int k = 0; k < 13; k++) {
        build(120, 1, 1);
        if (k == 0) g_f[T + 7] = 4;                      /* pointer size of the other kind */
        else if (k == 1) g_f[T + 6] = 2;
        else if (k == 2) wp(T + 8, 0, 8);
        else if (k == 3) wp(T + 8, 0x200, 8);            /* more functions than the section holds */
        else if (k == 4) wp(T + 8, UINT64_MAX, 8);
        else if (k == 5) wp(T + 8 + 24, 0xFC0, 8);       /* names behind the section */
        else if (k == 6) wp(T + 8 + 56, UINT64_MAX - 8, 8);
        else if (k == 7) w4(T + 0x200 + 4, 0xFFFFFFF0u); /* first function's data */
        else if (k == 8) w4(T + 0x200 + 3 * 8 + 4, 0xDC0 - 7);
        else if (k == 11) w4(T + 0x334, 0xEBC), memcpy(g_f + 0x1FFC, "abcd", 4); /* the last name runs out of the section */
        else if (k == 12) w4(T + 0x334, 0xEC0 + 0x100);
        else if (k == 9) w4(T + 0x304, 0xFFFFFFFFu);     /* first function's name */
        else memset(g_f + T + 0x100, 'x', 0x2000 - T - 0x100), g_pe.sections[0].backed = 0x1000; /* a name without an end */
        QS_CHECK(!open_at_edge(&t, 0x1000));
    }
    for (int k = 0; k < 3; k++) { /* entries in the middle: skipped, not fatal */
        char n[QS_GO_MAX_NAME];
        uint32_t rva;
        build(120, 1, 1);
        if (k == 0) w4(T + 0x314, 0x7FFFFFF0u);
        else if (k == 1) w4(T + 0x20C, 0x7FFFFFF0u);
        else w4(T + 0x314, 0x300), memset(g_f + T + 0x400, 'y', 0x258), g_f[T + 0x400 + 0x257] = 0; /* 599 characters */
        QS_CHECK(open_at_edge(&t, 0x1000));
        QS_CHECK(open_it(&t) && !func(&t, 1, n, &rva) && func(&t, 3, n, &rva));
    }
    { /* 3000 characters of type arguments */
        char n[QS_GO_MAX_NAME];
        uint32_t rva;
        build(120, 1, 1), g_pe.sections[0].backed = 0x2000, g_pe.num_sections = 1;
        w4(T + 0x314, 0x300), memset(g_f + T + 0x400, 'y', 3000), g_f[T + 0x401] = '[', g_f[T + 0x400 + 2998] = ']', g_f[T + 0x400 + 2999] = 0;
        QS_CHECK(open_it(&t) && !func(&t, 1, n, &rva));
    }
    build(120, 1, 1); /* two tables' worth of false moduledata: the names pointer fits, the table pointer does not */
    wp(T + 8 + 16, 0, 8), wp(0x2100, 0, 8), wp(0x2108, 0x400000 + 0x2140, 8), wp(0x2100 + 160, 0x401010, 8), wp(0x2100 + 176, 0x401000, 8);
    QS_CHECK(open_it(&t) && !t.have_text);
    for (uint32_t cut = 0; cut < 0x340; cut += 1) { /* a section that ends anywhere: never read behind it */
        build(120, 1, 1);
        if (open_at_edge(&t, 0x40 + cut)) QS_CHECK(cut >= 0x338);
    }
    build(120, 1, 1); /* a false start in front of the table */
    w4(0x1000, 0xFFFFFFF1u), g_f[0x1006] = 1, g_f[0x1007] = 8, wp(0x1008, 5, 8);
    QS_CHECK(open_it(&t) && t.at == T);
}

QS_TEST_MAIN(QS_T(layouts), QS_T(no_text_address), QS_T(refused))
