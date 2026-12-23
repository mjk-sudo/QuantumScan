/* Static UPX unpacking (SPEC D38). No packed program is stored in the repository: this file builds
 * small UPX files itself, with its own NRV encoder. LZMA vectors were made with Python's lzma module
 * (raw LZMA1) plus UPX's two property bytes. Real UPX output is compared in tools/check_upx.py. */
#include "qs_test.h"
#include "qs/analyze.h"
#include "qs/pe_tables.h"
#include "qs/report_check.h"
#include "qs/sigdb.h"
#include "qs/upx.h"

#include <stdlib.h>
#include <string.h>

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v), w16(p + 2, v >> 16); }
static uint32_t r32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- NRV encoder: bits go into the most recently reserved unit ---- */
typedef struct enc { uint8_t *o; uint32_t n, at, left, unit; int kind; } enc;
static void eb(enc *e, uint32_t b) {
    if (e->left == 0) {
        e->at = e->n;
        for (uint32_t i = 0; i < e->unit; i++) e->o[e->n++] = 0;
        e->left = e->unit * 8;
    }
    e->left--;
    if (b) e->o[e->at + e->left / 8] |= (uint8_t)(1u << (e->left % 8));
}
static void lit(enc *e, uint8_t c) { eb(e, 1); e->o[e->n++] = c; }
static uint32_t top(uint32_t v) { uint32_t k = 31; while (!(v >> k & 1)) k--; return k; }
static void gamma2(enc *e, uint32_t v) { /* 2B offsets, all long lengths: bit, stop flag, ... */
    for (uint32_t k = top(v); k-- > 0;) eb(e, v >> k & 1), eb(e, k == 0);
}
static void off_code(enc *e, uint32_t v) {
    if (e->kind == 0) { gamma2(e, v); return; }
    uint8_t s[80]; /* 2D/2E: v = 2v'+b; then, going back, v' = (v''-1)*2+b' */
    int n = 0;
    for (;;) {
        s[n++] = (uint8_t)(v & 1);
        v >>= 1;
        if (v == 1) break;
        s[n++] = (uint8_t)(v & 1);
        v = (v >> 1) + 1;
    }
    for (int i = n - 1, k = 0; i >= 0; i--, k++) {
        eb(e, s[i]);
        if (k % 2 == 0) eb(e, i == 0);
    }
}
static void match(enc *e, uint32_t off, uint32_t len, int again) { /* len as copied */
    uint32_t m = len - 1 - (off > (e->kind ? 0x500u : 0xD00u)), first;
    eb(e, 0);
    if (e->kind < 2) first = m >= 1 && m <= 3 ? m >> 1 : 0;
    else first = m <= 2;
    if (again) {
        off_code(e, 2);
        eb(e, first);
    } else if (e->kind == 0) {
        off_code(e, ((off - 1) >> 8) + 3);
        e->o[e->n++] = (uint8_t)(off - 1);
        eb(e, first);
    } else {
        uint32_t v = (off - 1) << 1 | !first;
        off_code(e, (v >> 8) + 3);
        e->o[e->n++] = (uint8_t)v;
    }
    if (e->kind < 2) {
        if (m <= 3) eb(e, m & 1);
        else eb(e, 0), gamma2(e, m - 2);
    } else if (m <= 2) eb(e, m - 1);
    else if (m <= 4) eb(e, 1), eb(e, m - 3);
    else eb(e, 0), gamma2(e, m - 3);
}
static void finish(enc *e) { eb(e, 0); off_code(e, 0x1000002u); e->o[e->n++] = 0xFF; }

static const uint8_t k_units[3] = {4, 1, 2};

static void nrv(void) {
    static uint8_t plain[9000], z[20000], out[9000];
    for (uint32_t method = 2; method <= 10; method++) {
        memset(z, 0, sizeof z);
        enc e = {z, 0, 0, 0, k_units[(method - 2) % 3], (int)(method - 2) / 3};
        uint32_t n = 0, last = 0, far_ = e.kind ? 0x500u : 0xD00u;
        for (; n < 4000; n++) plain[n] = (uint8_t)(n * 7 + (n >> 5)), lit(&e, plain[n]);
        const uint32_t offs[] = {1, 1, 2, 255, 256, 257, far_, far_, far_ + 1, far_ + 1, 3999, 700, 700};
        for (uint32_t r = 0; r < 60; r++) {
            uint32_t off = offs[r % 13], len = 3 + r;
            match(&e, off, len, off == last);
            last = off;
            for (uint32_t i = 0; i < len; i++, n++) plain[n] = plain[n - off];
            plain[n++] = (uint8_t)r;
            lit(&e, (uint8_t)r);
        }
        finish(&e);
        QS_CHECK(qs_nrv_decode(method, z, e.n, out, n) == 0 && memcmp(out, plain, n) == 0);
        QS_CHECK(qs_nrv_decode(method, z, e.n, out, n - 1) == -1); /* does not fit */
        QS_CHECK(qs_nrv_decode(method, z, e.n, out, n + 1) == -1); /* too short */
        QS_CHECK(qs_nrv_decode(method, z, e.n + 1, out, n) == -1); /* input left over */
        for (uint32_t k = 0; k < e.n; k += 97) QS_CHECK(qs_nrv_decode(method, z, k, out, n) == -1); /* cut */
        /* one byte back from the start of the output: before its beginning */
        uint8_t b[32] = {0};
        enc x = {b, 0, 0, 0, k_units[(method - 2) % 3], (int)(method - 2) / 3};
        lit(&x, 'a'), match(&x, 2, 3, 0), finish(&x);
        QS_CHECK(qs_nrv_decode(method, b, x.n, out, 4) == -1);
    }
    QS_CHECK(qs_nrv_decode(1, z, 10, out, 10) == -1 && qs_nrv_decode(11, z, 10, out, 10) == -1);
}

static const uint8_t k_lz302[] = {
#include "vectors/upx_lzma_302.h"
};
static const uint8_t k_lz120[] = {
#include "vectors/upx_lzma_120.h"
};

static void lzma(void) {
    static const uint32_t off[7] = {7, 300, 110, 45, 200, 97, 128};
    static uint8_t plain[3000], out[3001], bad[4000];
    uint32_t x = 1;
    for (uint32_t i = 0; i < 3000; i++) {
        x = (x * 1103515245u + 12345u) & 0x7FFFFFFFu;
        plain[i] = i > 320 && i % 13 > 2 ? plain[i - off[(i / 13 * 5 + i / 130) % 7]] : (uint8_t)(x >> 16 & 0x3F);
    }
    const uint8_t *v[2] = {k_lz302, k_lz120};
    uint32_t len[2] = {sizeof k_lz302, sizeof k_lz120};
    for (int k = 0; k < 2; k++) {
        QS_CHECK(qs_upx_lzma_decode(v[k], len[k], out, 3000) == 0 && memcmp(out, plain, 3000) == 0);
        QS_CHECK(qs_upx_lzma_decode(v[k], len[k] / 2, out, 3000) == -1);
        QS_CHECK(qs_upx_lzma_decode(v[k], len[k], out, 3001) == -1);
        memcpy(bad, v[k], len[k]);
        bad[0] ^= 8; /* lc+lp no longer agree with the second byte */
        QS_CHECK(qs_upx_lzma_decode(bad, len[k], out, 3000) == -1);
    }
    QS_CHECK(qs_upx_lzma_decode(k_lz302, 6, out, 1) == -1);
}

static void filters(void) {
    /* call at 2 whose original distance was 0x10; add = 0x100; target = 0x10 + 3 + 0x100 = 0x113 */
    static const struct { uint8_t id, op; int hit; } t[] = {
        {0x11, 0xE8, 1}, {0x11, 0xE9, 0}, {0x12, 0xE8, 0}, {0x12, 0xE9, 1}, {0x13, 0xE8, 1}, {0x13, 0xE9, 1},
        {0x14, 0xE8, 1}, {0x14, 0xE9, 0}, {0x15, 0xE8, 0}, {0x15, 0xE9, 1}, {0x16, 0xE8, 1}, {0x16, 0xE9, 1},
        {0x24, 0xE8, 1}, {0x24, 0xE9, 0}, {0x25, 0xE8, 0}, {0x25, 0xE9, 1}, {0x26, 0xE8, 1}, {0x26, 0xE9, 1},
        {0x36, 0xE8, 1}, {0x46, 0xE9, 1}, {0x49, 0xE8, 1}, {0x49, 0xE9, 1}, {0x49, 0x84, 1}, {0x46, 0x84, 0}, {0x49, 0x90, 0}};
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        uint8_t b[12] = {0x90, 0x0F, t[i].op}, c[12];
        uint32_t v = 0x113 + (t[i].id >= 0x24 ? 0x77000000u : 0);
        if (t[i].id >= 0x14) b[3] = (uint8_t)(v >> 24), b[4] = (uint8_t)(v >> 16), b[5] = (uint8_t)(v >> 8), b[6] = (uint8_t)v;
        else w32(b + 3, v);
        memcpy(c, b, 12);
        qs_upx_unfilter(t[i].id, 0x77, 0x100, b, 12);
        QS_CHECK(t[i].hit ? r32(b + 3) == 0x10 : memcmp(b, c, 12) == 0);
        QS_CHECK(memcmp(b + 7, c + 7, 5) == 0);
        if (t[i].id >= 0x24) { /* another marker byte: not a filtered branch */
            memcpy(b, c, 12);
            qs_upx_unfilter(t[i].id, 0x78, 0x100, b, 12);
            QS_CHECK(memcmp(b, c, 12) == 0);
        }
    }
    /* The converted operand is E8 77 00 0F: its bytes are not filtered again, and the 84 right after
       its 0F is not a conditional jump. */
    uint8_t j[14] = {0xE8, 0x77, 0x00, 0x77, 0xE9, 0x84, 0x77};
    qs_upx_unfilter(0x49, 0x77, 0xF1000000u, j, 14);
    QS_CHECK(r32(j + 1) == 0x0F0077E8u && j[5] == 0x84 && r32(j + 6) == 0x77);
    uint8_t s[5] = {0xE8, 1, 2, 3, 4};
    qs_upx_unfilter(0x11, 0, 0, s, 5);
    QS_CHECK(s[1] == 1);
}

/* ---- a complete packed file ---- */
typedef struct opt {
    int is64, names, dll, bad_reloc;
    uint32_t version;
    uint32_t secret; /* image offset of the string "RSA" */
    int overlay, signature, old_cert;
    uint32_t pad; /* literals before the string: they move it against the bit words */
} opt;
static uint8_t g_f[0x4000], g_u[0x2000];

static uint32_t adl(const uint8_t *p, uint32_t n) {
    uint32_t a = 1, b = 0;
    while (n--) a = (a + *p++) % 65521, b = (b + a) % 65521;
    return b << 16 | a;
}

/* a PE header ("PE\0\0" ... directories); returns its length */
static uint32_t header(uint8_t *h, int is64, uint32_t ns, uint32_t entry) {
    uint32_t len = is64 ? 264 : 248;
    memset(h, 0, len);
    memcpy(h, "PE", 2);
    w16(h + 4, is64 ? 0x8664 : 0x14C), w16(h + 6, ns), w16(h + 20, len - 24), w16(h + 22, is64 ? 0x22 : 0x102);
    w16(h + 24, is64 ? 0x20B : 0x10B);
    w32(h + 28, 0x200), w32(h + 40, entry), w32(h + 44, 0x1000);
    if (is64) w32(h + 48, 0x40000000), w32(h + 52, 1);
    else w32(h + 48, 0x2000), w32(h + 52, 0x400000);
    w32(h + 56, 0x1000), w32(h + 60, 0x200), w32(h + 80, 0x6000), w32(h + 84, 0x400), w16(h + 92, 3);
    w32(h + len - 132, 16);
    return len;
}
static void section(uint8_t *s, const char *name, uint32_t va, uint32_t vs, uint32_t raw, uint32_t rs, uint32_t ch) {
    memset(s, 0, 40);
    memcpy(s, name, strlen(name));
    w32(s + 8, vs), w32(s + 12, va), w32(s + 16, rs), w32(s + 20, raw), w32(s + 36, ch);
}

/* original: .text 1000 (raw 400), .data 2000 (raw 600), .reloc 3000 (raw 800); image bytes g_u[rva-1000] */
static uint32_t build(const opt *o) {
    memset(g_f, 0, sizeof g_f), memset(g_u, 0, sizeof g_u);
    uint32_t w = o->is64 ? 8 : 4, un = 0x2200;
    uint8_t *u = (uint8_t *)calloc(1, un + 0x400), *im = u;
    if (!u) return 0;
    /* call at 1000, distance 0x10, filter 0x26, cto 0x55: stored as 0x10 + operand position 1 */
    im[0] = 0xE8, im[1] = 0x55, im[4] = 0x11, im[5] = 0xC3;
    memcpy(im + o->secret, "RSA", 4);
    for (uint32_t i = 0; i < o->pad; i++) im[0x20 + i] = (uint8_t)(i % 5 + 1);
    /* two relocated pointers to RVA 1020, stored relative to 1000, big-endian */
    im[0x100 + w - 1] = 0x20, im[0x1F00 + w - 1] = 0x20;
    /* import descriptors at 2000: one DLL, IAT at 2080 */
    if (!o->names) {
        w32(im + 0x100C, 0x20C0); /* the DLL's name goes here */
        w32(im + 0x1080, 0x20D0); /* hint/name of the first import: kept hint 0x1234 */
        w16(im + 0x10D0, 0x1234);
        w32(im + 0x1080 + w, 0x20E0);
    }
    memset(im + 0x1080 + 4 * w, 0xEE, w); /* the thunk array's end must be written */
    uint32_t x = un, imp = x; /* compact import table */
    w32(u + x, 0x50), w32(u + x + 4, 0x1080), x += 8;
    memcpy(u + x, "\1Alphas\0\1Be\0\xFF\x07\0\2\x40\0\0\0\0", 21), x += 21;
    x += 4; /* end */
    uint32_t rel = x;
    /* distances start at -4: 0x104 in the 16-bit form, then 0x1E00 in the 32-bit form */
    u[x] = 0xF0, w16(u + x + 1, 0x104), x += 3;
    u[x] = 0xF0, w16(u + x + 1, 0), w32(u + x + 3, o->bad_reloc ? 0x7FFFFFF0u : 0x1E00), x += 7;
    u[x++] = 0;
    uint32_t extra = x, hl = header(u + x, o->is64, 3, 0x1000);
    uint8_t *od = u + x + hl - 128;
    w32(od + 8, 0x2000), w32(od + 12, 0x80);   /* import */
    w32(od + 40, 0x3000), w32(od + 44, 0x100); /* reloc */
    w32(od + 32, 0x9999), w32(od + 36, 8);     /* a signature the packed file no longer has */
    w32(od + 88, 0x240), w32(od + 92, 8), w32(od + 96, 0x2080), w32(od + 100, 0x28); /* bound imports, IAT */
    if (o->dll) w32(od + 16, 0x2E00), w32(od + 20, 0x180), w32(od, 0x2100), w32(od + 4, 0x100);
    x += hl;
    section(u + x, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020), x += 40;
    section(u + x, ".data", 0x2000, 0x1000, 0x600, 0x1000, 0xC0000040), x += 40;
    section(u + x, ".reloc", 0x3000, 0x100, 0x1600, 0x200, 0x42000040), x += 40;
    w32(u + x, imp), w32(u + x + 4, o->names ? 0x2200 : 0), x += 8;
    w32(u + x, rel), x += 5;
    w32(u + x, extra), x += 4;
    un = x;
    memcpy(g_u, u, 0x2000);

    /* packed file: UPX0 1000 (no data), UPX1 5000 (raw 400), .rsrc 9000 */
    uint8_t *f = g_f;
    memcpy(f, "MZ", 2), memcpy(f + 0x50, "stub", 4), w32(f + 0x3C, 0x80);
    uint32_t phl = header(f + 0x80, o->is64, 3, 0x5010), sh = 0x80 + phl;
    uint8_t *h = f + 0x400 + 8; /* the pack header need not start the section */
    enc e = {h + 32, 0, 0, 0, 4, 0};
    uint32_t cap = sizeof g_f - 0x428;
    for (uint32_t i = 0; i < un;) { /* zero runs as matches, everything else as literals */
        uint32_t run = 0;
        while (i && i + run < un && u[i + run] == u[i - 1]) run++;
        if (run >= 4) match(&e, 1, run, i > 40000), i += run;
        else lit(&e, u[i++]);
        if (e.n + 64 > cap) { free(u); return 0; }
    }
    finish(&e);
    memcpy(h, "UPX!", 4);
    h[4] = (uint8_t)o->version, h[5] = o->is64 ? 36 : 9, h[6] = 2, h[7] = 9;
    w32(h + 8, adl(u, un)), w32(h + 12, adl(h + 32, e.n)), w32(h + 16, un), w32(h + 20, e.n), w32(h + 24, 0x1800);
    h[28] = 0x26, h[29] = 0x55;
    uint32_t sum = 0;
    for (int i = 4; i < 31; i++) sum += h[i];
    h[31] = (uint8_t)(sum % 251);
    free(u);
    uint32_t rs1 = (e.n + 40 + 0x1FF) & ~0x1FFu, r3 = 0x400 + rs1;
    section(f + sh, "UPX0", 0x1000, 0x4000, 0, 0, 0xE0000080);
    section(f + sh + 40, "UPX1", 0x5000, 0x4000, 0x400, rs1, 0xE0000040);
    section(f + sh + 80, ".rsrc", 0x9000, 0x1000, r3, 0x400, 0xC0000040);
    uint8_t *s = f + r3, *pd = f + 0x80 + phl - 128; /* packed import directory at 9000 */
    memcpy(s + 0x50, "KERNEL32.dll", 13);
    w32(s + 0x40, 0x99), s[0x40 + w - 1] |= 0x80; /* by-ordinal thunk copied as it is */
    w32(pd + 8, 0x9000), w32(pd + 12, 0x28);
    if (o->dll) { /* exports at 9100: 2 functions, 1 name, 1 forwarder */
        uint8_t *x2 = s + 0x100;
        w32(pd, 0x9100), w32(pd + 4, 0x80);
        w32(x2 + 12, 0x9140), w32(x2 + 16, 1), w32(x2 + 20, 2), w32(x2 + 24, 1);
        w32(x2 + 28, 0x9128), w32(x2 + 32, 0x9130), w32(x2 + 36, 0x9134);
        w32(x2 + 0x28, 0x1005), w32(x2 + 0x2C, 0x9160), w32(x2 + 0x30, 0x9148);
        memcpy(x2 + 0x40, "me.dll", 7), memcpy(x2 + 0x48, "DoIt", 5), memcpy(x2 + 0x60, "NTDLL.X", 8);
        /* one resource: data at 9300, preceded by its original RVA 2F40 */
        w32(pd + 16, 0x9200), w32(pd + 20, 0x200);
        uint8_t *r = s + 0x200;
        w16(r + 14, 1), w32(r + 16, 3), w32(r + 20, 0x80000018);
        w16(r + 0x18 + 14, 1), w32(r + 0x18 + 20, 0x80000030);
        w16(r + 0x30 + 14, 2), w32(r + 0x30 + 20, 0x58), w32(r + 0x30 + 28, 0x68);
        w32(r + 0x58, 0x2010), w32(r + 0x5C, 0x40); /* compressed with the program: stays */
        w32(r + 0x68, 0x9300), w32(r + 0x6C, 6);
        w32(r + 0xFC, 0x2F40), memcpy(r + 0x100, "ICON!!", 6);
    }
    uint32_t len = r3 + 0x400;
    if (o->overlay) memcpy(f + len, "OVERLAY!", 8), len += 8;
    if (o->old_cert) { /* the original's certificate table, which UPX --force keeps as an overlay */
        w32(f + len, 0x20), w16(f + len + 4, 0x200), w16(f + len + 6, 2), f[len + 8] = 0x30, memcpy(f + len + 0x10, "\0RSA", 5);
        len += 0x20;
    }
    if (o->signature) w32(pd + 32, len), w32(pd + 36, 16), memset(f + len, 0xCC, 16), len += 16;
    return len;
}

static qs_pe g_pe, g_im;
static qs_upx_status unpack(uint32_t len, qs_upx *u) {
    qs_buf f = {g_f, len};
    if (qs_pe_parse(f, &g_pe) != QS_RC_OK || g_pe.outcome != QS_PE_VALID) return QS_UPX_STATUS_COUNT_;
    return qs_upx_unpack(f, &g_pe, 0, u) == QS_RC_OK ? u->status : QS_UPX_STATUS_COUNT_;
}

static void whole_file(void) {
    for (int k = 0; k < 8; k++) {
        opt o = {k & 1, k >> 1 & 1, k >> 2 & 1, 0, 13, 0x31, k & 1, k >> 1 & 1};
        qs_upx u;
        uint32_t len = build(&o), w = o.is64 ? 8 : 4;
        QS_CHECK(len != 0);
        char path[300]; /* also seeds for fuzz_upx (tools/fuzz_seeds.py) */
        snprintf(path, sizeof path, "%s/upx_%d.bin", QS_TEST_OUT_DIR, k);
        FILE *sf = fopen(path, "wb");
        if (sf) fwrite(g_f, 1, len, sf), fclose(sf);
        QS_CHECK(unpack(len, &u) == QS_UPX_OK);
        if (u.status != QS_UPX_OK) { printf("k=%d %s\n", k, qs_upx_status_name(u.status)); continue; }
        qs_buf ib = {u.image, u.image_len};
        const uint8_t *im = u.image;
        QS_CHECK(qs_pe_parse(ib, &g_im) == QS_RC_OK && g_im.outcome == QS_PE_VALID && g_im.num_sections == 3);
        QS_CHECK(u.image_len == 0x1800u + (o.overlay ? 8 : 0) && u.dropped_signature == o.signature);
        if (o.overlay) { QS_CHECK(memcmp(im + 0x1800, "OVERLAY!", 8) == 0); }
        QS_CHECK(g_im.dirs[4].va == 0 && g_im.dirs[4].size == 0 && g_im.entry_rva == 0x1000);
        QS_CHECK(memcmp(im + 0x50, "stub", 4) == 0 && g_im.size_of_headers == 0x200);
        QS_CHECK(im[0x400] == 0xE8 && r32(im + 0x401) == 0x10 && im[0x405] == 0xC3); /* unfiltered */
        QS_CHECK(memcmp(im + 0x431, "RSA", 4) == 0);
        /* relocated pointers: base + 1020 */
        QS_CHECK(r32(im + 0x500) == (o.is64 ? 0x40001020u : 0x401020u) && (!o.is64 || r32(im + 0x504) == 1));
        QS_CHECK(r32(im + 0x600 + 0xF00) == (o.is64 ? 0x40001020u : 0x401020u));
        QS_CHECK(g_im.dirs[5].size == 24 && !g_im.dirs[11].va && !g_im.dirs[11].size && !g_im.dirs[12].va && !g_im.dirs[12].size);
        const uint8_t *rl = im + 0x1600;
        QS_CHECK(r32(rl) == 0x1000 && r32(rl + 4) == 12 && rl[8] == 0 && rl[9] == (o.is64 ? 0xA1 : 0x31));
        QS_CHECK(r32(rl + 12) == 0x2000 && r32(rl + 16) == 12 && rl[20] == 0 && rl[21] == (o.is64 ? 0xAF : 0x3F));
        qs_pe_tables t;
        QS_CHECK(qs_pe_tables_parse(ib, &g_im, NULL, &t) == QS_RC_OK && t.imports.status == QS_TBL_ANALYZED);
        QS_CHECK(t.num_modules == 1 && t.num_entries == 4);
        if (t.num_modules == 1 && t.num_entries == 4) {
            QS_CHECK(strcmp(qs_pe_str(&t, t.modules[0].name), "KERNEL32.dll") == 0);
            QS_CHECK(strcmp(qs_pe_str(&t, t.entries[0].name), "Alphas") == 0);
            QS_CHECK(t.entries[2].ordinal == 7 && t.entries[3].ordinal == 0x99);
            if (o.names) { QS_CHECK(strcmp(qs_pe_str(&t, t.entries[1].name), "Be") == 0 && t.entries[1].thunk == 0x2216); }
            else { QS_CHECK(t.entries[0].hint == 0x1234); }
        }
        QS_CHECK(r32(im + 0x600 + 0x80 + 4 * w) == 0);
        if (o.dll) {
            QS_CHECK(memcmp(im + 0x600 + 0xF40, "ICON!!", 6) == 0);
            QS_CHECK(t.exports.status == QS_TBL_ANALYZED && t.num_exports == 2);
            if (t.num_exports == 2) {
                QS_CHECK(strcmp(qs_pe_str(&t, t.exports_v[0].name), "DoIt") == 0 && t.exports_v[0].rva == 0x1005);
                QS_CHECK(t.exports_v[1].kind == QS_EXPK_FORWARDER && strcmp(qs_pe_str(&t, t.exports_v[1].forwarder), "NTDLL.X") == 0);
            }
            QS_CHECK(strcmp(qs_pe_str(&t, t.exp.dll_name), "me.dll") == 0);
        }
        qs_pe_tables_free(&t);
        qs_upx_free(&u);
    }
}

static void old_certificate(void) {
    opt o = {1, 1, 0, 0, 13, 0x31, 0, 0, 1};
    qs_upx u;
    uint32_t len = build(&o), at = len - 0x20;
    static const struct { uint32_t off; uint8_t v; int cert; } t[] = {
        {0, 0x20, 1}, {0, 0x1C, 1}, {0, 0x18, 1}, {0, 0x17, 1}, {0, 0x12, 0}, {0, 0x10, 0}, {0, 0x21, 0}, {0, 7, 0}, {5, 1, 1}, {5, 3, 0}, {4, 1, 0}, {6, 1, 0}, {8, 0x31, 0}};
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        uint8_t keep = g_f[at + t[i].off];
        g_f[at + t[i].off] = t[i].v;
        QS_CHECK(unpack(len, &u) == QS_UPX_OK);
        QS_CHECK(u.image && qs_pe_parse((qs_buf){u.image, u.image_len}, &g_im) == QS_RC_OK);
        QS_CHECK(g_im.dirs[4].va == (t[i].cert ? 0x1800u : 0) && g_im.dirs[4].size == (t[i].cert ? 0x20u : 0));
        qs_upx_free(&u);
        g_f[at + t[i].off] = keep;
    }
    g_f[at] = 0x18, g_f[at + 0x1F] = 1; /* a certificate, then something else: not only certificates */
    QS_CHECK(unpack(len, &u) == QS_UPX_OK && qs_pe_parse((qs_buf){u.image, u.image_len}, &g_im) == QS_RC_OK && g_im.dirs[4].va == 0);
    qs_upx_free(&u);
    o.signature = 1, o.old_cert = 0, len = build(&o);
    uint8_t *sd = g_f + 0x80 + 264 - 128 + 36; /* signature directory longer than the file: ignored */
    w32(sd, 17);
    QS_CHECK(unpack(len, &u) == QS_UPX_OK && !u.dropped_signature && u.image_len == 0x1810);
    qs_upx_free(&u);
    w32(sd, 16), g_f[0x80 + 22] |= 1; /* relocations stripped while packing */
    QS_CHECK(unpack(len, &u) == QS_UPX_OK && qs_pe_parse((qs_buf){u.image, u.image_len}, &g_im) == QS_RC_OK);
    QS_CHECK((g_im.characteristics & 1) && g_im.dirs[5].va == 0 && g_im.dirs[5].size == 0);
    QS_CHECK(u.image && u.image[0x507] == 0x20); /* so the pointers stay as they were stored */
    qs_upx_free(&u);
}

static void resum(uint8_t *h) { /* the pack header's own checksum */
    uint32_t s = 0;
    for (int i = 4; i < 31; i++) s += h[i];
    h[31] = (uint8_t)(s % 251);
}

static void refusals(void) {
    opt o = {1, 1, 0, 0, 13, 0x31, 0, 0};
    qs_upx u;
    uint32_t len = build(&o);
    uint8_t *h = g_f + 0x408, keep;
    h[31] ^= 1;
    QS_CHECK(unpack(len, &u) == QS_UPX_NOT_UPX); h[31] ^= 1;
    h[32 + 40] ^= 1;
    QS_CHECK(unpack(len, &u) == QS_UPX_BAD_CHECKSUM && u.image == NULL); h[32 + 40] ^= 1;
    h[8] ^= 1, resum(h); /* the uncompressed data's checksum */
    QS_CHECK(unpack(len, &u) == QS_UPX_BAD_CHECKSUM && u.image == NULL); h[8] ^= 1;
    h[12] ^= 1, resum(h); /* the compressed data's checksum alone */
    QS_CHECK(unpack(len, &u) == QS_UPX_BAD_CHECKSUM); h[12] ^= 1;
    const struct { int at; uint8_t v; } un[] = {{4, 11}, {4, 15}, {5, 9}, {6, 1}, {6, 11}, {6, 15}, {28, 0x50}};
    for (size_t i = 0; i < sizeof un / sizeof un[0]; i++) {
        keep = h[un[i].at], h[un[i].at] = un[i].v, resum(h);
        QS_CHECK(unpack(len, &u) == QS_UPX_UNSUPPORTED); h[un[i].at] = keep;
    }
    keep = h[19], h[19] = 0x40, resum(h); /* 1 GiB */
    QS_CHECK(unpack(len, &u) == QS_UPX_TOO_LARGE); h[19] = keep;
    keep = h[22], h[22] = 0x10, resum(h); /* c_len past the end of the file */
    QS_CHECK(unpack(len, &u) == QS_UPX_BAD_DATA); h[22] = keep, resum(h);
    QS_CHECK(unpack(len, &u) == QS_UPX_OK);
    qs_upx_free(&u);
    QS_CHECK(unpack(0x408 + 32 + 100, &u) == QS_UPX_BAD_DATA); /* file cut inside the compressed data */
    qs_buf f = {g_f, len};
    QS_CHECK(qs_pe_parse(f, &g_pe) == QS_RC_OK);
    QS_CHECK(qs_upx_unpack(f, &g_pe, 0x17FF + 0x200, &u) == QS_RC_OK && u.status == QS_UPX_TOO_LARGE); /* u_len over it */
    o.bad_reloc = 1, len = build(&o);
    QS_CHECK(unpack(len, &u) == QS_UPX_BAD_LAYOUT && u.image == NULL);
    /* hostile bytes anywhere, checksums off: a status, never a crash (the ASan build watches) */
    o.bad_reloc = 0, o.dll = 1, len = build(&o);
    for (uint32_t i = 0; i < len; i++) {
        keep = g_f[i];
        g_f[i] ^= (uint8_t)(1u << (i % 8));
        if (qs_pe_parse(f.len == len ? f : (qs_buf){g_f, len}, &g_pe) == QS_RC_OK) {
            QS_CHECK(qs_upx_unpack_unverified((qs_buf){g_f, len}, &g_pe, 1u << 20, &u) == QS_RC_OK);
            QS_CHECK((u.image != NULL) == (u.status == QS_UPX_OK));
            qs_upx_free(&u);
        }
        g_f[i] = keep;
    }
}

/* ---- through the analysis and the report ---- */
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
    for (int mode = 0; mode < 3; mode++) { /* 0 clean, 1 a finding also in the packed file's own bytes, 2 damaged */
        opt o = {1, 1, 0, 0, 13, 0x60, 1, 0};
        uint32_t len = build(&o);
        for (int seen = 1; seen; ) { /* a place where a bit word splits the string in the packed data */
            seen = 0;
            QS_CHECK(o.pad < 0x3F);
            if (o.pad >= 0x3F) break;
            for (uint32_t i = 0; i + 3 <= len; i++) seen |= memcmp(g_f + i, "RSA", 3) == 0;
            if (seen) o.pad++, len = build(&o);
        }
        if (mode == 2) g_f[0x408 + 32 + 40] ^= 1;
        if (mode == 1) memcpy(g_f + 0x60, "\0RSA", 5); /* in the DOS stub: both layers have it */
        qs_input in;
        QS_CHECK(qs_input_from_memory(g_f, len, 0, &in) == QS_RC_OK);
        QS_CHECK(qs_analyze(&in, NULL, &db, impl, a) == QS_RC_OK);
        const qs_coverage *pc = NULL;
        for (uint32_t i = 0; i < a->m.n_cov; i++)
            if (a->m.cov[i].stage == QS_STAGE_PACKING) pc = &a->m.cov[i];
        const char *text = pc && pc->text != QS_NO_TEXT ? qs_model_text(&a->m, pc->text) : "";
        QS_CHECK(a->input_size == len && memcmp(a->input_sha256, in.sha256, 32) == 0);
        if (mode < 2) {
            QS_CHECK(a->unpacked.present && a->unpacked.size == 0x1808 && strcmp(a->unpacked.method, "NRV2B") == 0);
            QS_CHECK(a->m.n_hyp == 1 && a->m.hyp[0].algorithm == QS_ALG_RSA);
            int at = 0;
            for (uint32_t i = 0; i < a->m.n_ev; i++) at |= a->m.ev[i].loc.rva == 0x1000 + o.secret && a->m.ev[i].loc.file_offset == 0x400 + o.secret;
            QS_CHECK(at);
            QS_CHECK(strstr(text, "unpacked in memory") != NULL);
            QS_CHECK((strstr(text, "also hold") != NULL) == (mode == 1));
        } else {
            QS_CHECK(!a->unpacked.present && a->m.n_hyp == 0 && strstr(text, "BAD_CHECKSUM") != NULL);
        }
        if (mode) { QS_CHECK(pc && pc->status == QS_COV_PARTIAL && pc->reason == QS_CR_PACKED_CONFIRMED && a->result == QS_FILE_PARTIAL); }
        else { QS_CHECK(pc && pc->reason != QS_CR_PACKED_CONFIRMED); }
        qs_report_info info;
        qs_analysis_info(a, &db, &info);
        qs_json j;
        qs_json_init(&j, 0, 0);
        QS_CHECK(qs_report_write(&j, &a->m, &info, 1) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK);
        qs_report_view v;
        const char *why = NULL;
        QS_CHECK(qs_report_check(j.buf, j.len, &v, &why) == 0);
        if (why) printf("why: %s\n", why);
        QS_CHECK((v.unpacked != 0) == (mode < 2));
        qs_report_view_free(&v);
        if (mode == 0) { /* tampered worker reports */
            static const char *const tam[][2] = {{"\"packer\":\"UPX\"", "\"packer\":\"UPY\""}, {"\"format_version\":13", "\"format_version\":15"},
                {"\"format_version\":13", "\"format_version\":11"}, {"\"method\":\"NRV2B\"", "\"method\":\"NRV2X\""}, {"\"size\":6152", "\"size\":6153"},
                {"\"signature_dropped\":false", "\"signature_droppex\":false"}};
            for (size_t i = 0; i < sizeof tam / sizeof tam[0]; i++) {
                char *c = _strdup(j.buf), *p = c ? strstr(c, tam[i][0]) : NULL;
                QS_CHECK(p != NULL);
                if (p) memcpy(p, tam[i][1], strlen(tam[i][1]));
                QS_CHECK(c && qs_report_check(c, j.len, &v, &why) != 0);
                free(c);
            }
            char *c = _strdup(j.buf), *p = c ? strstr(c, "\"unpacked\"") : NULL;
            p = p ? strstr(p, "\"sha256\":\"") : NULL;
            QS_CHECK(p != NULL);
            if (p) p[12] = 'G';
            QS_CHECK(c && qs_report_check(c, j.len, &v, &why) != 0);
            free(c);
        }
        qs_json_free(&j);
        qs_analysis_free(a);
        qs_input_free(&in);
    }
    free(a);
    qs_sigdb_free(&db);
}

QS_TEST_MAIN(QS_T(nrv), QS_T(lzma), QS_T(filters), QS_T(whole_file), QS_T(old_certificate), QS_T(refusals), QS_T(report))
