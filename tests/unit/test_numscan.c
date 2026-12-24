/* SPEC D62: numbers in every layout. The layouts are written out again here in another way. */
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/model.h"
#include "qs/numscan.h"
#include "qs_test.h"

static uint8_t N32[32], N66[66], N24[24], N128[128];
static qs_db_entry E[4];
static qs_sigdb DB;
static void setup(void) {
    uint32_t x = 12345;
    uint8_t *to[] = {N32, N66, N24, N128};
    uint16_t len[] = {32, 66, 24, 128};
    for (int k = 0; k < 4; k++) {
        for (int i = 0; i < len[k]; i++) x = x * 1103515245u + 12345u, to[k][i] = (uint8_t)(x >> 16);
        E[k] = (qs_db_entry){.id = 10u + k, .kind = QS_PK_NUMBER, .strength = QS_STR_MODERATE, .algorithm = QS_ALG_EC_UNSPECIFIED,
                             .flags = k == 2 ? 0 : QS_PATF_WHOLE_STRING, .pattern = to[k], .pattern_len = len[k]};
    }
    N66[0] = 1, N32[0] |= 0x80, N24[0] |= 1, N128[0] |= 1;
    memset(&DB, 0, sizeof DB);
    DB.entries = E, DB.n = 4;
}
static int bit(const uint8_t *be, uint32_t len, uint32_t i) { return i < 8 * len ? be[len - 1 - i / 8] >> (i % 8) & 1 : 0; }

static int find(const uint8_t *p, size_t n, qs_num_hit *h, uint32_t cap, int *lim) {
    qs_gp_region g;
    uint32_t c = 0;
    if (qs_gp_alloc(n, &g) != 0) return -1;
    uint8_t *q = qs_gp_trailing(&g, n);
    memcpy(q, p, n);
    QS_CHECK(qs_num_scan((qs_buf){q, n}, &DB, h, cap, &c, lim) == QS_RC_OK);
    qs_gp_free(&g);
    return (int)c;
}
/* the layout alone at the very end of the buffer, at an odd offset; then with one bit changed */
static void expect(const uint8_t *pat, uint32_t len, uint32_t entry, uint32_t word, uint32_t bits, int line) {
    static uint8_t b[13 + 1024 + 8]; /* 128 bytes as 8 bits per 64-bit word */
    qs_num_hit h[8];
    int lim;
    memset(b, 0xCC, sizeof b);
    memcpy(b + 13, pat, len);
    int n = find(b, 13 + len, h, 8, &lim);
    if (n != 1 || h[0].off != 13 || h[0].entry != entry || h[0].word != word || h[0].bits != bits || h[0].len != (len > 256 ? 256 : len) || lim) {
        fprintf(stderr, "line %d: entry %u word %u bits %u: n=%d off=%llu word=%u bits=%u len=%u\n", line, entry, word, bits, n,
                (unsigned long long)h[0].off, h[0].word, h[0].bits, h[0].len);
        QS_CHECK(!"layout");
    }
    for (uint32_t i = 0; i < len && i < 256; i += i < 24 && i + 9 < len ? 8 : len > i + 40 ? 37 : 5) {
        b[13 + i] ^= 0x10;
        QS_CHECK(find(b, 13 + len, h, 8, &lim) == 0);
        b[13 + i] ^= 0x10;
    }
    QS_CHECK(len > 256 || find(b, 13 + len - 1, h, 8, &lim) == 0); /* cut short */
}
static void layouts(void) {
    setup();
    static uint8_t p[2400];
    for (uint32_t k = 0; k < 4; k++) {
        const uint8_t *v = E[k].pattern;
        uint32_t len = E[k].pattern_len;
        expect(v, len, k, 0, QS_NUM_BE, __LINE__);
        for (uint32_t i = 0; i < len; i++) p[len - 1 - i] = v[i];
        expect(p, len, k, 0, QS_NUM_LE, __LINE__);
        for (uint32_t w = 4; w <= 8; w += 4) {
            if (len % w) continue;
            for (uint32_t i = 0; i < len; i += w)
                for (uint32_t j = 0; j < w; j++) p[i + j] = v[i + w - 1 - j];
            expect(p, len, k, 0, w == 4 ? QS_NUM_WORDS32 : QS_NUM_WORDS64, __LINE__);
        }
        for (int up = 0; up < 2; up++) {
            for (uint32_t i = 0; i < len; i++) {
                char t[3];
                snprintf(t, 3, up ? "%02X" : "%02x", v[i]);
                memcpy(p + 2 * i, t, 2);
            }
            expect(p, 2 * len, k, 0, up ? QS_NUM_HEX_UPPER : QS_NUM_HEX_LOWER, __LINE__);
        }
        for (uint32_t w = 2; w <= 8 && k != 2; w *= 2)
            for (uint32_t r = 8; r < 8 * w; r++) {
                uint32_t top = 8 * len, n;
                while (!bit(v, len, top - 1)) top--;
                n = (top + r - 1) / r;
                memset(p, 0, sizeof p);
                for (uint32_t i = 0; i < n; i++) {
                    uint64_t limb = 0;
                    for (uint32_t j = 0; j < r; j++) limb |= (uint64_t)bit(v, len, i * r + j) << j;
                    memcpy(p + i * w, &limb, w);
                }
                expect(p, n * w, k, w, r, __LINE__);
            }
    }
}
static void limits(void) {
    setup();
    static uint8_t b[100 * 32];
    qs_num_hit h[100];
    int lim;
    uint8_t t[QS_NUM_MAX_PATTERN];
    for (int i = 0; i < 100; i++) memcpy(b + 32 * i, N32, 32);
    QS_CHECK(find(b, sizeof b, h, 100, &lim) == 100 && !lim);
    for (int i = 0; i < 100; i++) QS_CHECK(h[i].off == 32u * i);
    QS_CHECK(find(b, sizeof b, h, 99, &lim) == 99 && lim);
    QS_CHECK(find(b, 23, h, 9, &lim) == 0 && find(b, 1, h, 9, &lim) == 0);
    uint32_t n = 7;
    QS_CHECK(qs_num_scan((qs_buf){NULL, 0}, &DB, h, 9, &n, &lim) == QS_RC_OK && n == 0);
    QS_CHECK(qs_num_scan((qs_buf){NULL, 5}, &DB, h, 9, &n, &lim) == QS_RC_BAD_ARG);
    E[0].kind = QS_PK_BYTES; /* only NUMBER entries are looked for */
    QS_CHECK(find(b, sizeof b, h, 9, &lim) == 0);
    E[0].kind = QS_PK_NUMBER;
    QS_CHECK(qs_num_layout(N66, 66, 1, 0, QS_NUM_WORDS32, t) == 0 && qs_num_layout(N66, 66, 1, 0, QS_NUM_WORDS64, t) == 0);
    DB.n = 0;
    QS_CHECK(find(b, sizeof b, h, 9, &lim) == 0);
    DB.n = 4;
    QS_CHECK(qs_num_layout(N32, 23, 1, 0, QS_NUM_BE, t) == 0 && qs_num_layout(N128, 129, 1, 0, QS_NUM_BE, t) == 0);
    QS_CHECK(qs_num_layout(N32, 32, 0, 4, 26, t) == 0 && qs_num_layout(N32, 32, 1, 4, 32, t) == 0 && qs_num_layout(N32, 32, 1, 4, 7, t) == 0);
    QS_CHECK(qs_num_layout(N32, 32, 1, 3, 9, t) == 0 && qs_num_layout(N32, 32, 1, 0, QS_NUM_FORMS_, t) == 0);
    char s[100];
    h[0] = (qs_num_hit){.word = 4, .bits = 26}, qs_num_label(h, &E[0], s, sizeof s);
    QS_CHECK(strncmp(s, "NUMBER ", 7) == 0 && strstr(s, "26-bit limbs in 32-bit words") != NULL);
    h[0].word = 0, h[0].bits = QS_NUM_LE, qs_num_label(h, &E[0], s, sizeof s);
    QS_CHECK(strstr(s, "lowest first") != NULL);
    uint8_t ff[24];
    memset(ff, 0xFF, 24), ff[10] = 0xC9;
    qs_db_entry x = E[0];
    x.pattern = ff, x.pattern_len = 24, qs_num_label(h, &x, s, sizeof s);
    QS_CHECK(strncmp(s, "NUMBER ...C9FFFFFFFFFFFFFF... as", 32) == 0);
    ff[10] = 0xFF, qs_num_label(h, &x, s, sizeof s);
    QS_CHECK(strncmp(s, "NUMBER ...FFFFFFFFFFFFFFFF... as", 32) == 0);
}
QS_TEST_MAIN(QS_T(layouts), QS_T(limits))
