#include "qs/numscan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEY 24u       /* every layout has at least this many bytes; they select the candidates */
#define HASH_BITS 20u /* 128 KB bitmap: about 1 random position in 200 goes on to the table */

uint32_t qs_num_layout(const uint8_t *be, uint32_t len, int whole, uint32_t word, uint32_t bits, uint8_t out[QS_NUM_MAX_PATTERN]) {
    static const char HU[] = "0123456789ABCDEF", HL[] = "0123456789abcdef";
    if (len < QS_NUM_MIN_LEN || len > QS_NUM_MAX_LEN) return 0;
    if (word == 0) {
        uint32_t w = bits == QS_NUM_WORDS32 ? 4 : 8;
        switch (bits) {
        case QS_NUM_BE: memcpy(out, be, len); return len;
        case QS_NUM_LE:
            for (uint32_t i = 0; i < len; i++) out[i] = be[len - 1 - i];
            return len;
        case QS_NUM_WORDS32: case QS_NUM_WORDS64:
            if (len % w) return 0;
            for (uint32_t i = 0; i < len; i++) out[i] = be[i / w * w + w - 1 - i % w];
            return len;
        case QS_NUM_HEX_UPPER: case QS_NUM_HEX_LOWER:
            for (uint32_t i = 0; i < 2 * len; i++)
                out[i] = (uint8_t)(bits == QS_NUM_HEX_UPPER ? HU : HL)[i & 1 ? be[i / 2] & 15 : be[i / 2] >> 4];
            return 2 * len;
        default: return 0;
        }
    }
    if (!whole || (word != 2 && word != 4 && word != 8) || bits < 8 || bits >= 8 * word) return 0;
    uint32_t total = 8 * len, n = (total + bits - 1) / bits;
    for (uint8_t top = be[0]; !(top & 0x80) && total > 1; top = (uint8_t)(top << 1)) total--;
    n = (total + bits - 1) / bits;
    if (n * word > QS_NUM_MAX_PATTERN) n = QS_NUM_MAX_PATTERN / word;
    uint8_t le[QS_NUM_MAX_LEN + 9] = {0};
    for (uint32_t i = 0; i < len; i++) le[i] = be[len - 1 - i];
    for (uint32_t i = 0; i < n; i++) { /* bits i * bits .. + bits - 1; the first one lies inside the number */
        uint32_t at = i * bits;
        uint64_t v;
        memcpy(&v, le + at / 8, 8);
        v >>= at % 8;
        if (at % 8) v |= (uint64_t)le[at / 8 + 8] << (64 - at % 8);
        v &= (1ull << bits) - 1;
        memcpy(out + i * word, &v, word);
    }
    return n * word;
}

typedef struct probe { uint32_t next, entry, at; uint16_t len; uint8_t word, bits; } probe;

static uint32_t hash(const uint8_t *p) {
    uint64_t a, b, c;
    memcpy(&a, p, 8), memcpy(&b, p + 8, 8), memcpy(&c, p + 16, 8);
    a = (a ^ (b << 23 | b >> 41) ^ (c << 47 | c >> 17)) * 0x9E3779B97F4A7C15ull;
    return (uint32_t)((a ^ a >> 32) * 0xD6E8FEB86659FD93ull >> (64 - HASH_BITS));
}

qs_rc qs_num_scan(qs_buf f, const qs_sigdb *db, qs_num_hit *out, uint32_t cap, uint32_t *n, int *limited) {
    if (!db || !out || !n || !limited || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    *n = 0, *limited = 0;
    uint32_t numbers = 0;
    for (uint32_t k = 0; k < db->n; k++) numbers += db->entries[k].kind == QS_PK_NUMBER;
    if (!numbers || f.len < KEY) return QS_RC_OK;
    enum { LAYOUTS = QS_NUM_FORMS_ - 1 + (16 - 8) + (32 - 8) + (64 - 8) };
    const uint32_t max = numbers * LAYOUTS;
    probe *pr = (probe *)malloc((size_t)max * sizeof *pr);
    uint8_t *bytes = (uint8_t *)malloc((size_t)max * QS_NUM_MAX_PATTERN);
    uint8_t *map = (uint8_t *)calloc(1u << (HASH_BITS - 3), 1);
    uint32_t head[1024], np = 0;
    qs_rc rc = pr && bytes && map ? QS_RC_OK : QS_RC_NO_MEMORY;
    memset(head, 0xFF, sizeof head);
    for (uint32_t k = 0; rc == QS_RC_OK && k < db->n; k++) {
        const qs_db_entry *e = &db->entries[k];
        if (e->kind != QS_PK_NUMBER) continue;
        for (uint32_t w = 0; w <= 8; w = w ? w * 2 : 2)
            for (uint32_t b = w ? 8 : 1; b < (w ? 8 * w : (uint32_t)QS_NUM_FORMS_); b++) {
                uint8_t *to = bytes + (size_t)np * QS_NUM_MAX_PATTERN;
                uint32_t len = qs_num_layout(e->pattern, e->pattern_len, e->flags & QS_PATF_WHOLE_STRING, w, b, to);
                if (len < KEY) continue;
                uint32_t h = hash(to);
                map[h >> 3] |= (uint8_t)(1u << (h & 7));
                pr[np] = (probe){head[h & 1023], k, np, (uint16_t)len, (uint8_t)w, (uint8_t)b};
                head[h & 1023] = np++;
            }
    }
    for (uint64_t i = 0; rc == QS_RC_OK && i + KEY <= f.len; i++) {
        uint32_t h = hash(f.ptr + i);
        if (!(map[h >> 3] >> (h & 7) & 1)) continue;
        for (uint32_t p = head[h & 1023]; p != UINT32_MAX; p = pr[p].next) {
            if (pr[p].len > f.len - i || memcmp(f.ptr + i, bytes + (size_t)pr[p].at * QS_NUM_MAX_PATTERN, pr[p].len) != 0) continue;
            if (*n == cap) { *limited = 1; goto done; }
            out[(*n)++] = (qs_num_hit){i, pr[p].entry, pr[p].len, pr[p].word, pr[p].bits};
            break;
        }
    }
done:
    free(pr), free(bytes), free(map);
    return rc;
}

void qs_num_label(const qs_num_hit *h, const qs_db_entry *e, char *out, size_t cap) {
    static const char *const T[QS_NUM_FORMS_] = {"?", "bytes, highest first", "bytes or words, lowest first", "32-bit words, highest first",
                                                 "64-bit words, highest first", "hexadecimal text", "hexadecimal text"};
    char d[20] = "";
    uint32_t s = 0, n = 0; /* the first bytes that tell it apart: many of these numbers begin with FF FF ... */
    while (s + 8 < e->pattern_len && e->pattern[s] == 0xFF) s++;
    if (s) n = 3, memcpy(d, "...", 4);
    for (uint32_t i = 0; i < 8; i++) snprintf(d + n + 2 * i, 3, "%02X", e->pattern[s + i]);
    if (h->word) snprintf(out, cap, "NUMBER %s... as %u-bit limbs in %u-bit words", d, h->bits, h->word * 8u);
    else snprintf(out, cap, "NUMBER %s... as %s", d, T[h->bits < QS_NUM_FORMS_ ? h->bits : 0]);
}
