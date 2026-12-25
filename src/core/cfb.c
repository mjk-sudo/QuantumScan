/* Compound files and the File table of installer databases (SPEC D60); contract: include/qs/cab.h. */
#include "qs/carrier.h"
#include "qs/cab.h"

#include <stdlib.h>
#include <string.h>

#define END 0xFFFFFFFAu /* this and above: no sector */
static uint32_t r16(qs_buf f, uint64_t o) { return qs_range_ok(f.len, o, 2) ? (uint32_t)(f.ptr[o] | f.ptr[o + 1] << 8) : 0; }
static uint32_t r32(qs_buf f, uint64_t o) { return r16(f, o) | r16(f, o + 2) << 16; }

int qs_cfb_is(qs_buf f) { return f.len >= 1024 && memcmp(f.ptr, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0; }

typedef struct cfb { qs_buf f; uint32_t ss, ns, nfat; uint32_t *fat_at; int bad; } cfb; /* ss: sector size; ns: sectors in the file; fat_at: sectors of the FAT */

static int start(cfb *c, qs_buf f) { /* [MS-CFB] 2.2, 2.5. 0: not usable, -1: no memory */
    memset(c, 0, sizeof *c);
    c->f = f;
    uint32_t sh = r16(f, 30);
    if (!qs_cfb_is(f) || (sh != 9 && sh != 12)) return 0;
    c->ss = 1u << sh;
    uint64_t ns = (f.len + c->ss - 1) / c->ss;
    if (ns < 2 || ns >= END) return 0;
    c->ns = (uint32_t)ns - 1;
    uint32_t want = r32(f, 44), per = c->ss / 4;
    if (want > c->ns) want = c->ns, c->bad = 1; /* more than the file holds */
    if (!(c->fat_at = (uint32_t *)malloc(((size_t)want + 1) * 4))) return -1;
    while (c->nfat < want && c->nfat < 109) c->fat_at[c->nfat] = r32(f, 76 + 4ull * c->nfat), c->nfat++;
    uint32_t d = r32(f, 68);
    for (uint32_t steps = 0; c->nfat < want; steps++) {
        if (d >= c->ns || steps > c->ns) { c->bad = 1; break; }
        uint64_t o = (d + 1ull) * c->ss;
        for (uint32_t i = 0; i + 1 < per && c->nfat < want; i++) c->fat_at[c->nfat++] = r32(f, o + 4ull * i);
        d = r32(f, o + 4ull * (per - 1));
    }
    return 1;
}
static uint32_t next(const cfb *c, uint32_t s) {
    uint32_t per = c->ss / 4, k = s / per;
    return k < c->nfat && c->fat_at[k] < c->ns ? r32(c->f, (c->fat_at[k] + 1ull) * c->ss + 4ull * (s % per)) : END;
}
/* n bytes of a chain from its byte at on; returns the bytes copied */
static uint64_t read_chain(const cfb *c, uint32_t s, uint64_t at, uint8_t *out, uint64_t n) {
    uint64_t got = 0;
    for (uint64_t i = at / c->ss; i && s < c->ns; i--) s = next(c, s);
    at %= c->ss;
    while (got < n && s < c->ns) {
        uint64_t o = (s + 1ull) * c->ss + at, k = c->ss - at < n - got ? c->ss - at : n - got;
        if (o >= c->f.len) break;
        if (k > c->f.len - o) k = c->f.len - o;
        memcpy(out + got, c->f.ptr + o, (size_t)k);
        got += k, at = 0;
        s = next(c, s); /* a loop ends with n */
    }
    return got;
}
/* the whole chain, at most max bytes. NULL: no memory */
static uint8_t *whole(const cfb *c, uint32_t s, uint64_t max, uint64_t *len) {
    uint64_t n = 0;
    for (uint32_t t = s; t < c->ns && n < max && n <= c->f.len; t = next(c, t)) n += c->ss;
    if (n > max) n = max;
    uint8_t *b = (uint8_t *)malloc((size_t)n + 1);
    *len = b ? read_chain(c, s, 0, b, n) : 0;
    return b;
}

typedef struct mini { uint8_t *data, *fat; uint64_t len, fat_len; } mini;
static int mini_open(const cfb *c, uint32_t root_start, uint32_t root_size, mini *m) {
    m->data = whole(c, root_start, root_size, &m->len);
    m->fat = whole(c, r32(c->f, 60), c->f.len, &m->fat_len);
    return m->data && m->fat;
}
static void mini_free(mini *m) { free(m->data), free(m->fat); }
static uint64_t mini_read(const mini *m, uint32_t s, uint8_t *out, uint64_t n) {
    uint64_t got = 0;
    qs_buf fat = {m->fat, m->fat_len};
    while (got < n && s < END) {
        uint64_t o = 64ull * s, k = n - got < 64 ? n - got : 64;
        if (o >= m->len) break;
        if (k > m->len - o) k = m->len - o;
        memcpy(out + got, m->data + o, (size_t)k);
        got += k;
        s = qs_range_ok(fat.len, 4ull * s, 4) ? r32(fat, 4ull * s) : END;
    }
    return got;
}

/* UTF-16 name -> text. In installers two characters are packed in one unit (S64). */
static uint32_t name_text(const uint8_t *p, uint32_t units, char *out) {
    static const char A[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    uint32_t n = 0;
    for (uint32_t i = 0; i < units; i++) {
        uint32_t c = p[2 * i] | (uint32_t)p[2 * i + 1] << 8;
        if (c >= 0x3800 && c < 0x4800) out[n++] = A[(c - 0x3800) & 63], out[n++] = A[(c - 0x3800) >> 6];
        else if (c >= 0x4800 && c < 0x4840) out[n++] = A[c - 0x4800];
        else if (c == 0x4840) out[n++] = '!'; /* a table */
        else out[n++] = c > 0x20 && c < 0x7F ? (char)c : '_';
    }
    return n;
}

qs_rc qs_cfb_open(qs_buf f, qs_zip *z) {
    cfb c;
    uint64_t dl = 0;
    memset(z, 0, sizeof *z);
    z->format = QS_AF_CFB, z->damaged = 1;
    int ok = start(&c, f);
    if (ok <= 0) return ok ? QS_RC_NO_MEMORY : QS_RC_OK;
    uint8_t *d = whole(&c, r32(f, 48), UINT64_C(128) * QS_ZIP_MAX_ENTRIES, &dl);
    qs_buf db = {d, dl};
    uint32_t n = (uint32_t)(dl / 128);
    mini m = {0};
    qs_rc rc = d ? QS_RC_OK : QS_RC_NO_MEMORY;
    if (rc == QS_RC_OK && n) {
        z->e = (qs_zip_entry *)calloc(n, sizeof *z->e), z->names = (uint8_t *)malloc((size_t)n * 64);
        if (!z->e || !z->names || !mini_open(&c, r32(db, 116), r32(db, 120), &m)) rc = QS_RC_NO_MEMORY;
        z->damaged = c.bad;
    }
    uint64_t total = 0;
    for (uint32_t i = 0, nm = 0; rc == QS_RC_OK && i < n; i++) {
        const uint8_t *e = d + 128ull * i;
        if (e[66] != 2) continue; /* streams only */
        qs_zip_entry *t = &z->e[z->n++];
        uint32_t nl = r16(db, 128ull * i + 64), units = nl >= 2 && nl <= 64 ? nl / 2 - 1 : 0;
        t->name_off = nm, t->name_len = (uint16_t)name_text(e, units, (char *)z->names + nm), nm += t->name_len;
        t->data_off = r32(db, 128ull * i + 116), t->usize = r32(db, 128ull * i + 120);
        if (c.ss == 4096) t->usize |= (uint64_t)r32(db, 128ull * i + 124) << 32;
        t->method = t->usize < 4096; /* in the mini stream */
        uint8_t h[QS_CARRIER_HEAD];
        uint64_t want = t->usize < sizeof h ? t->usize : sizeof h;
        uint64_t got = t->method ? mini_read(&m, (uint32_t)t->data_off, h, want) : read_chain(&c, (uint32_t)t->data_off, 0, h, want);
        if (t->name_len && z->names[t->name_off] == '!') {
            t->kind = QS_ZK_OTHER;
            z->msi |= t->name_len == 12 && memcmp(z->names + t->name_off, "!_StringPool", 12) == 0;
            z->msi_files |= t->name_len == 5 && memcmp(z->names + t->name_off, "!File", 5) == 0 && t->usize != 0;
            continue;
        }
        t->kind = (uint8_t)(t->usize == 0 ? QS_ZK_OTHER : got != want || t->usize > f.len ? QS_ZK_UNREADABLE : qs_zip_kind_of(h, got, t->usize, z->names + t->name_off, t->name_len));
        t->carries = (uint8_t)(got == want && qs_carrier_may(h, got, t->usize));
        if (t->kind == QS_ZK_JAVA) t->kind = QS_ZK_UNREADABLE;
        if (t->kind == QS_ZK_FILE || t->kind == QS_ZK_ARCHIVE) {
            if (t->usize > QS_ZIP_MAX_MEMBER || t->usize > f.len - total || z->files + z->archives == QS_ZIP_MAX_SCANNED) t->kind = QS_ZK_UNREADABLE;
            else total += t->usize;
        }
        z->files += t->kind == QS_ZK_FILE, z->archives += t->kind == QS_ZK_ARCHIVE, z->dex += t->kind == QS_ZK_DEX, z->unreadable += t->kind == QS_ZK_UNREADABLE;
    }
    mini_free(&m), free(d), free(c.fat_at);
    return rc;
}

qs_rc qs_cfb_extract(qs_buf f, const qs_zip_entry *t, uint8_t *out) {
    cfb c;
    int ok = start(&c, f);
    if (ok <= 0) return ok ? QS_RC_NO_MEMORY : QS_RC_BAD_ARG;
    uint64_t got;
    qs_rc rc = QS_RC_OK;
    if (t->method) {
        uint8_t root[128] = {0};
        qs_buf rb = {root, sizeof root};
        mini m = {0};
        read_chain(&c, r32(f, 48), 0, root, sizeof root);
        if (mini_open(&c, r32(rb, 116), r32(rb, 120), &m)) got = mini_read(&m, (uint32_t)t->data_off, out, t->usize);
        else got = 0, rc = QS_RC_NO_MEMORY;
        mini_free(&m);
    } else got = read_chain(&c, (uint32_t)t->data_off, 0, out, t->usize);
    free(c.fat_at);
    return rc != QS_RC_OK ? rc : got == t->usize ? QS_RC_OK : QS_RC_BAD_ARG;
}

/* ---- installer tables (S64): stored column by column; a string is an index into the pool ---- */
static qs_rc table(qs_buf f, const qs_zip *z, const char *name, uint8_t **b, uint64_t *len) {
    size_t n = strlen(name);
    *b = NULL, *len = 0;
    for (uint32_t i = 0; i < z->n; i++) { /* the first of that name: embedded transforms come later or are smaller databases of their own */
        const qs_zip_entry *t = &z->e[i];
        if (t->name_len != n || memcmp(z->names + t->name_off, name, n) != 0) continue;
        if (t->usize == 0 || t->usize > f.len) return QS_RC_OK;
        if (!(*b = (uint8_t *)malloc((size_t)t->usize))) return QS_RC_NO_MEMORY;
        qs_rc rc = qs_cfb_extract(f, t, *b);
        if (rc == QS_RC_OK) *len = t->usize;
        return rc == QS_RC_NO_MEMORY ? rc : QS_RC_OK;
    }
    return QS_RC_OK;
}
static uint32_t ref(qs_buf t, uint64_t o, uint32_t w) { return w == 3 ? r16(t, o) | (qs_range_ok(t.len, o, 3) ? (uint32_t)t.ptr[o + 2] << 16 : 0) : r16(t, o); }

static const uint8_t *g_text;
static int by_key(const void *a, const void *b) {
    const struct qs_msi_name *x = (const struct qs_msi_name *)a, *y = (const struct qs_msi_name *)b;
    int r = memcmp(g_text + x->key, g_text + y->key, x->key_len < y->key_len ? x->key_len : y->key_len);
    return r ? r : x->key_len < y->key_len ? -1 : x->key_len > y->key_len;
}

qs_rc qs_msi_read(qs_buf f, qs_msi_names *m) {
    static const char *const T[4] = {"!_StringPool", "!_StringData", "!_Columns", "!File"};
    qs_zip z;
    qs_buf t[4] = {{NULL, 0}};
    uint32_t *at = NULL, n = 0;
    memset(m, 0, sizeof *m);
    qs_rc rc = qs_cfb_open(f, &z);
    for (int i = 0; i < 4 && rc == QS_RC_OK; i++) {
        uint8_t *b;
        rc = table(f, &z, T[i], &b, &t[i].len);
        t[i].ptr = b;
    }
    qs_zip_free(&z);
    if (rc != QS_RC_OK || !t[0].len || !t[1].len || !t[2].len || !t[3].len) goto out;
    uint64_t pairs = t[0].len / 4, o = 0;
    if (!(at = (uint32_t *)malloc((size_t)(pairs + 1) * 8))) { rc = QS_RC_NO_MEMORY; goto out; }
    at[0] = at[1] = 0, n = 1; /* string 0 is empty; at: offset, length */
    for (uint64_t i = 1; i < pairs; i++, n++) {
        uint32_t l = r16(t[0], 4 * i);
        if (l == 0 && r16(t[0], 4 * i + 2) && i + 1 < pairs) i++, l = r32(t[0], 4 * i); /* longer than 65,535 */
        if (l > t[1].len - o) goto out;
        at[2 * n] = (uint32_t)o, at[2 * n + 1] = l, o += l;
    }
    uint32_t w = r16(t[0], 2) & 0x8000 ? 3 : 2;
    uint64_t rows = t[2].len / (2 * w + 4), width = 0, file = UINT64_MAX, name = UINT64_MAX;
    for (uint32_t col = 1; col <= 32; col++) /* columns of File in order: what stands before a column decides where it lies */
        for (uint64_t k = 0; k < rows; k++) {
            uint32_t tab = ref(t[2], k * w, w), num = r16(t[2], rows * w + 2 * k) & 0x7FFF, cn = ref(t[2], rows * (w + 2) + k * w, w), ty = r16(t[2], rows * (2 * w + 2) + 2 * k);
            if (num != col || tab >= n || cn >= n || at[2 * tab + 1] != 4 || memcmp(t[1].ptr + at[2 * tab], "File", 4) != 0) continue;
            const uint8_t *s = t[1].ptr + at[2 * cn];
            if (at[2 * cn + 1] == 4 && memcmp(s, "File", 4) == 0) file = width;
            if (at[2 * cn + 1] == 8 && memcmp(s, "FileName", 8) == 0) name = width;
            width += ty & 0x800 ? w : (ty & 0xFF) == 4 ? 4 : 2;
            break;
        }
    if (file == UINT64_MAX || name == UINT64_MAX || t[3].len % width) goto out;
    rows = t[3].len / width;
    if (rows > UINT32_MAX || !(m->v = malloc((size_t)rows * sizeof *m->v))) { rc = QS_RC_NO_MEMORY; goto out; }
    for (uint64_t k = 0; k < rows; k++) {
        uint32_t a = ref(t[3], rows * file + k * w, w), b = ref(t[3], rows * name + k * w, w);
        if (a >= n || b >= n) { m->n = 0; goto out; }
        struct qs_msi_name *e = &m->v[m->n++];
        e->key = at[2 * a], e->key_len = at[2 * a + 1], e->name = at[2 * b], e->name_len = at[2 * b + 1];
        const uint8_t *bar = (const uint8_t *)memchr(t[1].ptr + e->name, '|', e->name_len); /* short|long */
        if (bar) e->name_len -= (uint32_t)(bar + 1 - (t[1].ptr + e->name)), e->name = (uint32_t)(bar + 1 - t[1].ptr);
    }
    m->text = (uint8_t *)t[1].ptr, m->text_len = t[1].len, t[1].ptr = NULL;
    g_text = m->text;
    qsort(m->v, m->n, sizeof *m->v, by_key);
out:
    for (int i = 0; i < 4; i++) free((void *)t[i].ptr);
    free(at);
    if (rc != QS_RC_OK || !m->n) qs_msi_free(m);
    return rc;
}

const struct qs_msi_name *qs_msi_find(const qs_msi_names *m, const uint8_t *key, uint32_t len) {
    uint32_t lo = 0, hi = m->n;
    while (lo < hi) {
        uint32_t k = lo + (hi - lo) / 2, l = m->v[k].key_len;
        int r = memcmp(m->text + m->v[k].key, key, l < len ? l : len);
        if (r == 0) r = l < len ? -1 : l > len;
        if (r == 0) return &m->v[k];
        if (r < 0) lo = k + 1;
        else hi = k;
    }
    return NULL;
}
void qs_msi_free(qs_msi_names *m) {
    free(m->v), free(m->text);
    memset(m, 0, sizeof *m);
}
