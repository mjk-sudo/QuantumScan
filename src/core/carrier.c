/* Programs that carry files (SPEC D75); contract and sources: include/qs/carrier.h. */
#include "qs/carrier.h"
#include "qs/cab.h"
#include "qs/hash.h"
#include "qs/pe.h"
#include "qs/pe_packing.h"
#include "qs/sevenzip.h"
#include "qs/streams.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef QS_FUZZING /* see streams.c */
#define DIFFER(a, b) ((void)(a), (void)(b), 0)
#else
#define DIFFER(a, b) ((a) != (b))
#endif

enum { M_RAW = 0, M_DEFLATE, M_ZLIB, M_NSIS, M_NSIS_UN, M_INNO }; /* qs_zip_entry.method */
enum { C_STORED = 0, C_DEFLATE, C_BZIP2, C_LZMA };     /* NSIS */
enum { L_CALLS = 1, L_ENCRYPTED = 2, L_PACKED = 4, L_ELSEWHERE = 8 };
typedef struct loc { uint64_t start, sub, size, csize; uint8_t hash[32], flags; } loc; /* Inno Setup: a file in a chunk. NSIS: an uninstaller, see there */
typedef struct carrier {
    uint8_t comp, flag, solid, sha256; /* flag: a byte before each LZMA stream says whether the x86 filter was used */
    uint64_t data;                     /* Inno Setup: where the chunks begin; NSIS: where the program ends */
    loc *v;
    uint32_t n;
} carrier;
static void drop(void *p) {
    if (p) free(((carrier *)p)->v);
    free(p);
}

static uint16_t r16(qs_buf f, uint64_t o) { uint16_t v; qs_rd_u16le(f, o, &v); return v; } /* 0 outside the file */
static uint32_t r32(qs_buf f, uint64_t o) { uint32_t v; qs_rd_u32le(f, o, &v); return v; }
static uint64_t r64(qs_buf f, uint64_t o) { uint64_t v; qs_rd_u64le(f, o, &v); return v; }
static uint32_t b32(qs_buf f, uint64_t o) { uint32_t v = r32(f, o); return v >> 24 | (v >> 8 & 0xFF00) | (v << 8 & 0xFF0000) | v << 24; }

/* ---- the list ---- */
typedef struct list { qs_zip *z; uint32_t cap, ncap, nn; } list;
static qs_zip_entry *add(list *l, const uint8_t *name, uint32_t len) { /* NULL: no memory */
    qs_zip *z = l->z;
    if (len > 1000) name += len - 1000, len = 1000;
    if (z->n == l->cap) {
        uint32_t c = l->cap ? l->cap * 2 : 64;
        qs_zip_entry *q = (qs_zip_entry *)realloc(z->e, (size_t)c * sizeof *q);
        if (!q) return NULL;
        z->e = q, l->cap = c;
    }
    if (l->nn + len + 1 > l->ncap) {
        uint32_t c = (l->nn + len + 1) * 2;
        uint8_t *q = (uint8_t *)realloc(z->names, c);
        if (!q) return NULL;
        z->names = q, l->ncap = c;
    }
    qs_zip_entry *t = &z->e[z->n++];
    memset(t, 0, sizeof *t);
    if (len) memcpy(z->names + l->nn, name, len);
    t->name_off = l->nn, t->name_len = (uint16_t)len, l->nn += len;
    return t;
}
static qs_zip_kind kind(const list *l, qs_zip_entry *t, const uint8_t *b, uint64_t got) {
    if (got > QS_CARRIER_HEAD) got = QS_CARRIER_HEAD;
    t->carries = (uint8_t)qs_carrier_may(b, got, t->usize);
    return t->usize == 0 ? QS_ZK_OTHER : qs_zip_kind_of(b, got, t->usize, l->z->names + t->name_off, t->name_len);
}

static const uint8_t *find(qs_buf f, uint64_t a, uint64_t b, const void *what, uint32_t n) {
    const uint8_t *p = f.ptr + a, *e = f.ptr + b;
    while ((uint64_t)(e - p) >= n && b - a >= n) {
        p = (const uint8_t *)memchr(p, *(const uint8_t *)what, (size_t)(e - p) - n + 1);
        if (!p) return NULL;
        if (memcmp(p, what, n) == 0) return p;
        p++;
    }
    return NULL;
}

static uint32_t utf8(uint32_t c, uint8_t *w) {
    if (c < 0x80) return w[0] = (uint8_t)c, 1;
    if (c < 0x800) return w[0] = (uint8_t)(0xC0 | c >> 6), w[1] = (uint8_t)(0x80 | (c & 63)), 2;
    if (c < 0x10000) return w[0] = (uint8_t)(0xE0 | c >> 12), w[1] = (uint8_t)(0x80 | (c >> 6 & 63)), w[2] = (uint8_t)(0x80 | (c & 63)), 3;
    return w[0] = (uint8_t)(0xF0 | c >> 18), w[1] = (uint8_t)(0x80 | (c >> 12 & 63)), w[2] = (uint8_t)(0x80 | (c >> 6 & 63)), w[3] = (uint8_t)(0x80 | (c & 63)), 4;
}

/* ---- where a program ends ---- */
typedef struct bounds { uint64_t a[2], b[2], end, res, res_end, net, net_end, py, py_end; } bounds; /* behind the last section, before and after the certificates; resources; those of .NET; "pydata" */
/* PyInstaller for Linux puts its archive in a section of its own. 1: there it is, 0: none, -1: the section headers are not in h. */
static int pydata(qs_buf h, uint64_t size, uint64_t *at, uint64_t *n) {
    int w = h.ptr[4] == 2;
    uint64_t sh = w ? r64(h, 40) : r32(h, 32);
    uint32_t se = r16(h, w ? 58 : 46), sn = r16(h, w ? 60 : 48), si = r16(h, w ? 62 : 50);
    if (!sh || se != (w ? 64u : 40u) || si >= sn || !qs_range_ok(size, sh, (uint64_t)se * sn)) return 0;
    if (!qs_range_ok(h.len, sh, (uint64_t)se * sn)) return -1;
    uint64_t t = sh + (uint64_t)se * si, names = w ? r64(h, t + 24) : r32(h, t + 16);
    for (uint32_t i = 0; i < sn; i++) {
        uint64_t s = sh + (uint64_t)se * i, nm = names + r32(h, s), off = w ? r64(h, s + 24) : r32(h, s + 16), len = w ? r64(h, s + 32) : r32(h, s + 20);
        if (nm < names || !qs_range_ok(h.len, nm, 7) || memcmp(h.ptr + nm, "pydata", 7) != 0) continue;
        if (r32(h, s + 4) != 1 || !qs_range_ok(size, off, len)) return 0;
        *at = off, *n = len;
        return 1;
    }
    return 0;
}
static int layout(qs_buf f, bounds *o) {
    memset(o, 0, sizeof *o);
    if (f.len >= 512 && f.ptr[0] == 'M' && f.ptr[1] == 'Z') {
        qs_pe pe;
        if (qs_pe_parse(f, &pe) != QS_RC_OK || (pe.outcome != QS_PE_VALID && pe.outcome != QS_PE_VALID_EMPTY)) return 0;
        uint64_t cert = f.len, after = f.len, over = pe.overlay_offset;
        if (pe.num_dirs > 4 && pe.dirs[4].size && pe.dirs[4].va >= over && qs_range_ok(f.len, pe.dirs[4].va, pe.dirs[4].size)) cert = pe.dirs[4].va, after = cert + pe.dirs[4].size;
        o->end = over;
        o->a[0] = over < cert ? over : cert, o->b[0] = cert, o->a[1] = after, o->b[1] = f.len;
        if (pe.num_dirs > 2 && pe.dirs[2].size) {
            uint32_t avail;
            int zero;
            uint64_t at;
            if (qs_pe_rva_avail(&pe, pe.dirs[2].va, &at, &avail, &zero) == QS_RC_OK) o->res = at, o->res_end = at + (avail < pe.dirs[2].size ? avail : pe.dirs[2].size);
        }
        uint8_t cli[32]; /* ECMA-335 II.25.3.3: Resources is an RVA and a size at 24 */
        if (pe.num_dirs > 14 && pe.dirs[14].size >= 72 && qs_pe_read_image(&pe, f, pe.dirs[14].va, sizeof cli, cli) == QS_RC_OK) {
            qs_buf c = {cli, sizeof cli};
            uint32_t avail;
            int zero;
            uint64_t at;
            if (r32(c, 28) && qs_pe_rva_avail(&pe, r32(c, 24), &at, &avail, &zero) == QS_RC_OK) o->net = at, o->net_end = at + (avail < r32(c, 28) ? avail : r32(c, 28));
        }
        return 1;
    }
    if (f.len >= 64 && memcmp(f.ptr, "\x7F" "ELF", 4) == 0 && f.ptr[5] == 1 && (f.ptr[4] == 1 || f.ptr[4] == 2)) {
        int w = f.ptr[4] == 2;
        uint64_t ph = w ? r64(f, 32) : r32(f, 28), sh = w ? r64(f, 40) : r32(f, 32), e = 64;
        uint32_t pe = r16(f, w ? 54 : 42), pn = r16(f, w ? 56 : 44), se = r16(f, w ? 58 : 46), sn = r16(f, w ? 60 : 48);
        if (sh < f.len && sh + (uint64_t)se * sn > e) e = sh + (uint64_t)se * sn;
        for (uint32_t i = 0; i < pn && qs_range_ok(f.len, ph, (uint64_t)pe * (i + 1)); i++) {
            uint64_t p = ph + (uint64_t)pe * i, off = w ? r64(f, p + 8) : r32(f, p + 4), size = w ? r64(f, p + 32) : r32(f, p + 16);
            if (off <= f.len && size <= f.len - off && off + size > e) e = off + size;
        }
        if (e > f.len) e = f.len;
        o->end = o->a[0] = e, o->b[0] = o->a[1] = o->b[1] = f.len;
        uint64_t at, n;
        if (pydata(f, f.len, &at, &n) == 1) o->py = at, o->py_end = at + n;
        return 1;
    }
    return 0;
}
#define MIN_BEHIND 1024u        /* bytes behind the last section: linkers and signing tools leave less */
#define MIN_RESOURCES (1u << 16) /* icons and texts are usually smaller */
#define MIN_DOTNET (100u << 10)
int qs_carrier_may(const uint8_t *b, uint64_t got, uint64_t size) {
    qs_buf h = {b, got};
    if (got < 64) return 0;
    if (b[0] == 'M' && b[1] == 'Z') {
        uint64_t e = r32(h, 60), end = 0;
        if (e > 4096 || e >= size) return 0;
        if (!qs_range_ok(got, e, 24)) return got < size;
        uint32_t n = r16(h, e + 6), opt = r16(h, e + 20);
        if (r32(h, e) != 0x4550) return 0;
        if (!qs_range_ok(got, e + 24, opt + 40ull * n)) return got < size;
        uint64_t dir = e + 24 + (r16(h, e + 24) == 0x20B ? 112 : 96), t = e + 24 + opt;
        uint32_t nd = r32(h, dir - 4);
        for (uint32_t i = 0; i < n; i++, t += 40) {
            uint64_t raw = r32(h, t + 20), rs = r32(h, t + 16);
            if (rs && raw + rs > end) end = raw + rs;
        }
        uint64_t over = size > end ? size - end : 0, cert = nd > 4 && r32(h, dir + 32) >= end ? r32(h, dir + 36) : 0;
        over -= cert < over ? cert : over;
        /* .NET: how much a program carries is not in its headers, and libraries that carry something are rare */
        int dotnet = nd > 14 && r32(h, dir + 116) && !(r16(h, e + 22) & 0x2000) && size >= MIN_DOTNET;
        return over >= MIN_BEHIND || (nd > 2 && r32(h, dir + 20) >= MIN_RESOURCES) || dotnet;
    }
    if (memcmp(b, "\x7F" "ELF", 4) == 0 && b[5] == 1 && (b[4] == 1 || b[4] == 2)) {
        int w = b[4] == 2;
        uint64_t sh = w ? r64(h, 40) : r32(h, 32), end = sh + (uint64_t)r16(h, w ? 58 : 46) * r16(h, w ? 60 : 48);
        if (!sh) { /* no section headers: behind the last segment */
            uint64_t ph = w ? r64(h, 32) : r32(h, 28), pe = r16(h, w ? 54 : 42), pn = r16(h, w ? 56 : 44);
            if (!pn || !qs_range_ok(size, ph, pe * pn)) return 0;
            if (!qs_range_ok(got, ph, pe * pn)) return got < size;
            for (uint64_t p = ph; pn; pn--, p += pe) {
                uint64_t off = w ? r64(h, p + 8) : r32(h, p + 4), n = w ? r64(h, p + 32) : r32(h, p + 16);
                if (off > size || n > size - off) return 0;
                if (off + n > end) end = off + n;
            }
        } else if (sh >= size) return 0;
        uint64_t at, n, ph = w ? r64(h, 32) : r32(h, 28), pe = r16(h, w ? 54 : 42), pn = r16(h, w ? 56 : 44), seg = 0;
        int py = pydata(h, size, &at, &n);
        if (py < 0 && qs_range_ok(got, ph, pe * pn)) { /* not to be seen here: only where much lies behind what is loaded */
            for (uint64_t p = ph; pn; pn--, p += pe) {
                uint64_t e = (w ? r64(h, p + 8) : r32(h, p + 4)) + (w ? r64(h, p + 32) : r32(h, p + 16));
                if (e > seg) seg = e;
            }
            py = seg < size && size - seg >= 1u << 20;
        }
        if (py > 0) return 1;
        return size > end && size - end >= MIN_BEHIND;
    }
    return 0;
}

/* ---- .NET single-file applications ---- */
static int text7(qs_buf f, uint64_t *p, uint64_t *len) { /* BinaryWriter: length in groups of 7 bits, then UTF-8 */
    uint64_t n = 0;
    for (int s = 0; s < 35; s += 7) {
        if (*p >= f.len) return 0;
        uint8_t c = f.ptr[(*p)++];
        n |= (uint64_t)(c & 127) << s;
        if (!(c & 128)) { *len = n; return qs_range_ok(f.len, *p, n); }
    }
    return 0;
}
static qs_rc dotnet(qs_buf f, const bounds *o, list *l, int *found) {
    static const uint8_t MARK[32] = {0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                                     0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae};
    const uint8_t *m = find(f, 0, o->end, MARK, sizeof MARK);
    if (!m || m - f.ptr < 8) return QS_RC_OK;
    uint64_t p = r64(f, (uint64_t)(m - f.ptr) - 8), k;
    if (p < o->end || !qs_range_ok(f.len, p, 13)) return QS_RC_OK;
    uint32_t major = r32(f, p), n = r32(f, p + 8);
    if (major == 0 || major > 100 || n > f.len / 18) return QS_RC_OK;
    p += 12;
    if (!text7(f, &p, &k)) return QS_RC_OK;
    p += k + (major >= 2 ? 40 : 0);
    *found = 1;
    snprintf(l->z->what, sizeof l->z->what, ".NET single-file application");
    for (uint32_t i = 0; i < n; i++) {
        uint32_t fixed = major >= 6 ? 25 : 17;
        uint64_t off = r64(f, p), size = r64(f, p + 8), packed = major >= 6 ? r64(f, p + 16) : 0;
        if (!qs_range_ok(f.len, p, fixed)) { l->z->damaged = 1; break; }
        p += fixed;
        if (!text7(f, &p, &k)) { l->z->damaged = 1; break; }
        qs_zip_entry *t = add(l, f.ptr + p, (uint32_t)(k < 65535 ? k : 65535));
        if (!t) return QS_RC_NO_MEMORY;
        p += k;
        t->data_off = off, t->usize = size, t->csize = packed ? packed : size, t->method = packed ? M_DEFLATE : M_RAW;
        if (!qs_range_ok(f.len, off, t->csize)) { qs_zip_count(l->z, t, QS_ZK_UNREADABLE); continue; }
        uint8_t head[QS_CARRIER_HEAD];
        qs_sink s = {head, 0, sizeof head, sizeof head};
        qs_up r = QS_UP_DONE;
        if (packed) r = qs_inflate_to(f.ptr + off, packed, &s, NULL);
        qs_zip_count(l->z, t, r != QS_UP_DONE && r != QS_UP_FULL ? QS_ZK_UNREADABLE : packed ? kind(l, t, head, s.n) : kind(l, t, f.ptr + off, size));
    }
    return QS_RC_OK;
}

/* ---- PyInstaller ---- */
static qs_rc pyinstaller(qs_buf f, uint64_t lo, uint64_t e, list *l, int *found) {
    uint64_t from = e - lo > 8192 ? e - 8192 : lo;
    const uint8_t *c = NULL, *q = f.ptr + from;
    while (from < e && (q = find(f, (uint64_t)(q - f.ptr), e, "MEI\014\013\012\013\016", 8)) != NULL) c = q++;
    if (!c || (uint64_t)(f.ptr + e - c) < 88) return QS_RC_OK;
    uint64_t at = (uint64_t)(c - f.ptr), size = b32(f, at + 8), toc = b32(f, at + 12), tl = b32(f, at + 16);
    if (size < 88 || size > at + 88 || toc > size || tl > size - toc) return QS_RC_OK;
    uint64_t base = at + 88 - size, p = base + toc, pe = p + tl;
    *found = 1;
    snprintf(l->z->what, sizeof l->z->what, "PyInstaller application");
    while (p < pe) {
        uint32_t len = b32(f, p), off = b32(f, p + 4), cs = b32(f, p + 8), us = b32(f, p + 12), nl = 0;
        if (len < 19 || len > pe - p) { l->z->damaged = 1; break; }
        while (nl < len - 18 && f.ptr[p + 18 + nl]) nl++;
        uint8_t packed = f.ptr[p + 16], type = f.ptr[p + 17];
        qs_zip_entry *t = add(l, f.ptr + p + 18, nl);
        if (!t) return QS_RC_NO_MEMORY;
        p += len;
        t->data_off = base + off, t->csize = cs, t->usize = us, t->method = packed ? M_ZLIB : M_RAW;
        if (type == 'z' || type == 'Z') { qs_zip_count(l->z, t, QS_ZK_UNREADABLE); l->z->bytecode++; continue; }
        if (type != 'b' && type != 'x') { t->kind = QS_ZK_OTHER; continue; }
        if (off > size || cs > size - off || (packed ? cs < 6 : cs != us)) { qs_zip_count(l->z, t, QS_ZK_UNREADABLE); continue; }
        uint8_t head[QS_CARRIER_HEAD];
        qs_sink s = {head, 0, sizeof head, sizeof head};
        qs_up r = QS_UP_DONE;
        if (packed) r = qs_inflate_to(f.ptr + t->data_off + 2, cs - 2, &s, NULL);
        qs_zip_count(l->z, t, r != QS_UP_DONE && r != QS_UP_FULL ? QS_ZK_UNREADABLE : packed ? kind(l, t, head, s.n) : kind(l, t, f.ptr + t->data_off, us));
    }
    return QS_RC_OK;
}

/* ---- Node.js applications: a program with JavaScript behind it (pkg) or among its resources (single executable application) ---- */
static void node(qs_buf f, const bounds *o, list *l, int *found) {
    const uint8_t *m = find(f, 0, o->end, "var PAYLOAD_POSITION = '", 24), *s = m ? NULL : find(f, 0, o->end, "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1", 48);
    if (!m && !s) return;
    snprintf(l->z->what, sizeof l->z->what, "Node.js application (%s), its JavaScript is not read", m ? "pkg" : "single executable");
    l->z->unreadable++;
    *found = 1;
}

/* ---- NSIS ---- */
static int is_lzma(const uint8_t *p) { return p[0] == 0x5D && p[1] == 0 && p[2] == 0 && p[5] == 0 && p[6] < 0x80; }
static qs_up nsis_unpack(const carrier *c, const uint8_t *p, uint64_t n, qs_sink *o) {
    int x86 = 0;
    uint64_t from = o->n;
    qs_up r = QS_UP_BAD;
    if (c->comp == C_LZMA) {
        if (c->flag) {
            if (n == 0 || p[0] > 1) return QS_UP_BAD;
            x86 = p[0], p++, n--;
        }
        if (n < 6 || p[0] >= 225) return QS_UP_BAD;
        r = qs_lzma1(p + 5, n - 5, p[0] % 9u, p[0] / 9u % 5u, p[0] / 45u, UINT64_MAX, o);
        if (x86) qs_unfilter(4, 0, o->p + from, o->n - from);
    } else if (c->comp == C_BZIP2) r = qs_unbzip2_nsis(p, n, o);
    else if (c->comp == C_DEFLATE) r = qs_inflate_nsis(p, n, o);
    return r;
}
/* An uninstaller is the program itself with other icons, which one block holds as (size, place, bytes)..., and the data of the
 * next block behind it (exehead/exec.c, EW_WRITEUNINSTALLER). */
static int is_uninstaller(const uint8_t *b, uint64_t n) { return n >= 28 && r32((qs_buf){b, n}, 4) == 0xDEADBEEFu && memcmp(b + 8, "NullsoftInst", 12) == 0; }
static qs_rc nsis_uninstaller(qs_buf f, const qs_zip *z, const loc *v, uint8_t **out, uint64_t *len) {
    const carrier *c = (const carrier *)z->more;
    const uint8_t *from = c->solid ? z->block.p : f.ptr;
    qs_sink o = {0}, icon = {0};
    o.max = c->data + QS_ZIP_MAX_MEMBER, icon.max = 1u << 24;
    if (!qs_sink_room(&o, c->data + (v->flags & 2 ? 0 : v->size))) return QS_RC_NO_MEMORY;
    memcpy(o.p, f.ptr, (size_t)c->data), o.n = c->data;
    qs_up r = v->flags & 1 ? nsis_unpack(c, from + v->start, v->csize, &icon) : QS_UP_DONE;
    qs_buf i = v->flags & 1 ? (qs_buf){icon.p, icon.n} : (qs_buf){from + v->start, v->csize};
    for (uint64_t p = 0; r == QS_UP_DONE && r32(i, p);) {
        uint32_t n = r32(i, p), at = r32(i, p + 4);
        if (!qs_range_ok(i.len, p + 8, n) || !qs_range_ok(c->data, at, n)) break;
        memcpy(o.p + at, i.ptr + p + 8, n);
        p += 8 + (uint64_t)n;
    }
    free(icon.p);
    if (v->flags & 2) r = nsis_unpack(c, from + v->sub, v->size, &o);
    else memcpy(o.p + o.n, from + v->sub, (size_t)v->size), o.n += v->size;
    if (r != QS_UP_DONE) { free(o.p); return r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : r == QS_UP_FULL ? QS_RC_TOO_LARGE : QS_RC_BAD_ARG; }
    *out = o.p, *len = o.n;
    return QS_RC_OK;
}
/* a string of the script: its last part without a variable in front; w: 2 for UTF-16 */
static uint32_t nsis_text(const uint8_t *s, uint64_t n, uint64_t at, int w, uint8_t *out, uint32_t cap) {
    uint32_t k = 0;
    for (; at + (uint64_t)w <= n; at += (uint64_t)w) {
        uint32_t c = s[at] | (w == 2 ? (uint32_t)s[at + 1] << 8 : 0);
        if (c == 0) break;
        if (c <= 4 || (w == 1 && c >= 252)) { /* a variable, a folder of Windows or a text of the language follows */
            if (c == 4 || (w == 1 && c == 252)) continue; /* the next character stands for itself */
            at += 2;
            k = 0;
            continue;
        }
        if (k == 0 && (c == '\\' || c == '/')) continue;
        if (w == 2 && c >= 0xD800 && c < 0xDC00 && at + 4 <= n) c = 0x10000 + ((c - 0xD800) << 10) + ((s[at + 2] | (uint32_t)s[at + 3] << 8) - 0xDC00 & 0x3FF), at += 2;
        if (k + 4 > cap) break;
        if (w == 1 && c >= 128) c = '_';
        k += utf8(c, out + k);
    }
    return k;
}
static qs_rc nsis(qs_buf f, const bounds *o, list *l, int *found) {
    uint64_t p = 0;
    for (int s = 0; s < 2 && !p; s++) {
        if (o->b[s] - o->a[s] < 40) continue;
        for (uint64_t q = o->a[s] & ~(uint64_t)511, k = 0; k < 4096 && q + 40 <= o->b[s]; q += 512, k++)
            if (r32(f, q + 4) == 0xDEADBEEFu && memcmp(f.ptr + q + 8, "NullsoftInst", 12) == 0) { p = q; break; }
    }
    if (!p) return QS_RC_OK;
    qs_zip *z = l->z;
    uint32_t flags = r32(f, p), hl = r32(f, p + 20), all = r32(f, p + 24);
    uint64_t at = p + 28, end = p + all;
    snprintf(z->what, sizeof z->what, "NSIS %s", flags & 1 ? "uninstaller" : "installer");
    *found = 1;
    if (all < 40 || end > f.len) end = f.len, z->damaged = 1; /* cut off, or in several files */
    if (!(flags & 4) && end - at > 4) end -= 4; /* the checksum of the file */
    if (end - at < 12 || hl == 0) { z->damaged = 1; return QS_RC_OK; }
    carrier *c = (carrier *)calloc(1, sizeof *c);
    if (!c) return QS_RC_NO_MEMORY;
    z->more = c, z->drop = drop, c->data = p;
    const uint8_t *g = f.ptr + at;
    c->solid = 1;
    if (r32(f, at) == hl) c->solid = 0;
    else if (is_lzma(g) || (g[0] <= 1 && is_lzma(g + 1))) c->comp = C_LZMA, c->flag = g[0] <= 1;
    else if (g[3] == 0x80) {
        c->solid = 0;
        if (is_lzma(g + 4) || (g[4] <= 1 && end - at > 12 && is_lzma(g + 5))) c->comp = C_LZMA, c->flag = g[4] <= 1;
        else c->comp = g[4] == 0x31 && g[5] < 14 ? C_BZIP2 : C_DEFLATE;
    } else c->comp = g[0] == 0x31 && g[1] < 14 ? C_BZIP2 : C_DEFLATE;
    qs_sink h = {0}; /* the script; solid: and all files */
    qs_up r = QS_UP_DONE;
    uint64_t dn, dp; /* the files: in h.p, or in f from here */
    if (c->solid) {
        h.max = QS_7Z_MAX_BLOCK;
        r = nsis_unpack(c, g, end - at, &h);
        /* no size and sometimes no end marker: what came out counts, the sizes in it tell whether something is missing */
        if (r == QS_UP_NO_MEMORY) { free(h.p); return QS_RC_NO_MEMORY; }
        if (h.n < 4 + (uint64_t)hl || r32((qs_buf){h.p, h.n}, 0) != hl) { free(h.p); z->damaged = 1; return QS_RC_OK; }
        z->block.p = h.p, z->block.n = h.n, z->block.id = 1;
        dp = 4 + (uint64_t)hl, dn = h.n;
    } else {
        uint32_t k = r32(f, at) & 0x7FFFFFFF, packed = r32(f, at) >> 31;
        if (k > end - at - 4) { z->damaged = 1; return QS_RC_OK; }
        h.max = hl;
        if (packed) r = nsis_unpack(c, g + 4, k, &h);
        if (r == QS_UP_NO_MEMORY) { free(h.p); return QS_RC_NO_MEMORY; }
        dp = at + 4 + k, dn = end;
    }
    const uint8_t *s = c->solid ? h.p + 4 : h.p ? h.p : g + 4;
    uint64_t sn = c->solid ? hl : h.p ? h.n : hl, first = dp;
    if (sn > hl || (!h.p && !qs_range_ok(end, at + 4, hl))) sn = 0;

    /* the script says which name belongs to which place */
    qs_buf hb = {s, sn};
    uint64_t es = 0, ss = 0, se = 0;
    uint32_t en = 0;
    int w = 1;
    for (uint32_t bh = 8; bh <= 12 && !en; bh += 4) { /* 12: made for x64 */
        uint64_t e0 = r32(hb, 4 + 2ull * bh), s0 = r32(hb, 4 + 3ull * bh), s1 = r32(hb, 4 + 4ull * bh);
        uint32_t cnt = r32(hb, 4 + 3ull * bh - 4);
        if (sn < 4 + 8ull * bh || e0 < 4 + 8ull * bh || s0 < e0 || s1 <= s0 || s1 > sn || cnt == 0 || (uint64_t)cnt * 28 > s0 - e0) continue;
        es = e0, en = cnt, ss = s0, se = s1, w = s[s0] == 0 && s0 + 1 < sn && s[s0 + 1] == 0 ? 2 : 1;
    }
    qs_rc rc = QS_RC_OK;
    qs_buf d = c->solid ? (qs_buf){h.p, h.n} : f;
    uint32_t out = UINT32_MAX, i = 0; /* the entry with the last SetOutPath; the next one to look at */
    uint64_t before = 0, before_rel = 0, before_k = 0; /* the block before */
    int before_packed = 0;
    while (dp + 4 <= dn && rc == QS_RC_OK) {
        uint32_t v = r32(d, dp), k = c->solid ? v : v & 0x7FFFFFFF;
        if (k > dn - dp - 4) { z->damaged = 1; break; }
        uint64_t rel = dp - first;
        uint8_t name[1000];
        uint32_t nl = 0;
        for (uint32_t t = 0, m = i; t < en && !nl; t++, m = m + 1 < en ? m + 1 : 0) { /* files are used in the order they were added */
            uint64_t e = es + 28ull * m;
            uint32_t op = r32(hb, e);
            if (op == 11 && r32(hb, e + 8)) out = m;
            if (op != 20 || r32(hb, e + 12) != rel) continue;
            uint64_t so = ss + (uint64_t)r32(hb, e + 8) * (uint32_t)w;
            if (so >= se) continue;
            uint32_t dir = 0;
            uint32_t c0 = s[so] | (w == 2 ? (uint32_t)s[so + 1] << 8 : 0);
            if (out != UINT32_MAX && out < m && !(c0 >= 1 && c0 <= 3) && !(w == 1 && c0 >= 253)) {
                dir = nsis_text(s, se, ss + (uint64_t)r32(hb, es + 28ull * out + 4) * (uint32_t)w, w, name, 500);
                if (dir) name[dir++] = '\\';
            }
            nl = nsis_text(s, se, so, w, name + dir, (uint32_t)sizeof name - dir);
            if (nl) nl += dir, i = m + 1 < en ? m + 1 : 0;
        }
        for (uint32_t m = 0; m < en && !nl && rel; m++) { /* a finished uninstaller: name, place, no icons */
            uint64_t e = es + 28ull * m;
            if (r32(hb, e) <= 50 || r32(hb, e + 8) != rel || r32(hb, e + 12)) continue;
            nl = nsis_text(s, se, ss + (uint64_t)r32(hb, e + 4) * (uint32_t)w, w, name, sizeof name);
            if (nl < 4 || memcmp(name + nl - 4, ".exe", 4) != 0) nl = 0;
        }
        if (!nl) nl = (uint32_t)snprintf((char *)name, sizeof name, "file%u", z->n + 1);
        qs_zip_entry *t = add(l, name, nl);
        if (!t) { rc = QS_RC_NO_MEMORY; break; }
        t->method = M_NSIS, t->data_off = dp + 4, t->csize = k, t->crc = c->solid ? 0 : v >> 31;
        dp += 4 + (uint64_t)k;
        t->usize = t->crc ? 3ull * k : k; /* packed: an estimate, the size is not stored */
        uint8_t head[QS_CARRIER_HEAD];
        qs_sink x = {head, 0, sizeof head, sizeof head};
        const uint8_t *b = head;
        r = QS_UP_DONE;
        if (!t->crc) b = d.ptr + t->data_off, x.n = k;
        else r = nsis_unpack(c, f.ptr + t->data_off, k, &x);
        if (r == QS_UP_NO_MEMORY) rc = QS_RC_NO_MEMORY;
        if (t->crc && r == QS_UP_DONE) t->usize = x.n; /* that was all of it */
        if (before && is_uninstaller(b, x.n)) {
            loc *q = (loc *)realloc(c->v, ((size_t)c->n + 1) * sizeof *q);
            if (!q) { rc = QS_RC_NO_MEMORY; break; }
            c->v = q, q = &c->v[c->n];
            q->start = before, q->csize = before_k, q->sub = t->data_off, q->size = k, q->flags = (uint8_t)(before_packed | t->crc << 1);
            z->n -= 2; /* both blocks become one member */
            if (z->e[z->n].kind != QS_ZK_OTHER) z->n++; /* the first one is something else as well */
            nl = 0;
            for (uint32_t m = 0; m < en && !nl; m++)
                if (r32(hb, es + 28ull * m + 8) == before_rel && r32(hb, es + 28ull * m + 12)) nl = nsis_text(s, se, ss + (uint64_t)r32(hb, es + 28ull * m + 4) * (uint32_t)w, w, name, sizeof name);
            if (!nl) nl = (uint32_t)snprintf((char *)name, sizeof name, "uninstall%u.exe", c->n + 1);
            if ((t = add(l, name, nl)) == NULL) { rc = QS_RC_NO_MEMORY; break; }
            t->method = M_NSIS_UN, t->data_off = c->n++, t->usize = c->data + (before_packed & 2 ? 3ull * k : k), t->carries = 1;
            qs_zip_count(z, t, QS_ZK_FILE);
            before = 0;
            continue;
        }
        before = t->data_off, before_rel = rel, before_k = k, before_packed = (int)t->crc;
        qs_zip_count(z, t, r != QS_UP_DONE && r != QS_UP_FULL ? QS_ZK_UNREADABLE : x.n ? kind(l, t, b, x.n) : QS_ZK_OTHER);
    }
    if (!c->solid) free(h.p);
    return rc;
}

/* ---- Inno Setup ---- */
static qs_up inno_block(qs_buf f, uint64_t at, uint64_t *next, qs_sink *o) { /* CRC, size, whether compressed; pieces of 4096 bytes with a CRC each */
    uint64_t size = 0, h = 5;
    for (;; h += 4) { /* the size has 32 bits, since 6.7 64 */
        if (h > 9 || !qs_range_ok(f.len, at, 4 + h)) return QS_UP_BAD;
        if (!DIFFER(qs_crc32(f.ptr + at + 4, h), r32(f, at))) break;
    }
    size = h == 5 ? r32(f, at + 4) : r64(f, at + 4);
    int packed = f.ptr[at + 3 + h];
    at += 4 + h;
    if (!qs_range_ok(f.len, at, size) || size > (UINT64_C(256) << 20)) return QS_UP_BAD;
    *next = at + size;
    uint8_t *b = (uint8_t *)malloc((size_t)size + 1);
    uint64_t n = 0;
    qs_up r = b ? QS_UP_DONE : QS_UP_NO_MEMORY;
    while (r == QS_UP_DONE && size) {
        uint64_t k = size < 5 ? 0 : size - 4 > 4096 ? 4096 : size - 4;
        if (k == 0 || DIFFER(qs_crc32(f.ptr + at + 4, k), r32(f, at))) { r = QS_UP_BAD; break; }
        memcpy(b + n, f.ptr + at + 4, (size_t)k);
        n += k, at += 4 + k, size -= 4 + k;
    }
    if (r == QS_UP_DONE && !packed) { o->p = b, o->n = n; return r; }
    if (r == QS_UP_DONE) {
        if (n < 6 || b[0] != 0x5D) r = QS_UP_METHOD;
        else r = qs_lzma1(b + 5, n - 5, 3, 0, 2, UINT64_MAX, o);
        if (r == QS_UP_BAD && o->n) r = QS_UP_DONE; /* no end marker; the checksums have shown that the input is complete */
    }
    free(b);
    return r;
}
static qs_up inno_chunk(qs_buf f, const carrier *c, const loc *v, qs_sink *o) {
    uint64_t at = c->data + v->start, n = v->csize;
    if (v->start > f.len || c->data > f.len - v->start || !qs_range_ok(f.len, at, 4) || memcmp(f.ptr + at, "zlb\x1A", 4) != 0 || !qs_range_ok(f.len, at + 4, n)) return QS_UP_BAD;
    const uint8_t *p = f.ptr + at + 4;
    if (!(v->flags & L_PACKED)) {
        uint64_t k = n < o->max ? n : o->max;
        if (!qs_sink_room(o, k)) return QS_UP_NO_MEMORY;
        memcpy(o->p, p, (size_t)k), o->n = k;
        return k == n ? QS_UP_DONE : QS_UP_FULL;
    }
    if (n < 6) return QS_UP_BAD;
    if (p[0] == 0x5D && p[5] == 0) {
        qs_up r = qs_lzma1(p + 5, n - 5, 3, 0, 2, UINT64_MAX, o);
        return r == QS_UP_BAD && o->n ? QS_UP_DONE : r; /* no end marker: each file has a hash */
    }
    if (p[0] <= 40 && (p[1] == 1 || p[1] >= 0xE0)) return qs_lzma2(p + 1, n - 1, o, NULL);
    if (memcmp(p, "BZh", 3) == 0) return qs_unstream(QS_ST_BZIP2, (qs_buf){p, n}, o);
    if ((p[0] & 15) == 8 && ((uint32_t)p[0] << 8 | p[1]) % 31 == 0) return qs_inflate_to(p + 2, n - 2, o, NULL);
    return QS_UP_METHOD;
}
static void inno_calls(uint8_t *b, uint64_t n) { /* addresses of CALL and JMP were made absolute, separately in every 64 KB */
    for (uint64_t at = 0; at < n; at += 65536) {
        uint8_t *p = b + at;
        uint32_t size = n - at < 65536 ? (uint32_t)(n - at) : 65536;
        if (size < 5) return;
        for (uint32_t i = 0; i < size - 4;) {
            if ((p[i++] & 0xFE) != 0xE8) continue;
            if (p[i + 3] == 0 || p[i + 3] == 0xFF) {
                uint32_t addr = (uint32_t)at + i + 4 & 0xFFFFFF, rel = (p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16) - addr;
                if (rel & 0x800000) p[i + 3] = (uint8_t)~p[i + 3];
                p[i] = (uint8_t)rel, p[i + 1] = (uint8_t)(rel >> 8), p[i + 2] = (uint8_t)(rel >> 16);
            }
            i += 4;
        }
    }
}
static int inno_hash(const carrier *c, const loc *v, const uint8_t *b) {
    uint8_t h[32] = {0};
    if (qs_hash(c->sha256 ? QS_HASH_SHA256 : QS_HASH_SHA1, b, v->size, h, c->sha256 ? 32 : 20) != QS_RC_OK) return 0;
    return !DIFFER(memcmp(h, v->hash, c->sha256 ? 32 : 20), 0);
}
/* The table of files changed its form four times; the right one is that in which every record makes sense. */
static int inno_table(const uint8_t *u, uint64_t n, uint64_t room, carrier *c) {
    static const struct { uint8_t size, start, hash, flags; } FORM[] = {{74, 4, 20, 2}, {75, 4, 20, 2}, {87, 4, 32, 2}, {85, 4, 32, 1}, {89, 8, 32, 1}};
    qs_buf b = {u, n};
    for (int k = 0; k < 5; k++) {
        uint32_t size = FORM[k].size, cnt = (uint32_t)(n / size), i = 0;
        if (n == 0 || n % size) continue;
        for (; i < cnt; i++) {
            uint64_t p = (uint64_t)i * size, q = p + 8 + FORM[k].start;
            loc *v = &c->v[i];
            v->start = FORM[k].start == 8 ? r64(b, p + 8) : r32(b, p + 8);
            v->sub = r64(b, q), v->size = r64(b, q + 8), v->csize = r64(b, q + 16);
            memcpy(v->hash, u + q + 24, FORM[k].hash);
            q += 24ull + FORM[k].hash + 16;
            uint32_t g = FORM[k].flags == 2 ? r16(b, q) : u[q];
            v->flags = (uint8_t)(FORM[k].flags == 2 ? (g >> 4 & 1) | (g >> 5 & 2) | (g >> 5 & 4) : (g >> 2 & 1) | (g >> 2 & 2) | (g >> 2 & 4));
            if (r32(b, p) || r32(b, p + 4) || c->data == 0) v->flags |= L_ELSEWHERE; /* in a file next to the program */
            const uint64_t most = UINT64_C(1) << 40;
            if (v->sub > most || v->size > most || v->csize > most || r32(b, p) > r32(b, p + 4) || r32(b, p + 4) > 100000 ||
                (FORM[k].flags == 2 ? g >> 11 : g >> 5) || (!(v->flags & L_ELSEWHERE) && (v->start > room || v->csize > room - v->start))) break;
        }
        if (i == cnt) { c->n = cnt, c->sha256 = FORM[k].hash == 32; return 1; }
    }
    return 0;
}
/* One [Files] entry at p: strings, then fixed fields. 0: not one. The strings are UTF-16 (w = 2) or bytes. */
static uint64_t inno_entry(qs_buf b, uint64_t p, int w, uint32_t strings, uint32_t options, uint32_t n_loc, uint64_t *dest, uint32_t *dest_len, int32_t *location) {
    for (uint32_t i = 0; i < strings; i++) {
        uint32_t k = r32(b, p);
        if (!qs_range_ok(b.len, p, 4) || k > 65536 || k % (uint32_t)w || k > b.len - p - 4) return 0;
        if (i == 1) *dest = p + 4, *dest_len = k;
        p += 4 + (uint64_t)k;
    }
    if (strings == 15) { /* what a signature is checked with */
        uint32_t k = r32(b, p);
        if (!qs_range_ok(b.len, p, 4) || k > 65536 || k > b.len - p - 4) return 0;
        p += 4 + (uint64_t)k + 33;
    }
    uint64_t tail = 20 + 4 + 4 + 8 + 2 + options + 1;
    if (!qs_range_ok(b.len, p, tail)) return 0;
    int32_t at = (int32_t)r32(b, p + 20);
    if (r32(b, p + 4) >> 24 > 20 || r32(b, p + 14) >> 24 > 20 || at < -1 || at >= (int32_t)n_loc || b.ptr[p + tail - 1] > 1 || r64(b, p + 28) >> 48) return 0;
    if (*dest_len == 0 && b.ptr[p + tail - 1] == 0) return 0;
    *location = at;
    return p + tail;
}
static void inno_names(qs_buf b, int w, uint32_t n_loc, uint64_t *at, uint32_t *len) { /* finds the longest run of entries, whatever stands before it */
    static const uint8_t OPT[3] = {4, 5, 8};
    uint64_t best = 0, d;
    uint32_t most = 0, form = 0, dl;
    int32_t where;
    for (uint32_t k = 0; k < 6; k++)
        for (uint64_t p = 0; p + 80 < b.len;) {
            uint32_t run = 0;
            uint64_t q = p, e;
            if (r32(b, p) > 65536 || r32(b, p) % (uint32_t)w) { p++; continue; }
            while ((e = inno_entry(b, q, w, k < 3 ? 10 : 15, OPT[k % 3], n_loc, &d, &dl, &where)) != 0) run++, q = e;
            if (run > most) most = run, best = p, form = k;
            p = run > 1 ? q : p + 1;
        }
    for (uint64_t p = best; most; most--) {
        p = inno_entry(b, p, w, form < 3 ? 10 : 15, OPT[form % 3], n_loc, &d, &dl, &where);
        if (where >= 0 && !len[where]) at[where] = d, len[where] = dl;
    }
}
static qs_rc inno(qs_buf f, const bounds *o, list *l, int full, int *found) {
    const uint8_t *m = o->res_end - o->res >= 44 ? find(f, o->res, o->res_end, "rDlPtS\xCD\xE6\xD7\x7B\x0B\x2A", 12) : NULL;
    if (!m) return QS_RC_OK;
    qs_zip *z = l->z;
    uint64_t p = (uint64_t)(m - f.ptr), off0, off1, next = 0;
    uint32_t form = r32(f, p + 12), size = form == 1 ? 44 : 64;
    if (form < 1 || form > 2 || !qs_range_ok(f.len, p, size) || DIFFER(qs_crc32(m, size - 4), r32(f, p + size - 4))) return QS_RC_OK;
    off0 = form == 1 ? r32(f, p + 32) : r64(f, p + 40), off1 = form == 1 ? r32(f, p + 36) : r64(f, p + 48);
    if (!qs_range_ok(f.len, off0, 64) || memcmp(f.ptr + off0, "Inno Setup Setup Data (", 23) != 0 || off1 > f.len) return QS_RC_OK;
    *found = 1;
    uint32_t vl = 0, major = f.ptr[off0 + 23] - '0', minor = 0;
    while (vl < 12 && f.ptr[off0 + 23 + vl] > 32 && f.ptr[off0 + 23 + vl] < 127 && f.ptr[off0 + 23 + vl] != ')') vl++;
    for (uint32_t i = 2; i < vl && f.ptr[off0 + 23 + i] >= '0' && f.ptr[off0 + 23 + i] <= '9'; i++) minor = minor * 10 + f.ptr[off0 + 23 + i] - '0';
    snprintf(z->what, sizeof z->what, "Inno Setup %.*s installer", (int)vl, (const char *)f.ptr + off0 + 23);
    int w = major > 6 || (major == 6 && minor >= 3) || memcmp(f.ptr + off0 + 23 + vl, ") (u)", 5) == 0 ? 2 : 1;
    carrier *c = (carrier *)calloc(1, sizeof *c);
    if (!c) return QS_RC_NO_MEMORY;
    z->more = c, z->drop = drop, c->data = off1;

    qs_sink h = {0}, t = {0};
    h.max = UINT64_C(256) << 20, t.max = 100000000;
    uint64_t at = off0 + 64;
    qs_up r = inno_block(f, at, &next, &h);
    if (r == QS_UP_BAD && qs_range_ok(f.len, at, 53) && !DIFFER(qs_crc32(f.ptr + at + 4, 49), r32(f, at))) { /* since 6.5: how the files are encrypted */
        if (f.ptr[at + 4] == 2) z->encrypted++;
        free(h.p), h.p = NULL, h.n = h.cap = 0;
        r = inno_block(f, at + 53, &next, &h);
    }
    if (r == QS_UP_DONE) r = inno_block(f, next, &next, &t);
    uint32_t cnt = (uint32_t)(t.n / 74) + 1;
    uint64_t *na = NULL;
    uint32_t *nl = NULL;
    qs_rc rc = r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : QS_RC_OK;
    if (r != QS_UP_DONE) z->damaged = !z->encrypted, z->unreadable++;
    else if ((c->v = (loc *)calloc(cnt, sizeof *c->v)) == NULL || (na = (uint64_t *)calloc(cnt, sizeof *na)) == NULL || (nl = (uint32_t *)calloc(cnt, sizeof *nl)) == NULL) rc = QS_RC_NO_MEMORY;
    else if (t.n && !inno_table(t.p, t.n, off1 && off1 <= f.len ? f.len - off1 : 0, c)) z->damaged = 1, z->unreadable++;
    else inno_names((qs_buf){h.p, h.n}, w, c->n, na, nl);
    uint64_t left = QS_ZIP_MAX_TOTAL;
    for (uint32_t i = 0; rc == QS_RC_OK && i < c->n;) {
        uint32_t j = i, base = z->n;
        uint64_t last = 0;
        for (; j < c->n && c->v[j].start == c->v[i].start && rc == QS_RC_OK; j++) {
            const loc *v = &c->v[j];
            uint8_t name[1000];
            uint32_t k = 0;
            for (uint64_t q = na[j], e = q + nl[j]; q + (uint64_t)w <= e && k + 4 < sizeof name; q += (uint64_t)w) {
                uint32_t ch = w == 2 ? r16((qs_buf){h.p, h.n}, q) : h.p[q] < 128 ? h.p[q] : '_';
                if (w == 2 && ch >= 0xD800 && ch < 0xDC00 && q + 4 <= e) ch = 0x10000 + ((ch - 0xD800) << 10) + (r16((qs_buf){h.p, h.n}, q + 2) - 0xDC00u & 0x3FF), q += 2;
                k += utf8(ch, name + k);
                if (k == 6 && memcmp(name, "{app}\\", 6) == 0) k = 0;
            }
            if (!k) k = (uint32_t)snprintf((char *)name, sizeof name, "file%u", j + 1);
            qs_zip_entry *q = add(l, name, k);
            if (!q) rc = QS_RC_NO_MEMORY;
            else q->method = M_INNO, q->data_off = j, q->usize = v->size;
            if (v->sub + v->size > last) last = v->sub + v->size;
        }
        if (rc != QS_RC_OK) break;
        qs_sink s = {0};
        const loc *v = &c->v[i];
        uint64_t need = j - i == 1 && v->sub == 0 && last > QS_CARRIER_HEAD ? QS_CARRIER_HEAD : last; /* a chunk with one file: its beginning is enough */
        int closed = v->flags & (L_ENCRYPTED | L_ELSEWHERE);
        s.max = need;
        r = QS_UP_BAD;
        if (full && !closed && need <= QS_7Z_MAX_BLOCK && need <= left) r = need ? inno_chunk(f, c, v, &s) : QS_UP_DONE, left -= s.n;
        if (r == QS_UP_NO_MEMORY) rc = QS_RC_NO_MEMORY;
        for (uint32_t k = i; k < j; k++) {
            qs_zip_entry *q = &z->e[base + k - i];
            uint64_t sub = c->v[k].sub, want = q->usize < 512 ? q->usize : 512;
            z->encrypted += c->v[k].flags >> 1 & 1;
            if (!full && !closed) q->kind = q->usize > QS_ZIP_MAX_MEMBER ? QS_ZK_UNREADABLE : QS_ZK_FILE; /* not counted: what they are is not known here */
            else if (q->usize == 0) q->kind = QS_ZK_OTHER;
            else if (closed || s.n < sub || s.n - sub < want) qs_zip_count(z, q, QS_ZK_UNREADABLE);
            else qs_zip_count(z, q, kind(l, q, s.p + sub, s.n - sub));
        }
        if (s.p && need == last && r == QS_UP_FULL) r = QS_UP_DONE;
        if (s.p && need == last && r == QS_UP_DONE) free(z->block.p), z->block.p = s.p, z->block.n = s.n, z->block.id = v->start + 1; /* likely wanted next */
        else free(s.p);
        i = j;
    }
    free(h.p), free(t.p), free(na), free(nl);
    return rc;
}
static qs_rc inno_extract(qs_buf f, qs_zip *z, const qs_zip_entry *t, uint8_t **out, uint64_t *len) {
    const carrier *c = (const carrier *)z->more;
    const loc *v = &c->v[t->data_off];
    uint64_t end = v->sub + v->size;
    if (v->flags & (L_ENCRYPTED | L_ELSEWHERE) || end > QS_7Z_MAX_BLOCK) return QS_RC_BAD_ARG;
    if (z->block.id != v->start + 1 || z->block.n < end) {
        qs_sink o = {0};
        free(z->block.p), memset(&z->block, 0, sizeof z->block);
        o.max = z->keep ? QS_7Z_MAX_BLOCK : end;
        qs_up r = inno_chunk(f, c, v, &o);
        if (o.n < end || !o.p) {
            free(o.p);
            return r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : QS_RC_BAD_ARG;
        }
        z->block.p = o.p, z->block.n = o.n, z->block.id = v->start + 1;
    }
    uint8_t *b;
    if (v->sub == 0 && z->block.n == v->size) b = z->block.p, memset(&z->block, 0, sizeof z->block); /* nothing else is in it */
    else {
        if ((b = (uint8_t *)malloc((size_t)v->size + 1)) == NULL) return QS_RC_NO_MEMORY;
        memcpy(b, z->block.p + v->sub, (size_t)v->size);
    }
    if (v->flags & L_CALLS) inno_calls(b, v->size);
    if (!inno_hash(c, v, b)) { free(b); return QS_RC_BAD_ARG; }
    *out = b, *len = v->size;
    return QS_RC_OK;
}

/* ---- archives and programs that lie in the file as they are ---- */
#define ENDS 1024
static uint64_t program_at(qs_buf f, uint64_t p, uint64_t b, const char **ext) { /* its size, or 0 */
    qs_buf s = {f.ptr + p, b - p};
    uint32_t e = r32(s, 60);
    qs_pe pe;
    if (e < 64 || e > 4096 || r32(s, e) != 0x4550 || qs_pe_parse(s, &pe) != QS_RC_OK || pe.outcome != QS_PE_VALID || pe.num_sections == 0) return 0;
    if (pe.anomalies & QS_PEA_SECTION_RAW_TRUNCATED) return 0;
    uint64_t n = pe.overlay_offset;
    if (pe.num_dirs > 4 && pe.dirs[4].size && pe.dirs[4].va >= n && pe.dirs[4].va - n < 16 && qs_range_ok(s.len, pe.dirs[4].va, pe.dirs[4].size)) n = (uint64_t)pe.dirs[4].va + pe.dirs[4].size;
    *ext = pe.characteristics & 0x2000 ? "dll" : "exe";
    return n < s.len ? n : s.len;
}
/* the managed resources of a .NET program, one after the other: length, bytes, padding to 8 (ECMA-335 II.24.2.4, II.22.24) */
static qs_rc managed(qs_buf f, uint64_t a, uint64_t b, list *l) {
    for (uint64_t p = a; p + 4 <= b;) {
        uint64_t n = r32(f, p), q = p + 4;
        if (n > b - q) break;
        const char *ext = NULL;
        uint8_t head[QS_CARRIER_HEAD];
        qs_sink s = {head, 0, sizeof head, sizeof head};
        int packed = 0;
        if (n >= 512 && f.ptr[q] == 'M' && f.ptr[q + 1] == 'Z') { if (program_at(f, q, q + n, &ext) == 0) ext = NULL; }
        else if (n >= 64) { /* Costura: DEFLATE. It has no mark of its own, so what comes out must be a program */
            qs_up r = qs_inflate_to(f.ptr + q, n, &s, NULL);
            uint32_t e = s.n >= 64 ? r32((qs_buf){head, s.n}, 60) : 0;
            if ((r == QS_UP_FULL || r == QS_UP_DONE) && s.n >= 512 && head[0] == 'M' && head[1] == 'Z' && e >= 64 && r32((qs_buf){head, s.n}, e) == 0x4550) packed = 1, ext = r16((qs_buf){head, s.n}, e + 22) & 0x2000 ? "dll" : "exe";
        }
        if (ext) {
            char name[40];
            qs_zip_entry *t = add(l, (const uint8_t *)name, (uint32_t)snprintf(name, sizeof name, "resource_0x%llX.%s", (unsigned long long)q, ext));
            if (!t) return QS_RC_NO_MEMORY;
            t->data_off = q, t->csize = t->usize = n, t->method = M_RAW;
            if (packed) { /* the size is not stored: measured */
                uint64_t size;
                if (qs_inflate_size(f.ptr + q, n, &size) != QS_UP_DONE) { qs_zip_count(l->z, t, QS_ZK_UNREADABLE); size = 0; }
                else t->method = M_DEFLATE, t->usize = size, qs_zip_count(l->z, t, kind(l, t, head, s.n));
            } else qs_zip_count(l->z, t, kind(l, t, f.ptr + q, n));
        }
        p = a + ((q + n - a + 7) & ~(uint64_t)7);
    }
    return QS_RC_OK;
}
static uint64_t installer_at(qs_buf f, uint64_t p, uint64_t b, qs_rc *rc) { /* an installer database; other compound files are left alone */
    qs_buf s = {f.ptr + p, b - p};
    uint32_t sh = r16(s, 30);
    if (r16(s, 28) != 0xFFFE || (sh != 9 && sh != 12) || !qs_cfb_is(s)) return 0;
    uint64_t most = ((uint64_t)r32(s, 44) << (sh - 2) << sh) + (1ull << sh); /* what its allocation table can describe */
    if (most < s.len) s.len = most;
    qs_zip z;
    *rc = qs_zip_open(s, &z);
    int yes = *rc == QS_RC_OK && z.msi;
    qs_zip_free(&z);
    return yes ? s.len : 0;
}
static const char *archive_ext(qs_buf f) {
    static const char *const E[] = {"", "gz", "xz", "zst", "bz2", "lzma"};
    qs_stream s = qs_stream_of(f);
    return f.len > 262 && memcmp(f.ptr + 257, "ustar", 5) == 0 ? "tar" : f.ptr[0] == 'P' ? "zip" : f.ptr[0] == 'M' ? "cab" : f.ptr[0] == '7' ? "7z" : f.ptr[0] == '!' ? "deb" : f.ptr[0] == 0xED ? "rpm" : (size_t)s < sizeof E / sizeof *E && s != QS_ST_NONE ? E[s] : "archive";
}
static qs_rc carve(qs_buf f, uint64_t a, uint64_t b, int any, list *l, uint64_t *gap, uint64_t *gap_at) { /* any: a file of the kinds without a good mark may begin at a */
    uint64_t (*z)[2] = NULL, last = a;
    uint32_t nz = 0, iz = 0;
    qs_rc rc = QS_RC_OK;
    if (b - a < 64) return rc;
    /* ZIP archives are recognised by their end, which says where they begin */
    for (uint64_t p = a; p + 22 <= b && nz < ENDS;) {
        const uint8_t *q = find(f, p, b, "PK\5\6", 4);
        if (!q) break;
        p = (uint64_t)(q - f.ptr);
        uint64_t cd = r32(f, p + 12), at = r32(f, p + 16), end = p, e = p + 22 + r16(f, p + 20);
        if (p - a >= 76 && r32(f, p - 20) == 0x07064B50u && r32(f, p - 76) == 0x06064B50u) end = p - 76, cd = r64(f, end + 40), at = r64(f, end + 48); /* ZIP64, APPNOTE 4.3.14 */
        if (cd <= end - a && at <= end - a - cd && e <= b && r32(f, end - cd - at) == 0x04034B50u && r32(f, end - cd) == 0x02014B50u) {
            if (!z && !(z = (uint64_t(*)[2])malloc(ENDS * sizeof *z))) return QS_RC_NO_MEMORY;
            z[nz][0] = end - cd - at, z[nz++][1] = e;
        }
        p += 4;
    }
    for (uint64_t p = a; p + 64 <= b && rc == QS_RC_OK;) {
        const uint8_t *q = f.ptr + p;
        uint64_t n = 0;
        const char *ext = NULL;
        qs_zip_kind k = QS_ZK_ARCHIVE;
        switch (*q) {
        case 'M':
            if (q[1] == 'Z') n = program_at(f, p, b, &ext), k = QS_ZK_FILE;
            else if (memcmp(q, "MSCF\0\0\0\0", 8) == 0 && r32(f, p + 12) == 0 && q[24] == 3 && q[25] == 1 && r32(f, p + 8) >= 44 && r32(f, p + 8) <= b - p && r32(f, p + 16) < r32(f, p + 8))
                n = r32(f, p + 8), ext = "cab";
            break;
        case '7':
            if (qs_7z_is((qs_buf){q, b - p}) && !DIFFER(qs_crc32(q + 12, 20), r32(f, p + 8)) && r64(f, p + 12) < b - p && r64(f, p + 20) < b - p && 32 + r64(f, p + 12) + r64(f, p + 20) <= b - p)
                n = 32 + r64(f, p + 12) + r64(f, p + 20), ext = "7z";
            break;
        case 0xD0:
            if (memcmp(q, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) n = installer_at(f, p, b, &rc), ext = "msi";
            break;
        case 'P':
            while (iz < nz && z[iz][0] < p) iz++;
            for (uint32_t i = iz; i < nz && !n; i++)
                if (z[i][0] == p) n = z[i][1] - p, ext = "zip";
            break;
        }
        if (n == 0 && p == a && any && qs_zip_is((qs_buf){q, b - p}) && *q != 'P') n = b - p, ext = archive_ext((qs_buf){q, n});
        if (n == 0) { p++; continue; }
        if (strcmp(ext, "zip") == 0) { /* templates and themes are ZIP files too: only one with something to read counts */
            qs_zip in;
            rc = qs_zip_open((qs_buf){q, n}, &in);
            if (rc == QS_RC_OK && !(in.files || in.archives || in.java || in.dex || in.unreadable || in.damaged)) k = QS_ZK_OTHER;
            qs_zip_free(&in);
            if (rc != QS_RC_OK) break;
        }
        char name[40];
        qs_zip_entry *t = add(l, (const uint8_t *)name, (uint32_t)snprintf(name, sizeof name, "at_0x%llX.%s", (unsigned long long)p, ext));
        if (!t) { rc = QS_RC_NO_MEMORY; break; }
        t->method = M_RAW, t->data_off = p, t->csize = t->usize = n;
        qs_zip_count(l->z, t, k);
        if (p - last > *gap) *gap = p - last, *gap_at = last;
        p += n, last = p;
    }
    if (b - last > *gap) *gap = b - last, *gap_at = last;
    free(z);
    return rc;
}

qs_rc qs_carrier_open(qs_buf f, int full, qs_zip *z) {
    bounds o;
    list l = {z, 0, 0, 0};
    int found = 0;
    qs_rc rc = QS_RC_OK;
    memset(z, 0, sizeof *z);
    z->format = QS_AF_EXE;
    if (!qs_carrier_may(f.ptr, f.len, f.len) || !layout(f, &o)) return QS_RC_OK;
    if (o.b[0] > o.a[0]) {
        rc = dotnet(f, &o, &l, &found);
        if (rc == QS_RC_OK && !found) rc = pyinstaller(f, o.a[0], o.b[0], &l, &found);
    }
    if (rc == QS_RC_OK && !found && o.py_end > o.py) rc = pyinstaller(f, o.py, o.py_end, &l, &found);
    if (rc == QS_RC_OK && !found) rc = nsis(f, &o, &l, &found);
    if (rc == QS_RC_OK && !found) rc = inno(f, &o, &l, full, &found);
    if (!found) {
        uint64_t gap = 0, at = 0;
        int js = 0;
        node(f, &o, &l, &js);
        for (int i = 0; i < 2 && rc == QS_RC_OK; i++) rc = carve(f, o.a[i], o.b[i], i == 0 && !js, &l, &gap, &at);
        for (int i = 1; i < 4 && gap >= 65536 && !z->opaque && !js; i++) { /* three samples: a header in front may be readable */
            uint64_t k = gap / 4 < (1u << 19) ? gap / 4 : 1u << 19;
            if (qs_entropy_milli(f.ptr + at + gap / 4 * (uint64_t)i, k) >= 7900) z->opaque = gap;
        }
    }
    if (rc == QS_RC_OK) {
        uint64_t gap = 0, at = 0;
        rc = carve(f, o.res, o.res_end, 0, &l, &gap, &at);
        if (rc == QS_RC_OK && o.net) rc = managed(f, o.net, o.net_end, &l);
    }
    if (rc != QS_RC_OK) qs_zip_free(z);
    return rc;
}

/* ---- shell scripts with something behind the text ---- */
uint64_t qs_script_payload(qs_buf f) {
    if (f.len < 1024 || f.ptr[0] != '#' || f.ptr[1] != '!') return 0;
    uint64_t end = f.len - 512 < (4u << 20) ? f.len - 512 : 4u << 20;
    for (uint64_t p = 2; p < end; p++) {
        if (f.ptr[p] == 0) return 0; /* the text is over */
        if (f.ptr[p] != '\n') continue;
        const uint8_t *q = f.ptr + p + 1;
        if (*q >= 0x20 && *q < 0x7F && memcmp(q, "PK\3\4", 4) != 0 && memcmp(q, "BZh", 3) != 0 && memcmp(q, "7z\xBC\xAF", 4) != 0 && memcmp(q + 257, "ustar", 5) != 0 && memcmp(q, "]\0\0", 3) != 0) continue;
        qs_buf rest = {q, f.len - p - 1};
        if (*q != '#' && (qs_zip_is(rest) || memcmp(q, "\x7F" "ELF", 4) == 0)) return p + 1;
    }
    return 0;
}
qs_rc qs_script_open(qs_buf f, qs_zip *z) {
    list l = {z, 0, 0, 0};
    uint64_t p = qs_script_payload(f);
    memset(z, 0, sizeof *z);
    z->format = QS_AF_EXE;
    if (!p) return QS_RC_OK;
    snprintf(z->what, sizeof z->what, "Self-extracting shell script");
    qs_buf r = {f.ptr + p, f.len - p};
    int elf = r.ptr[0] == 0x7F;
    char name[24];
    qs_zip_entry *t = add(&l, (const uint8_t *)name, (uint32_t)snprintf(name, sizeof name, elf ? "program" : "payload.%s", archive_ext(r)));
    if (!t) return QS_RC_NO_MEMORY;
    t->method = M_RAW, t->data_off = p, t->csize = t->usize = r.len;
    qs_zip_count(z, t, elf ? kind(&l, t, r.ptr, r.len) : QS_ZK_ARCHIVE);
    return QS_RC_OK;
}

uint64_t qs_carrier_block(const qs_zip *z, uint32_t i) {
    const carrier *c = (const carrier *)z->more;
    const qs_zip_entry *t = &z->e[i];
    if ((t->method == M_NSIS || t->method == M_NSIS_UN) && c->solid) return z->block.n;
    return t->method == M_INNO ? c->v[t->data_off].sub + t->usize : 0;
}

qs_rc qs_carrier_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len) {
    const qs_zip_entry *t = &z->e[i];
    const carrier *c = (const carrier *)z->more;
    if (t->method == M_INNO) return inno_extract(f, z, t, out, len);
    if (t->method == M_NSIS_UN) return nsis_uninstaller(f, z, &c->v[t->data_off], out, len);
    qs_sink o = {0};
    qs_up r = QS_UP_DONE;
    int solid = t->method == M_NSIS && c->solid;
    if (t->method == M_NSIS && t->crc) {
        o.max = QS_ZIP_MAX_MEMBER;
        r = nsis_unpack(c, f.ptr + t->data_off, t->csize, &o);
    } else {
        o.max = o.cap = t->usize;
        if ((o.p = (uint8_t *)malloc((size_t)t->usize + 1)) == NULL) return QS_RC_NO_MEMORY;
        if (t->method == M_DEFLATE) r = qs_inflate_to(f.ptr + t->data_off, t->csize, &o, NULL);
        else if (t->method == M_ZLIB) r = qs_inflate_to(f.ptr + t->data_off + 2, t->csize - 2, &o, NULL);
        else memcpy(o.p, (solid ? z->block.p : f.ptr) + t->data_off, (size_t)t->usize), o.n = t->usize;
        if (r == QS_UP_DONE && o.n != t->usize) r = QS_UP_BAD;
    }
    if (r != QS_UP_DONE || !o.p) {
        free(o.p);
        return r == QS_UP_NO_MEMORY ? QS_RC_NO_MEMORY : r == QS_UP_FULL ? QS_RC_TOO_LARGE : QS_RC_BAD_ARG;
    }
    *out = o.p, *len = o.n;
    return QS_RC_OK;
}
