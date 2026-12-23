/* See qs/strdec.h (SPEC D53). */
#include "qs/strdec.h"

#include <stdlib.h>
#include <string.h>

#include "emu/cpu.h"

enum { R_IMAGE, R_STACK, R_HEAP, R_SCRATCH, N_REG };
#define STACK_SIZE 0x20000u
#define HEAP_SIZE 0x40000u
#define SCRATCH_SIZE 0x10000u /* what made-up pointer arguments point at; also the TEB */
#define API_STEP 16u
#define MAX_SCANS 64u
#define MAX_API 65536u

typedef struct sd {
    qs_cpu c;
    uint8_t *pristine; /* the image as loaded */
    uint32_t img_size, w, max_len; /* max_len: bytes of the longest name looked for */
    uint64_t lo[N_REG], hi[N_REG]; /* all bytes this function wrote; reg[].lo/hi: since the last scan */
    uint64_t api_base, ret_addr, heap_used;
    uint8_t *api_kind;
    uint32_t n_api;
    const qs_sigdb *db;
    uint8_t *want;        /* per DB entry */
    uint32_t head[256];   /* entries by first byte: index + 1, chained by next */
    uint32_t *next;
    qs_sd_result *out;
    uint32_t func;
    int no_mem;
} sd;

enum { A_ZERO, A_ONE, A_ALLOC, A_PROC, A_EXIT };
static uint8_t api_class(const char *n) {
    static const struct { const char *s; uint8_t k; } T[] = {
        {"HeapAlloc", A_ALLOC}, {"RtlAllocateHeap", A_ALLOC}, {"LocalAlloc", A_ALLOC}, {"GlobalAlloc", A_ALLOC}, {"VirtualAlloc", A_ALLOC},
        {"CoTaskMemAlloc", A_ALLOC}, {"malloc", A_ALLOC}, {"calloc", A_ALLOC}, {"??2@YAPEAX_K@Z", A_ALLOC}, {"??2@YAPAXI@Z", A_ALLOC},
        {"GetProcAddress", A_PROC}, {"LoadLibraryA", A_ONE}, {"LoadLibraryW", A_ONE}, {"LoadLibraryExA", A_ONE}, {"LoadLibraryExW", A_ONE},
        {"GetModuleHandleA", A_ONE}, {"GetModuleHandleW", A_ONE}, {"GetProcessHeap", A_ONE}, {"HeapCreate", A_ONE},
        {"ExitProcess", A_EXIT}, {"TerminateProcess", A_EXIT}, {"abort", A_EXIT}, {"exit", A_EXIT}, {"_CxxThrowException", A_EXIT}};
    for (size_t i = 0; n && i < sizeof T / sizeof T[0]; i++)
        if (strcmp(n, T[i].s) == 0) return T[i].k;
    return A_ZERO;
}

static uint64_t place(const qs_cpu *c, uint64_t size) { /* a free guest range below 2 GiB */
    for (uint64_t a = 0x10000000; a + size < 0x7F000000; a += 0x1000000) {
        int hit = 0;
        for (uint32_t i = 0; i < c->n_regions; i++) hit |= a < c->reg[i].base + c->reg[i].size && c->reg[i].base < a + size;
        if (!hit) return a;
    }
    return 0;
}

static int add(sd *s, uint64_t base, uint64_t size) {
    qs_cpu_region *g = &s->c.reg[s->c.n_regions++];
    g->base = base, g->size = size;
    g->p = (uint8_t *)calloc(1, (size_t)size);
    g->dirty = (uint8_t *)calloc(1, (size_t)(size / 8 + 17));
    g->lo = size, g->hi = 0;
    s->lo[s->c.n_regions - 1] = size;
    return base && g->p && g->dirty;
}

static int printable(uint32_t u) { return u >= 0x20 && u < 0x7F; }
static int dirty(const qs_cpu_region *g, uint64_t o) { return g->dirty[o >> 3] >> (o & 7) & 1; }

/* nothing written in the 64 bytes at o (a multiple of 64)? The map has at least 8 spare bytes. */
static int clean64(const qs_cpu_region *g, uint64_t o) {
    uint64_t v;
    memcpy(&v, g->dirty + (o >> 3), 8);
    return v == 0;
}

/* is entry e written at offset o of region g, as a whole string? */
static int written(const qs_cpu_region *g, uint64_t o, const qs_db_entry *e) {
    uint32_t n = e->pattern_len, u = e->kind == QS_PK_UTF16LE ? 2 : 1;
    if (g->size - o < (uint64_t)n + u || memcmp(g->p + o, e->pattern, n) != 0) return 0;
    if (g->p[o + n] || (u == 2 && g->p[o + n + 1])) return 0;
    for (uint32_t i = 0; i < n; i++)
        if (!dirty(g, o + i)) return 0;
    if (o < u) return 1;
    return !(dirty(g, o - u) && printable(u == 2 ? g->p[o - 2] | (uint32_t)g->p[o - 1] << 8 : g->p[o - 1]));
}

static void scan(sd *s) {
    for (uint32_t r = 0; r < N_REG; r++) {
        qs_cpu_region *g = &s->c.reg[r];
        uint64_t from = g->lo, to = g->hi;
        if (from >= to) continue;
        if (from < s->lo[r]) s->lo[r] = from;
        if (to > s->hi[r]) s->hi[r] = to;
        g->lo = g->size, g->hi = 0;
        from = from > s->max_len + 2 ? from - s->max_len - 2 : 0; /* a name that these writes completed */
        for (uint64_t o = from; o < to; o++) {
            if ((o & 63) == 0 && clean64(g, o)) { o += 63; continue; }
            if ((o & 7) == 0 && g->dirty[o >> 3] == 0) { o += 7; continue; }
            for (uint32_t k = s->head[g->p[o]]; k; k = s->next[k - 1]) {
                const qs_db_entry *e = &s->db->entries[k - 1];
                if (!s->want[k - 1] || !written(g, o, e)) continue;
                qs_sd_hit *v = (qs_sd_hit *)realloc(s->out->v, ((size_t)s->out->n + 1) * sizeof *v);
                if (!v) { s->no_mem = 1; return; }
                s->out->v = v;
                v[s->out->n].func_rva = s->func, v[s->out->n].entry = k - 1, v[s->out->n].wide = e->kind == QS_PK_UTF16LE;
                s->out->n++;
                s->want[k - 1] = 0;
            }
        }
    }
}

static uint64_t reset(sd *s) { /* undo the function's writes; returns the bytes looked at */
    uint64_t sum = 0;
    for (uint32_t r = 0; r < N_REG; r++) {
        qs_cpu_region *g = &s->c.reg[r];
        if (s->lo[r] >= s->hi[r]) continue;
        sum += s->hi[r] - s->lo[r];
        for (uint64_t b = s->lo[r] >> 3; b <= (s->hi[r] - 1) >> 3; b++) {
            if ((b & 7) == 0 && clean64(g, b << 3)) { b += 7; continue; }
            if (g->dirty[b] == 0) continue;
            uint64_t o = b << 3, n = g->size - o < 8 ? g->size - o : 8;
            if (r == R_IMAGE) memcpy(g->p + o, s->pristine + o, (size_t)n);
            else memset(g->p + o, 0, (size_t)n);
            g->dirty[b] = 0;
        }
        s->lo[r] = g->size, s->hi[r] = 0;
    }
    s->heap_used = 0;
    return sum;
}

static void run(sd *s, uint32_t rva) {
    qs_cpu *c = &s->c;
    qs_cpu_region *st = &c->reg[R_STACK];
    const uint64_t scratch = c->reg[R_SCRATCH].base + 0x1000, w = s->w;
    memset(c->r, 0, sizeof c->r);
    memset(c->x, 0, sizeof c->x);
    c->fl = 0, c->fault = 0, c->insns = 0, c->limit = QS_SD_FUNC_INSNS;
    c->ip = c->reg[R_IMAGE].base + rva;
    uint64_t sp = STACK_SIZE - 0x1000 - w; /* x64: 8 modulo 16 at entry */
    c->r[4] = st->base + sp;
    memcpy(st->p + sp, &s->ret_addr, (size_t)w); /* not marked as written; reset by hand below */
    if (c->is64) c->r[1] = scratch, c->r[2] = scratch + 0x1000, c->r[8] = scratch + 0x2000, c->r[9] = scratch + 0x3000;
    for (uint32_t i = 1; i <= 8; i++) {
        uint64_t v = scratch + 0x1000 * (i - 1);
        if (!c->is64) memcpy(st->p + sp + i * w, &v, (size_t)w);
    }
    uint32_t scans = 0, pushed = 0;
    while (c->insns < c->limit && !s->no_mem) {
        if (c->ip == s->ret_addr) break;
        uint64_t d = c->ip - s->api_base;
        if (d < (uint64_t)API_STEP * MAX_API) {
            uint8_t k = d / API_STEP < s->n_api ? s->api_kind[d / API_STEP] : A_ZERO;
            uint64_t ret;
            if (k == A_EXIT) break;
            if (scans++ < MAX_SCANS) scan(s);
            if (qs_cpu_read(c, c->r[4], (int)w, &ret) != QS_CPU_OK) break;
            c->r[4] += w;
            if (!c->is64) { /* who removes the arguments? the caller, if it adjusts ESP right after the call */
                const uint8_t *q = qs_cpu_ptr(c, ret, 2);
                if (q == NULL) break;
                if (!((q[0] == 0x83 || q[0] == 0x81) && q[1] == 0xC4) && q[0] != 0x59) c->r[4] += pushed;
                c->r[4] &= 0xFFFFFFFFu;
            }
            pushed = 0;
            c->r[0] = k == A_ONE ? 1 : k == A_PROC ? s->api_base + (uint64_t)API_STEP * (MAX_API - 1) : 0;
            if (k == A_ALLOC && s->heap_used + 0x1000 <= HEAP_SIZE) c->r[0] = c->reg[R_HEAP].base + s->heap_used, s->heap_used += 0x1000;
            c->ip = ret, c->insns += 20;
            continue;
        }
        uint64_t from = c->ip;
        const uint8_t *p = qs_cpu_ptr(c, from, 1);
        if (p == NULL) break;
        uint8_t op = *p, op2 = from + 1 - c->reg[R_IMAGE].base < s->img_size ? c->reg[R_IMAGE].p[from + 1 - c->reg[R_IMAGE].base] : 0;
        if (qs_cpu_step(c) != QS_CPU_OK) break;
        if (!c->is64) {
            if ((op >= 0x50 && op <= 0x57) || op == 0x68 || op == 0x6A || (op == 0xFF && (op2 >> 3 & 7) == 6)) pushed += 4;
            else if (op == 0xE8 || op == 0xC3 || op == 0xC2 || (op == 0x83 && (op2 == 0xEC || op2 == 0xC4))) pushed = 0;
        }
        if ((op == 0xC3 || op == 0xC2) && scans++ < MAX_SCANS) scan(s);
        if (c->ip == from) break; /* a jump to itself */
    }
    scan(s);
    s->out->insns += c->insns;
    memset(st->p + sp, 0, (size_t)w * 9); /* the made-up frame */
    s->out->insns += reset(s) / 64;
}

static void load(sd *s, qs_buf f, const qs_pe *pe, const qs_pe_tables *t) {
    uint8_t *im = s->c.reg[R_IMAGE].p;
    uint32_t h = pe->header_backed < s->img_size ? pe->header_backed : s->img_size;
    memcpy(im, f.ptr, h);
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *x = &pe->sections[i];
        if (x->va >= s->img_size) continue;
        uint32_t n = x->backed < s->img_size - x->va ? x->backed : s->img_size - x->va;
        if (n) memcpy(im + x->va, f.ptr + x->file_lo, n);
    }
    for (uint32_t i = 0; t && i < t->num_entries && s->n_api < MAX_API - 1; i++) {
        const qs_imp_entry *e = &t->entries[i];
        if (!(e->slot_loc.validity & QS_LOC_HAS_RVA) || e->slot_loc.rva > s->img_size - s->w) continue;
        uint64_t a = s->api_base + (uint64_t)API_STEP * s->n_api;
        s->api_kind[s->n_api++] = api_class(e->flags & QS_EF_BY_ORDINAL ? NULL : qs_pe_str(t, e->name));
        memcpy(im + e->slot_loc.rva, &a, s->w);
    }
    memcpy(s->pristine, im, s->img_size);
}

static int by_entry(const void *a, const void *b) {
    uint32_t x = ((const qs_sd_hit *)a)->entry, y = ((const qs_sd_hit *)b)->entry;
    return x < y ? -1 : x > y;
}

qs_rc qs_sd_run(qs_buf f, const qs_pe *pe, const qs_pe_tables *t, const uint32_t *starts, uint32_t n_starts, const qs_sigdb *db,
                const uint8_t *skip, uint64_t max_insns, qs_sd_result *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    if (!pe || !db || (!starts && n_starts) || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    if (max_insns == 0) max_insns = QS_SD_MAX_INSNS;
    out->functions = n_starts;
    if (pe->outcome > QS_PE_VALID_EMPTY || n_starts == 0 || pe->size_of_image > QS_SD_MAX_IMAGE || pe->size_of_image < 0x1000) return QS_RC_OK;
    sd *s = (sd *)calloc(1, sizeof *s);
    if (!s) return QS_RC_NO_MEMORY;
    s->out = out, s->db = db, s->w = qs_pe_is32(pe) ? 4 : 8, s->c.is64 = s->w == 8, s->img_size = pe->size_of_image;
    s->pristine = (uint8_t *)malloc(s->img_size);
    s->api_kind = (uint8_t *)calloc(MAX_API, 1);
    s->want = (uint8_t *)calloc((size_t)db->n + 1, 1);
    s->next = (uint32_t *)calloc((size_t)db->n + 1, sizeof *s->next);
    uint64_t base = pe->image_base;
    if (base < 0x10000 || (base & 0xFFFF) || (!s->c.is64 && base > 0x7F000000u - s->img_size) || base >> 47) base = 0x400000;
    int ok = add(s, base, s->img_size);
    ok &= add(s, place(&s->c, STACK_SIZE), STACK_SIZE);
    ok &= add(s, place(&s->c, HEAP_SIZE), HEAP_SIZE);
    ok &= add(s, place(&s->c, SCRATCH_SIZE), SCRATCH_SIZE);
    s->api_base = 0x7F100000u, s->ret_addr = 0x7F000010u;
    s->c.seg_base = s->c.reg[R_SCRATCH].base;
    if (!ok || !s->pristine || !s->api_kind || !s->want || !s->next) {
        s->no_mem = 1;
    } else {
        for (uint32_t i = 0; i < db->n; i++) {
            const qs_db_entry *e = &db->entries[i];
            int text = e->kind == QS_PK_ANSI || e->kind == QS_PK_UTF16LE || e->kind == QS_PK_SYMBOL;
            if (!text || (skip && skip[i]) || e->pattern_len < QS_SD_MIN_BYTES) continue;
            if (e->pattern_len > s->max_len) s->max_len = e->pattern_len;
            s->want[i] = 1, s->next[i] = s->head[e->pattern[0]], s->head[e->pattern[0]] = i + 1;
        }
        load(s, f, pe, t);
        for (uint32_t i = 0; i < n_starts && out->insns < max_insns && !s->no_mem; i++) {
            out->started++;
            if (starts[i] >= s->img_size) continue;
            s->func = starts[i];
            run(s, starts[i]);
        }
    }
    qs_rc rc = s->no_mem ? QS_RC_NO_MEMORY : QS_RC_OK;
    for (uint32_t i = 0; i < s->c.n_regions; i++) free(s->c.reg[i].p), free(s->c.reg[i].dirty);
    free(s->pristine), free(s->api_kind), free(s->want), free(s->next), free(s);
    if (rc != QS_RC_OK) qs_sd_free(out);
    else if (out->n > 1) qsort(out->v, out->n, sizeof *out->v, by_entry);
    return rc;
}

void qs_sd_free(qs_sd_result *r) {
    if (r) free(r->v), memset(r, 0, sizeof *r);
}
