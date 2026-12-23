/* See qs/emu.h. */
#include "qs/emu.h"

#include <stdlib.h>
#include <string.h>

#include "emu/cpu.h"
#include "qs/pe_tables.h"

#ifdef QS_FUZZING /* smaller, for speed: clearing the memory took nearly all of the fuzzer's time */
#define STACK_SIZE 0x10000u
#define HEAP_SIZE 0x100000u
#else
#define STACK_SIZE 0x100000u
#define HEAP_SIZE 0x4000000u
#endif
#define TEB_SIZE 0x2000u
#define MAX_APIS 65536u
#define MAX_MODS 1024u
#define MAX_LAYERS 4096u
#define MAX_NAME 256u
#define API_STEP 16u
#define MAX_SLOTS 65536u

typedef struct api { uint32_t mod, name; uint16_t ord; } api; /* name: offset in the pool, 0 = by ordinal */

typedef struct emu {
    qs_cpu c;
    const qs_pe *pe;
    qs_emu *out;
    uint32_t img_size, w;
    uint64_t img_base, api_base, mod_base, ret_addr;
    uint64_t heap_used;
    api *apis;
    uint32_t n_apis, mods[MAX_MODS], n_mods;
    char *pool;
    uint32_t pool_len, pool_cap;
    int no_mem;
} emu;

enum { REG_IMAGE, REG_STACK, REG_HEAP, REG_TEB, N_REGS };

static uint64_t rdw(const uint8_t *p, uint32_t w) {
    uint64_t v = 0;
    memcpy(&v, p, w);
    return v;
}
static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)rdw(p, 4); }

/* ---- names ---- */

static uint32_t keep_name(emu *e, const char *s, uint32_t n) { /* 0 = failed; offset 0 is never used */
    if (e->pool_cap - e->pool_len < n + 1) {
        uint32_t cap = e->pool_cap * 2 + n + 4096;
        char *p = (char *)realloc(e->pool, cap);
        if (p == NULL) {
            e->no_mem = 1;
            return 0;
        }
        e->pool = p, e->pool_cap = cap;
    }
    uint32_t at = e->pool_len;
    memcpy(e->pool + at, s, n);
    e->pool[at + n] = 0;
    e->pool_len += n + 1;
    return at;
}

/* a NUL-terminated guest string of 1- or 2-byte characters; -1 if unreadable, empty or too long */
static int guest_str(emu *e, uint64_t a, int cw, char out[MAX_NAME]) {
    for (uint32_t i = 0; i < MAX_NAME; i++) {
        uint64_t v;
        if (qs_cpu_read(&e->c, a + (uint64_t)i * (uint64_t)cw, cw, &v) != QS_CPU_OK || v > 0xFF) return -1;
        out[i] = (char)v;
        if (v == 0) return i ? (int)i : -1;
    }
    return -1;
}

static int same_name(const char *a, const char *b) { /* ASCII case-insensitive; ".dll" is optional */
    for (;; a++, b++) {
        int x = *a >= 'A' && *a <= 'Z' ? *a + 32 : *a, y = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
        if (x != y) return (x == 0 && _stricmp(b, ".dll") == 0) || (y == 0 && _stricmp(a, ".dll") == 0);
        if (x == 0) return 1;
    }
}

static uint32_t module_of(emu *e, const char *s, uint32_t n) { /* index, or MAX_MODS */
    for (uint32_t i = 0; i < e->n_mods; i++)
        if (same_name(e->pool + e->mods[i], s)) return i;
    if (e->n_mods == MAX_MODS) return MAX_MODS;
    uint32_t at = keep_name(e, s, n);
    if (at == 0) return MAX_MODS;
    e->mods[e->n_mods] = at;
    return e->n_mods++;
}

static uint64_t add_api(emu *e, uint32_t mod, const char *name, uint32_t len, uint16_t ord) { /* guest address, 0 = no room */
    if (e->n_apis == MAX_APIS || mod >= e->n_mods) return 0;
    api *a = &e->apis[e->n_apis];
    a->mod = mod, a->ord = ord, a->name = name ? keep_name(e, name, len) : 0;
    if (name && a->name == 0) return 0;
    return e->api_base + (uint64_t)API_STEP * e->n_apis++;
}

/* ---- memory layout ---- */

static uint64_t place(emu *e, uint64_t size) { /* a free guest range below 2 GiB */
    for (uint64_t a = 0x1000000; a + size < 0x7F000000; a += 0x1000000) {
        int hit = 0;
        for (uint32_t i = 0; i < e->c.n_regions; i++)
            hit |= a < e->c.reg[i].base + e->c.reg[i].size && e->c.reg[i].base < a + size;
        if (!hit) return a;
    }
    return 0;
}

static int add_region(emu *e, uint64_t base, uint64_t size, int track) {
    qs_cpu_region *g = &e->c.reg[e->c.n_regions];
    g->base = base, g->size = size;
    g->p = (uint8_t *)calloc(1, (size_t)size);
    g->dirty = track ? (uint8_t *)calloc(1, (size_t)(size / 8 + 1)) : NULL;
    e->c.n_regions++;
    return base != 0 && g->p != NULL && (!track || g->dirty != NULL);
}

/* The packed file's own relocations (usually a few, for the stub), as the Windows loader applies them.
 * Same block format as src/core/code.c reads. */
static void relocate(emu *e, uint64_t delta) {
    uint8_t *im = e->c.reg[REG_IMAGE].p;
    if (delta == 0 || e->pe->num_dirs <= 5) return;
    uint64_t at = e->pe->dirs[5].va, stop = at + e->pe->dirs[5].size;
    if (at == 0 || stop > e->img_size) return;
    while (stop - at >= 8) {
        uint32_t page = r32(im + at), n = r32(im + at + 4);
        if (n < 8 || n > stop - at) return;
        for (uint32_t k = 8; k + 2 <= n; k += 2) {
            uint32_t x = (uint32_t)rdw(im + at + k, 2);
            uint64_t t = (uint64_t)page + (x & 0xFFF);
            if (x >> 12 != (e->w == 8 ? 10u : 3u) || t + e->w > e->img_size) continue;
            uint64_t v = rdw(im + t, e->w) + delta;
            memcpy(im + t, &v, e->w);
        }
        at += n;
    }
}

static void load_image(emu *e, qs_buf f) {
    const qs_pe *pe = e->pe;
    uint8_t *im = e->c.reg[REG_IMAGE].p;
    uint32_t h = pe->header_backed < e->img_size ? pe->header_backed : e->img_size;
    memcpy(im, f.ptr, h);
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (s->va >= e->img_size) continue;
        uint32_t n = s->backed < e->img_size - s->va ? s->backed : e->img_size - s->va;
        if (n) memcpy(im + s->va, f.ptr + s->file_lo, n);
    }
    relocate(e, e->img_base - pe->image_base);
}

static qs_rc bind_imports(emu *e, qs_buf f) {
    qs_pe_tables t;
    memset(&t, 0, sizeof t);
    qs_rc rc = qs_pe_tables_parse(f, e->pe, NULL, &t);
    for (uint32_t i = 0; rc == QS_RC_OK && i < t.num_entries; i++) {
        const qs_imp_entry *x = &t.entries[i];
        const qs_imp_module *m = &t.modules[x->module];
        if (m->kind != QS_IMPK_IMPORT || m->name.off == QS_STR_NONE || !(x->slot_loc.validity & QS_LOC_HAS_RVA)) continue;
        const char *mn = qs_pe_str(&t, m->name), *fn = x->flags & QS_EF_BY_ORDINAL ? NULL : qs_pe_str(&t, x->name);
        if (mn == NULL || (fn == NULL && !(x->flags & QS_EF_BY_ORDINAL))) continue;
        uint32_t rva = (uint32_t)x->slot_loc.rva;
        if (rva > e->img_size || e->img_size - rva < e->w) continue;
        uint64_t a = add_api(e, module_of(e, mn, (uint32_t)strlen(mn)), fn, fn ? (uint32_t)strlen(fn) : 0, x->ordinal);
        memcpy(e->c.reg[REG_IMAGE].p + rva, &a, e->w);
    }
    qs_pe_tables_free(&t);
    return e->no_mem ? QS_RC_NO_MEMORY : rc;
}

/* ---- imitated Windows calls ---- */

enum { F_LOADLIB_A = 1, F_LOADLIB_W, F_MODULE_A, F_MODULE_W, F_PROC, F_VALLOC, F_HALLOC, F_GALLOC, F_TRUE, F_PROTECT, F_ZERO, F_EXIT, F_TICK };
static const struct { const char *name; uint8_t fn, args; } K[] = {
    {"LoadLibraryA", F_LOADLIB_A, 1}, {"LoadLibraryW", F_LOADLIB_W, 1}, {"LoadLibraryExA", F_LOADLIB_A, 3}, {"LoadLibraryExW", F_LOADLIB_W, 3},
    {"GetModuleHandleA", F_MODULE_A, 1}, {"GetModuleHandleW", F_MODULE_W, 1}, {"GetProcAddress", F_PROC, 2},
    {"VirtualAlloc", F_VALLOC, 4}, {"VirtualFree", F_TRUE, 3}, {"VirtualProtect", F_PROTECT, 4},
    {"GetProcessHeap", F_TRUE, 0}, {"HeapAlloc", F_HALLOC, 3}, {"HeapFree", F_TRUE, 3}, {"GlobalAlloc", F_GALLOC, 2}, {"LocalAlloc", F_GALLOC, 2},
    {"GlobalFree", F_ZERO, 1}, {"LocalFree", F_ZERO, 1}, {"FlushInstructionCache", F_TRUE, 3}, {"IsDebuggerPresent", F_ZERO, 0},
    {"GetLastError", F_ZERO, 0}, {"GetTickCount", F_TICK, 0}, {"Sleep", F_ZERO, 1}, {"FreeLibrary", F_TRUE, 1}, {"ExitProcess", F_EXIT, 1}};

static uint64_t heap_alloc(emu *e, uint64_t n) {
    n = (n + 0xFFF) & ~UINT64_C(0xFFF);
    if (n == 0 || n > HEAP_SIZE - e->heap_used) return 0;
    uint64_t a = e->c.reg[REG_HEAP].base + e->heap_used;
    e->heap_used += n;
    return a;
}

/* 0 = continue, else a stop reason */
static qs_emu_stop call_api(emu *e, uint32_t idx) {
    qs_cpu *c = &e->c;
    const api *a = &e->apis[idx];
    const char *name = a->name ? e->pool + a->name : "";
    uint32_t k = 0, n = sizeof K / sizeof K[0];
    while (k < n && strcmp(K[k].name, name) != 0) k++;
    if (k == n) {
        size_t i = 0;
        for (; name[i] && i < sizeof e->out->stop_api - 1; i++) e->out->stop_api[i] = name[i] > 32 && name[i] < 127 ? name[i] : '?';
        e->out->stop_api[i] = 0;
        return QS_EMU_STOP_API;
    }
    uint64_t arg[4] = {0}, ret, r = 0, v;
    char s[MAX_NAME];
    int len;
    if (qs_cpu_read(c, c->r[4], (int)e->w, &ret) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
    if (c->is64) arg[0] = c->r[1], arg[1] = c->r[2], arg[2] = c->r[8], arg[3] = c->r[9];
    else
        for (uint32_t i = 0; i < K[k].args; i++)
            if (qs_cpu_read(c, c->r[4] + 4 + 4 * i, 4, &arg[i]) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
    switch (K[k].fn) {
    case F_MODULE_A: case F_MODULE_W:
        if (arg[0] == 0) {
            r = e->img_base;
            break;
        }
        /* fallthrough */
    case F_LOADLIB_A: case F_LOADLIB_W:
        len = guest_str(e, arg[0], K[k].fn == F_LOADLIB_W || K[k].fn == F_MODULE_W ? 2 : 1, s);
        if (len > 0) {
            uint32_t m = module_of(e, s, (uint32_t)len);
            r = m < MAX_MODS ? e->mod_base + (uint64_t)m * 0x1000 : 0;
        }
        break;
    case F_PROC:
        v = arg[0] - e->mod_base;
        if (arg[0] < e->mod_base || v >= (uint64_t)e->n_mods * 0x1000) break;
        if (arg[1] < 0x10000) r = add_api(e, (uint32_t)(v / 0x1000), NULL, 0, (uint16_t)arg[1]);
        else if ((len = guest_str(e, arg[1], 1, s)) > 0) r = add_api(e, (uint32_t)(v / 0x1000), s, (uint32_t)len, 0);
        break;
    case F_VALLOC:
        if (arg[0] == 0) r = heap_alloc(e, arg[1]);
        else if (qs_cpu_ptr(c, arg[0], arg[1] ? arg[1] : 1)) r = arg[0] & ~UINT64_C(0xFFF);
        break;
    case F_HALLOC: r = heap_alloc(e, arg[2]); break;
    case F_GALLOC: r = heap_alloc(e, arg[1]); break;
    case F_PROTECT:
        if (arg[3] && qs_cpu_write(c, arg[3], 4, 0x40) != QS_CPU_OK) return QS_EMU_STOP_MEMORY; /* PAGE_EXECUTE_READWRITE */
        r = 1;
        break;
    case F_TICK: r = c->insns / 1000000; break;
    case F_EXIT: return QS_EMU_STOP_EXIT;
    case F_TRUE: r = 1; break;
    default: break;
    }
    if (e->no_mem) return QS_EMU_STOP_LIMIT;
    c->r[0] = r;
    c->r[4] += e->w + (c->is64 ? 0 : 4u * K[k].args);
    c->ip = ret;
    c->insns++;
    return QS_EMU_NOT_RUN;
}

/* ---- run ---- */

/* Clears the dirty marks of the written area around byte o (areas less than RUN_GAP bytes apart are one)
 * and returns its size and start. Only this area: a stub that patches one of its own bytes and runs on must not
 * hide that the program it unpacked was written too. */
#define RUN_GAP 64u
static uint64_t take_run(qs_cpu_region *g, uint64_t o, uint64_t *start) {
    uint64_t n = g->size / 8 + 1, lo = o >> 3, hi = lo;
    for (uint64_t i = lo; i-- > 0 && lo - i <= RUN_GAP / 8;)
        if (g->dirty[i]) lo = i;
    for (uint64_t i = hi + 1; i < n && i - hi <= RUN_GAP / 8; i++)
        if (g->dirty[i]) hi = i;
    memset(g->dirty + lo, 0, (size_t)(hi - lo + 1));
    *start = lo * 8;
    return (hi - lo + 1) * 8;
}

static void run(emu *e, uint64_t limit) {
    qs_cpu *c = &e->c;
    qs_emu *o = e->out;
    static const uint8_t why[] = {0, QS_EMU_STOP_UNSUPPORTED, QS_EMU_STOP_MEMORY, QS_EMU_STOP_TRAP};
    /* The unpacked program is taken to be the largest written area that was executed; its entry point is
     * where execution last came in from outside, except by returning from a call it made itself (a stub
     * can run the program's TLS callbacks before it jumps to the entry point). */
    uint64_t best = 0, best_at = 0, back = 0;
    int inside = 0;
    c->limit = limit;
    o->stop = QS_EMU_STOP_LIMIT;
    while (c->insns < limit) {
        uint64_t d = c->ip - e->api_base;
        if (c->ip >= e->api_base && d < (uint64_t)API_STEP * e->n_apis && d % API_STEP == 0) {
            qs_emu_stop s = call_api(e, (uint32_t)(d / API_STEP));
            if (s == QS_EMU_NOT_RUN) continue;
            o->stop = s;
            return;
        }
        if (c->ip == e->ret_addr) {
            o->stop = QS_EMU_STOP_EXIT;
            return;
        }
        if (qs_cpu_is_dirty(c, c->ip)) {
            if (o->layers == MAX_LAYERS) return;
            o->layers++;
            for (uint32_t i = 0; i < c->n_regions; i++) {
                qs_cpu_region *g = &c->reg[i];
                if (g->dirty == NULL || c->ip < g->base || c->ip - g->base >= g->size) continue;
                uint64_t at, len = take_run(g, c->ip - g->base, &at);
                if (i == REG_IMAGE && len > best) best = len, best_at = e->img_base + at, inside = 0, back = 0;
            }
        }
        int in = c->ip - best_at < best;
        if (in && !inside && c->ip != back) o->entry_rva = (uint32_t)(c->ip - e->img_base);
        inside = in;
        uint64_t from = c->ip;
        if (c->ip - e->img_base < e->img_size) o->stop_rva = (uint32_t)(c->ip - e->img_base);
        int rc = qs_cpu_step(c);
        if (rc != QS_CPU_OK) {
            o->stop = (qs_emu_stop)why[rc];
            return;
        }
        if (in && c->ip - best_at >= best) back = from + (uint64_t)c->ilen;
    }
}

/* ---- the rebuilt file ---- */

typedef struct slot { uint32_t rva, api; } slot;

#define REBASE 0x10000u /* leaves the two low bytes of every relocated pointer alone and changes the third */

/* The packed file's relocation table is gone, but a stub that relocates the program shows it: with the
 * image loaded REBASE higher (im2), exactly the relocated pointers differ, by REBASE. Writes relocation
 * blocks to out (NULL: only counts) and returns their size. */
static uint32_t relocs(const uint8_t *im, const uint8_t *im2, uint32_t from, uint32_t size, uint32_t w, uint8_t *out) {
    uint32_t n = 0, head = 0, page = UINT32_MAX;
    if (im2 == NULL) return 0;
    for (uint32_t i = from + 2; i < size; i++) {
        if (im[i] == im2[i]) continue;
        uint32_t at = i - 2;
        if (size - at < w || rdw(im + at, w) + REBASE != rdw(im2 + at, w)) continue;
        if ((at & ~0xFFFu) != page) {
            if (n & 2) n += 2; /* padding entry of type 0 */
            page = at & ~0xFFFu, head = n, n += 8;
            if (out) w32(out + head, page);
        }
        if (out) w16(out + n, (w == 8 ? 10u : 3u) << 12 | (at & 0xFFFu)), w32(out + head + 4, ((n + 2 - head) + 3) & ~3u);
        n += 2;
        i = at + w - 1;
    }
    return (n + 3) & ~3u;
}

static qs_rc rebuild(emu *e, qs_buf f, const uint8_t *im2) {
    const qs_pe *pe = e->pe;
    qs_emu *o = e->out;
    const uint8_t *im = e->c.reg[REG_IMAGE].p;
    uint32_t w = e->w, last = 0;
    for (uint32_t i = 1; i < pe->num_sections; i++)
        if (pe->sections[i].va > pe->sections[last].va) last = i;
    uint32_t first_va = pe->sections[0].va;
    for (uint32_t i = 0; i < pe->num_sections; i++)
        if (pe->sections[i].va < first_va) first_va = pe->sections[i].va;
    uint32_t opt = pe->e_lfanew + 24, tab = opt + pe->opt_size, hdr = tab + 40u * pe->num_sections;
    if (hdr > pe->header_backed || hdr > first_va || pe->sections[last].va >= e->img_size || o->entry_rva == 0) return QS_RC_OK;

    slot *s = (slot *)malloc(MAX_SLOTS * sizeof *s);
    if (s == NULL) return QS_RC_NO_MEMORY;
    uint32_t n = 0;
    uint64_t names = 0;
    for (uint32_t r = first_va; r + w <= e->img_size && n < MAX_SLOTS; r += w) {
        uint64_t d = rdw(im + r, w) - e->api_base;
        if (d >= (uint64_t)API_STEP * e->n_apis || d % API_STEP) continue;
        s[n].rva = r, s[n].api = (uint32_t)(d / API_STEP);
        const api *a = &e->apis[s[n].api];
        names += 4 + (a->name ? strlen(e->pool + a->name) : 0) + strlen(e->pool + e->mods[a->mod]) + 1 + 7;
        n++;
    }
    /* per slot at most: a descriptor, two thunks, a hint/name entry and a module name with padding */
    uint64_t cap = (uint64_t)(n + 1) * 20 + (uint64_t)n * 2 * w + names + 64;
    if (pe->num_dirs < 2) n = 0, cap = 0;
    uint32_t rel = pe->num_dirs > 5 ? relocs(im, im2, first_va, e->img_size, w, NULL) : 0;
    cap += rel;
    uint64_t total = (uint64_t)e->img_size + cap;
    uint8_t *b = total <= UINT32_MAX ? (uint8_t *)calloc(1, (size_t)total) : NULL;
    if (b == NULL) {
        free(s);
        return QS_RC_NO_MEMORY;
    }
    memcpy(b + first_va, im + first_va, e->img_size - first_va);
    memcpy(b, f.ptr, hdr); /* the headers on disk: the guest can change its copy */

    uint32_t desc = e->img_size, groups = 0;
    for (uint32_t i = 0; i < n; i++)
        groups += i == 0 || s[i].rva != s[i - 1].rva + w || e->apis[s[i].api].mod != e->apis[s[i - 1].api].mod;
    uint32_t at = desc + (groups + 1) * 20;
    at = (at + 7) & ~7u;
    for (uint32_t i = 0, g = 0; i < n; g++) {
        uint32_t j = i + 1, mod = e->apis[s[i].api].mod;
        while (j < n && s[j].rva == s[j - 1].rva + w && e->apis[s[j].api].mod == mod) j++;
        uint32_t ilt = at;
        at += (j - i + 1) * w;
        for (uint32_t k = i; k < j; k++) {
            const api *a = &e->apis[s[k].api];
            uint64_t v = a->name ? at : (w == 8 ? UINT64_C(1) << 63 : UINT64_C(1) << 31) | a->ord;
            memcpy(b + ilt + (k - i) * w, &v, w);
            memcpy(b + s[k].rva, &v, w); /* as in a file: the slot does not hold an address */
            if (a->name) {
                uint32_t len = (uint32_t)strlen(e->pool + a->name);
                memcpy(b + at + 2, e->pool + a->name, len);
                at += (2 + len + 1 + 1) & ~1u;
            }
        }
        uint8_t *d = b + desc + 20 * g;
        const char *mn = e->pool + e->mods[mod];
        w32(d, ilt), w32(d + 12, at), w32(d + 16, s[i].rva);
        memcpy(b + at, mn, strlen(mn));
        at += (uint32_t)strlen(mn) + 1;
        at = (at + 7) & ~7u;
        i = j;
    }
    free(s);
    if (n == 0) at = e->img_size;
    uint32_t rel_at = at;
    if (rel) relocs(im, im2, first_va, e->img_size, w, b + at), at += rel;

    int is64 = w == 8;
    uint8_t *oh = b + opt, *dd = oh + (is64 ? 112 : 96);
    uint32_t align = pe->section_alignment >= 0x1000 && !(pe->section_alignment & (pe->section_alignment - 1)) ? pe->section_alignment : 0x1000;
    w32(oh + 16, o->entry_rva);
    w32(oh + 56, (at + align - 1) & ~(align - 1));
    w32(oh + 60, first_va);
    for (uint32_t i = 0; i < pe->num_dirs; i++)
        if (i != QS_PE_DIR_EXPORT && i != 2 && i != QS_PE_DIR_EXCEPTION && i != QS_PE_DIR_TLS) memset(dd + 8 * i, 0, 8);
    if (rel) w32(dd + 40, rel_at), w32(dd + 44, rel);
    if (n) w32(dd + 8, desc), w32(dd + 12, (groups + 1) * 20);
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        uint8_t *sh = b + tab + 40 * i;
        uint32_t va = pe->sections[i].va, ext = i == last ? at - va : pe->sections[i].vext;
        if (va >= e->img_size) ext = 0;
        else if (i != last && ext > e->img_size - va) ext = e->img_size - va;
        w32(sh + 8, ext), w32(sh + 16, ext), w32(sh + 20, ext ? va : 0);
    }
    o->image = b, o->image_len = at, o->n_imports = n, o->reloc_bytes = rel;
    return QS_RC_OK;
}

static void emu_free(emu *e) {
    if (e == NULL) return;
    for (uint32_t i = 0; i < e->c.n_regions; i++) free(e->c.reg[i].p), free(e->c.reg[i].dirty);
    free(e->apis);
    free(e->pool);
    free(e);
}

/* one run with the image at base; *out is freed by the caller, also on failure */
static qs_rc simulate(qs_buf f, const qs_pe *pe, uint64_t max_insns, uint32_t end, uint64_t base, qs_emu *o, emu **out) {
    int is64 = !qs_pe_is32(pe);
    emu *e = (emu *)calloc(1, sizeof *e);
    if (e == NULL) return QS_RC_NO_MEMORY;
    *out = e;
    e->pe = pe, e->out = o, e->img_size = end, e->img_base = base, e->w = is64 ? 8 : 4;
    e->apis = (api *)malloc(MAX_APIS * sizeof *e->apis);
    e->pool = (char *)malloc(4096), e->pool_cap = 4096, e->pool_len = 1;
    e->c.is64 = is64;
    qs_rc rc = QS_RC_NO_MEMORY;
    if (e->apis && e->pool && add_region(e, base, end, 1) && add_region(e, place(e, STACK_SIZE), STACK_SIZE, 1) &&
        add_region(e, place(e, HEAP_SIZE), HEAP_SIZE, 1) && add_region(e, place(e, TEB_SIZE), TEB_SIZE, 0)) {
        /* addresses that are never backed by memory: function and module handles, the return address */
        uint64_t fake = place(e, (uint64_t)MAX_APIS * API_STEP + MAX_MODS * 0x1000 + 0x1000);
        e->api_base = fake, e->mod_base = fake + (uint64_t)MAX_APIS * API_STEP, e->ret_addr = e->mod_base + MAX_MODS * 0x1000;
        load_image(e, f);
        rc = fake ? bind_imports(e, f) : QS_RC_NO_MEMORY;
    }
    if (rc == QS_RC_OK) {
        qs_cpu *c = &e->c;
        int dll = (pe->characteristics & 0x2000) != 0;
        c->seg_base = c->reg[REG_TEB].base;
        c->fl = 0;
        c->ip = base + pe->entry_rva;
        c->r[4] = c->reg[REG_STACK].base + STACK_SIZE - 0x1000 - e->w; /* x64: 8 modulo 16 at entry */
        uint64_t arg[3] = {dll ? base : 0, dll ? 1u : 0u, 0}; /* DllMain: instance, DLL_PROCESS_ATTACH */
        qs_cpu_write(c, c->r[4], (int)e->w, e->ret_addr);
        if (is64) c->r[1] = arg[0], c->r[2] = arg[1], c->r[8] = arg[2];
        else
            for (uint32_t i = 0; i < 3; i++) qs_cpu_write(c, c->r[4] + 4 + 4 * i, 4, arg[i]);
        run(e, max_insns);
        o->insns = c->insns;
        rc = e->no_mem ? QS_RC_NO_MEMORY : QS_RC_OK;
    }
    return rc;
}

qs_rc qs_emu_unpack(qs_buf f, const qs_pe *pe, uint64_t max_insns, qs_emu *o) {
    if (o == NULL || pe == NULL || f.ptr == NULL) return QS_RC_BAD_ARG;
    memset(o, 0, sizeof *o);
    if (max_insns == 0 || max_insns > QS_EMU_MAX_INSNS) max_insns = QS_EMU_MAX_INSNS;
    if (pe->outcome != QS_PE_VALID || pe->num_sections == 0 || pe->entry_rva == 0 || pe->size_of_image > QS_EMU_MAX_IMAGE) return QS_RC_OK;
    if (pe->num_dirs > 14 && pe->dirs[14].va) return QS_RC_OK; /* .NET: its entry point is not native code */
    uint32_t end = 0;
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        uint64_t x = (uint64_t)pe->sections[i].va + pe->sections[i].vext;
        if (x > QS_EMU_MAX_IMAGE) return QS_RC_OK;
        if (x > end) end = (uint32_t)x;
    }
    if (pe->size_of_image > end) end = pe->size_of_image;
    end = (end + 0xFFF) & ~0xFFFu;
    int is64 = !qs_pe_is32(pe);
    uint64_t base = pe->image_base;
    if (pe->entry_rva >= end || base < 0x10000 || base > (is64 ? UINT64_C(0x7FFF00000000) : UINT64_C(0xFFFF0000) - end)) return QS_RC_OK;

    emu *e = NULL, *e2 = NULL;
    qs_rc rc = simulate(f, pe, max_insns, end, base, o, &e);
    if (rc == QS_RC_OK && o->layers) {
        qs_emu o2;
        memset(&o2, 0, sizeof o2);
        /* only if the program can be relocated; both runs together stay within the limit */
        if (!(pe->characteristics & 1) && o->insns < max_insns && base + end + REBASE < (is64 ? UINT64_MAX : UINT32_MAX))
            rc = simulate(f, pe, max_insns - o->insns, end, base + REBASE, &o2, &e2);
        /* the instruction counts may differ: a stub can skip relocating at the preferred base */
        int same = rc == QS_RC_OK && e2 && o2.entry_rva == o->entry_rva && o2.layers == o->layers && o2.stop == o->stop && o2.stop_rva == o->stop_rva;
        if (rc == QS_RC_OK) rc = rebuild(e, f, same ? e2->c.reg[REG_IMAGE].p : NULL);
    }
    emu_free(e);
    emu_free(e2);
    if (rc != QS_RC_OK) qs_emu_free(o);
    return rc;
}

void qs_emu_free(qs_emu *e) {
    if (e == NULL) return;
    free(e->image);
    memset(e, 0, sizeof *e);
}

const char *qs_emu_stop_name(uint32_t s) {
    static const char *const n[] = {"NOT_RUN", "UNKNOWN_API", "EXIT", "LIMIT", "UNSUPPORTED_INSTRUCTION", "BAD_MEMORY", "TRAP"};
    return s < QS_EMU_STOP_COUNT_ ? n[s] : "?";
}
