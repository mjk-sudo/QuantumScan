/* See qs/emu.h. */
#include "qs/emu.h"

#include <stdlib.h>
#include <string.h>

#include "emu/cpu.h"
#include "qs/pe_tables.h"

#ifdef QS_FUZZING /* smaller, for speed: clearing the memory took nearly all of the fuzzer's time */
#define STACK_SIZE 0x10000u
#define HEAP_SIZE 0x100000u
#define MAX_APIS 4096u
#define MAX_MODS 64u
#else
#define STACK_SIZE 0x100000u
#define HEAP_SIZE 0x4000000u
#define MAX_APIS 65536u
#define MAX_MODS 1024u
#endif
#define TEB_SIZE 0x4000u
#define MOD_SIZE 0x1000u
#define CTX_SIZE 716u /* CONTEXT and EXCEPTION_RECORD on x86 */
#define REC_SIZE 80u
#define MAX_CALLBACKS 16u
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
    uint64_t img_base, api_base, mod_base, ret_addr; /* ret_addr + 16: handler returns, + 32: TLS callback returns */
    uint64_t tls; /* the next TLS callback pointer; 0 = the entry point was started */
    uint32_t n_tls;
    qs_buf file;
    uint64_t file_pos;
    uint32_t n_slots;
    uint64_t slots[64]; /* TlsAlloc */
    uint64_t heap_used;
    api *apis;
    uint32_t n_apis, mods[MAX_MODS], n_mods;
    char *pool;
    uint32_t pool_len, pool_cap;
    int no_mem;
} emu;

enum { REG_IMAGE, REG_STACK, REG_HEAP, REG_TEB, REG_MODS, N_REGS };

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

static void make_module(emu *e, uint32_t m);

static uint32_t module_of(emu *e, const char *s, uint32_t n) { /* index, or MAX_MODS */
    for (uint32_t i = 0; i < e->n_mods; i++)
        if (same_name(e->pool + e->mods[i], s)) return i;
    if (e->n_mods == MAX_MODS) return MAX_MODS;
    uint32_t at = keep_name(e, s, n);
    if (at == 0) return MAX_MODS;
    e->mods[e->n_mods++] = at;
    make_module(e, e->n_mods - 1);
    return e->n_mods - 1;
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

enum { F_MINUS1 = 1, F_MINUS2, F_LOADLIB_A, F_LOADLIB_W, F_MODULE_A, F_MODULE_W, F_PROC, F_VALLOC, F_HALLOC, F_GALLOC, F_TRUE, F_PROTECT, F_ZERO, F_EXIT, F_TICK, F_FILL0, F_FILL, F_MOVE,
    F_NAME_A, F_NAME_W, F_OPEN_A, F_OPEN_W, F_FSIZE, F_SEEK, F_READ, F_MAPPING, F_VIEW, F_TLSALLOC, F_TLSGET, F_TLSSET, F_VERSION, F_PID, F_ATTR_A, F_ATTR_W, F_STRLEN, F_STRCPY, F_STRCAT };
static const struct { const char *name; uint8_t fn, args; } K[] = {
    {"LoadLibraryA", F_LOADLIB_A, 1}, {"LoadLibraryW", F_LOADLIB_W, 1}, {"LoadLibraryExA", F_LOADLIB_A, 3}, {"LoadLibraryExW", F_LOADLIB_W, 3},
    {"GetModuleHandleA", F_MODULE_A, 1}, {"GetModuleHandleW", F_MODULE_W, 1}, {"GetProcAddress", F_PROC, 2},
    {"VirtualAlloc", F_VALLOC, 4}, {"VirtualFree", F_TRUE, 3}, {"VirtualProtect", F_PROTECT, 4},
    {"GetProcessHeap", F_TRUE, 0}, {"HeapAlloc", F_HALLOC, 3}, {"HeapFree", F_TRUE, 3}, {"GlobalAlloc", F_GALLOC, 2}, {"LocalAlloc", F_GALLOC, 2},
    {"GlobalFree", F_ZERO, 1}, {"LocalFree", F_ZERO, 1}, {"FlushInstructionCache", F_TRUE, 3}, {"IsDebuggerPresent", F_ZERO, 0},
    {"GetLastError", F_ZERO, 0}, {"GetTickCount", F_TICK, 0}, {"Sleep", F_ZERO, 1}, {"FreeLibrary", F_TRUE, 1}, {"ExitProcess", F_EXIT, 1},
    {"GetCurrentProcess", F_MINUS1, 0}, {"GetCurrentThread", F_MINUS2, 0}, {"MessageBoxA", F_TRUE, 4}, {"MessageBoxW", F_TRUE, 4}, /* IDOK */
    {"RtlZeroMemory", F_FILL0, 2}, {"RtlFillMemory", F_FILL, 3}, {"RtlMoveMemory", F_MOVE, 3}, {"SetUnhandledExceptionFilter", F_ZERO, 1},
    /* the packed file itself is the only file there is */
    {"GetModuleFileNameA", F_NAME_A, 3}, {"GetModuleFileNameW", F_NAME_W, 3}, {"CreateFileA", F_OPEN_A, 7}, {"CreateFileW", F_OPEN_W, 7}, {"GetFileSize", F_FSIZE, 2},
    {"SetFilePointer", F_SEEK, 4}, {"ReadFile", F_READ, 5}, {"CloseHandle", F_TRUE, 1}, {"CreateFileMappingA", F_MAPPING, 6}, {"CreateFileMappingW", F_MAPPING, 6},
    {"MapViewOfFile", F_VIEW, 5}, {"UnmapViewOfFile", F_TRUE, 1},
    {"InitializeCriticalSection", F_ZERO, 1}, {"EnterCriticalSection", F_ZERO, 1}, {"LeaveCriticalSection", F_ZERO, 1}, {"DeleteCriticalSection", F_ZERO, 1},
    {"TlsAlloc", F_TLSALLOC, 0}, {"TlsGetValue", F_TLSGET, 1}, {"TlsSetValue", F_TLSSET, 2}, {"TlsFree", F_TRUE, 1}, {"GetVersion", F_VERSION, 0},
    {"GetForegroundWindow", F_ZERO, 0}, {"BlockInput", F_TRUE, 1}, {"HeapCreate", F_TRUE, 3}, {"HeapDestroy", F_TRUE, 1}, {"GetCurrentProcessId", F_PID, 0}, {"GetCurrentThreadId", F_PID, 0},
    {"FindWindowA", F_ZERO, 2}, {"CreateToolhelp32Snapshot", F_MINUS1, 2}, {"GetFileAttributesExA", F_ATTR_A, 3}, {"GetFileAttributesExW", F_ATTR_W, 3},
    {"lstrlenA", F_STRLEN, 1}, {"lstrcpyA", F_STRCPY, 2}, {"lstrcatA", F_STRCAT, 2}};
#define OWN_NAME "C:\\packed.exe"
#define FILE_HANDLE 0x100u
#define MAPPING_HANDLE 0x104u
#define N_K (sizeof K / sizeof K[0])

/* A module as a stub that looks up functions itself sees it: headers and an export table with the imitated
 * functions, sorted by name as in a real one. Each of the four system modules lists all of them. */
static void make_module(emu *e, uint32_t m) {
    uint64_t base = e->mod_base + (uint64_t)m * MOD_SIZE;
    uint8_t *p = qs_cpu_ptr(&e->c, base, MOD_SIZE);
    if (p == NULL) return;
    uint32_t dd = 0x40 + 24 + (e->w == 8 ? 112 : 96), x = 0x200, n = (uint32_t)N_K;
    w16(p, 0x5A4D), w32(p + 0x3C, 0x40), w32(p + 0x40, 0x4550), w16(p + 0x44, e->w == 8 ? 0x8664 : 0x14C);
    w16(p + 0x54, e->w == 8 ? 240 : 224), w16(p + 0x56, 0x2002), w16(p + 0x58, e->w == 8 ? 0x20B : 0x10B);
    memcpy(p + (e->w == 8 ? 0x70 : 0x74), &base, e->w);
    w32(p + 0x78, 0x1000), w32(p + 0x7C, 0x200), w32(p + 0x90, MOD_SIZE), w32(p + 0x94, 0x200), w32(p + dd - 4, 16);
    uint8_t rank[N_K];
    for (uint32_t i = 0; i < n; i++) {
        uint32_t r = 0;
        for (uint32_t k = 0; k < n; k++) r += strcmp(K[k].name, K[i].name) < 0;
        rank[r] = (uint8_t)i;
    }
    uint32_t fn = x + 40, nm = fn + 4 * n, od = nm + 4 * n, at = od + 2 * n;
    const char *own = e->pool + e->mods[m];
    uint32_t len = (uint32_t)strlen(own) + 1;
    if (at + len > MOD_SIZE) return;
    memcpy(p + at, own, len), w32(p + x + 12, at), at += len;
    static const char *const sys[] = {"kernel32", "kernelbase", "ntdll", "user32"};
    int lists = 0;
    for (uint32_t i = 0; i < 4; i++) lists |= same_name(own, sys[i]);
    if (!lists) return;
    uint32_t k = 0;
    for (; k < n; k++) {
        const char *s = K[rank[k]].name;
        len = (uint32_t)strlen(s) + 1;
        if (at + len > MOD_SIZE) break;
        uint64_t a = add_api(e, m, s, len - 1, 0);
        if (a == 0) break;
        w32(p + fn + 4 * k, (uint32_t)(a - base)), w32(p + nm + 4 * k, at), w16(p + od + 2 * k, k);
        memcpy(p + at, s, len), at += len;
    }
    w32(p + x + 16, 1), w32(p + x + 20, k), w32(p + x + 24, k), w32(p + x + 28, fn), w32(p + x + 32, nm), w32(p + x + 36, od);
    w32(p + dd, x), w32(p + dd + 4, at - x);
}

static void put_word(uint8_t *p, uint64_t v, uint32_t w) { memcpy(p, &v, w); }

/* Thread and process blocks and the loader's module lists, as tools/winprobe saw them. */
static void make_process(emu *e) {
    static const char *const names[] = {OWN_NAME + 3, "ntdll.dll", "KERNEL32.dll", "KERNELBASE.dll"};
    static const uint8_t init[] = {1, 3, 2}; /* initialization order; the program itself is not in it */
    uint64_t t = e->c.reg[REG_TEB].base, peb = t + 0x1000, ldr = t + 0x2000, ent = t + 0x2100, str = t + 0x2800;
    uint8_t *p = e->c.reg[REG_TEB].p;
    uint32_t w = e->w;
    uint64_t stack = e->c.reg[REG_STACK].base, top = stack + STACK_SIZE, none = 0xFFFFFFFFu;
#define PUT(at, v) put_word(p + ((at) - t), (v), w)
    if (w == 4) PUT(t, none);
    PUT(t + w, top), PUT(t + 2 * w, stack), PUT(t + 6 * w, t), PUT(t + 12 * w, peb);
    PUT(peb + 2 * w, e->img_base), PUT(peb + 3 * w, ldr);
    w32(p + 0x2000, 7 * w + 0x14), p[0x2004] = 1;
    uint64_t mem = w == 8 ? 32 : 20; /* InMemoryOrderModuleList */
    for (uint32_t list = 0; list < 3; list++) {
        uint64_t head = ldr + mem + (uint64_t)list * 2 * w - 2 * w, prev = head;
        for (uint32_t i = 0; i < (list == 2 ? 3u : 4u); i++) {
            uint64_t link = ent + 0x100 * (uint64_t)(list == 2 ? init[i] : i) + (uint64_t)list * 2 * w;
            PUT(prev, link), PUT(link + w, prev);
            prev = link;
        }
        PUT(prev, head), PUT(head + w, prev);
    }
    for (uint32_t i = 0; i < 4; i++) {
        uint64_t m = ent + 0x100 * (uint64_t)i;
        const char *path = i ? names[i] : OWN_NAME; /* full and base name end in the same text */
        uint32_t len = (uint32_t)strlen(path), skip = i ? 0 : 3, size = i ? MOD_SIZE : e->img_size;
        uint32_t k = i ? module_of(e, path, len) : 0;
        PUT(m + 6 * w, i ? e->mod_base + (uint64_t)k * MOD_SIZE : e->img_base);
        PUT(m + 7 * w, i ? 0 : e->img_base + e->pe->entry_rva);
        w32(p + (m + 8 * w - t), size);
        for (uint32_t u = 0; u < 2; u++) {
            uint64_t us = m + 9 * w + (uint64_t)u * 2 * w;
            uint32_t cut = u ? skip : 0;
            w16(p + (us - t), 2 * (len - cut)), w16(p + (us - t) + 2, 2 * (len - cut) + 2);
            PUT(us + w, str + 0x40 * (uint64_t)i + 2 * cut);
        }
        for (uint32_t c = 0; c < len; c++) p[0x2800 + 0x40 * i + 2 * c] = (uint8_t)path[c];
    }
#undef PUT
}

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
    uint32_t k = 0, n = (uint32_t)N_K;
    while (k < n && strcmp(K[k].name, name) != 0) k++;
    if (k == n) {
        size_t i = 0;
        for (; name[i] && i < sizeof e->out->stop_api - 1; i++) e->out->stop_api[i] = name[i] > 32 && name[i] < 127 ? name[i] : '?';
        e->out->stop_api[i] = 0;
        return QS_EMU_STOP_API;
    }
    uint64_t arg[8] = {0}, ret, r = 0, v;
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
            r = m < MAX_MODS ? e->mod_base + (uint64_t)m * MOD_SIZE : 0;
        }
        break;
    case F_PROC:
        v = arg[0] - e->mod_base;
        if (arg[0] < e->mod_base || v >= (uint64_t)e->n_mods * MOD_SIZE) break;
        if (arg[1] < 0x10000) r = add_api(e, (uint32_t)(v / MOD_SIZE), NULL, 0, (uint16_t)arg[1]);
        else if ((len = guest_str(e, arg[1], 1, s)) > 0) r = add_api(e, (uint32_t)(v / MOD_SIZE), s, (uint32_t)len, 0);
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
    case F_ATTR_A: case F_ATTR_W: /* WIN32_FILE_ATTRIBUTE_DATA: attributes, three times, size high and low */
        len = guest_str(e, arg[0], K[k].fn == F_ATTR_W ? 2 : 1, s);
        if (len <= 0 || _stricmp(s, OWN_NAME) != 0) break;
        for (uint32_t i = 0; i < 9; i++)
            if (qs_cpu_write(c, arg[2] + 4 * (uint64_t)i, 4, i == 0 ? 0x80 : i == 8 ? e->file.len : 0) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
        r = 1;
        break;
    case F_STRLEN: len = guest_str(e, arg[0], 1, s), r = len > 0 ? (uint64_t)len : 0; break; /* longer than MAX_NAME: 0 */
    case F_STRCPY: case F_STRCAT: {
        uint64_t to = arg[0];
        if (K[k].fn == F_STRCAT && (len = guest_str(e, to, 1, s)) > 0) to += (uint64_t)len;
        len = guest_str(e, arg[1], 1, s);
        for (int i = 0; i < (len > 0 ? len : 0) + 1; i++)
            if (qs_cpu_write(c, to + (uint64_t)i, 1, len > 0 ? (uint8_t)s[i] : 0) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
        r = arg[0];
        break;
    }
    case F_PID: r = 0x1000; break;
    case F_VERSION: r = 0x23F00206; break; /* as tools/winprobe saw it */
    case F_NAME_A: case F_NAME_W: { /* any module: the program's own path */
        uint32_t cw = K[k].fn == F_NAME_W ? 2 : 1, i = 0;
        if (arg[2] < sizeof OWN_NAME) break;
        for (; i < sizeof OWN_NAME; i++)
            if (qs_cpu_write(c, arg[1] + (uint64_t)i * cw, (int)cw, (uint8_t)OWN_NAME[i]) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
        r = sizeof OWN_NAME - 1;
        break;
    }
    case F_OPEN_A: case F_OPEN_W:
        len = guest_str(e, arg[0], K[k].fn == F_OPEN_W ? 2 : 1, s);
        r = len > 0 && _stricmp(s, OWN_NAME) == 0 ? FILE_HANDLE : c->is64 ? ~UINT64_C(0) : 0xFFFFFFFFu;
        if (r == FILE_HANDLE) e->file_pos = 0;
        break;
    case F_FSIZE:
        if (arg[1] && qs_cpu_write(c, arg[1], 4, 0) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
        r = arg[0] == FILE_HANDLE ? e->file.len & 0xFFFFFFFFu : 0xFFFFFFFFu;
        break;
    case F_SEEK: { /* FILE_BEGIN, FILE_CURRENT, FILE_END; distances of 32 bits */
        uint32_t from = arg[3] == 0 ? 0 : arg[3] == 1 ? (uint32_t)e->file_pos : (uint32_t)e->file.len;
        if (arg[0] != FILE_HANDLE || arg[3] > 2) r = 0xFFFFFFFFu;
        else r = e->file_pos = from + (uint32_t)arg[1];
        break;
    }
    case F_READ: {
        uint64_t left = arg[0] == FILE_HANDLE && e->file_pos < e->file.len ? e->file.len - e->file_pos : 0, want = arg[2] & 0xFFFFFFFFu;
        if (want > left) want = left;
        if (want) {
            uint8_t *to = qs_cpu_ptr(c, arg[1], want);
            if (to == NULL) return QS_EMU_STOP_MEMORY;
            memcpy(to, e->file.ptr + e->file_pos, (size_t)want);
            qs_cpu_touch(c, arg[1], want);
            e->file_pos += want, c->insns += want / 8;
        }
        if (arg[3] && qs_cpu_write(c, arg[3], 4, want) != QS_CPU_OK) return QS_EMU_STOP_MEMORY;
        r = arg[0] == FILE_HANDLE;
        break;
    }
    case F_MAPPING: r = arg[0] == FILE_HANDLE ? MAPPING_HANDLE : 0; break;
    case F_VIEW: {
        uint64_t off = arg[3] & 0xFFFFFFFFu;
        if (arg[0] != MAPPING_HANDLE || arg[2] || off >= e->file.len || (r = heap_alloc(e, e->file.len - off)) == 0) break;
        memcpy(qs_cpu_ptr(c, r, e->file.len - off), e->file.ptr + off, (size_t)(e->file.len - off));
        c->insns += (e->file.len - off) / 8;
        break;
    }
    case F_TLSALLOC: r = e->n_slots < 64 ? e->n_slots++ : 0xFFFFFFFFu; break;
    case F_TLSGET: r = arg[0] < 64 ? e->slots[arg[0]] : 0; break;
    case F_TLSSET:
        if (arg[0] < 64) e->slots[arg[0]] = arg[1], r = 1;
        break;
    case F_EXIT: return QS_EMU_STOP_EXIT;
    case F_MINUS1: case F_MINUS2: r = (K[k].fn == F_MINUS1 ? ~UINT64_C(0) : ~UINT64_C(1)) & (c->is64 ? ~UINT64_C(0) : 0xFFFFFFFFu); break;
    case F_FILL0: case F_FILL: case F_MOVE: {
        if (arg[1] == 0 || (K[k].fn == F_MOVE && arg[2] == 0)) break;
        uint64_t len2 = K[k].fn == F_MOVE ? arg[2] : arg[1];
        uint8_t *to = qs_cpu_ptr(c, arg[0], len2), *from = K[k].fn == F_MOVE ? qs_cpu_ptr(c, arg[1], len2) : NULL;
        if (to == NULL || (K[k].fn == F_MOVE && from == NULL)) return QS_EMU_STOP_MEMORY;
        if (from) memmove(to, from, (size_t)len2);
        else memset(to, K[k].fn == F_FILL ? (int)(arg[2] & 0xFF) : 0, (size_t)len2);
        qs_cpu_touch(c, arg[0], len2);
        c->insns += len2 / 8;
        break;
    }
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

/* ---- structured exception handling, x86 only ---- */

/* The stack as Windows leaves it for a handler (tools/winprobe): CONTEXT 1128 bytes below the faulting stack
 * pointer, the record right below it, and the handler's own stack pointer 260 below that. */
#define SP_TO_CTX 1128u
#define REC_TO_SP 260u
static int call_handler(emu *e, uint32_t sp, uint32_t frame) { /* 0 = no handler that could be called */
    qs_cpu *c = &e->c;
    uint64_t h, lo = c->reg[REG_STACK].base;
    if (frame < lo || frame >= lo + STACK_SIZE - 8 || (frame & 3) || qs_cpu_read(c, frame + 4, 4, &h) != QS_CPU_OK || qs_cpu_ptr(c, h, 1) == NULL) return 0;
    uint32_t v[5] = {(uint32_t)e->ret_addr + 16, sp + REC_TO_SP, frame, sp + REC_TO_SP + REC_SIZE, sp + 0x20};
    for (uint32_t i = 0; i < 5; i++) qs_cpu_write(c, sp + 4 * i, 4, v[i]);
    qs_cpu_write(c, sp + 0x20, 4, frame);
    memset(c->r, 0, sizeof c->r);
    c->r[1] = h, c->r[2] = e->ret_addr + 16, c->r[4] = sp, c->r[5] = sp + 0x40;
    c->fl = QS_FL_ZF | QS_FL_PF, c->ip = h;
    c->insns += 1000; /* so that endless exceptions reach the limit */
    return 1;
}

static int raise_exception(emu *e, uint32_t code, uint32_t skip) {
    qs_cpu *c = &e->c;
    uint64_t frame;
    if (c->is64 || code == 0) return 0;
    uint32_t osp = (uint32_t)c->r[4], ctx = (osp - SP_TO_CTX) & ~3u, rec = ctx - REC_SIZE, sp = rec - REC_TO_SP;
    uint8_t *p = qs_cpu_ptr(c, sp, SP_TO_CTX + REC_SIZE + REC_TO_SP);
    if (p == NULL || qs_cpu_read(c, c->seg_base, 4, &frame) != QS_CPU_OK) return 0;
    memset(p, 0, REC_TO_SP + REC_SIZE + CTX_SIZE);
    uint8_t *r = p + REC_TO_SP, *x = r + REC_SIZE;
    int fault = (code >> 30) == 3; /* faults show the resume flag, traps do not */
    w32(r, code), w32(r + 12, (uint32_t)c->ip + skip), w32(r + 16, c->xparams);
    for (uint32_t i = 0; i < c->xparams; i++) w32(r + 20 + 4 * i, c->xinfo[i]);
    w32(x, 0x1007F);
    static const uint8_t off[8] = {176, 172, 168, 164, 196, 180, 160, 156}; /* eax ecx edx ebx esp ebp esi edi */
    for (uint32_t i = 0; i < 8; i++) w32(x + off[i], (uint32_t)c->r[i]);
    w32(x + 140, 0x2B), w32(x + 144, 0x53), w32(x + 148, 0x2B), w32(x + 152, 0x2B), w32(x + 188, 0x23), w32(x + 200, 0x2B);
    w32(x + 184, (uint32_t)c->ip + skip), w32(x + 192, (c->fl & ~QS_FL_TF) | 0x202 | (fault ? 0x10000u : 0));
    return call_handler(e, sp, (uint32_t)frame);
}

static int handler_returned(emu *e) { /* 0 = the exception stays unhandled */
    static const uint8_t off[8] = {176, 172, 168, 164, 196, 180, 160, 156};
    qs_cpu *c = &e->c;
    uint32_t sp = (uint32_t)c->r[4] - 4;
    uint64_t frame, next;
    const uint8_t *x = qs_cpu_ptr(c, sp + REC_TO_SP + REC_SIZE, CTX_SIZE);
    if (x == NULL) return 0;
    if ((uint32_t)c->r[0] == 1) /* ExceptionContinueSearch */
        return qs_cpu_read(c, sp + 0x20, 4, &frame) == QS_CPU_OK && qs_cpu_read(c, frame, 4, &next) == QS_CPU_OK && next > frame && call_handler(e, sp, (uint32_t)next);
    if ((uint32_t)c->r[0] != 0) return 0; /* 0: ExceptionContinueExecution */
    for (uint32_t i = 0; i < 8; i++) c->r[i] = r32(x + off[i]);
    c->ip = r32(x + 184);
    c->fl = r32(x + 192) & (QS_FL_CF | QS_FL_PF | QS_FL_AF | QS_FL_ZF | QS_FL_SF | QS_FL_DF | QS_FL_OF | QS_FL_TF);
    return 1;
}

/* ---- TLS callbacks, which Windows calls before the entry point ---- */

static void start(emu *e) { /* the next callback, or the entry point */
    qs_cpu *c = &e->c;
    int dll = (e->pe->characteristics & 0x2000) != 0;
    uint64_t fn = 0, ret = e->ret_addr, arg[3] = {dll ? e->img_base : 0, dll ? 1u : 0u, 0}; /* DllMain: instance, DLL_PROCESS_ATTACH */
    if (e->tls && e->n_tls < MAX_CALLBACKS && qs_cpu_read(c, e->tls, (int)e->w, &fn) == QS_CPU_OK && fn) {
        e->tls += e->w, e->n_tls++;
        ret += 32, arg[0] = e->img_base, arg[1] = 1;
    } else {
        e->tls = 0, fn = e->img_base + e->pe->entry_rva;
    }
    memset(c->r, 0, sizeof c->r);
    c->fl = 0, c->ip = fn;
    c->r[4] = c->reg[REG_STACK].base + STACK_SIZE - 0x1000 - e->w; /* x64: 8 modulo 16 at entry */
    if (!c->is64) qs_cpu_write(c, c->seg_base, 4, 0xFFFFFFFFu);
    qs_cpu_write(c, c->r[4], (int)e->w, ret);
    if (c->is64) c->r[1] = arg[0], c->r[2] = arg[1], c->r[8] = arg[2];
    else
        for (uint32_t i = 0; i < 3; i++) qs_cpu_write(c, c->r[4] + 4 + 4 * i, 4, arg[i]);
    if (!c->is64 && !dll) { /* a program's registers at its entry point (tools/winprobe) */
        uint64_t sp = c->r[4];
        c->r[0] = sp + 0x54, c->r[1] = c->r[2] = c->r[6] = c->r[7] = fn, c->r[3] = c->seg_base + 0x1000, c->r[5] = sp + 12;
        c->fl = QS_FL_ZF | QS_FL_PF;
    }
}

static void find_callbacks(emu *e) {
    uint64_t cb;
    if (e->pe->num_dirs <= QS_PE_DIR_TLS || e->pe->dirs[QS_PE_DIR_TLS].va == 0) return;
    if (qs_cpu_read(&e->c, e->img_base + e->pe->dirs[QS_PE_DIR_TLS].va + 3 * e->w, (int)e->w, &cb) == QS_CPU_OK) e->tls = cb;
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
    uint32_t zeros = 0;
    c->limit = limit;
    o->stop = QS_EMU_STOP_LIMIT;
    while (c->insns < limit) {
        uint64_t d = c->ip - e->api_base;
        if (c->ip >= e->api_base && d < (uint64_t)API_STEP * e->n_apis && d % API_STEP == 0) {
            qs_emu_stop s = call_api(e, (uint32_t)(d / API_STEP));
            if (s == QS_EMU_NOT_RUN) continue;
            if (e->tls && o->layers == 0 && !e->no_mem) { /* a callback that cannot be followed: go on without it */
                e->tls = 0;
                start(e);
                continue;
            }
            o->stop = s;
            return;
        }
        if (c->ip == e->ret_addr) {
            o->stop = QS_EMU_STOP_EXIT;
            return;
        }
        if (c->ip == e->ret_addr + 32) {
            start(e);
            continue;
        }
        if (c->ip == e->ret_addr + 16) {
            if (handler_returned(e)) continue;
            o->stop = QS_EMU_STOP_TRAP;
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
        uint32_t tf = c->fl & QS_FL_TF;
        int rc = qs_cpu_step(c);
        if (rc == QS_CPU_OK && tf) {
            c->xparams = 0, c->fl &= ~QS_FL_TF;
            if (raise_exception(e, 0x80000004u, 0)) continue;
            rc = QS_CPU_TRAP;
        }
        if (rc != QS_CPU_OK) {
            if (raise_exception(e, c->xcode, c->xskip)) continue;
            if (e->tls && o->layers == 0) {
                e->tls = 0;
                start(e);
                continue;
            }
            o->stop = (qs_emu_stop)why[rc];
            return;
        }
        if (c->ip == from + 2) { /* 00 00 is an instruction too: 512 zero bytes in a row are not a program */
            const uint8_t *z = qs_cpu_ptr(c, from, 2);
            zeros = z && z[0] == 0 && z[1] == 0 ? zeros + 1 : 0;
            if (zeros == 256) {
                o->stop = QS_EMU_STOP_MEMORY;
                return;
            }
        } else {
            zeros = 0;
        }
        const uint8_t *self = c->ip == from ? qs_cpu_ptr(c, from, 2) : NULL;
        if (self && self[0] == 0xEB && self[1] == 0xFE) return; /* a jump to itself never ends (stop: LIMIT) */
        if (in && c->ip - best_at >= best) back = from + (uint64_t)c->ilen;
    }
}

/* The stub wrote a program's worth of data into the image but the run ended before anything there was
 * executed: worth scanning, with the entry point unknown. */
#define MUCH 0x1000u
static int wrote_much(const emu *e) {
    const qs_cpu_region *g = &e->c.reg[REG_IMAGE];
    uint32_t n = 0;
    for (uint64_t i = 0; i < g->size && n < MUCH; i++) n += (g->dirty[i >> 3] >> (i & 7) & 1) && g->p[i];
    return n >= MUCH;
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
    if (hdr > pe->header_backed || hdr > first_va || pe->sections[last].va >= e->img_size || (o->entry_rva == 0 && o->layers)) return QS_RC_OK;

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
    w32(oh + 16, o->entry_rva ? o->entry_rva : pe->entry_rva);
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
    e->file = f, e->pe = pe, e->out = o, e->img_size = end, e->img_base = base, e->w = is64 ? 8 : 4;
    e->apis = (api *)malloc(MAX_APIS * sizeof *e->apis);
    e->pool = (char *)malloc(4096), e->pool_cap = 4096, e->pool_len = 1;
    e->c.is64 = is64;
    qs_rc rc = QS_RC_NO_MEMORY;
    if (e->apis && e->pool && add_region(e, base, end, 1) && add_region(e, place(e, STACK_SIZE), STACK_SIZE, 1) &&
        add_region(e, place(e, HEAP_SIZE), HEAP_SIZE, 1) && add_region(e, place(e, TEB_SIZE), TEB_SIZE, 0) &&
        add_region(e, place(e, (uint64_t)MAX_MODS * MOD_SIZE + (uint64_t)MAX_APIS * API_STEP + 0x1000), (uint64_t)MAX_MODS * MOD_SIZE + (uint64_t)MAX_APIS * API_STEP, 0)) {
        /* modules, then one slot per function (its address is never executed, but a stub may read its first
         * bytes, looking for breakpoints), then return addresses that are not backed by memory */
        e->mod_base = e->c.reg[REG_MODS].base, e->api_base = e->mod_base + (uint64_t)MAX_MODS * MOD_SIZE, e->ret_addr = e->api_base + (uint64_t)MAX_APIS * API_STEP;
        memset(e->c.reg[REG_MODS].p + (size_t)MAX_MODS * MOD_SIZE, 0xF4, (size_t)MAX_APIS * API_STEP);
        e->c.seg_base = e->c.reg[REG_TEB].base;
        load_image(e, f);
        make_process(e);
        rc = bind_imports(e, f);
        find_callbacks(e);
    }
    if (rc == QS_RC_OK) {
        start(e);
        run(e, max_insns);
        o->insns = e->c.insns;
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
    if (rc == QS_RC_OK && (o->layers || wrote_much(e))) {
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
