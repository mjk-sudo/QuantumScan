/* Guard-page buffers for memory-safety tests (SPEC §10, PROJECT_RULES.md MASM rules).
 *
 * Layout: [NOACCESS page][data pages][NOACCESS page]
 *   qs_gp_trailing(r, len): buffer whose LAST byte is the last byte before the
 *       trailing guard page, so any over-read by even one byte faults.
 *   qs_gp_leading(r, len):  buffer whose FIRST byte is the first byte after the
 *       leading guard page, so any under-read faults.
 *
 * Alignment note: a buffer can't be flush against a page boundary AND have an
 * arbitrary start alignment. In trailing mode the start address is
 * (page_end - len), so sweeping len over 0..N also sweeps every start residue
 * mod 64. Leading mode is always page-aligned. Tests sweep both modes over
 * every length, and qs_gp_trailing_gap() adds an explicit start-alignment sweep
 * with a small gap before the guard.
 */
#ifndef QS_GUARDPAGE_H
#define QS_GUARDPAGE_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

typedef struct qs_gp_region {
    uint8_t *base;      /* start of the leading guard page */
    uint8_t *data;      /* first data byte */
    size_t data_size;   /* data pages * page size */
    size_t page;
} qs_gp_region;

/* Returns 0 on success. data_bytes is rounded up to whole pages. */
static int qs_gp_alloc(size_t data_bytes, qs_gp_region *r) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t page = si.dwPageSize;
    size_t pages = (data_bytes + page - 1) / page;
    if (pages == 0) pages = 1;
    size_t total = (pages + 2) * page;
    uint8_t *base = (uint8_t *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return -1;
    DWORD old;
    if (!VirtualProtect(base, page, PAGE_NOACCESS, &old) ||
        !VirtualProtect(base + (pages + 1) * page, page, PAGE_NOACCESS, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return -1;
    }
    r->base = base;
    r->data = base + page;
    r->data_size = pages * page;
    r->page = page;
    return 0;
}

static void qs_gp_free(qs_gp_region *r) {
    if (r->base) VirtualFree(r->base, 0, MEM_RELEASE);
    r->base = r->data = NULL;
}

/* Buffer of len bytes ending exactly at the trailing guard page (len <= data_size). */
static uint8_t *qs_gp_trailing(const qs_gp_region *r, size_t len) {
    return r->data + r->data_size - len;
}

/* Buffer ending `gap` bytes before the trailing guard: used to sweep start alignment. */
static uint8_t *qs_gp_trailing_gap(const qs_gp_region *r, size_t len, size_t gap) {
    return r->data + r->data_size - len - gap;
}

/* Buffer starting exactly at the end of the leading guard page. */
static uint8_t *qs_gp_leading(const qs_gp_region *r) { return r->data; }

/* 1 if reading *p raises an access violation, else 0. Proves the guard is live. */
static int qs_gp_read_faults(const volatile uint8_t *p) {
    int faulted = 0;
    __try {
        volatile uint8_t x = *p;
        (void)x;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER
                                                                  : EXCEPTION_CONTINUE_SEARCH) {
        faulted = 1;
    }
    return faulted;
}

#endif /* QS_GUARDPAGE_H */
