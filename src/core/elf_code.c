/* Code of x86-64 ELF files (SPEC D69); contract: include/qs/elf_code.h. */
#include "qs/elf_code.h"

#include <stdlib.h>
#include <string.h>

enum { EM_X86_64 = 62, PT_LOAD = 1, PT_GNU_EH_FRAME = 0x6474E550, PF_X = 1, PF_W = 2, STT_FUNC = 2, STT_GNU_IFUNC = 10 };
#define MAX_FUNCTIONS 2000000u

static uint64_t rd(const uint8_t *p, int n) {
    uint64_t v = 0;
    while (n--) v = v << 8 | p[n];
    return v;
}
static int32_t rds32(const uint8_t *p) { return (int32_t)(uint32_t)rd(p, 4); }

/* the file bytes of [rva, rva + n), or NULL */
static const uint8_t *at(qs_buf f, const qs_pe *pe, uint64_t rva, uint64_t n) {
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (rva >= s->va && rva - s->va <= s->backed && n <= s->backed - (rva - s->va)) return f.ptr + s->file_lo + (rva - s->va);
    }
    return NULL;
}

static const qs_pe_section *exec_at(const qs_pe *pe, uint64_t rva) {
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if ((s->characteristics & 0x20000000u) && rva >= s->va && rva - s->va < s->backed) return s;
    }
    return NULL;
}

static int layout(qs_buf f, qs_pe *pe) {
    memset(pe, 0, sizeof *pe);
    uint64_t entry = rd(f.ptr + 24, 8), po = rd(f.ptr + 32, 8);
    uint32_t es = (uint32_t)rd(f.ptr + 54, 2), n = (uint32_t)rd(f.ptr + 56, 2);
    if (es != 56 || !n || !qs_range_ok(f.len, po, (uint64_t)n * 56)) return 0;
    int code = 0, first = 1;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *p = f.ptr + po + (size_t)i * 56;
        if (rd(p, 4) != PT_LOAD) continue;
        uint32_t fl = (uint32_t)rd(p + 4, 4);
        uint64_t off = rd(p + 8, 8), va = rd(p + 16, 8), fs = rd(p + 32, 8), ms = rd(p + 40, 8);
        if (!ms) continue;
        if (first) pe->image_base = va & ~UINT64_C(0xFFF), first = 0;
        if (pe->num_sections == QS_PE_MAX_SECTIONS || va < pe->image_base || fs > ms || !qs_range_ok(f.len, off, fs)) return 0;
        uint64_t rva = va - pe->image_base;
        if (rva > 0xFFFF0000u || ms > 0xFFFF0000u - rva || rva < pe->size_of_image) return 0; /* the loader wants ascending segments */
        qs_pe_section *s = &pe->sections[pe->num_sections++];
        s->va = (uint32_t)rva, s->vsize = s->vext = (uint32_t)ms, s->backed = s->raw_size = (uint32_t)fs, s->file_lo = off;
        s->characteristics = 0x40000000u | (fl & PF_X ? 0x20000000u : 0) | (fl & PF_W ? 0x80000000u : 0);
        pe->size_of_image = (uint32_t)(rva + ms);
        code |= (fl & PF_X) && fs;
    }
    if (!code) return 0;
    pe->outcome = QS_PE_VALID, pe->machine = QS_PE_MACHINE_AMD64, pe->magic = 0x20B;
    pe->file_len = pe->overlay_offset = f.len;
    if (entry >= pe->image_base && exec_at(pe, entry - pe->image_base)) pe->entry_rva = (uint32_t)(entry - pe->image_base);
    return 1;
}

static int by_begin(const void *a, const void *b) {
    const qs_rf_entry *x = (const qs_rf_entry *)a, *y = (const qs_rf_entry *)b;
    if (x->begin != y->begin) return x->begin < y->begin ? -1 : 1;
    return x->end == y->end ? 0 : x->end > y->end ? -1 : 1; /* the longest first: that one stays */
}

/* .eh_frame_hdr: version 1, table of 4-byte offsets from the header itself (encodings 0x03 and 0x3B, what the GNU, LLVM and Go linkers write) */
static uint32_t unwind_table(qs_buf f, const qs_pe *pe, uint64_t *hdr_rva) {
    uint64_t po = rd(f.ptr + 32, 8);
    uint32_t n = (uint32_t)rd(f.ptr + 56, 2);
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *p = f.ptr + po + (size_t)i * 56;
        if (rd(p, 4) != PT_GNU_EH_FRAME) continue;
        uint64_t va = rd(p + 16, 8);
        const uint8_t *h = va >= pe->image_base ? at(f, pe, va - pe->image_base, 12) : NULL;
        if (!h || h[0] != 1 || (h[1] & 15) != 0x0B || h[2] != 0x03 || h[3] != 0x3B) return 0;
        uint32_t c = (uint32_t)rd(h + 8, 4);
        *hdr_rva = va - pe->image_base;
        if (c > MAX_FUNCTIONS || !at(f, pe, *hdr_rva + 12, (uint64_t)c * 8)) return 0;
        return c;
    }
    return 0;
}

int qs_elf_code_open(qs_buf f, const qs_elf *e, qs_pe *pe, qs_elf_code *c) {
    memset(c, 0, sizeof *c);
    if (!e->is64 || e->machine != EM_X86_64 || !layout(f, pe)) return 0;
    uint64_t hdr = 0;
    uint32_t nu = unwind_table(f, pe, &hdr);
    size_t cap = (size_t)nu + e->dyn.n + e->sym.n + 1;
    qs_rf_entry *v = (qs_rf_entry *)calloc(cap, sizeof *v);
    c->roots = (uint32_t *)malloc(((size_t)e->dyn.n + 1) * sizeof *c->roots);
    c->funcs.v = v;
    if (!v || !c->roots) { qs_elf_code_free(c); return -1; }
    size_t n = 0;
    const uint8_t *t = nu ? at(f, pe, hdr + 12, (uint64_t)nu * 8) : NULL;
    for (uint32_t i = 0; i < nu; i++) {
        int64_t b = (int64_t)hdr + rds32(t + (size_t)i * 8), d = (int64_t)hdr + rds32(t + (size_t)i * 8 + 4);
        const qs_pe_section *s = b > 0 ? exec_at(pe, (uint64_t)b) : NULL;
        if (!s) continue;
        uint64_t end = 0;
        const uint8_t *q = d > 0 ? at(f, pe, (uint64_t)d, 16) : NULL;
        if (q && d + 8 + rds32(q + 8) == b) end = (uint64_t)b + rd(q + 12, 4); /* the usual 4-byte relative form, confirmed by the start */
        if (end <= (uint64_t)b || end > (uint64_t)s->va + s->backed) end = (uint64_t)b + 1;
        v[n].begin = (uint32_t)b, v[n].end = (uint32_t)end, v[n].status = QS_TBL_ANALYZED, n++;
    }
    c->unwind_table = n > 0;
    for (int k = 0; k < 2; k++) {
        const qs_elf_table *tb = k ? &e->sym : &e->dyn;
        for (uint32_t i = 0; i < tb->n; i++) {
            const uint8_t *s = f.ptr + tb->off + (size_t)i * 24;
            uint8_t type = s[4] & 15;
            uint64_t a = rd(s + 8, 8), z = rd(s + 16, 8);
            if ((type != STT_FUNC && type != STT_GNU_IFUNC) || !rd(s + 6, 2) || a < pe->image_base) continue;
            const qs_pe_section *x = exec_at(pe, a -= pe->image_base);
            if (!x) continue;
            uint64_t room = (uint64_t)x->va + x->backed - a;
            v[n].begin = (uint32_t)a, v[n].end = (uint32_t)(a + (z && z <= room ? z : 1)), v[n].status = QS_TBL_ANALYZED, n++;
            if (!k) c->roots[c->n_roots++] = (uint32_t)a;
        }
    }
    if (n > 1) qsort(v, n, sizeof *v, by_begin);
    size_t u = 0;
    for (size_t i = 0; i < n; i++)
        if (!u || v[u - 1].begin != v[i].begin) v[u++] = v[i];
    c->funcs.n = (uint32_t)u;
    c->funcs.info.status = QS_TBL_ANALYZED;
    return 1;
}

void qs_elf_code_free(qs_elf_code *c) {
    free(c->funcs.v), free(c->roots);
    memset(c, 0, sizeof *c);
}
