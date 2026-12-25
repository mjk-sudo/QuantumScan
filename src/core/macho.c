/* Mach-O files (SPEC D77); contract and sources: include/qs/macho.h. */
#include "qs/macho.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { LC_SEGMENT = 1, LC_SYMTAB = 2, LC_SEGMENT_64 = 0x19, LC_CODE_SIGNATURE = 0x1D, LC_ENCRYPTION_INFO = 0x21, LC_FUNCTION_STARTS = 0x26, LC_ENCRYPTION_INFO_64 = 0x2C };
#define LC_MAIN 0x80000028u
enum { N_EXT = 1, N_TYPE = 0x0E, N_PEXT = 0x10, N_SECT = 0xE, N_STAB = 0xE0, S_ZEROFILL = 1, S_GB_ZEROFILL = 0xC, S_THREAD_LOCAL_ZEROFILL = 0x12 };
#define S_ATTR_INSTRUCTIONS 0x80000400u /* PURE or SOME */
#define MAX_SYMBOLS 2000000u
#define MAX_NAME 128u

static uint64_t rd(const uint8_t *p, int n) {
    uint64_t v = 0;
    while (n--) v = v << 8 | p[n];
    return v;
}
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

const char *qs_macho_cpu_name(uint32_t cpu) {
    switch (cpu) {
    case 7: return "i386";
    case QS_MACHO_CPU_X86_64: return "x86_64";
    case 12: return "arm";
    case QS_MACHO_CPU_ARM64: return "arm64";
    case 18: return "ppc";
    case 0x01000012: return "ppc64";
    default: return "other";
    }
}

int qs_macho_starts(const uint8_t *p, uint64_t n) {
    if (n < 4) return 0;
    uint32_t a = (uint32_t)rd(p, 4), b = be32(p);
    return a == 0xFEEDFACEu || a == 0xFEEDFACFu || b == 0xFEEDFACEu || b == 0xFEEDFACFu;
}

static int no_bytes(uint32_t flags) {
    uint32_t t = flags & 0xFF;
    return t == S_ZEROFILL || t == S_GB_ZEROFILL || t == S_THREAD_LOCAL_ZEROFILL;
}

static void segment(qs_buf f, qs_macho *m, const uint8_t *c, uint32_t len, int w, int *based) {
    const uint32_t head = w ? 72 : 56, each = w ? 80 : 68;
    if (len < head) { m->partial = 1; return; }
    uint64_t va = w ? rd(c + 24, 8) : rd(c + 24, 4), off = w ? rd(c + 40, 8) : rd(c + 32, 4), fs = w ? rd(c + 48, 8) : rd(c + 36, 4);
    uint32_t prot = (uint32_t)rd(c + (w ? 60 : 44), 4), n = (uint32_t)rd(c + (w ? 64 : 48), 4);
    if (!*based && off == 0 && fs) m->base = va, *based = 1; /* __TEXT; in object files the only segment starts behind the headers */
    if (n > (len - head) / each) n = (len - head) / each, m->partial = 1;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *s = c + head + (size_t)i * each;
        if (m->n_sections == QS_MACHO_MAX_SECTIONS) { m->partial = 1; return; }
        qs_macho_section *x = &m->s[m->n_sections++];
        x->addr = w ? rd(s + 32, 8) : rd(s + 32, 4), x->size = w ? rd(s + 40, 8) : rd(s + 36, 4);
        x->off = rd(s + (w ? 48 : 40), 4), x->flags = (uint32_t)rd(s + (w ? 64 : 56), 4), x->prot = prot;
        memcpy(x->name, s, 16), x->name[16] = 0;
        if (!no_bytes(x->flags) && !qs_range_ok(f.len, x->off, x->size)) m->partial = 1, x->flags = S_ZEROFILL; /* its number stays taken */
    }
}

qs_macho_status qs_macho_parse(qs_buf f, qs_macho *m) {
    memset(m, 0, sizeof *m);
    if (!f.ptr || !qs_macho_starts(f.ptr, f.len)) return QS_MACHO_NO;
    uint32_t magic = (uint32_t)rd(f.ptr, 4);
    int w = magic == 0xFEEDFACFu, based = 0;
    if ((!w && magic != 0xFEEDFACEu) || f.len < 32) return QS_MACHO_UNSUPPORTED;
    m->is64 = w, m->cpu = (uint32_t)rd(f.ptr + 4, 4), m->type = (uint32_t)rd(f.ptr + 12, 4);
    uint32_t n = (uint32_t)rd(f.ptr + 16, 4), size = (uint32_t)rd(f.ptr + 20, 4);
    uint64_t o = w ? 32 : 28, end = o + size;
    if (end > f.len) end = f.len, m->partial = 1;
    for (; n; n--) {
        if (end - o < 8) { m->partial = 1; break; }
        const uint8_t *c = f.ptr + o;
        uint32_t cmd = (uint32_t)rd(c, 4), len = (uint32_t)rd(c + 4, 4);
        if (len < 8 || len > end - o) { m->partial = 1; break; }
        if (cmd == (uint32_t)(w ? LC_SEGMENT_64 : LC_SEGMENT)) segment(f, m, c, len, w, &based);
        else if (cmd == LC_SYMTAB && len >= 24 && !m->has_symbols) {
            uint64_t so = rd(c + 8, 4), ns = rd(c + 12, 4), to = rd(c + 16, 4), tn = rd(c + 20, 4);
            m->has_symbols = 1;
            if (!qs_range_ok(f.len, so, ns * (w ? 16u : 12u)) || !qs_range_ok(f.len, to, tn)) m->partial = 1;
            else {
                if (ns > MAX_SYMBOLS) ns = MAX_SYMBOLS, m->partial = 1;
                m->sym_off = so, m->n_sym = (uint32_t)ns, m->str_off = to, m->str_len = tn;
            }
        } else if ((cmd == LC_FUNCTION_STARTS || cmd == LC_CODE_SIGNATURE) && len >= 16) {
            uint64_t a = rd(c + 8, 4), b = rd(c + 12, 4);
            if (!qs_range_ok(f.len, a, b)) m->partial = 1;
            else if (cmd == LC_FUNCTION_STARTS) m->starts_off = a, m->starts_len = b;
            else m->sig_off = a, m->sig_len = b;
        } else if (cmd == LC_MAIN && len >= 24) m->entry = rd(c + 8, 8);
        else if ((cmd == LC_ENCRYPTION_INFO || cmd == LC_ENCRYPTION_INFO_64) && len >= 20 && rd(c + 16, 4)) m->encrypted = 1; /* App Store */
        o += len;
    }
    if (!based && m->n_sections) { /* object file: its addresses start at 0 */
        m->base = UINT64_MAX;
        for (uint32_t i = 0; i < m->n_sections; i++) if (m->s[i].addr < m->base) m->base = m->s[i].addr;
    }
    for (uint32_t i = 0; i < m->n_sym; i++) {
        const uint8_t *s;
        uint32_t len;
        uint64_t off, addr;
        int g, k = qs_macho_symbol(f, m, i, &s, &len, &off, &addr, &g);
        m->n_named += k == 1, m->n_wanted += k == 2;
    }
    return QS_MACHO_OK;
}

int qs_macho_symbol(qs_buf f, const qs_macho *m, uint32_t i, const uint8_t **name, uint32_t *len, uint64_t *off, uint64_t *addr, int *global) {
    if (i >= m->n_sym) return 0;
    *off = m->sym_off + (uint64_t)i * (m->is64 ? 16u : 12u);
    const uint8_t *s = f.ptr + *off;
    uint32_t nm = (uint32_t)rd(s, 4);
    uint8_t type = s[4], sect = s[5];
    *addr = m->is64 ? rd(s + 8, 8) : rd(s + 8, 4);
    int wanted = (type & N_TYPE) == 0 && (type & N_EXT) && !*addr; /* with a value it is a common variable */
    if (type & N_STAB) return 0;
    if (!wanted && ((type & N_TYPE) != N_SECT || !sect || sect > m->n_sections || !(m->s[sect - 1].flags & S_ATTR_INSTRUCTIONS))) return 0;
    if (!nm || nm >= m->str_len) return 0;
    const uint8_t *p = f.ptr + m->str_off + nm;
    uint64_t room = m->str_len - nm;
    const uint8_t *z = (const uint8_t *)memchr(p, 0, (size_t)(room > MAX_NAME + 2 ? MAX_NAME + 2 : room));
    if (z && z - p > 1 && *p == '_') p++;
    if (!z || z == p || z - p > (ptrdiff_t)MAX_NAME) return 0;
    *name = p, *len = (uint32_t)(z - p), *global = (type & N_EXT) && !(type & N_PEXT);
    return wanted ? 2 : 1;
}

static int by_va(const void *a, const void *b) {
    const qs_pe_section *x = (const qs_pe_section *)a, *y = (const qs_pe_section *)b;
    return x->va != y->va ? (x->va < y->va ? -1 : 1) : 0;
}

int qs_macho_layout(qs_buf f, const qs_macho *m, qs_pe *pe) {
    memset(pe, 0, sizeof *pe);
    int code = 0;
    for (uint32_t i = 0; i < m->n_sections; i++) {
        const qs_macho_section *s = &m->s[i];
        if (!s->size || no_bytes(s->flags)) continue;
        if (pe->num_sections == QS_PE_MAX_SECTIONS || s->addr < m->base) return 0;
        uint64_t rva = s->addr - m->base;
        if (rva > 0xFFFF0000u || s->size > 0xFFFF0000u - rva) return 0;
        qs_pe_section *x = &pe->sections[pe->num_sections++];
        x->va = (uint32_t)rva, x->vsize = x->vext = x->backed = x->raw_size = (uint32_t)s->size, x->file_lo = s->off;
        int run = (s->flags & S_ATTR_INSTRUCTIONS) != 0;
        x->characteristics = 0x40000000u | (run ? 0x20000000u : 0) | (s->prot & 2 && !run ? 0x80000000u : 0);
        code |= run;
    }
    if (!code) return 0;
    qsort(pe->sections, pe->num_sections, sizeof *pe->sections, by_va);
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *x = &pe->sections[i];
        if (i && x->va < pe->size_of_image) return 0; /* sections that overlap */
        pe->size_of_image = x->va + x->vext;
        if (m->entry >= x->file_lo && m->entry - x->file_lo < x->backed && (x->characteristics & 0x20000000u) && m->entry)
            pe->entry_rva = x->va + (uint32_t)(m->entry - x->file_lo);
    }
    pe->outcome = QS_PE_VALID, pe->magic = 0x20B, pe->image_base = m->base;
    pe->machine = m->cpu == QS_MACHO_CPU_ARM64 ? QS_PE_MACHINE_ARM64 : QS_PE_MACHINE_AMD64;
    pe->file_len = pe->overlay_offset = f.len;
    return 1;
}

int qs_macho_universal(const uint8_t *p, uint64_t n) { /* a Java class file has its version (45 or more) where the number of parts is */
    return n >= 8 && be32(p) == 0xCAFEBABEu && be32(p + 4) >= 1 && be32(p + 4) < 20;
}

qs_rc qs_macho_universal_open(qs_buf f, qs_zip *z) {
    memset(z, 0, sizeof *z);
    z->format = QS_AF_UNIVERSAL;
    uint32_t n = be32(f.ptr + 4);
    z->e = (qs_zip_entry *)calloc(n, sizeof *z->e);
    z->names = (uint8_t *)calloc(n, 24);
    if (!z->e || !z->names) { qs_zip_free(z); return QS_RC_NO_MEMORY; }
    for (uint32_t i = 0; i < n; i++) {
        if (!qs_range_ok(f.len, 8 + (uint64_t)i * 20, 20)) { z->damaged = 1; break; }
        const uint8_t *a = f.ptr + 8 + (size_t)i * 20;
        uint32_t cpu = be32(a), sub = be32(a + 4) & 0xFFFFFF, off = be32(a + 8), size = be32(a + 12);
        if (!qs_range_ok(f.len, off, size) || off < 8 + (uint64_t)n * 20) { z->damaged = 1; continue; }
        qs_zip_entry *t = &z->e[z->n];
        char *nm = (char *)z->names + (size_t)z->n * 24;
        int l = cpu == QS_MACHO_CPU_ARM64 && sub == 2 ? snprintf(nm, 24, "arm64e") : snprintf(nm, 24, "%s", qs_macho_cpu_name(cpu));
        for (uint32_t k = 0; k < z->n; k++) /* two parts for one kind of processor */
            if (strcmp((char *)z->names + (size_t)k * 24, nm) == 0) { l = snprintf(nm, 24, "%s-%u", qs_macho_cpu_name(cpu), i); break; }
        t->name_off = (uint64_t)z->n * 24, t->name_len = (uint16_t)l, t->data_off = off, t->csize = t->usize = size;
        z->n++;
        qs_zip_count(z, t, size ? qs_zip_kind_of(f.ptr + off, size < 512 ? size : 512, size, (const uint8_t *)nm, (uint32_t)l) : QS_ZK_OTHER);
    }
    return QS_RC_OK;
}
