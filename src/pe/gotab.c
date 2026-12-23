/* See qs/gotab.h (SPEC D54). */
#include "qs/gotab.h"

#include <string.h>

static uint64_t rd(qs_buf f, uint64_t o, uint32_t n) { /* the caller checked o + n <= f.len */
    uint64_t v = 0;
    memcpy(&v, f.ptr + o, n);
    return v;
}
static int word(qs_buf f, const qs_go_table *t, uint32_t i, uint64_t *v) { /* header word i behind the 8 fixed bytes */
    uint64_t o = t->at + 8 + (uint64_t)i * t->w;
    if (o > t->end || t->end - o < t->w) return 0;
    *v = rd(f, o, t->w);
    return 1;
}
static int part(qs_buf f, const qs_go_table *t, uint32_t i, uint64_t *off) { /* word i is an offset from the header */
    uint64_t v;
    if (!word(f, t, i, &v) || v >= t->end - t->at) return 0;
    *off = t->at + v;
    return 1;
}

/* Newer Go leaves the text address out of the header. runtime.firstmoduledata has it: it starts with the addresses
 * of this table and of its names; word 20 is minpc, word 22 text. */
static void find_text(qs_buf f, const qs_pe *pe, qs_go_table *t, uint64_t va, uint64_t entry0) {
    uint64_t names = va + (t->names - t->at);
    for (uint32_t s = 0; s < pe->num_sections; s++) {
        const qs_pe_section *x = &pe->sections[s];
        for (uint64_t o = 0; x->backed >= 23u * t->w && o <= x->backed - 23u * t->w; o += t->w) {
            uint64_t p = x->file_lo + o;
            if (rd(f, p, t->w) != va || rd(f, p + t->w, t->w) != names) continue;
            uint64_t minpc = rd(f, p + 20u * t->w, t->w), text = rd(f, p + 22u * t->w, t->w);
            if (text + entry0 != minpc || text < pe->image_base) continue;
            t->text = text - pe->image_base, t->have_text = 1;
            return;
        }
    }
}

static int open_at(qs_buf f, const qs_pe *pe, uint64_t at, uint64_t end, uint64_t rva, qs_go_table *t) {
    uint32_t magic = (uint32_t)rd(f, at, 4);
    uint64_t n, text = 0;
    memset(t, 0, sizeof *t);
    t->w = qs_pe_is32(pe) ? 4 : 8, t->at = at, t->end = end;
    t->version = magic == 0xFFFFFFFBu ? 12 : magic == 0xFFFFFFFAu ? 116 : magic == 0xFFFFFFF0u ? 118 : 120;
    if (!word(f, t, 0, &n) || n == 0 || n > QS_GO_MAX_FUNCS) return 0;
    t->n = (uint32_t)n;
    if (t->version == 12) {
        t->names = t->funcdata = at, t->functab = at + 8 + t->w, t->have_text = 1;
    } else if (t->version == 116) {
        if (!part(f, t, 2, &t->names) || !part(f, t, 6, &t->functab)) return 0;
        t->funcdata = t->functab, t->have_text = 1;
    } else {
        if (!part(f, t, 3, &t->names) || !part(f, t, 7, &t->functab) || !word(f, t, 2, &text)) return 0;
        t->funcdata = t->functab;
    }
    uint32_t fs = t->version >= 118 ? 4 : t->w;
    if (t->functab > end || (end - t->functab) / (2 * fs) < n) return 0;
    if (t->version >= 118) {
        if (text >= pe->image_base && text != 0) t->text = text - pe->image_base, t->have_text = 1;
        else if (text == 0) find_text(f, pe, t, pe->image_base + rva, rd(f, t->functab, 4));
    }
    char name[QS_GO_MAX_NAME];
    uint64_t o;
    uint32_t r;
    return qs_go_func(f, pe, t, 0, name, &o, &r) && qs_go_func(f, pe, t, t->n - 1, name, &o, &r);
}

int qs_go_find(qs_buf f, const qs_pe *pe, qs_go_table *t) {
    const uint8_t w = qs_pe_is32(pe) ? 4 : 8;
    if (pe->outcome > QS_PE_VALID_EMPTY) return 0;
    for (uint32_t s = 0; s < pe->num_sections; s++) {
        const qs_pe_section *x = &pe->sections[s];
        for (uint64_t o = 0; x->backed >= 16 && o <= x->backed - 16u; o += 4) {
            const uint8_t *p = f.ptr + x->file_lo + o;
            if (p[1] != 0xFF || p[4] || p[5] || p[6] != 1 || p[7] != w || p[2] != 0xFF || p[3] != 0xFF) continue;
            if (p[0] != 0xF1 && p[0] != 0xF0 && p[0] != 0xFA && p[0] != 0xFB) continue;
            if (open_at(f, pe, x->file_lo + o, (uint64_t)x->file_lo + x->backed, x->va + o, t)) return 1;
        }
    }
    memset(t, 0, sizeof *t);
    return 0;
}

int qs_go_func(qs_buf f, const qs_pe *pe, const qs_go_table *t, uint32_t i, char name[QS_GO_MAX_NAME], uint64_t *name_off, uint32_t *rva) {
    uint32_t fs = t->version >= 118 ? 4 : t->w, skip = t->version >= 118 ? 4 : t->w;
    if (i >= t->n) return 0;
    uint64_t e = t->functab + (uint64_t)i * 2 * fs; /* inside: checked when the table was opened */
    uint64_t pc = rd(f, e, fs), off = rd(f, e + fs, fs);
    if (off > t->end - t->funcdata || t->end - t->funcdata - off < skip + 4u) return 0;
    uint64_t no = rd(f, t->funcdata + off + skip, 4);
    if (no >= t->end - t->names) return 0;
    *name_off = t->names + no;
    uint32_t n = 0, depth = 0;
    uint64_t q = *name_off;
    for (;; q++) {
        if (q >= t->end || q - *name_off >= 4 * QS_GO_MAX_NAME) return 0;
        uint8_t c = f.ptr[q];
        if (c == 0) break;
        if (c == '[') depth++;
        if (depth == 0) {
            if (n + 1 >= QS_GO_MAX_NAME) return 0;
            name[n++] = (char)c;
        }
        if (c == ']' && depth) depth--;
    }
    name[n] = 0;
    uint64_t r = t->version >= 118 ? t->text + pc : pc - pe->image_base;
    *rva = t->have_text && r < pe->size_of_image ? (uint32_t)r : 0;
    return n != 0;
}
