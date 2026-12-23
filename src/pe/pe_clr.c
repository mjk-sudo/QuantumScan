/* .NET metadata reader; contract and sources: include/qs/pe_clr.h. Every offset is computed in
 * 64 bits and checked against the file-backed bytes of the metadata directory before a read. */
#include "qs/pe_clr.h"

#include <string.h>

#define DIR_CLR 14u              /* IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (sources.md section 1) */
#define CLI_HEADER 72u           /* II.25.3.3 */
#define META_SIGNATURE 0x424A5342u
#define MAX_STREAMS 64u          /* ours: the standard defines five */

static uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const uint8_t *p) { return rd16(p) | rd16(p + 2) << 16; }

static qs_rc done(qs_pe_clr *o, qs_tbl_status st, qs_tbl_reason why) {
    o->info.status = (uint8_t)st;
    o->info.reason = (uint16_t)why;
    if (st != QS_TBL_ANALYZED) o->rows = 0;
    return QS_RC_OK;
}

/* SPEC D46: where the TypeDef, MethodDef and MemberRef rows are; base: file offset of #~, p: the end of the
 * TypeRef rows in it. II.24.2.6: an index takes 2 bytes when every table it can point into has fewer rows
 * than 2^(16 - tag bits). 0: an undefined table (03, 05, 07 exist only in "#-" streams) or rows past the end. */
static uint32_t idx(uint32_t rows, uint32_t tag_bits) { return rows < (1u << (16 - tag_bits)) ? 2 : 4; }
static uint32_t most(uint32_t a, uint32_t b) { return a > b ? a : b; }
static int code_tables(qs_pe_clr *o, const uint32_t rows[64], uint32_t heaps, uint64_t base, uint64_t p, uint32_t t_len) {
    uint32_t str = o->str_size, blob = heaps & 4 ? 4 : 2;
    uint32_t tdor = idx(most(most(rows[0x02], rows[0x01]), rows[0x1B]), 2); /* TypeDefOrRef: TypeDef, TypeRef, TypeSpec */
    uint32_t parent = idx(most(most(most(rows[0x02], rows[0x01]), most(rows[0x1A], rows[0x06])), rows[0x1B]), 3); /* + ModuleRef, MethodDef */
    if (rows[0x03] || rows[0x05] || rows[0x07]) return 0;
    const uint32_t size[11] = {0, 0, 4 + 2 * str + tdor + idx(rows[0x04], 0) + idx(rows[0x06], 0), 0, 2 + str + blob, 0,
                               8 + str + blob + idx(rows[0x08], 0), 0, 4 + str, idx(rows[0x02], 0) + tdor, parent + str + blob};
    uint64_t at[11];
    for (uint32_t i = 2; i <= 0x0A; i++) {
        at[i] = base + p;
        p += (uint64_t)rows[i] * size[i];
    }
    if (p > t_len) return 0;
    o->blob_size = (uint8_t)blob, o->method_idx = (uint8_t)idx(rows[0x06], 0), o->parent_size = (uint8_t)parent;
    o->typedefs = rows[0x02], o->typedef_size = size[0x02], o->typedef_off = at[0x02];
    o->methods = rows[0x06], o->method_size = size[0x06], o->method_off = at[0x06];
    o->members = rows[0x0A], o->member_size = size[0x0A], o->member_off = at[0x0A];
    return 1;
}

qs_rc qs_pe_clr_parse(qs_buf f, const qs_pe *pe, qs_pe_clr *o) {
    if (!o) return QS_RC_BAD_ARG;
    memset(o, 0, sizeof *o);
    if (!pe || !f.ptr || (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY)) return QS_RC_BAD_ARG;
    if (pe->num_dirs <= DIR_CLR || (pe->dirs[DIR_CLR].va == 0 && pe->dirs[DIR_CLR].size == 0))
        return done(o, QS_TBL_ABSENT, QS_TR_NONE);
    o->info.dir_rva = pe->dirs[DIR_CLR].va;
    o->info.dir_size = pe->dirs[DIR_CLR].size;
    uint64_t cli, md;
    if (qs_pe_rva_span(pe, o->info.dir_rva, CLI_HEADER, &cli) != QS_RC_OK)
        return done(o, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED);
    uint32_t md_rva = rd32(f.ptr + cli + 8), md_len = rd32(f.ptr + cli + 12);
    o->cli_flags = rd32(f.ptr + cli + 16);
    if (md_len < 20 || qs_pe_rva_span(pe, md_rva, md_len, &md) != QS_RC_OK)
        return done(o, QS_TBL_MALFORMED, QS_TR_DIR_UNMAPPED);
    const uint8_t *m = f.ptr + md; /* md_len file-backed bytes */

    if (rd32(m) != META_SIGNATURE) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
    uint64_t at = 16u + (uint64_t)rd32(m + 12); /* the version string's length includes its padding */
    if (at + 4 > md_len) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
    uint32_t n = rd16(m + at + 2);
    if (n > MAX_STREAMS) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
    at += 4;
    uint32_t t_off = 0, t_len = 0, s_off = 0, s_len = 0, have_t = 0, have_s = 0, heap2 = 1;
    for (uint32_t i = 0; i < n; i++) {
        if (at + 8 > md_len) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
        uint32_t off = rd32(m + at), len = rd32(m + at + 4), k = 0;
        const char *name = (const char *)m + at + 8;
        while (at + 8 + k < md_len && k < 32 && name[k]) k++;
        if (at + 8 + k >= md_len || k == 32) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
        at += 8 + ((uint64_t)k / 4 + 1) * 4; /* NUL-terminated, padded to 4 bytes */
        if (strcmp(name, "#-") == 0) return done(o, QS_TBL_UNSUPPORTED, QS_TR_CLR_UNKNOWN_LAYOUT);
        int is_t = strcmp(name, "#~") == 0, is_s = strcmp(name, "#Strings") == 0;
        if (!is_t && !is_s) { /* SPEC D46: a bad or second #Blob or #US only stops the reading of method bodies */
            int is_b = strcmp(name, "#Blob") == 0, is_u = strcmp(name, "#US") == 0;
            if (!is_b && !is_u) continue;
            uint32_t *l = is_b ? &o->blob_len : &o->us_len;
            if (off > md_len || len > md_len - off || *l) { heap2 = 0; continue; }
            *l = len;
            if (is_b) o->blob_off = md + off;
            else o->us_off = md + off;
            continue;
        }
        if (off > md_len || len > md_len - off || (is_t ? have_t : have_s)) /* each kind at most once */
            return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_ROOT);
        if (is_t) t_off = off, t_len = len, have_t = 1;
        else s_off = off, s_len = len, have_s = 1;
    }
    if (!have_t || t_len < 24) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES);
    const uint8_t *t = m + t_off;
    uint32_t heaps = t[6];
    if (heaps & ~7u) return done(o, QS_TBL_UNSUPPORTED, QS_TR_CLR_UNKNOWN_LAYOUT); /* only bits 0-2 are defined */
    uint64_t valid = rd32(t + 8) | (uint64_t)rd32(t + 12) << 32, p = 24;
    uint32_t rows[64] = {0};
    for (uint32_t i = 0; i < 64; i++) {
        if (!(valid >> i & 1)) continue;
        if (p + 4 > t_len) return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES);
        rows[i] = rd32(t + p);
        p += 4;
    }
    uint32_t str = heaps & 1 ? 4 : 2, guid = heaps & 2 ? 4 : 2;
    /* ResolutionScope: 2 tag bits over Module 00, ModuleRef 1A, AssemblyRef 23, TypeRef 01 */
    uint32_t mx = rows[0x00];
    if (rows[0x1A] > mx) mx = rows[0x1A];
    if (rows[0x23] > mx) mx = rows[0x23];
    if (rows[0x01] > mx) mx = rows[0x01];
    o->scope_size = mx < (1u << 14) ? 2 : 4;
    o->str_size = str;
    o->row_size = o->scope_size + 2 * str;
    uint64_t first = p + (uint64_t)rows[0] * (2u + str + 3u * guid); /* Module rows come before */
    if (first > t_len || (uint64_t)rows[1] * o->row_size > t_len - first)
        return done(o, QS_TBL_MALFORMED, QS_TR_CLR_BAD_TABLES);
    o->rows = rows[1];
    o->rows_off = md + t_off + first;
    o->str_off = md + s_off;
    o->str_len = s_len;
    o->code_ok = (uint8_t)(heap2 && code_tables(o, rows, heaps, md + t_off, first + (uint64_t)rows[1] * o->row_size, t_len));
    if (o->rows > QS_CLR_MAX_TYPEREFS) {
        o->rows = QS_CLR_MAX_TYPEREFS;
        o->info.status = QS_TBL_PARTIAL;
        o->info.reason = QS_TR_BUDGET_EXHAUSTED;
        return QS_RC_OK;
    }
    return done(o, QS_TBL_ANALYZED, QS_TR_NONE);
}

static uint16_t heap_string(qs_buf f, const qs_pe_clr *c, uint32_t idx, uint64_t *off) {
    *off = 0;
    if (idx >= c->str_len) return QS_CLR_BAD_NAME;
    *off = c->str_off + idx;
    uint32_t max = c->str_len - idx, k = 0;
    if (max > QS_CLR_MAX_NAME + 1u) max = QS_CLR_MAX_NAME + 1u;
    while (k < max && f.ptr[*off + k]) k++;
    return k == max ? (uint16_t)QS_CLR_BAD_NAME : (uint16_t)k;
}

void qs_pe_clr_row(qs_buf f, const qs_pe_clr *c, uint32_t i, qs_clr_typeref *r) {
    r->row = c->rows_off + (uint64_t)i * c->row_size;
    const uint8_t *p = f.ptr + r->row + c->scope_size;
    r->name_len = heap_string(f, c, c->str_size == 4 ? rd32(p) : rd16(p), &r->name);
    p += c->str_size;
    r->ns_len = heap_string(f, c, c->str_size == 4 ? rd32(p) : rd16(p), &r->ns);
}
