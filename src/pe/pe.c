/* PE32+ headers, section table and RVA mapping. Layout facts: docs/sources.md §1, §5, §6.
 * Offsets are cross-checked against the SDK's winnt.h in tests/unit/test_pe_constants.c. */
#include "qs/pe.h"
#include "pe_layout.h"

#include <string.h>

static void set_result(qs_pe *pe, qs_pe_outcome o, qs_pe_reason r) {
    pe->outcome = o;
    pe->reason = r;
}

static int outcome_mappable(const qs_pe *pe) {
    return pe->outcome == QS_PE_VALID || pe->outcome == QS_PE_VALID_EMPTY;
}

/* All reads below are bounds-checked by qs_rd_*; their result codes are checked
 * where a failure changes the outcome, and the range was proven beforehand elsewhere. */
static uint16_t u16_at(qs_buf b, uint64_t off) { uint16_t v = 0; (void)qs_rd_u16le(b, off, &v); return v; }
static uint32_t u32_at(qs_buf b, uint64_t off) { uint32_t v = 0; (void)qs_rd_u32le(b, off, &v); return v; }
static uint64_t u64_at(qs_buf b, uint64_t off) { uint64_t v = 0; (void)qs_rd_u64le(b, off, &v); return v; }

static void parse_sections(qs_buf f, qs_pe *pe, uint64_t tab) {
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        uint64_t s = tab + (uint64_t)i * QS_SECTION_HEADER_SIZE;
        qs_pe_section *sec = &pe->sections[i];
        (void)qs_rd_bytes(f, s + QS_SEC_NAME, 8, (uint8_t *)sec->name);
        sec->name[8] = '\0';
        sec->vsize = u32_at(f, s + QS_SEC_VIRTUAL_SIZE);
        sec->va = u32_at(f, s + QS_SEC_VIRTUAL_ADDRESS);
        sec->raw_size = u32_at(f, s + QS_SEC_SIZE_OF_RAW_DATA);
        sec->raw_ptr = u32_at(f, s + QS_SEC_POINTER_TO_RAW_DATA);
        sec->characteristics = u32_at(f, s + QS_SEC_CHARACTERISTICS);
        sec->vext = sec->vsize ? sec->vsize : sec->raw_size;
        /* Windows drops the low 9 bits of the pointer (docs/sources.md S43, measured with SEC_IMAGE mappings) */
        sec->file_lo = pe->section_alignment >= 0x1000 ? sec->raw_ptr & ~0x1FFu : sec->raw_ptr;

        uint64_t avail = 0;
        if (sec->raw_size && sec->file_lo < f.len) {
            uint64_t room = f.len - sec->file_lo;
            avail = sec->raw_size < room ? sec->raw_size : room;
        }
        if (sec->raw_size && (uint64_t)sec->raw_ptr + sec->raw_size > f.len)
            pe->anomalies |= QS_PEA_SECTION_RAW_TRUNCATED;
        sec->backed = (uint32_t)(avail < sec->vext ? avail : sec->vext);
        if (sec->vext == 0) pe->anomalies |= QS_PEA_SECTION_EMPTY_EXTENT;
    }
}

/* Returns QS_PER_NONE or a fatal reason. */
static qs_pe_reason check_virtual_layout(qs_pe *pe) {
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *a = &pe->sections[i];
        if ((uint64_t)a->va + a->vext > UINT64_C(0x100000000)) return QS_PER_SECTION_VA_OVERFLOW;
    }
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *a = &pe->sections[i];
        if (a->vext == 0) continue;
        for (uint32_t j = i + 1; j < pe->num_sections; j++) {
            const qs_pe_section *b = &pe->sections[j];
            if (b->vext == 0) continue;
            if ((uint64_t)a->va < (uint64_t)b->va + b->vext && (uint64_t)b->va < (uint64_t)a->va + a->vext)
                return QS_PER_SECTION_VA_OVERLAP;
        }
    }
    return QS_PER_NONE;
}

static void file_layout(qs_pe *pe) {
    uint64_t hdr = pe->size_of_headers < pe->file_len ? pe->size_of_headers : pe->file_len;
    uint64_t min_va = UINT64_MAX;
    for (uint32_t i = 0; i < pe->num_sections; i++)
        if (pe->sections[i].vext && pe->sections[i].va < min_va) min_va = pe->sections[i].va;
    if (min_va != UINT64_MAX && pe->size_of_headers > min_va) {
        pe->anomalies |= QS_PEA_HEADERS_OVERLAP_SECTIONS;
        if (hdr > min_va) hdr = min_va;
    }
    pe->header_backed = (uint32_t)hdr; /* <= size_of_headers, a u32 */

    uint64_t end = hdr;
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *a = &pe->sections[i];
        if (a->raw_size == 0 || a->raw_ptr >= pe->file_len) continue;
        uint64_t e = (uint64_t)a->raw_ptr + a->raw_size;
        if (e > pe->file_len) e = pe->file_len;
        if (e > end) end = e;
        if (a->backed && a->file_lo < hdr) pe->anomalies |= QS_PEA_RAW_IN_HEADERS;
        for (uint32_t j = i + 1; j < pe->num_sections; j++) {
            const qs_pe_section *b = &pe->sections[j];
            if (a->backed && b->backed && a->file_lo < b->file_lo + b->backed &&
                b->file_lo < a->file_lo + a->backed)
                pe->anomalies |= QS_PEA_SECTION_RAW_OVERLAP;
        }
    }
    pe->overlay_offset = end;
    pe->overlay_size = pe->file_len - end;
}

/* docs/sources.md §6: x64 (or x86: CHPE) image whose load config covers CHPEMetadataPointer and has it non-zero. */
static void check_hybrid(qs_pe *pe, qs_buf f) {
    const qs_pe_dir *d = &pe->dirs[QS_PE_DIR_LOAD_CONFIG];
    if (pe->num_dirs <= QS_PE_DIR_LOAD_CONFIG || (d->va == 0 && d->size == 0)) return;
    uint64_t off = 0;
    if (qs_pe_rva_span(pe, d->va, 4, &off) != QS_RC_OK) {
        if (!qs_pe_is_arm64(pe)) pe->anomalies |= QS_PEA_HYBRID_CHECK_INCONCLUSIVE;
        return;
    }
    uint32_t lc_size = u32_at(f, off);
    uint32_t at = qs_pe_is32(pe) ? QS_LC32_CHPE_METADATA_POINTER : QS_LC64_CHPE_METADATA_POINTER;
    uint32_t w = qs_pe_is32(pe) ? 4u : 8u;
    if (lc_size < at + w) return; /* field not present in this version */
    if (qs_pe_rva_span(pe, d->va, at + w, &off) != QS_RC_OK) {
        if (!qs_pe_is_arm64(pe)) pe->anomalies |= QS_PEA_HYBRID_CHECK_INCONCLUSIVE;
        return;
    }
    /* the metadata lies in the image; a packer that compresses the load config leaves arbitrary bytes there */
    uint64_t meta = (w == 8 ? u64_at(f, off + at) : u32_at(f, off + at)) - pe->image_base;
    if (meta == 0 || meta >= pe->size_of_image) return;
    if (qs_pe_is_arm64(pe)) pe->hybrid = 1;
    else set_result(pe, QS_PE_UNSUPPORTED, QS_PER_HYBRID);
}

qs_rc qs_pe_parse(qs_buf f, qs_pe *pe) {
    if (pe == NULL) return QS_RC_BAD_ARG;
    memset(pe, 0, sizeof *pe);
    if (f.ptr == NULL && f.len != 0) return QS_RC_BAD_ARG;
    pe->file_len = f.len;

    uint16_t mz = 0;
    if (qs_rd_u16le(f, 0, &mz) != QS_RC_OK || mz != QS_DOS_SIGNATURE) {
        set_result(pe, QS_PE_UNSUPPORTED, QS_PER_NOT_PE);
        return QS_RC_OK;
    }
    if (f.len < QS_DOS_HEADER_SIZE) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_TRUNCATED_DOS_HEADER);
        return QS_RC_OK;
    }
    pe->e_lfanew = u32_at(f, QS_DOS_E_LFANEW);
    uint32_t sig = 0;
    if (qs_rd_u32le(f, pe->e_lfanew, &sig) != QS_RC_OK || sig != QS_NT_SIGNATURE) {
        set_result(pe, QS_PE_UNSUPPORTED, QS_PER_NO_PE_HEADER);
        return QS_RC_OK;
    }
    uint64_t coff = (uint64_t)pe->e_lfanew + 4;
    if (!qs_range_ok(f.len, coff, QS_COFF_HEADER_SIZE)) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_TRUNCATED_COFF_HEADER);
        return QS_RC_OK;
    }
    pe->machine = u16_at(f, coff + QS_COFF_MACHINE);
    pe->num_sections = u16_at(f, coff + QS_COFF_NUMBER_OF_SECTIONS);
    pe->opt_size = u16_at(f, coff + QS_COFF_SIZE_OF_OPTIONAL_HEADER);
    pe->characteristics = u16_at(f, coff + QS_COFF_CHARACTERISTICS);
    if (pe->machine != QS_PE_MACHINE_AMD64 && pe->machine != QS_PE_MACHINE_I386 && !qs_pe_is_arm64(pe)) {
        set_result(pe, QS_PE_UNSUPPORTED, QS_PER_ARCH);
        return QS_RC_OK;
    }

    uint64_t opt = coff + QS_COFF_HEADER_SIZE;
    if (pe->opt_size < 2) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_OPT_HEADER_TOO_SMALL);
        return QS_RC_OK;
    }
    if (qs_rd_u16le(f, opt, &pe->magic) != QS_RC_OK) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_TRUNCATED_OPT_HEADER);
        return QS_RC_OK;
    }
    int is32 = qs_pe_is32(pe);
    uint32_t dirs_at = is32 ? QS_OPT32_DATA_DIRECTORY : QS_OPT64_DATA_DIRECTORY;
    if (pe->magic == QS_PE_MAGIC_PE32 && !is32) { set_result(pe, QS_PE_UNSUPPORTED, QS_PER_PE32); return QS_RC_OK; }
    if (pe->magic == QS_PE_MAGIC_ROM) { set_result(pe, QS_PE_UNSUPPORTED, QS_PER_ROM); return QS_RC_OK; }
    if (pe->magic != (is32 ? QS_PE_MAGIC_PE32 : QS_PE_MAGIC_PE32PLUS)) { set_result(pe, QS_PE_MALFORMED, QS_PER_BAD_OPT_MAGIC); return QS_RC_OK; }
    if (pe->opt_size < dirs_at) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_OPT_HEADER_TOO_SMALL);
        return QS_RC_OK;
    }
    if (!qs_range_ok(f.len, opt, pe->opt_size)) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_TRUNCATED_OPT_HEADER);
        return QS_RC_OK;
    }
    pe->entry_rva = u32_at(f, opt + QS_OPT64_ADDRESS_OF_ENTRY_POINT);
    pe->image_base = is32 ? u32_at(f, opt + QS_OPT32_IMAGE_BASE) : u64_at(f, opt + QS_OPT64_IMAGE_BASE);
    pe->section_alignment = u32_at(f, opt + QS_OPT64_SECTION_ALIGNMENT);
    pe->file_alignment = u32_at(f, opt + QS_OPT64_FILE_ALIGNMENT);
    pe->size_of_image = u32_at(f, opt + QS_OPT64_SIZE_OF_IMAGE);
    pe->size_of_headers = u32_at(f, opt + QS_OPT64_SIZE_OF_HEADERS);
    pe->subsystem = u16_at(f, opt + QS_OPT64_SUBSYSTEM);
    pe->dll_characteristics = u16_at(f, opt + QS_OPT64_DLL_CHARACTERISTICS);
    pe->num_rva_and_sizes = u32_at(f, opt + (is32 ? QS_OPT32_NUMBER_OF_RVA_AND_SIZES : QS_OPT64_NUMBER_OF_RVA_AND_SIZES));
    pe->num_dirs = pe->num_rva_and_sizes < QS_PE_NUM_DIRS ? pe->num_rva_and_sizes : QS_PE_NUM_DIRS;
    if (pe->num_rva_and_sizes > QS_PE_NUM_DIRS) pe->anomalies |= QS_PEA_NUMRVA_GT_16;
    if ((uint64_t)dirs_at + (uint64_t)pe->num_dirs * 8u > pe->opt_size) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_DATA_DIRS_EXCEED_OPT_HEADER);
        return QS_RC_OK;
    }
    for (uint32_t i = 0; i < pe->num_dirs; i++) {
        pe->dirs[i].va = u32_at(f, opt + dirs_at + 8u * i);
        pe->dirs[i].size = u32_at(f, opt + dirs_at + 8u * i + 4u);
    }

    if (pe->num_sections > QS_PE_MAX_SECTIONS) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_TOO_MANY_SECTIONS);
        return QS_RC_OK;
    }
    uint64_t tab = opt + pe->opt_size;
    if (!qs_range_ok(f.len, tab, (uint64_t)pe->num_sections * QS_SECTION_HEADER_SIZE)) {
        set_result(pe, QS_PE_MALFORMED, QS_PER_SECTION_TABLE_TRUNCATED);
        return QS_RC_OK;
    }
    parse_sections(f, pe, tab);
    qs_pe_reason r = check_virtual_layout(pe);
    if (r != QS_PER_NONE) {
        set_result(pe, QS_PE_MALFORMED, r);
        return QS_RC_OK;
    }
    file_layout(pe);

    int any_backed = 0;
    for (uint32_t i = 0; i < pe->num_sections; i++) any_backed |= pe->sections[i].backed != 0;
    set_result(pe, any_backed ? QS_PE_VALID : QS_PE_VALID_EMPTY, QS_PER_NONE);
    check_hybrid(pe, f); /* needs the mapping, so runs after the outcome is provisionally valid */
    return QS_RC_OK;
}

qs_rc qs_pe_rva_to_loc(const qs_pe *pe, uint32_t rva, qs_location *loc) {
    if (pe == NULL || loc == NULL) return QS_RC_BAD_ARG;
    memset(loc, 0, sizeof *loc);
    loc->rva = rva;
    loc->section_id = QS_SECTION_NONE;
    loc->validity = QS_LOC_HAS_RVA;
    if (!outcome_mappable(pe)) return QS_RC_BAD_ARG;
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (rva >= s->va && (uint64_t)rva < (uint64_t)s->va + s->vext) {
            uint32_t d = rva - s->va;
            loc->section_id = (uint16_t)i;
            loc->validity |= QS_LOC_IN_SECTION;
            if (d < s->backed) {
                loc->validity |= QS_LOC_HAS_FILE_OFFSET;
                loc->file_offset = s->file_lo + d;
            } else {
                loc->validity |= QS_LOC_IN_ZERO_FILL;
            }
            return QS_RC_OK;
        }
    }
    if (rva < pe->header_backed) {
        loc->validity |= QS_LOC_IN_HEADER | QS_LOC_HAS_FILE_OFFSET;
        loc->file_offset = rva;
        return QS_RC_OK;
    }
    return QS_RC_RANGE;
}

qs_rc qs_pe_off_to_loc(const qs_pe *pe, uint64_t off, qs_location *loc) {
    if (pe == NULL || loc == NULL) return QS_RC_BAD_ARG;
    memset(loc, 0, sizeof *loc);
    loc->section_id = QS_SECTION_NONE;
    loc->file_offset = off;
    if (!outcome_mappable(pe)) return QS_RC_BAD_ARG;
    if (off >= pe->file_len) return QS_RC_RANGE;
    loc->validity = QS_LOC_HAS_FILE_OFFSET;

    int found = 0;
    if (off < pe->header_backed) {
        loc->validity |= QS_LOC_IN_HEADER | QS_LOC_HAS_RVA;
        loc->rva = (uint32_t)off;
        found = 1;
    }
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        if (s->backed && off >= s->file_lo && off < s->file_lo + s->backed) {
            if (found) { loc->validity |= QS_LOC_AMBIGUOUS; continue; }
            loc->validity |= QS_LOC_IN_SECTION | QS_LOC_HAS_RVA;
            loc->section_id = (uint16_t)i;
            loc->rva = s->va + (uint32_t)(off - s->file_lo);
            found = 1;
        }
    }
    if (found) return QS_RC_OK;
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        /* raw bytes past the virtual extent: belong to the section but are not mapped */
        if (s->raw_size && off >= s->raw_ptr && off < (uint64_t)s->raw_ptr + s->raw_size) {
            loc->validity |= QS_LOC_IN_SECTION;
            loc->section_id = (uint16_t)i;
            return QS_RC_OK;
        }
    }
    loc->validity |= off >= pe->overlay_offset ? QS_LOC_IN_OVERLAY : QS_LOC_IN_GAP;
    return QS_RC_OK;
}

qs_rc qs_pe_rva_span(const qs_pe *pe, uint32_t rva, uint32_t n, uint64_t *file_off) {
    if (pe == NULL || file_off == NULL) return QS_RC_BAD_ARG;
    *file_off = 0;
    qs_location loc;
    qs_rc rc = qs_pe_rva_to_loc(pe, rva, &loc);
    if (rc != QS_RC_OK) return rc;
    if (!(loc.validity & QS_LOC_HAS_FILE_OFFSET)) return QS_RC_RANGE;
    uint64_t limit; /* end (exclusive) of the backed region containing rva, as an RVA */
    if (loc.validity & QS_LOC_IN_SECTION) {
        const qs_pe_section *s = &pe->sections[loc.section_id];
        limit = (uint64_t)s->va + s->backed;
    } else {
        limit = pe->header_backed;
    }
    if ((uint64_t)rva + n > limit) return QS_RC_RANGE;
    *file_off = loc.file_offset;
    return QS_RC_OK;
}

qs_rc qs_pe_rva_avail(const qs_pe *pe, uint32_t rva, uint64_t *file_off, uint32_t *avail, int *zero_follows) {
    if (pe == NULL || file_off == NULL || avail == NULL || zero_follows == NULL) return QS_RC_BAD_ARG;
    *file_off = 0;
    *avail = 0;
    *zero_follows = 0;
    qs_location loc;
    qs_rc rc = qs_pe_rva_to_loc(pe, rva, &loc);
    if (rc != QS_RC_OK) return rc;
    if (!(loc.validity & QS_LOC_HAS_FILE_OFFSET)) return QS_RC_RANGE;
    if (loc.validity & QS_LOC_IN_SECTION) {
        const qs_pe_section *s = &pe->sections[loc.section_id];
        *avail = s->va + s->backed - rva; /* va + backed <= va + vext <= 2^32, checked at parse */
        *zero_follows = s->vext > s->backed;
    } else {
        *avail = pe->header_backed - rva;
    }
    *file_off = loc.file_offset;
    return QS_RC_OK;
}

qs_rc qs_pe_read_image(const qs_pe *pe, qs_buf f, uint32_t rva, uint32_t n, uint8_t *out) {
    if (pe == NULL || (out == NULL && n != 0) || f.len != pe->file_len) return QS_RC_BAD_ARG;
    if ((uint64_t)rva + n > UINT64_C(0x100000000)) return QS_RC_RANGE;
    uint64_t off;
    if (qs_pe_rva_span(pe, rva, n, &off) == QS_RC_OK) return qs_rd_bytes(f, off, n, out);
    /* slow path: walk region by region (crosses into zero fill, or fails) */
    uint32_t done = 0;
    while (done < n) {
        uint32_t a = rva + done;
        qs_location l;
        qs_rc rc = qs_pe_rva_to_loc(pe, a, &l);
        if (rc != QS_RC_OK) return rc;
        uint32_t chunk;
        if (l.validity & QS_LOC_HAS_FILE_OFFSET) {
            uint32_t avail;
            int zf;
            if (qs_pe_rva_avail(pe, a, &off, &avail, &zf) != QS_RC_OK) return QS_RC_RANGE;
            chunk = n - done < avail ? n - done : avail;
            if (qs_rd_bytes(f, off, chunk, out + done) != QS_RC_OK) return QS_RC_RANGE;
        } else if (l.validity & QS_LOC_IN_ZERO_FILL) {
            const qs_pe_section *s = &pe->sections[l.section_id];
            uint64_t left = (uint64_t)s->va + s->vext - a; /* zero fill runs to the extent's end */
            chunk = (uint64_t)(n - done) < left ? n - done : (uint32_t)left;
            memset(out + done, 0, chunk);
        } else {
            return QS_RC_RANGE;
        }
        done += chunk;
    }
    return QS_RC_OK;
}

const char *qs_pe_outcome_name(qs_pe_outcome o) {
    switch (o) {
    case QS_PE_VALID: return "VALID";
    case QS_PE_VALID_EMPTY: return "VALID_EMPTY";
    case QS_PE_MALFORMED: return "MALFORMED";
    case QS_PE_UNSUPPORTED: return "UNSUPPORTED";
    }
    return "UNKNOWN";
}

const char *qs_pe_reason_name(qs_pe_reason r) {
    static const char *const names[QS_PER_COUNT_] = {
        "NONE", "NOT_PE", "NO_PE_HEADER", "ARCH", "PE32", "ROM", "HYBRID",
        "TRUNCATED_DOS_HEADER", "TRUNCATED_COFF_HEADER", "OPT_HEADER_TOO_SMALL",
        "TRUNCATED_OPT_HEADER", "BAD_OPT_MAGIC", "DATA_DIRS_EXCEED_OPT_HEADER",
        "SECTION_TABLE_TRUNCATED", "TOO_MANY_SECTIONS", "SECTION_VA_OVERFLOW", "SECTION_VA_OVERLAP",
    };
    return ((unsigned)r < QS_PER_COUNT_ && names[r]) ? names[r] : "UNKNOWN";
}

const char *qs_pe_anomaly_name(uint32_t flag) {
    switch (flag) {
    case QS_PEA_NUMRVA_GT_16: return "NUMRVA_GT_16";
    case QS_PEA_SECTION_RAW_TRUNCATED: return "SECTION_RAW_TRUNCATED";
    case QS_PEA_SECTION_RAW_OVERLAP: return "SECTION_RAW_OVERLAP";
    case QS_PEA_HEADERS_OVERLAP_SECTIONS: return "HEADERS_OVERLAP_SECTIONS";
    case QS_PEA_HYBRID_CHECK_INCONCLUSIVE: return "HYBRID_CHECK_INCONCLUSIVE";
    case QS_PEA_SECTION_EMPTY_EXTENT: return "SECTION_EMPTY_EXTENT";
    case QS_PEA_RAW_IN_HEADERS: return "RAW_IN_HEADERS";
    }
    return "UNKNOWN";
}
