/* T7: packing assessment (see pe_packing.h). */
#include "qs/pe_packing.h"
#include "pe_layout.h"
#include "qs/kernels.h"

#include <math.h>
#include <string.h>

const char *qs_pack_outcome_name(uint32_t o) {
    static const char *const t[] = {"UNKNOWN", "NOT_INDICATED", "SUSPECTED", "CONFIRMED", "OPAQUE"};
    return o < sizeof t / sizeof t[0] ? t[o] : "UNKNOWN";
}

const char *qs_pack_ind_name(uint32_t i) {
    static const char *const t[] = {"UNKNOWN", "HIGH_ENTROPY_EXEC", "WX_SECTION", "EP_NOT_FIRST_EXEC", "EP_IN_WRITABLE",
                                    "EP_OUTSIDE_SECTIONS", "FEW_IMPORTS", "TLS_CALLBACKS", "EXEC_NO_RAW",
                                    "PACKER_SIGNATURE", "EXEC_GROWS", "FIRST_NO_RAW"};
    return i < sizeof t / sizeof t[0] ? t[i] : "UNKNOWN";
}

uint32_t qs_entropy_milli(const uint8_t *p, uint64_t n) {
    if (n == 0) return 0;
    uint64_t cnt[256];
    qs_byte_histogram_asm(p, n, cnt); /* MASM kernel (histogram.asm); C twin in kernels.c */
    double h = 0.0, dn = (double)n;
    for (int c = 0; c < 256; c++) {
        if (!cnt[c]) continue;
        double q = (double)cnt[c] / dn;
        h -= q * log2(q);
    }
    double milli = h * 1000.0 + 0.5;
    if (milli < 0) milli = 0;
    if (milli > 8000) milli = 8000;
    return (uint32_t)milli;
}

static void hit(qs_pe_packing *o, qs_pack_ind ind, uint16_t sec, uint32_t value) {
    if (o->n_hits < sizeof o->hits / sizeof o->hits[0]) {
        o->hits[o->n_hits].ind = (uint8_t)ind;
        o->hits[o->n_hits].section = sec;
        o->hits[o->n_hits].value = value;
        o->n_hits++;
    }
}

static int section_of(const qs_pe *pe, uint32_t rva) {
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        uint64_t ext = s->vsize ? s->vsize : s->raw_size;
        if (rva >= s->va && (uint64_t)rva < (uint64_t)s->va + ext) return (int)i;
    }
    return -1;
}

static void tls(qs_buf f, const qs_pe *pe, qs_pe_packing *o) {
    if (pe->num_dirs <= QS_PE_DIR_TLS || pe->dirs[QS_PE_DIR_TLS].va == 0) return;
    o->tls_status = 2;
    uint8_t d[QS_TLS64_SIZE] = {0};
    const uint32_t w = qs_pe_is32(pe) ? 4u : 8u; /* pointer size */
    if (qs_pe_read_image(pe, f, pe->dirs[QS_PE_DIR_TLS].va, w == 4 ? QS_TLS32_SIZE : QS_TLS64_SIZE, d) != QS_RC_OK) return;
    uint64_t va = 0;
    memcpy(&va, d + (w == 4 ? QS_TLS32_ADDRESS_OF_CALLBACKS : QS_TLS64_ADDRESS_OF_CALLBACKS), w);
    if (va == 0) { o->tls_status = 1; return; }
    if (va < pe->image_base || va - pe->image_base > UINT32_MAX) return; /* VA = ImageBase + RVA */
    uint32_t rva = (uint32_t)(va - pe->image_base);
    for (uint32_t k = 0; k < QS_PACK_MAX_TLS_CALLBACKS; k++) {
        uint64_t a = (uint64_t)rva + (uint64_t)w * k, cb = 0;
        uint8_t b[8];
        if (a + w > UINT64_C(0x100000000) || qs_pe_read_image(pe, f, (uint32_t)a, w, b) != QS_RC_OK) return;
        memcpy(&cb, b, w);
        if (cb == 0) { o->tls_status = 1; return; }
        o->tls_callbacks++;
    }
    o->tls_status = 1; /* stopped at the bound: count is a lower bound (>= 64) */
}

qs_rc qs_pe_packing_assess(qs_buf f, const qs_pe *pe, uint32_t import_count, uint32_t sig_hits, qs_pe_packing *o) {
    if (o == NULL) return QS_RC_BAD_ARG;
    memset(o, 0, sizeof *o);
    if (pe == NULL || (f.ptr == NULL && f.len) || f.len != pe->file_len) return QS_RC_BAD_ARG;
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) return QS_RC_BAD_ARG;

    int first_exec = -1, exec_backed = 0;
    uint32_t kinds = 0; /* bitmask of indicator kinds seen */
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        const qs_pe_section *s = &pe->sections[i];
        uint64_t backed = s->backed; /* file bytes actually present for this section */
        if (backed) o->entropy_milli[i] = qs_entropy_milli(f.ptr + s->file_lo, backed);
        int x = (s->characteristics & QS_SCN_MEM_EXECUTE) != 0, w = (s->characteristics & QS_SCN_MEM_WRITE) != 0;
        if (!x) continue;
        if (first_exec < 0) first_exec = (int)i;
        if (backed) exec_backed = 1;
        if (backed >= QS_PACK_MIN_ENTROPY_BYTES && o->entropy_milli[i] >= QS_PACK_ENTROPY_MILLI_THRESHOLD) {
            hit(o, QS_PI_HIGH_ENTROPY_EXEC, (uint16_t)i, o->entropy_milli[i]);
            kinds |= 1u << QS_PI_HIGH_ENTROPY_EXEC;
        }
        if (w) {
            hit(o, QS_PI_WX_SECTION, (uint16_t)i, s->characteristics);
            kinds |= 1u << QS_PI_WX_SECTION;
        }
        if (!backed && s->vsize) {
            hit(o, QS_PI_EXEC_NO_RAW, (uint16_t)i, s->vsize);
            kinds |= 1u << QS_PI_EXEC_NO_RAW;
        }
        if (s->raw_size && s->vsize > s->raw_size && s->vsize - s->raw_size >= 0x1000) {
            hit(o, QS_PI_EXEC_GROWS, (uint16_t)i, s->vsize - s->raw_size);
            kinds |= 1u << QS_PI_EXEC_GROWS;
        }
    }
    if (pe->num_sections > 1 && pe->sections[0].raw_size == 0 && pe->sections[0].vsize) {
        hit(o, QS_PI_FIRST_NO_RAW, 0, pe->sections[0].vsize);
        kinds |= 1u << QS_PI_FIRST_NO_RAW;
    }
    if (pe->entry_rva) {
        int es = section_of(pe, pe->entry_rva);
        if (es < 0) {
            hit(o, QS_PI_EP_OUTSIDE_SECTIONS, 0xFFFF, pe->entry_rva);
            kinds |= 1u << QS_PI_EP_OUTSIDE_SECTIONS;
        } else {
            if (es != first_exec) {
                hit(o, QS_PI_EP_NOT_FIRST_EXEC, (uint16_t)es, pe->entry_rva);
                kinds |= 1u << QS_PI_EP_NOT_FIRST_EXEC;
            }
            if (pe->sections[es].characteristics & QS_SCN_MEM_WRITE) {
                hit(o, QS_PI_EP_IN_WRITABLE, (uint16_t)es, pe->entry_rva);
                kinds |= 1u << QS_PI_EP_IN_WRITABLE;
            }
        }
    }
    if (first_exec >= 0 && import_count <= QS_PACK_FEW_IMPORTS_THRESHOLD) {
        hit(o, QS_PI_FEW_IMPORTS, 0xFFFF, import_count);
        kinds |= 1u << QS_PI_FEW_IMPORTS;
    }
    tls(f, pe, o);
    if (o->tls_callbacks) {
        hit(o, QS_PI_TLS_CALLBACKS, 0xFFFF, o->tls_callbacks);
        kinds |= 1u << QS_PI_TLS_CALLBACKS;
    }
    if (sig_hits) {
        hit(o, QS_PI_PACKER_SIGNATURE, 0xFFFF, sig_hits);
        kinds |= 1u << QS_PI_PACKER_SIGNATURE;
    }
    for (uint32_t k = 1; k < QS_PI_COUNT_; k++) o->n_indicators += (kinds >> k) & 1u;

    if (sig_hits) o->outcome = QS_PACK_CONFIRMED;
    else if (first_exec >= 0 && !exec_backed) o->outcome = QS_PACK_OPAQUE;
    else if (o->n_indicators >= 2 || (kinds >> QS_PI_FIRST_NO_RAW & 1)) o->outcome = QS_PACK_SUSPECTED;
    else o->outcome = QS_PACK_NOT_INDICATED;
    return QS_RC_OK;
}
