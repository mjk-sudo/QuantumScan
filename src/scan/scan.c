/* Scanner driver (SPEC §6) and the C twin of the MASM kernel.
 *
 * The driver walks 4096-byte segments. Each segment is all-or-nothing: if its matches do not
 * fit in the remaining output, the cursor stays at the segment start. That keeps cursors
 * identical whichever kernel runs, and lets a caller switch kernels between calls. */
#include "qs/scan.h"

#include <stddef.h>
#include <string.h>

/* The MASM STRUCTs in scan_seg.asm hard-code these layouts. */
_Static_assert(sizeof(qs_pattern) == 16, "qs_pattern layout");
_Static_assert(offsetof(qs_pattern, bytes) == 0 && offsetof(qs_pattern, len) == 8 &&
                   offsetof(qs_pattern, id) == 12, "qs_pattern offsets");
_Static_assert(sizeof(qs_match) == 16, "qs_match layout");
_Static_assert(offsetof(qs_match, offset) == 0 && offsetof(qs_match, id) == 8 &&
                   offsetof(qs_match, len) == 12, "qs_match offsets");
_Static_assert(sizeof(qs_seg_job) == 72 && offsetof(qs_seg_job, pairs) == 64, "qs_seg_job layout");
_Static_assert(offsetof(qs_seg_job, input) == 0 && offsetof(qs_seg_job, len) == 8 &&
                   offsetof(qs_seg_job, seg_lo) == 16 && offsetof(qs_seg_job, seg_hi) == 24 &&
                   offsetof(qs_seg_job, pats) == 32 && offsetof(qs_seg_job, out) == 40 &&
                   offsetof(qs_seg_job, npats) == 48 && offsetof(qs_seg_job, cap) == 52 &&
                   offsetof(qs_seg_job, total) == 56, "qs_seg_job offsets");

#define QS_CURSOR_MAGIC 0x51534355u /* "QSCU" */

struct qs_scan_impl {
    qs_impl_request kind;
    const char *name;
};

static const qs_scan_impl impl_c = {QS_IMPL_SCALAR_C, "scalar-c"};
static const qs_scan_impl impl_asm = {QS_IMPL_SCALAR_ASM, "scalar-masm"};

/* C twin of qs_scan_seg_asm: same loops, same order, same counting past cap. */
uint32_t qs_scan_seg_c(qs_seg_job *job) {
    uint32_t total = 0;
    for (uint64_t pos = job->seg_lo; pos < job->seg_hi; pos++) {
        for (uint32_t k = 0; k < job->npats; k++) {
            const qs_pattern *p = &job->pats[k];
            if (pos + p->len > job->len) continue;
            if (memcmp(job->input + pos, p->bytes, p->len) != 0) continue;
            if (total < job->cap) {
                job->out[total].offset = pos;
                job->out[total].id = p->id;
                job->out[total].len = p->len;
            }
            total++;
        }
    }
    job->total = total;
    return total;
}

/* SPEC D90: which pairs of bytes start a pattern; a pattern of one byte starts with any second byte */
static void pair_bits(const qs_db *db, uint64_t bits[1024]) {
    memset(bits, 0, 1024 * sizeof bits[0]);
    for (uint32_t k = 0; k < db->n; k++) {
        const qs_pattern *p = &db->pats[k];
        for (uint32_t s = p->len > 1 ? p->bytes[1] : 0; s < 256; s++) {
            const uint32_t b = p->bytes[0] | s << 8;
            bits[b >> 6] |= UINT64_C(1) << (b & 63);
            if (p->len > 1) break;
        }
    }
}

qs_status qs_db_init(qs_db *db, const qs_pattern *pats, uint32_t n, const uint8_t identity[32]) {
    if (db == NULL || identity == NULL || (pats == NULL && n) || n > QS_SCAN_MAX_PATTERNS)
        return QS_ERR_BAD_ARG;
    for (uint32_t i = 0; i < n; i++) {
        if (pats[i].bytes == NULL || pats[i].len == 0 || pats[i].len > QS_SCAN_MAX_PATTERN_LEN)
            return QS_ERR_BAD_ARG;
        if (i && pats[i].id <= pats[i - 1].id) return QS_ERR_BAD_ARG;
    }
    db->pats = pats;
    db->n = n;
    memcpy(db->identity, identity, 32);
    return QS_DONE;
}

void qs_cursor_init(qs_cursor *cur, uint64_t len, const qs_db *db) {
    if (cur == NULL) return;
    memset(cur, 0, sizeof *cur);
    cur->len = len;
    cur->magic = QS_CURSOR_MAGIC;
    if (db) {
        cur->db_n = db->n;
        memcpy(cur->db_identity, db->identity, 32);
    }
}

qs_status qs_select_impl(qs_impl_request req, const qs_scan_impl **chosen) {
    if (chosen == NULL) return QS_ERR_BAD_ARG;
    *chosen = NULL;
    switch (req) {
    case QS_IMPL_AUTO:
    case QS_IMPL_SCALAR_ASM: *chosen = &impl_asm; return QS_DONE;
    case QS_IMPL_SCALAR_C: *chosen = &impl_c; return QS_DONE;
    case QS_IMPL_SSE42:
    case QS_IMPL_AVX2: return QS_ERR_UNSUPPORTED; /* M2: CPUID gating not yet verified (§6.1) */
    default: return QS_ERR_BAD_ARG;
    }
}

const char *qs_impl_name(const qs_scan_impl *impl) {
    return (impl == &impl_c || impl == &impl_asm) ? impl->name : "unknown";
}

const char *qs_status_name(qs_status s) {
    switch (s) {
    case QS_DONE: return "QS_DONE";
    case QS_OUTPUT_FULL: return "QS_OUTPUT_FULL";
    case QS_BUDGET_EXHAUSTED: return "QS_BUDGET_EXHAUSTED";
    case QS_ERR_BAD_ARG: return "QS_ERR_BAD_ARG";
    case QS_ERR_STATE_MISMATCH: return "QS_ERR_STATE_MISMATCH";
    case QS_ERR_UNSUPPORTED: return "QS_ERR_UNSUPPORTED";
    case QS_ERR_OUT_CAP: return "QS_ERR_OUT_CAP";
    default: return "QS_STATUS_UNKNOWN";
    }
}

qs_status qs_scan(const qs_scan_impl *impl, const uint8_t *input, uint64_t len, const qs_db *db,
                  qs_cursor *cur, qs_match *out, uint32_t out_cap, uint32_t *out_count,
                  uint64_t budget, uint32_t *required_out_cap) {
    if (out_count) *out_count = 0;
    if (required_out_cap) *required_out_cap = 0;
    if (impl != &impl_c && impl != &impl_asm) return QS_ERR_BAD_ARG;
    if (out_count == NULL || required_out_cap == NULL || db == NULL || cur == NULL ||
        (input == NULL && len) || (out == NULL && out_cap) || budget == 0 || cur->magic != QS_CURSOR_MAGIC)
        return QS_ERR_BAD_ARG;
    if (cur->len != len || cur->db_n != db->n || memcmp(cur->db_identity, db->identity, 32) != 0)
        return QS_ERR_STATE_MISMATCH;
    if (cur->pos > len || (cur->pos != len && cur->pos % QS_SCAN_SEGMENT != 0))
        return QS_ERR_STATE_MISMATCH; /* corrupted cursor */

    uint64_t pairs[1024];
    if (impl->kind == QS_IMPL_SCALAR_ASM) pair_bits(db, pairs);
    uint64_t pos = cur->pos, used = 0;
    uint32_t count = 0;
    qs_status stop = QS_DONE;
    while (pos < len) {
        uint64_t hi = len - pos > QS_SCAN_SEGMENT ? pos + QS_SCAN_SEGMENT : len;
        qs_seg_job job = {input, len, pos, hi, db->pats, out ? out + count : NULL,
                          db->n, out_cap - count, 0, 0, impl->kind == QS_IMPL_SCALAR_ASM ? pairs : NULL};
        uint32_t total = impl->kind == QS_IMPL_SCALAR_ASM ? qs_scan_seg_asm(&job) : qs_scan_seg_c(&job);
        if (total > out_cap - count) {
            if (count == 0) { /* not even one segment fits: no progress */
                *required_out_cap = total;
                return QS_ERR_OUT_CAP;
            }
            stop = QS_OUTPUT_FULL;
            break;
        }
        count += total;
        used += hi - pos; /* budget unit: bytes examined (start offsets) */
        pos = hi;
        if (pos < len && used >= budget) {
            stop = QS_BUDGET_EXHAUSTED;
            break;
        }
    }
    cur->pos = pos;
    *out_count = count;
    return pos == len ? QS_DONE : stop;
}
