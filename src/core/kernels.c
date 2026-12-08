/* C twins of the MASM kernels in histogram.asm and textrun.asm (test oracles). */
#include "qs/kernels.h"

#include <stddef.h>
#include <string.h>

_Static_assert(sizeof(qs_run_job) == 48, "qs_run_job layout");
_Static_assert(offsetof(qs_run_job, p) == 0 && offsetof(qs_run_job, len) == 8 &&
                   offsetof(qs_run_job, pos) == 16 && offsetof(qs_run_job, lo) == 24 &&
                   offsetof(qs_run_job, hi) == 32 && offsetof(qs_run_job, step) == 40,
               "qs_run_job offsets (textrun.asm QS_RUN_JOB)");

void qs_byte_histogram_c(const uint8_t *p, uint64_t n, uint64_t hist[256]) {
    memset(hist, 0, 256 * sizeof hist[0]);
    for (uint64_t i = 0; i < n; i++) hist[p[i]]++;
}

static int fits(const qs_run_job *j, uint64_t i) { return i < j->len && j->len - i >= j->step; }

static int is_text(const qs_run_job *j, uint64_t i) {
    uint8_t c = j->p[i];
    if (j->step == 2 && j->p[i + 1] != 0) return 0;
    return c == 0x09 || (c >= 0x20 && c <= 0x7E);
}

uint32_t qs_next_run_c(qs_run_job *j) {
    uint64_t i = j->pos;
    while (fits(j, i) && !is_text(j, i)) i += j->step;
    if (!fits(j, i)) return 0;
    j->lo = i;
    do i += j->step;
    while (fits(j, i) && is_text(j, i));
    j->hi = i;
    return 1;
}
