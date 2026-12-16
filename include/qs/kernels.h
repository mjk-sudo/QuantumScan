/* Small MASM x64 kernels with C twins (D9). The MASM version is the product path; the C twin
 * is the test oracle. Layouts shared with MASM are checked by static_assert in kernels.c.
 *
 *   src/core/histogram.asm  qs_byte_histogram_asm  - byte counts for entropy (pe_packing.c)
 *   src/core/textrun.asm    qs_next_run_asm        - next maximal text run (strings.c)
 *   src/core/der_header.asm qs_der_header_asm      - one DER TLV header (der.c; declared in qs/der.h)
 */
#ifndef QS_KERNELS_H
#define QS_KERNELS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* hist[b] = number of bytes equal to b in p[0..n). All 256 counters are overwritten. */
void qs_byte_histogram_asm(const uint8_t *p, uint64_t n, uint64_t hist[256]);
void qs_byte_histogram_c(const uint8_t *p, uint64_t n, uint64_t hist[256]);

/* Text run search (string-extraction policy, docs/sources.md §9).
 * A text unit at offset i is:
 *   step 1 (ANSI):     i < len and p[i] is 0x09 or 0x20..0x7E
 *   step 2 (UTF-16LE): i + 1 < len, p[i+1] == 0 and p[i] is 0x09 or 0x20..0x7E
 * Starting at `pos` and moving in steps of `step`, find the first text unit (lo), then the
 * maximal run of consecutive units: hi is the offset just after the last one. */
typedef struct qs_run_job {
    const uint8_t *p; /* +0  */
    uint64_t len;     /* +8  */
    uint64_t pos;     /* +16 where the search starts */
    uint64_t lo;      /* +24 out: first unit of the run */
    uint64_t hi;      /* +32 out: end of the run (exclusive); units = (hi - lo) / step */
    uint32_t step;    /* +40 1 or 2 */
    uint32_t pad;     /* +44 */
} qs_run_job;

/* Return 1 and set lo/hi if a run was found, 0 if no text unit remains. step must be 1 or 2. */
uint32_t qs_next_run_asm(qs_run_job *job);
uint32_t qs_next_run_c(qs_run_job *job);

#ifdef __cplusplus
}
#endif

#endif /* QS_KERNELS_H */
