/* Names that a program's code builds at run time (SPEC D53): encrypted or hidden strings.
 *
 * Every known function start is interpreted for a short while on the software CPU of the emulator
 * (src/emu/cpu.c; nothing runs on the real CPU). Arguments point at zeroed memory, Windows calls return
 * a fixed value. Then the memory the code WROTE is searched for the DB's names. A hit says: this
 * function, followed from its start with made-up arguments, writes this name. It does not say that the
 * program calls the function, or that the name is used. No hit says nothing.
 */
#ifndef QS_STRDEC_H
#define QS_STRDEC_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/pe_tables.h"
#include "qs/sigdb.h"
#include "qs/status.h"

#define QS_SD_FUNC_INSNS 5000u              /* policy: instructions per function */
#ifdef QS_FUZZING
#define QS_SD_MAX_IMAGE (UINT32_C(1) << 20)
#define QS_SD_MAX_INSNS UINT64_C(200000)
#else
#define QS_SD_MAX_IMAGE (UINT32_C(64) << 20) /* policy: larger images are not tried */
#define QS_SD_MAX_INSNS UINT64_C(20000000)   /* policy: instructions per file */
#endif
#define QS_SD_MIN_BYTES 4u                   /* shorter names are written by chance */

typedef struct qs_sd_hit {
    uint32_t func_rva; /* the function that was started */
    uint32_t entry;    /* index into db->entries */
    uint8_t wide;      /* UTF-16 */
} qs_sd_hit;

typedef struct qs_sd_result {
    qs_sd_hit *v; /* one per DB entry, the first function in address order; sorted by entry */
    uint32_t n;
    uint32_t functions, started; /* started < functions: the instruction limit was reached */
    uint64_t insns;
} qs_sd_result;

#ifdef __cplusplus
extern "C" {
#endif

/* starts: ascending, unique function RVAs. skip[i] != 0: entry i is not looked for. max_insns 0 = the default.
 * Hostile input only ends a function early. Returns OK, BAD_ARG or NO_MEMORY. */
qs_rc qs_sd_run(qs_buf f, const qs_pe *pe, const qs_pe_tables *t, const uint32_t *starts, uint32_t n_starts, const qs_sigdb *db,
                const uint8_t *skip, uint64_t max_insns, qs_sd_result *out);
void qs_sd_free(qs_sd_result *r);

#ifdef __cplusplus
}
#endif
#endif
