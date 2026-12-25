#ifndef QS_INPUT_H
#define QS_INPUT_H

/* Input acquisition (SPEC §3.1, §5.1).
 * The file is opened with FILE_SHARE_READ only (deny write and delete), its size
 * is checked against the maximum, it is read completely into a private buffer,
 * and that buffer is then made read-only. Programs and keys are never memory-mapped (only archives are), so a
 * shrinking file or a lost network drive cannot fault mid-scan, and the SHA-256
 * is computed from the exact bytes that are analyzed. */

#include <stdint.h>
#include <wchar.h>

#include "qs/bytes.h"
#include "qs/hash.h"
#include "qs/status.h"

/* Maximum input size: 2 GiB (SPEC §5.1). Callers may lower it, never raise it. */
#define QS_MAX_INPUT_SIZE (UINT64_C(1) << 31)

typedef struct qs_input {
    const uint8_t *data;              /* read-only; NULL when len == 0 */
    uint64_t len;
    uint8_t sha256[QS_SHA256_LEN];    /* of data[0..len) */
    uint32_t win32_error;             /* on failure: last Win32 error, for run_metadata */
    void *alloc_base_;                /* private */
} qs_input;

#ifdef __cplusplus
extern "C" {
#endif

/* max_size: 0 = QS_MAX_INPUT_SIZE; values above it are clamped down to it.
 * Errors: NOT_FOUND, ACCESS, SHARING (someone holds write access), NOT_FILE,
 * TOO_LARGE, IO (read error or size changed), NO_MEMORY, CRYPTO, BAD_ARG.
 * On any error *out is zeroed except win32_error. */
qs_rc qs_input_load_file(const wchar_t *path, uint64_t max_size, qs_input *out);

/* Same contract for a file the caller already opened (a Win32 HANDLE, passed as void *): the
 * sandboxed worker receives its input this way from the controller (SPEC §3.1, broker). The
 * handle must be a disk file positioned at offset 0; it is not closed here. */
qs_rc qs_input_load_handle(void *handle, uint64_t max_size, qs_input *out);

/* Same contract for bytes already in memory (tests, fuzzing): the bytes are copied. */
qs_rc qs_input_from_memory(const uint8_t *data, uint64_t len, uint64_t max_size, qs_input *out);

/* Releases the buffer and zeroes *in. Safe on a zeroed or already-freed input. */
void qs_input_free(qs_input *in);

static inline qs_buf qs_input_buf(const qs_input *in) {
    qs_buf b;
    b.ptr = in->len ? in->data : NULL;
    b.len = in->len;
    return b;
}

#ifdef __cplusplus
}
#endif

#endif /* QS_INPUT_H */
