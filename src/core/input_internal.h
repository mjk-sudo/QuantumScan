#ifndef QS_INPUT_INTERNAL_H
#define QS_INPUT_INTERNAL_H

/* Internal: exposed only so tests can simulate a file whose size changes
 * between the size query and the read (SPEC §3.1). Not part of the API. */

#include <windows.h>

#include "qs/input.h"

/* Read exactly `size` bytes from h (at its current position), then require EOF.
 * Fewer bytes => QS_RC_IO (truncated); more bytes => QS_RC_IO (grew). */
qs_rc qs__input_read_handle(HANDLE h, uint64_t size, uint64_t max_size, qs_input *out);

#endif /* QS_INPUT_INTERNAL_H */
