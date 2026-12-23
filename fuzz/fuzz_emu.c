/* Fuzz harness for unpacking by emulation (SPEC D39). The input is a PE file; its start-up code is
 * interpreted with a small instruction limit.
 * Invariants: only documented return values; within the limit (a repeated string instruction can add one, an exception 1000); an image is a PE file with
 * the reported entry point, or with the file's own one when no written code ran (layers 0, entry 0; SPEC D49); the same input gives the same result.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/emu.h"

#define LIMIT 20000u

static void die(const char *what) {
    fprintf(stderr, "fuzz_emu invariant broken: %s\n", what);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static qs_pe pe, pe2;
    qs_buf f = {data, size};
    qs_emu a, b;
    if (size == 0 || qs_pe_parse(f, &pe) != QS_RC_OK || pe.outcome != QS_PE_VALID || pe.size_of_image > (4u << 20)) return 0; /* larger images only cost time */
    for (uint32_t i = 0; i < pe.num_sections; i++)
        if ((uint64_t)pe.sections[i].va + pe.sections[i].vext > (4u << 20)) return 0;
    qs_rc rc = qs_emu_unpack(f, &pe, LIMIT, &a);
    if (rc != QS_RC_OK && rc != QS_RC_NO_MEMORY) die("return value");
    if (rc != QS_RC_OK) return 0;
    if (a.stop >= QS_EMU_STOP_COUNT_ || a.insns > LIMIT + 1001) die("stop reason or limit");
    if (a.image) {
        qs_buf g = {a.image, a.image_len};
        if ((a.layers == 0) != (a.entry_rva == 0)) die("layers and entry point");
        if (qs_pe_parse(g, &pe2) != QS_RC_OK || pe2.entry_rva != (a.layers ? a.entry_rva : pe.entry_rva)) die("rebuilt file");
    }
    if ((data[size - 1] & 7) == 0 && qs_emu_unpack(f, &pe, LIMIT, &b) == QS_RC_OK) {
        if (a.insns != b.insns || a.stop != b.stop || a.image_len != b.image_len || (a.image && memcmp(a.image, b.image, (size_t)a.image_len) != 0)) die("two runs differ");
        qs_emu_free(&b);
    }
    qs_emu_free(&a);
    return 0;
}
