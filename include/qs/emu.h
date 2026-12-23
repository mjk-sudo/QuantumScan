/* Unpacking by emulation (SPEC D39), for packed x64 and x86 files that no static unpacker handles.
 *
 * The file's start-up code is interpreted by src/emu/cpu.c. None of it runs on the real CPU, and it
 * reaches no file, network or real Windows function: guest memory is a set of private buffers, and
 * the few Windows calls a loader stub needs are imitated here. Every other call stops the run.
 *
 * What counts as unpacked: the guest executed code that it had itself written. The image memory at
 * the end of the run is then rebuilt into a PE file whose file offsets equal its RVAs, with an
 * import table made from the addresses the guest obtained for imported functions, and a relocation
 * table made by comparing with a second run at another base address.
 *
 * Nothing here proves that the result is complete: a stub can notice the emulator, wait for an
 * event, or decrypt parts later. Users of the result must report it as partial.
 */
#ifndef QS_EMU_H
#define QS_EMU_H

#include <stdint.h>

#include "qs/bytes.h"
#include "qs/pe.h"
#include "qs/status.h"

#ifdef QS_FUZZING /* ASan and two passes: 160 MB took 24 s */
#define QS_EMU_MAX_IMAGE (UINT32_C(16) << 20)
#else
#define QS_EMU_MAX_IMAGE (UINT32_C(256) << 20)        /* policy: largest SizeOfImage */
#endif
#ifdef QS_FUZZING
#define QS_EMU_MAX_INSNS UINT64_C(2000000) /* an endless loop must end within the fuzzer's 20 s */
#else
#define QS_EMU_MAX_INSNS UINT64_C(300000000)          /* policy: instruction limit (tens of seconds) */
#endif

typedef enum qs_emu_stop {
    QS_EMU_NOT_RUN = 0,       /* no entry point, image too large, or managed code */
    QS_EMU_STOP_API,          /* a Windows call that is not imitated */
    QS_EMU_STOP_EXIT,         /* ExitProcess, or return from the entry point */
    QS_EMU_STOP_LIMIT,        /* instruction or layer limit */
    QS_EMU_STOP_UNSUPPORTED,  /* an instruction the interpreter does not have */
    QS_EMU_STOP_MEMORY,       /* an address outside the guest's memory */
    QS_EMU_STOP_TRAP,         /* breakpoint, illegal instruction, divide error, system call */
    QS_EMU_STOP_COUNT_
} qs_emu_stop;

typedef struct qs_emu {
    qs_emu_stop stop;
    uint32_t stop_rva;        /* last instruction, 0 if outside the image */
    char stop_api[64];        /* QS_EMU_STOP_API: its name (printable ASCII, others as '?') */
    uint64_t insns;
    uint32_t layers;          /* times execution entered freshly written code */
    uint32_t entry_rva;       /* the unpacked program's entry point, as far as the run shows */
    uint32_t n_imports;       /* import slots found for the rebuilt import table */
    uint32_t reloc_bytes;     /* size of the rebuilt relocation table */
    uint8_t *image;           /* the rebuilt file, malloc'ed; NULL if nothing was unpacked */
    uint64_t image_len;
} qs_emu;

#ifdef __cplusplus
extern "C" {
#endif

/* max_insns: 0 = QS_EMU_MAX_INSNS. Hostile input only yields a stop reason; returns OK, BAD_ARG or NO_MEMORY. */
qs_rc qs_emu_unpack(qs_buf file, const qs_pe *pe, uint64_t max_insns, qs_emu *out);
void qs_emu_free(qs_emu *e);
const char *qs_emu_stop_name(uint32_t s);

#ifdef __cplusplus
}
#endif
#endif
