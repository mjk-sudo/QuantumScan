#ifndef QS_LOCATION_H
#define QS_LOCATION_H

/* Where a piece of evidence lives (SPEC §4). A location may have a file offset,
 * an RVA, both, or neither; the validity flags say which fields mean something. */

#include <stdint.h>

enum {
    QS_LOC_HAS_FILE_OFFSET = 1u << 0,
    QS_LOC_HAS_RVA = 1u << 1,
    QS_LOC_IN_HEADER = 1u << 2,    /* inside the PE header region */
    QS_LOC_IN_SECTION = 1u << 3,   /* section_id is valid */
    QS_LOC_IN_ZERO_FILL = 1u << 4, /* virtual-only part of a section (no file bytes) */
    QS_LOC_IN_OVERLAY = 1u << 5,   /* past the end of all section raw data */
    QS_LOC_IN_GAP = 1u << 6,       /* file bytes not mapped by header or any section */
    QS_LOC_AMBIGUOUS = 1u << 7     /* several sections map these file bytes; lowest index reported */
};

#define QS_SECTION_NONE 0xFFFFu

typedef struct qs_location {
    uint64_t file_offset;
    uint32_t rva;
    uint16_t section_id; /* 0-based index into the section table, or QS_SECTION_NONE */
    uint16_t validity;   /* QS_LOC_* flags */
} qs_location;

#endif /* QS_LOCATION_H */
