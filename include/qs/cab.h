/* SPEC D60: cabinets (.cab) and compound files (.msi, .msp, .msm), read in memory; members are listed as in qs/zip.h.
 * Sources: [MS-CAB], the Microsoft Cabinet Format document (MSZIP, LZX), [MS-PATCH] 2.2.2-2.3 (LZX details), [MS-CFB]: docs/sources.md
 * S60-S63. The table streams of an installer database are not documented by Microsoft: S64. */
#ifndef QS_CAB_H
#define QS_CAB_H
#include "qs/zip.h"
#ifdef __cplusplus
extern "C" {
#endif
#define QS_CAB_FRAME 32768u
#define QS_CAB_MAX_WORK (UINT64_C(128) << 30) /* a file is unpacked from the start of its folder: sum of that over all files */

int qs_cab_is(qs_buf f);
int qs_cfb_is(qs_buf f);
/* full: unpacks everything once to see what each member is; otherwise every readable file is of kind FILE. */
qs_rc qs_cab_open(qs_buf f, int full, qs_zip *z);
#define QS_CAB_MAX_KEEP (UINT64_C(1) << 30) /* largest folder that z->keep keeps unpacked */
qs_rc qs_cab_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t *out); /* z->e[i].usize bytes */
qs_rc qs_cfb_open(qs_buf f, qs_zip *z);
qs_rc qs_cfb_extract(qs_buf f, const qs_zip_entry *t, uint8_t *out);

/* LZX. One call per CFDATA block; n is 32768 except for the last. *frame (n bytes) stays valid until the next call. */
typedef struct qs_lzx qs_lzx;
qs_lzx *qs_lzx_new(uint32_t window_bits);     /* 15..21; NULL: no memory or bad value */
int qs_lzx_frame(qs_lzx *x, const uint8_t *in, uint32_t len, uint32_t n, const uint8_t **frame); /* 0: not valid */
void qs_lzx_free(qs_lzx *x);

/* The File table of an installer: key (the name in the cabinet) -> long file name. */
typedef struct qs_msi_names {
    uint32_t n;
    struct qs_msi_name { uint32_t key, key_len, name, name_len; } *v; /* sorted by key; offsets into text */
    uint8_t *text;
    uint64_t text_len;
} qs_msi_names;
/* n = 0 when f is no installer database or its tables do not fit together */
qs_rc qs_msi_read(qs_buf f, qs_msi_names *m);
const struct qs_msi_name *qs_msi_find(const qs_msi_names *m, const uint8_t *key, uint32_t len);
void qs_msi_free(qs_msi_names *m);
#ifdef __cplusplus
}
#endif
#endif
