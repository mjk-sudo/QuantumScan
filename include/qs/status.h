#ifndef QS_STATUS_H
#define QS_STATUS_H

/* Return codes for core library functions (parser, loader, hashing).
 * The scanner ABI has its own status enum (SPEC §6); these are not used there. */
typedef enum qs_rc {
    QS_RC_OK = 0,
    QS_RC_BAD_ARG = 1,    /* caller error: NULL pointer, inconsistent buffer, wrong size */
    QS_RC_RANGE = 2,      /* offset/length outside the buffer */
    QS_RC_OVERFLOW = 3,   /* integer overflow in a size computation */
    QS_RC_NO_MEMORY = 4,
    QS_RC_IO = 5,         /* read failed, or file size changed while reading */
    QS_RC_NOT_FOUND = 6,
    QS_RC_ACCESS = 7,
    QS_RC_SHARING = 8,    /* another handle holds write/delete access */
    QS_RC_TOO_LARGE = 9,  /* input exceeds the maximum input size (SPEC §5.1) */
    QS_RC_NOT_FILE = 10,  /* directory, device, pipe, ... */
    QS_RC_CRYPTO = 11     /* CNG call failed */
} qs_rc;

#ifdef __cplusplus
extern "C" {
#endif

/* Stable upper-case name, e.g. "QS_RC_RANGE"; "QS_RC_UNKNOWN" for other values. */
const char *qs_rc_name(qs_rc rc);

#ifdef __cplusplus
}
#endif

#endif /* QS_STATUS_H */
