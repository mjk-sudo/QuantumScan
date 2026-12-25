/* Big-number multiplication code (SPEC D37): RSA, DH and elliptic-curve code multiplies numbers longer
 * than a register, so it holds widening multiplies whose carries are chained. This finds that shape in
 * decoded instructions; it needs no name, OID or constant, so it still works when those are encrypted.
 *
 * What it does NOT say: which algorithm, or that the code is cryptographic. Arbitrary-precision
 * arithmetic (Python integers, GMP), Poly1305 and Argon2 have the same shape. Thresholds: SPEC D37, measured, not a standard.
 */
#ifndef QS_BIGNUM_H
#define QS_BIGNUM_H

#include <stdint.h>

#include "qs/json.h"
#include "qs/status.h"
#include "qs/x86.h"

#define QS_BN_MAX_OPS 1000000u    /* instructions of interest / backward branches kept per file */
#define QS_BN_MAX_LOOP 4096u      /* longest loop body looked at (bytes) */
#define QS_BN_WINDOW 512u         /* straight-line code: bytes looked at together */
#define QS_BN_MAX_REGIONS 4096u
#define QS_BN_MAX_LISTED 64u     /* regions listed in a report; all are counted */

enum { QS_BN_MUL = 0, QS_BN_CARRY, QS_BN_IMUL, QS_BN_SPLIT, QS_BN_IFMA, QS_BN_SHIFT, QS_BN_MASK, QS_BN_NCLASS, QS_BN_NONE = 0xFF };
/* region kinds */
enum { QS_BN_K_LOOP = 1, QS_BN_K_HALVES, QS_BN_K_STRAIGHT, QS_BN_K_IFMA, QS_BN_K_PRODUCTS, QS_BN_K_LIMBS, QS_BN_K_COUNT_ };

typedef struct qs_bn_op { uint32_t rva; uint8_t cls, ilen, reachable, k; } qs_bn_op; /* k: bits, SHIFT and MASK only */
typedef struct qs_bn_loop { uint32_t start, end; } qs_bn_loop; /* [start, end): body with its backward branch */
typedef struct qs_bn_region {
    uint32_t rva, len;
    uint8_t kind, reachable;
    uint32_t n[QS_BN_NCLASS];
} qs_bn_region;

/* SPEC D63: code that writes the padding of an RSA PKCS #1 v1.5 signature or key wrap block, 00 01 FF ... FF 00
 * (RFC 8017 Sec. 9.2): an FF fill value next to a store of 01 or 00 01 through a pointer. */
/* A store of 00 02 (the encryption block, Sec. 7.2.1) was tried and dropped: message headers look the same. */
enum { QS_BN_M_FILL = 1, QS_BN_M_ONE, QS_BN_M_HEAD /* SPEC D85: 01 as the second byte, or 00 01 at once */ };
#define QS_BN_PAD_NEAR 48u /* bytes between the two instructions */
/* SPEC D83: a FILL counts only if the next change of control flow behind it is a call: the value is then an argument. */
typedef struct qs_bn_mark { uint32_t rva; uint8_t kind, ilen, reachable, called, head; } qs_bn_mark; /* head: of a FILL, after pairing: a HEAD is near */

typedef struct qs_bn {
    qs_bn_mark *marks; /* FILL and ONE while decoding; after qs_bn_finish: the FILL of each pair, sorted by rva */
    uint32_t n_marks, cap_marks;
    uint32_t fill_pushes;     /* SPEC D85, 32-bit: arguments pushed after the fill value; memset(to, value, size) has one */
    uint32_t fill, fill_next; /* while decoding: index + 1 of a FILL whose call has not come yet; the rva that follows */
    qs_bn_op *ops;
    qs_bn_loop *loops;
    uint32_t n_ops, cap_ops, n_loops, cap_loops;
    int budget_hit;
    qs_bn_region *v; /* result: sorted by rva, not overlapping */
    uint32_t n;
    uint32_t word_loops; /* SPEC D63: short loops with a 64-bit product and a shift by 32: too common for a region of their own,
                          * enough next to the padding */
} qs_bn;

/* Class of one decoded instruction (ins points at its first byte; ilen from the decoder). */
uint32_t qs_bn_class(const uint8_t *ins, uint32_t ilen, int is32);
/* SPEC D62: a right shift by k bits (QS_BN_SHIFT) or the mask of the low k bits (QS_BN_MASK), k = limb sizes that ordinary
 * code does not use (25..31, 51, 54..60; not 52, the fraction of a double). Else QS_BN_NONE. */
uint32_t qs_bn_limb(const uint8_t *ins, uint32_t ilen, int is32, uint8_t *k);
uint32_t qs_bn_mark_of(const uint8_t *ins, uint32_t ilen, int is32); /* QS_BN_M_*, 0 = neither */
/* Feed a decoded instruction; target_rva: branch target of a direct JMP/JCC, else ignored. */
qs_rc qs_bn_add(qs_bn *b, const qs_x86_job *j, const uint8_t *ins, uint32_t rva, int64_t target_rva, int is32, int reachable);
/* The parts of qs_bn_add, for other instruction sets (SPEC D78): one operation, and a branch at rva back to target. */
qs_rc qs_bn_put(qs_bn *b, uint32_t rva, uint32_t cls, uint32_t k, uint32_t ilen, int reachable);
qs_rc qs_bn_back(qs_bn *b, uint32_t rva, uint32_t ilen, int64_t target_rva);
int qs_bn_is_limb(uint32_t k);
/* Kind of a region with these counts, 0 = none. */
uint32_t qs_bn_kind(const uint32_t n[QS_BN_NCLASS], uint32_t len, int loop, int is32);
/* Build v. all != 0 keeps every loop with a multiply as a region of kind 0 too (qs-pedump). */
qs_rc qs_bn_finish(qs_bn *b, int is32, int all);
const char *qs_bn_kind_name(uint32_t kind);
/* The report's canonical "bignum_code" value (an observation, never a finding). */
qs_rc qs_bn_write(qs_json *j, const qs_bn *b);
void qs_bn_free(qs_bn *b);

#endif
