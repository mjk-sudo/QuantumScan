/* Code that builds or checks the blocks of RSA (SPEC D86), found without a name, OID or constant table.
 *
 * RFC 8017 fixes these shapes. PKCS #1 v1.5: a block is 00 BT PS 00 M, BT = 01 or 02, PS at least 8 bytes long and k - 3 - |M|,
 * so |M| is at most k - 11 (Sec. 7.2.1, 7.2.2, 9.2). PSS: the last byte is BC and the bits in front of the encoded
 * message are cut off with a mask made from FF (Sec. 9.1.1, 9.1.2). An identifier kept as numbers, not as DER:
 * rsaEncryption and its signature algorithms are 1.2.840.113549.1.1.x (Appendix C).
 *
 * One of these parts alone is ordinary code. A hit needs several of them on the same register within a few bytes.
 */
#ifndef QS_RSAPAD_H
#define QS_RSAPAD_H

#include <stdint.h>

#include "qs/status.h"

#define QS_RP_MAX_MARKS 2000000u

enum { QS_RP_WRITE = 1, QS_RP_CHECK, QS_RP_OID, QS_RP_PSS, QS_RP_COUNT_ };

typedef struct qs_rp_mark { uint32_t rva; uint8_t part, base, val, ilen; } qs_rp_mark; /* val: a constant, or 0xFF = a register */
typedef struct qs_rp_hit { uint32_t rva; uint8_t kind, ilen, reachable; } qs_rp_hit;

typedef struct qs_rp {
    qs_rp_mark *v;
    uint32_t n, cap;
    int budget_hit;
    qs_rp_hit *hits; /* after qs_rp_finish: sorted by rva, one for each place */
    uint32_t n_hits;
} qs_rp;

/* Feed a decoded x86/x64 instruction, in any order; back: the target of a conditional or plain jump backwards, else -1. */
qs_rc qs_rp_add(qs_rp *r, const uint8_t *ins, uint32_t ilen, uint32_t rva, int64_t back, int is32, int reachable);
qs_rc qs_rp_finish(qs_rp *r);
void qs_rp_free(qs_rp *r);

#endif
