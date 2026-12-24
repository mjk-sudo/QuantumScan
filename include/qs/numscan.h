/* Large fixed numbers of standard curves and groups in a file (SPEC D62). Crypto code without names still carries
 * the numbers its standard prescribes; libraries only differ in how they store them. A DB entry of kind NUMBER is
 * the number itself, most significant byte first; this looks for every layout below at every file offset.
 *
 *   bytes, most or least significant first (the latter is also any array of full little-endian words, lowest first)
 *   full 32- or 64-bit little-endian words, highest word first
 *   hexadecimal text, upper or lower case
 *   only for complete numbers (flag "whole"): r bits per 16-, 32- or 64-bit word, lowest word first, for every r
 *   from 8 to the word size - 1 ("limbs": 26, 28, 30, 31, 51, 52, ... bits; TweetNaCl keeps 16 bits in 64) */
#ifndef QS_NUMSCAN_H
#define QS_NUMSCAN_H

#include "qs/bytes.h"
#include "qs/sigdb.h"
#include "qs/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_NUM_MIN_LEN 24u    /* a NUMBER entry has 24..128 bytes, first byte not 0 */
#define QS_NUM_MAX_LEN 128u
#define QS_NUM_MAX_PATTERN 256u /* longer layouts are cut here: the first 256 bytes decide */
#define QS_NUM_MAX_HITS 4096u

typedef struct qs_num_hit {
    uint64_t off;
    uint32_t entry; /* index into db->entries */
    uint16_t len;
    uint8_t word, bits; /* word: bytes per word; bits: used bits per word. word 0: see QS_NUM_* in bits */
} qs_num_hit;
enum { QS_NUM_BE = 1, QS_NUM_LE, QS_NUM_WORDS32, QS_NUM_WORDS64, QS_NUM_HEX_UPPER, QS_NUM_HEX_LOWER, QS_NUM_FORMS_ };

/* One layout of a number; returns its length, 0 when this layout does not apply. */
uint32_t qs_num_layout(const uint8_t *be, uint32_t len, int whole, uint32_t word, uint32_t bits, uint8_t out[QS_NUM_MAX_PATTERN]);
/* Hits by ascending offset, at most cap; *limited when there were more. */
qs_rc qs_num_scan(qs_buf f, const qs_sigdb *db, qs_num_hit *out, uint32_t cap, uint32_t *n, int *limited);
/* "NUMBER 6B17D1F2... as 26-bit limbs in 32-bit words" */
void qs_num_label(const qs_num_hit *h, const qs_db_entry *e, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
