/* Signed signature DB (SPEC §7). All integers little-endian.
 *
 *   header (80 bytes)
 *     +0  magic[8]        "QSDB\r\n\x1A\n"
 *     +8  format_version  u32 = 1
 *     +12 header_len      u32 = 80
 *     +16 db_version      u64 (monotonic; rollback check)
 *     +24 created         u64 (unix seconds, UTC)
 *     +32 expiry          u64 (unix seconds, UTC; must be > created)
 *     +40 payload_len     u64 (<= QS_SIGDB_MAX_PAYLOAD)
 *     +48 payload_sha256  [32]
 *   payload (payload_len bytes): TLV records {u16 type, u16 reserved = 0, u32 len, value[len]}
 *     type 1 PATTERN, value:
 *       +0 id u32 (strictly increasing)  +4 kind u8  +5 strength u8  +6 algorithm u8
 *       +7 flags u8 (QS_PATF_*)  +8 pattern_len u16  +10 source_len u16
 *       +12 pattern[pattern_len]  then source[source_len] (UTF-8 citation, required)
 *       value length must equal 12 + pattern_len + source_len exactly.
 *   signature section
 *     sig_count u32 (1..QS_SIGDB_MAX_SIGS), then per signature:
 *       sig_alg u16, signer_len u16 (1..64), sig_len u32 (1..1024), signer[signer_len], sig[sig_len]
 *     the file ends exactly after the last signature.
 *   Every signature covers bytes [0, 80 + payload_len) (header + payload).
 *
 * Load order (SPEC §7): container bounds => every signature verifies against a trusted key
 * (policy: ALL signatures must verify; an unknown algorithm or signer refuses the DB) =>
 * payload hash => expiry => rollback => records => duplicates. Any failure refuses the DB.
 */
#ifndef QS_SIGDB_H
#define QS_SIGDB_H

#include <stddef.h>
#include <stdint.h>

#include "qs/ecdsa.h"
#include "qs/scan.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QS_SIGDB_HEADER 80u
#define QS_SIGDB_FORMAT 1u
#define QS_SIGDB_MAX_PAYLOAD (16u * 1024u * 1024u)
#define QS_SIGDB_MAX_RECORDS QS_SCAN_MAX_PATTERNS
#define QS_SIGDB_MAX_SIGS 4u
#define QS_SIGDB_MAX_SIGNER 64u
#define QS_SIGDB_MAX_SIGLEN 1024u

#define QS_SIGALG_ECDSA_P384_SHA384 1u

#define QS_REC_PATTERN 1u

typedef enum qs_pat_kind {
    QS_PK_ANSI = 1,    /* ASCII string bytes, no terminator */
    QS_PK_UTF16LE = 2, /* string encoded as UTF-16LE, no terminator */
    QS_PK_OID_DER = 3, /* full DER encoding of an OBJECT IDENTIFIER (tag 06, length, content) */
    QS_PK_BYTES = 4,
    QS_PK_OID_VALUE = 5, /* content bytes of a DER OBJECT IDENTIFIER, without tag and length: how C
                            libraries (mbedTLS, wolfSSL) store OIDs in their tables. >= 5 bytes. */
    QS_PK_IMMEDIATE = 6, /* SPEC D23: an instruction's immediate operand equal to this value (8 bytes,
                            little-endian). Matched on decoded code (src/core/code.c), never by the
                            byte scanner; a branch displacement is not an operand. At most
                            QS_SIGDB_MAX_IMMEDIATES per DB. */
    QS_PK_CLR_TYPE = 7,  /* SPEC D33: "Namespace.Name" of a .NET type, compared with the TypeRef table
                            (src/pe/pe_clr.c), never by the byte scanner */
    QS_PK_SYMBOL = 8,    /* SPEC D34: a library function name, compared with the import and export
                            tables only (exact, case-sensitive), never by the byte scanner */
    QS_PK_NUMBER = 9,    /* SPEC D62: a number of 24..128 bytes, most significant first, looked for in every layout of
                            qs/numscan.h, never by the byte scanner; flag whole: not only its leading bytes */
    QS_PK_COUNT_
} qs_pat_kind;

#define QS_SIGDB_MAX_IMMEDIATES 64u
#define QS_PATF_WHOLE_STRING 0x01u /* only a NUL-delimited whole-string match counts; NUMBER: a complete number */
#define QS_PATF_KNOWN_ 0x01u

typedef enum qs_sigdb_rc {
    QS_DB_OK = 0,
    QS_DB_BAD_ARG,
    QS_DB_TRUNCATED,
    QS_DB_BAD_MAGIC,
    QS_DB_BAD_FORMAT,     /* format_version / header_len unknown */
    QS_DB_BAD_LAYOUT,     /* sizes inconsistent, trailing bytes, created >= expiry */
    QS_DB_TOO_LARGE,
    QS_DB_SIG_MISSING,
    QS_DB_SIG_UNKNOWN_ALG,
    QS_DB_SIG_UNKNOWN_SIGNER,
    QS_DB_SIG_INVALID,
    QS_DB_PAYLOAD_HASH,
    QS_DB_EXPIRED,
    QS_DB_ROLLBACK,
    QS_DB_BAD_RECORD,
    QS_DB_DUPLICATE,
    QS_DB_NO_MEMORY,
    QS_DB_CRYPTO,
    QS_DB_COUNT_
} qs_sigdb_rc;

typedef struct qs_trusted_key {
    uint16_t sig_alg;
    const char *signer; /* compared byte-for-byte with the block's signer id */
    uint8_t pub[QS_P384_PUB_BLOB];
} qs_trusted_key;

typedef struct qs_db_entry {
    uint32_t id;
    uint8_t kind, strength, algorithm, flags;
    const uint8_t *pattern; /* points into the loaded copy */
    uint16_t pattern_len;
    uint16_t source_len;
    const char *source; /* UTF-8, not NUL-terminated */
} qs_db_entry;

typedef struct qs_sigdb {
    uint8_t *bytes; /* owned copy of the whole file */
    uint64_t size;
    uint64_t db_version, created, expiry;
    uint8_t file_sha256[32]; /* identity: SHA-256 of the whole file */
    char signer[QS_SIGDB_MAX_SIGNER + 1];
    uint32_t n;
    qs_db_entry *entries;
    qs_pattern *pats; /* scanner view: the entries the byte scanner runs (all but IMMEDIATE), in id order */
    uint32_t n_pats;
    qs_db scan;
} qs_sigdb;

/* Loads and checks a DB image. On failure *out is empty and must still be freed (harmless).
 * now = current unix time; last_seen = highest db_version accepted before (0 if none). */
qs_sigdb_rc qs_sigdb_load(const uint8_t *data, uint64_t size, const qs_trusted_key *keys, uint32_t nkeys,
                          uint64_t now, uint64_t last_seen, qs_sigdb *out);
void qs_sigdb_free(qs_sigdb *db);

const char *qs_sigdb_rc_name(qs_sigdb_rc rc);
const char *qs_pat_kind_name(uint32_t k);

/* ---- building (qsdb-tool and tests) ---- */

typedef struct qs_db_builder {
    uint8_t *buf;
    uint64_t len, cap;
    int failed;
} qs_db_builder;

/* Starts a container: writes the header with payload_len / hash left for finish. */
void qs_dbb_init(qs_db_builder *b, uint64_t db_version, uint64_t created, uint64_t expiry);
/* Appends one PATTERN record (no validation beyond sizes: the loader is the judge). */
void qs_dbb_pattern(qs_db_builder *b, uint32_t id, uint8_t kind, uint8_t strength, uint8_t algorithm, uint8_t flags,
                    const uint8_t *pat, uint16_t pat_len, const char *source, uint16_t source_len);
/* Appends a raw record (tests). */
void qs_dbb_record(qs_db_builder *b, uint16_t type, const uint8_t *value, uint32_t len);
/* Fixes payload_len and payload_sha256. After this, signatures may be appended. */
qs_rc qs_dbb_seal(qs_db_builder *b);
/* Starts the signature section with sig_count, then appends signatures. */
void qs_dbb_sig_count(qs_db_builder *b, uint32_t count);
void qs_dbb_sig(qs_db_builder *b, uint16_t sig_alg, const char *signer, const uint8_t *sig, uint32_t sig_len);
/* Signs header+payload (first 80 + payload_len bytes) with a P-384 private blob and appends it. */
qs_rc qs_dbb_sign_p384(qs_db_builder *b, const uint8_t priv[QS_P384_PRIV_BLOB], const char *signer);
void qs_dbb_free(qs_db_builder *b);

/* DER encoding of a dotted OID ("1.2.840.113549.1.1.1"), tag + length + content.
 * Returns the encoded length, or 0 if the text is not a valid OID or does not fit. */
size_t qs_oid_der(const char *dotted, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* QS_SIGDB_H */
