/* Signed DB container: loader (hostile input) and builder (qsdb-tool, tests). See sigdb.h. */
#include "qs/sigdb.h"
#include "qs/numscan.h"
#include "qs/bytes.h"
#include "qs/hash.h"
#include "qs/model.h"

#include <windows.h>
#include <stdlib.h>
#include <string.h>

/* The signature bypass exists only for the fuzz harness and cannot reach a product build:
 * CMake defines QS_FUZZING only when QS_FUZZ=ON, which builds nothing but fuzz targets. */
#if defined(QS_SIGDB_FUZZ_NOVERIFY) && !defined(QS_FUZZING)
#error "QS_SIGDB_FUZZ_NOVERIFY is for fuzz builds only"
#endif

static const uint8_t MAGIC[8] = {'Q', 'S', 'D', 'B', '\r', '\n', 0x1A, '\n'};

const char *qs_sigdb_rc_name(qs_sigdb_rc rc) {
    static const char *const t[] = {"OK", "BAD_ARG", "TRUNCATED", "BAD_MAGIC", "BAD_FORMAT", "BAD_LAYOUT",
                                    "TOO_LARGE", "SIG_MISSING", "SIG_UNKNOWN_ALG", "SIG_UNKNOWN_SIGNER",
                                    "SIG_INVALID", "PAYLOAD_HASH", "EXPIRED", "ROLLBACK", "BAD_RECORD",
                                    "DUPLICATE", "NO_MEMORY", "CRYPTO"};
    _Static_assert(sizeof t / sizeof t[0] == QS_DB_COUNT_, "name table");
    return (unsigned)rc < QS_DB_COUNT_ ? t[rc] : "UNKNOWN";
}

const char *qs_pat_kind_name(uint32_t k) {
    static const char *const t[] = {"UNKNOWN", "ANSI", "UTF16LE", "OID_DER", "BYTES", "OID_VALUE", "IMMEDIATE", "CLR_TYPE", "SYMBOL", "NUMBER"};
    _Static_assert(sizeof t / sizeof t[0] == QS_PK_COUNT_, "kind names");
    return k < QS_PK_COUNT_ ? t[k] : "UNKNOWN";
}

void qs_sigdb_free(qs_sigdb *db) {
    if (db == NULL) return;
    free(db->bytes);
    free(db->entries);
    free(db->pats);
    memset(db, 0, sizeof *db);
}

/* ---- loader ---- */

typedef struct sigblk {
    uint16_t alg, signer_len;
    uint32_t sig_len;
    uint64_t signer_off, sig_off;
} sigblk;


/* qsort_s comparator: ctx = entries array (no global state, so loading is reentrant) */
static int cmp_pattern(void *ctx, const void *x, const void *y) {
    const qs_db_entry *e = (const qs_db_entry *)ctx;
    const qs_db_entry *a = &e[*(const uint32_t *)x], *b = &e[*(const uint32_t *)y];
    uint16_t m = a->pattern_len < b->pattern_len ? a->pattern_len : b->pattern_len;
    int c = memcmp(a->pattern, b->pattern, m);
    if (c) return c;
    return (int)a->pattern_len - (int)b->pattern_len;
}

static qs_sigdb_rc parse_records(qs_sigdb *db, qs_buf pay) {
    /* pass 1: count and validate */
    uint32_t n = 0;
    for (uint64_t off = 0; off < pay.len;) {
        uint16_t type, rsv;
        uint32_t len;
        if (qs_rd_u16le(pay, off, &type) || qs_rd_u16le(pay, off + 2, &rsv) || qs_rd_u32le(pay, off + 4, &len))
            return QS_DB_BAD_RECORD;
        if (type != QS_REC_PATTERN || rsv != 0 || !qs_range_ok(pay.len, off + 8, len)) return QS_DB_BAD_RECORD;
        if (++n > QS_SIGDB_MAX_RECORDS) return QS_DB_TOO_LARGE;
        off += 8u + len;
    }
    if (n == 0) return QS_DB_BAD_RECORD;
    uint32_t n_imm = 0;
    db->entries = (qs_db_entry *)calloc(n, sizeof *db->entries);
    db->pats = (qs_pattern *)calloc(n, sizeof *db->pats);
    uint32_t *idx = (uint32_t *)malloc(n * sizeof *idx);
    if (!db->entries || !db->pats || !idx) {
        free(idx);
        return QS_DB_NO_MEMORY;
    }
    /* pass 2: decode */
    uint32_t k = 0;
    qs_sigdb_rc rc = QS_DB_OK;
    for (uint64_t off = 0; off < pay.len && rc == QS_DB_OK; k++) {
        uint32_t len;
        qs_rd_u32le(pay, off + 4, &len);
        qs_buf v = {pay.ptr + off + 8, len};
        off += 8u + len;
        qs_db_entry *e = &db->entries[k];
        if (len < 12) { rc = QS_DB_BAD_RECORD; break; }
        qs_rd_u32le(v, 0, &e->id);
        e->kind = v.ptr[4];
        e->strength = v.ptr[5];
        e->algorithm = v.ptr[6];
        e->flags = v.ptr[7];
        qs_rd_u16le(v, 8, &e->pattern_len);
        qs_rd_u16le(v, 10, &e->source_len);
        if ((uint64_t)12 + e->pattern_len + e->source_len != len || e->pattern_len == 0 ||
            e->pattern_len > QS_SCAN_MAX_PATTERN_LEN || e->source_len == 0 || e->kind == 0 ||
            e->kind >= QS_PK_COUNT_ || e->strength < QS_STR_WEAK || e->strength > QS_STR_STRONG ||
            e->algorithm == 0 || e->algorithm >= QS_ALG_COUNT_ || (e->flags & ~QS_PATF_KNOWN_) ||
            (k && e->id <= db->entries[k - 1].id)) {
            rc = QS_DB_BAD_RECORD;
            break;
        }
        e->pattern = v.ptr + 12;
        e->source = (const char *)(v.ptr + 12 + e->pattern_len);
        if ((e->flags & QS_PATF_WHOLE_STRING) && e->kind != QS_PK_ANSI && e->kind != QS_PK_UTF16LE && e->kind != QS_PK_NUMBER) rc = QS_DB_BAD_RECORD;
        if (e->kind == QS_PK_NUMBER && (e->pattern_len < QS_NUM_MIN_LEN || e->pattern_len > QS_NUM_MAX_LEN || e->pattern[0] == 0)) rc = QS_DB_BAD_RECORD;
        if (e->kind == QS_PK_UTF16LE && (e->pattern_len & 1)) rc = QS_DB_BAD_RECORD;
        if (e->kind == QS_PK_OID_DER &&
            (e->pattern_len < 3 || e->pattern[0] != 0x06 || e->pattern[1] != e->pattern_len - 2u))
            rc = QS_DB_BAD_RECORD;
        /* policy: a bare OID value is at least 5 bytes (shorter ones occur by chance) and ends
         * on a byte with bit 7 clear (the last byte of the last arc) */
        if (e->kind == QS_PK_OID_VALUE && (e->pattern_len < 5 || (e->pattern[e->pattern_len - 1] & 0x80)))
            rc = QS_DB_BAD_RECORD;
        /* an immediate is an 8-byte value; at least 3 significant bytes (smaller values occur by chance) */
        if (e->kind == QS_PK_IMMEDIATE && (e->pattern_len != 8 || (e->pattern[2] == 0 && e->pattern[3] == 0 &&
                                                                  e->pattern[4] == 0 && e->pattern[5] == 0 &&
                                                                  e->pattern[6] == 0 && e->pattern[7] == 0)))
            rc = QS_DB_BAD_RECORD;
        if (e->kind == QS_PK_CLR_TYPE || e->kind == QS_PK_SYMBOL) { /* printable ASCII; a type has a namespace */
            const uint8_t *dot = memchr(e->pattern, '.', e->pattern_len);
            if (e->kind == QS_PK_CLR_TYPE && (!dot || dot == e->pattern || e->pattern[e->pattern_len - 1] == '.')) rc = QS_DB_BAD_RECORD;
            for (uint32_t b = 0; b < e->pattern_len; b++)
                if (e->pattern[b] <= 0x20 || e->pattern[b] > 0x7E) rc = QS_DB_BAD_RECORD;
        }
        if (e->kind == QS_PK_CLR_TYPE || e->kind == QS_PK_SYMBOL || e->kind == QS_PK_NUMBER) { idx[k] = k; continue; }
        if (e->kind != QS_PK_IMMEDIATE) db->pats[db->n_pats++] = (qs_pattern){e->pattern, e->pattern_len, e->id};
        else if (++n_imm > QS_SIGDB_MAX_IMMEDIATES) rc = QS_DB_TOO_LARGE;
        idx[k] = k;
    }
    if (rc == QS_DB_OK) {
        qsort_s(idx, n, sizeof *idx, cmp_pattern, db->entries);
        for (uint32_t i = 1; i < n; i++)
            if (cmp_pattern(db->entries, &idx[i - 1], &idx[i]) == 0) { rc = QS_DB_DUPLICATE; break; }
    }
    free(idx);
    db->n = rc == QS_DB_OK ? n : 0;
    return rc;
}

qs_sigdb_rc qs_sigdb_load(const uint8_t *data, uint64_t size, const qs_trusted_key *keys, uint32_t nkeys,
                          uint64_t now, uint64_t last_seen, qs_sigdb *out) {
    if (out == NULL) return QS_DB_BAD_ARG;
    memset(out, 0, sizeof *out);
    if ((data == NULL && size) || (keys == NULL && nkeys)) return QS_DB_BAD_ARG;
    qs_buf f = {data, size};

    /* 1. container bounds */
    if (size < sizeof MAGIC) return QS_DB_TRUNCATED;
    if (memcmp(data, MAGIC, sizeof MAGIC) != 0) return QS_DB_BAD_MAGIC;
    if (size < QS_SIGDB_HEADER) return QS_DB_TRUNCATED;
    uint32_t fmt, hlen;
    uint64_t ver, created, expiry, plen;
    qs_rd_u32le(f, 8, &fmt);
    qs_rd_u32le(f, 12, &hlen);
    qs_rd_u64le(f, 16, &ver);
    qs_rd_u64le(f, 24, &created);
    qs_rd_u64le(f, 32, &expiry);
    qs_rd_u64le(f, 40, &plen);
    if (fmt != QS_SIGDB_FORMAT || hlen != QS_SIGDB_HEADER) return QS_DB_BAD_FORMAT;
    if (plen > QS_SIGDB_MAX_PAYLOAD) return QS_DB_TOO_LARGE;
    if (created >= expiry) return QS_DB_BAD_LAYOUT;
    uint64_t signed_len = QS_SIGDB_HEADER + plen, off = signed_len;
    uint32_t nsig;
    if (qs_rd_u32le(f, off, &nsig)) return QS_DB_TRUNCATED;
    off += 4;
    if (nsig == 0) return QS_DB_SIG_MISSING;
    if (nsig > QS_SIGDB_MAX_SIGS) return QS_DB_BAD_LAYOUT;
    sigblk s[QS_SIGDB_MAX_SIGS];
    for (uint32_t i = 0; i < nsig; i++) {
        if (qs_rd_u16le(f, off, &s[i].alg) || qs_rd_u16le(f, off + 2, &s[i].signer_len) ||
            qs_rd_u32le(f, off + 4, &s[i].sig_len))
            return QS_DB_TRUNCATED;
        if (s[i].signer_len == 0 || s[i].signer_len > QS_SIGDB_MAX_SIGNER || s[i].sig_len == 0 ||
            s[i].sig_len > QS_SIGDB_MAX_SIGLEN)
            return QS_DB_BAD_LAYOUT;
        s[i].signer_off = off + 8;
        s[i].sig_off = s[i].signer_off + s[i].signer_len;
        off = s[i].sig_off + s[i].sig_len;
        if (off > size) return QS_DB_TRUNCATED;
    }
    if (off != size) return QS_DB_BAD_LAYOUT; /* trailing bytes */

#ifdef QS_SIGDB_FUZZ_NOVERIFY
    /* fuzz_db only (T10): skip 2 and 3 so the record parser behind them is reachable */
    (void)signed_len, (void)keys, (void)nkeys;
#else
    /* 2. every signature must verify against a trusted key (all-must-verify policy) */
    for (uint32_t i = 0; i < nsig; i++) {
        if (s[i].alg != QS_SIGALG_ECDSA_P384_SHA384) return QS_DB_SIG_UNKNOWN_ALG;
        const qs_trusted_key *key = NULL;
        for (uint32_t k = 0; k < nkeys && !key; k++) {
            size_t sl = keys[k].signer ? strlen(keys[k].signer) : 0;
            if (keys[k].sig_alg == s[i].alg && sl == s[i].signer_len && memcmp(keys[k].signer, data + s[i].signer_off, sl) == 0)
                key = &keys[k];
        }
        if (key == NULL) return QS_DB_SIG_UNKNOWN_SIGNER;
        qs_rc v = qs_p384_verify(key->pub, data, signed_len, data + s[i].sig_off, s[i].sig_len);
        if (v == QS_RC_BAD_ARG) return QS_DB_BAD_ARG; /* the trusted key itself is malformed */
        if (v != QS_RC_OK) return QS_DB_SIG_INVALID;
    }

    /* 3. payload hash (signed, so a mismatch means the signer produced a bad DB) */
    uint8_t h[32];
    if (qs_hash(QS_HASH_SHA256, data + QS_SIGDB_HEADER, plen, h, sizeof h) != QS_RC_OK) return QS_DB_CRYPTO;
    if (memcmp(h, data + 48, 32) != 0) return QS_DB_PAYLOAD_HASH;
#endif

    /* 4. expiry, 5. rollback */
    if (now >= expiry) return QS_DB_EXPIRED;
    if (ver < last_seen) return QS_DB_ROLLBACK;

    /* 6. records and duplicates, on an owned copy */
    out->bytes = (uint8_t *)malloc(size ? (size_t)size : 1);
    if (out->bytes == NULL) return QS_DB_NO_MEMORY;
    memcpy(out->bytes, data, (size_t)size);
    out->size = size;
    qs_buf pay = {out->bytes + QS_SIGDB_HEADER, plen};
    qs_sigdb_rc rc = parse_records(out, pay);
    if (rc != QS_DB_OK) {
        qs_sigdb_free(out);
        return rc;
    }
    if (qs_hash(QS_HASH_SHA256, data, size, out->file_sha256, 32) != QS_RC_OK) {
        qs_sigdb_free(out);
        return QS_DB_CRYPTO;
    }
    out->db_version = ver;
    out->created = created;
    out->expiry = expiry;
    memcpy(out->signer, data + s[0].signer_off, s[0].signer_len);
    out->signer[s[0].signer_len] = 0;
    if (qs_db_init(&out->scan, out->pats, out->n_pats, out->file_sha256) != QS_DONE) {
        qs_sigdb_free(out);
        return QS_DB_BAD_RECORD;
    }
    return QS_DB_OK;
}

/* ---- builder ---- */

static void put(qs_db_builder *b, const void *p, uint64_t n) {
    if (b->failed) return;
    if (b->len + n > b->cap) {
        uint64_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + n) nc *= 2;
        uint8_t *q = (uint8_t *)realloc(b->buf, (size_t)nc);
        if (q == NULL) { b->failed = 1; return; }
        b->buf = q;
        b->cap = nc;
    }
    if (n) memcpy(b->buf + b->len, p, (size_t)n);
    b->len += n;
}
static void put16(qs_db_builder *b, uint16_t v) { uint8_t x[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; put(b, x, 2); }
static void put32(qs_db_builder *b, uint32_t v) {
    uint8_t x[4];
    for (int i = 0; i < 4; i++) x[i] = (uint8_t)(v >> (8 * i));
    put(b, x, 4);
}
static void put64(qs_db_builder *b, uint64_t v) {
    uint8_t x[8];
    for (int i = 0; i < 8; i++) x[i] = (uint8_t)(v >> (8 * i));
    put(b, x, 8);
}

void qs_dbb_init(qs_db_builder *b, uint64_t db_version, uint64_t created, uint64_t expiry) {
    memset(b, 0, sizeof *b);
    static const uint8_t zero[32] = {0};
    put(b, MAGIC, 8);
    put32(b, QS_SIGDB_FORMAT);
    put32(b, QS_SIGDB_HEADER);
    put64(b, db_version);
    put64(b, created);
    put64(b, expiry);
    put64(b, 0);
    put(b, zero, 32);
}

void qs_dbb_record(qs_db_builder *b, uint16_t type, const uint8_t *value, uint32_t len) {
    put16(b, type);
    put16(b, 0);
    put32(b, len);
    put(b, value, len);
}

void qs_dbb_pattern(qs_db_builder *b, uint32_t id, uint8_t kind, uint8_t strength, uint8_t algorithm, uint8_t flags,
                    const uint8_t *pat, uint16_t pat_len, const char *source, uint16_t source_len) {
    put16(b, QS_REC_PATTERN);
    put16(b, 0);
    put32(b, 12u + pat_len + source_len);
    put32(b, id);
    uint8_t x[4] = {kind, strength, algorithm, flags};
    put(b, x, 4);
    put16(b, pat_len);
    put16(b, source_len);
    put(b, pat, pat_len);
    put(b, source, source_len);
}

qs_rc qs_dbb_seal(qs_db_builder *b) {
    if (b->failed || b->len < QS_SIGDB_HEADER) return QS_RC_NO_MEMORY;
    uint64_t plen = b->len - QS_SIGDB_HEADER;
    for (int i = 0; i < 8; i++) b->buf[40 + i] = (uint8_t)(plen >> (8 * i));
    return qs_hash(QS_HASH_SHA256, b->buf + QS_SIGDB_HEADER, plen, b->buf + 48, 32);
}

void qs_dbb_sig_count(qs_db_builder *b, uint32_t count) { put32(b, count); }

void qs_dbb_sig(qs_db_builder *b, uint16_t sig_alg, const char *signer, const uint8_t *sig, uint32_t sig_len) {
    size_t sl = strlen(signer);
    put16(b, sig_alg);
    put16(b, (uint16_t)sl);
    put32(b, sig_len);
    put(b, signer, sl);
    put(b, sig, sig_len);
}

qs_rc qs_dbb_sign_p384(qs_db_builder *b, const uint8_t priv[QS_P384_PRIV_BLOB], const char *signer) {
    if (b->failed || b->len < QS_SIGDB_HEADER) return QS_RC_BAD_ARG;
    uint64_t plen = 0;
    for (int i = 0; i < 8; i++) plen |= (uint64_t)b->buf[40 + i] << (8 * i);
    if (QS_SIGDB_HEADER + plen > b->len) return QS_RC_BAD_ARG;
    uint8_t sig[256];
    size_t sl = 0;
    qs_rc rc = qs_p384_sign(priv, b->buf, QS_SIGDB_HEADER + plen, sig, sizeof sig, &sl);
    if (rc != QS_RC_OK) return rc;
    qs_dbb_sig(b, QS_SIGALG_ECDSA_P384_SHA384, signer, sig, (uint32_t)sl);
    return b->failed ? QS_RC_NO_MEMORY : QS_RC_OK;
}

void qs_dbb_free(qs_db_builder *b) {
    if (b == NULL) return;
    free(b->buf);
    memset(b, 0, sizeof *b);
}

/* ---- OID DER (X.690 §8.19: first two arcs combined as 40*a0 + a1, base-128 subidentifiers) ---- */
size_t qs_oid_der(const char *s, uint8_t *out, size_t cap) {
    if (s == NULL || out == NULL || cap < 3) return 0;
    uint64_t arcs[64];
    size_t na = 0;
    const char *p = s;
    while (*p) {
        if (na == 64 || *p < '0' || *p > '9') return 0;
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') return 0; /* no leading zeros */
        uint64_t v = 0;
        while (*p >= '0' && *p <= '9') {
            if (v > (UINT64_MAX - 9) / 10) return 0;
            v = v * 10 + (uint64_t)(*p++ - '0');
        }
        arcs[na++] = v;
        if (*p == '.') {
            p++;
            if (!*p) return 0;
        } else if (*p) return 0;
    }
    if (na < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) || arcs[1] > UINT64_MAX - 80) return 0;
    uint8_t content[127];
    size_t n = 0;
    for (size_t i = 1; i < na; i++) {
        uint64_t v = i == 1 ? arcs[0] * 40 + arcs[1] : arcs[i];
        uint8_t tmp[10];
        size_t t = 0;
        do {
            tmp[t++] = (uint8_t)(v & 0x7F);
            v >>= 7;
        } while (v);
        if (n + t > sizeof content) return 0;
        while (t) { /* most significant group first; all but the last carry bit 7 */
            t--;
            content[n++] = (uint8_t)(tmp[t] | (t ? 0x80u : 0u));
        }
    }
    if (n + 2 > cap) return 0;
    out[0] = 0x06;
    out[1] = (uint8_t)n;
    memcpy(out + 2, content, n);
    return n + 2;
}
