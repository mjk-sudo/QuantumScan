/* T2: guard-page memory-safety sweep (SPEC §10).
 * Every reader, rd_bytes, qs_hash and qs_input_from_memory runs over buffers placed
 * flush against PAGE_NOACCESS pages, for every length 0..GP_MAX_LEN. An over-read or
 * under-read of one byte raises an access violation and crashes the test. */
#include "qs_test.h"
#include "guardpage.h"
#include "qs/bytes.h"
#include "qs/hash.h"
#include "qs/input.h"

#define GP_MAX_LEN 320u

static qs_gp_region g_r;

/* Allocated on first use so any test can run alone under a filter. */
static int region(void) {
    if (g_r.base == NULL && qs_gp_alloc(GP_MAX_LEN + 128, &g_r) != 0) return 0;
    return 1;
}

static void guard_pages_really_fault(void) {
    QS_REQUIRE(region());
    uint8_t *end = g_r.data + g_r.data_size;
    QS_CHECK(qs_gp_read_faults(end) == 1);          /* first byte of trailing guard */
    QS_CHECK(qs_gp_read_faults(g_r.data - 1) == 1); /* last byte of leading guard */
    QS_CHECK(qs_gp_read_faults(end - 1) == 0);      /* last data byte is readable */
    QS_CHECK(qs_gp_read_faults(g_r.data) == 0);     /* first data byte is readable */
}

static void fill(uint8_t *p, size_t len, unsigned seed) {
    for (size_t i = 0; i < len; i++) p[i] = (uint8_t)(i * 29u + seed);
}

/* Read everything readable, and probe the first offsets past the end. */
static void sweep_readers(const uint8_t *p, uint64_t len) {
    qs_buf b;
    QS_REQUIRE(qs_buf_make(len ? p : NULL, len, &b) == QS_RC_OK);
    for (uint64_t off = 0; off <= len + 9; off++) {
        uint8_t v8; uint16_t v16; uint32_t v32; uint64_t v64;
        QS_CHECK_EQ_U64(qs_rd_u8(b, off, &v8), off + 1 <= len ? QS_RC_OK : QS_RC_RANGE);
        QS_CHECK_EQ_U64(qs_rd_u16le(b, off, &v16), off + 2 <= len ? QS_RC_OK : QS_RC_RANGE);
        QS_CHECK_EQ_U64(qs_rd_u32le(b, off, &v32), off + 4 <= len ? QS_RC_OK : QS_RC_RANGE);
        QS_CHECK_EQ_U64(qs_rd_u64le(b, off, &v64), off + 8 <= len ? QS_RC_OK : QS_RC_RANGE);
    }
    uint8_t copy[GP_MAX_LEN + 1];
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 0, len, copy), QS_RC_OK);
    if (len) QS_CHECK_MEM_EQ(copy, p, (size_t)len);
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 0, len + 1, copy), QS_RC_RANGE);
    if (len) {
        qs_buf s;
        QS_CHECK_EQ_U64(qs_buf_sub(b, len - 1, 1, &s), QS_RC_OK);
        QS_CHECK_EQ_U64(qs_buf_sub(b, len - 1, 2, &s), QS_RC_RANGE);
    }
}

static void hash_and_copy(const uint8_t *p, uint64_t len) {
    uint8_t d[QS_SHA256_LEN], d384[QS_SHA384_LEN];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, len ? p : NULL, len, d, sizeof d), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA384, len ? p : NULL, len, d384, sizeof d384), QS_RC_OK);
    qs_input in;
    QS_REQUIRE(qs_input_from_memory(len ? p : NULL, len, 0, &in) == QS_RC_OK);
    QS_CHECK_EQ_U64(in.len, len);
    QS_CHECK_MEM_EQ(in.sha256, d, sizeof d);
    if (len) QS_CHECK_MEM_EQ(in.data, p, (size_t)len);
    qs_input_free(&in);
}

static void trailing_flush_every_length(void) {
    QS_REQUIRE(region());
    for (uint64_t len = 0; len <= GP_MAX_LEN; len++) {
        uint8_t *p = qs_gp_trailing(&g_r, (size_t)len);
        fill(p, (size_t)len, (unsigned)len);
        sweep_readers(p, len);
        hash_and_copy(p, len);
    }
}

static void leading_flush_every_length(void) {
    QS_REQUIRE(region());
    for (uint64_t len = 0; len <= GP_MAX_LEN; len++) {
        uint8_t *p = qs_gp_leading(&g_r);
        fill(p, (size_t)len, (unsigned)len + 3u);
        sweep_readers(p, len);
        hash_and_copy(p, len);
    }
}

/* Start alignments 0..63 for a spread of lengths, buffer ending `gap` bytes before the guard. */
static void every_start_alignment(void) {
    QS_REQUIRE(region());
    const uint64_t lens[] = {0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255};
    for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        for (size_t align = 0; align < 64; align++) {
            /* choose gap so that (start mod 64) == align */
            uintptr_t end = (uintptr_t)(g_r.data + g_r.data_size);
            uintptr_t start0 = end - (uintptr_t)lens[i];
            size_t gap = (size_t)((start0 - align) & 63u);
            uint8_t *p = qs_gp_trailing_gap(&g_r, (size_t)lens[i], gap);
            QS_CHECK_EQ_U64(((uintptr_t)p) & 63u, align);
            fill(p, (size_t)lens[i], (unsigned)align);
            sweep_readers(p, lens[i]);
        }
    }
}

QS_TEST_MAIN(
    QS_T(guard_pages_really_fault),
    QS_T(trailing_flush_every_length),
    QS_T(leading_flush_every_length),
    QS_T(every_start_alignment))
