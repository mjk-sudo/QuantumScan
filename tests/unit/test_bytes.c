/* T2: overflow helpers, range checks, bounds-checked readers. */
#include "qs_test.h"
#include "qs/bytes.h"

static const uint64_t U64MAX = UINT64_MAX;

static void add_ovf_boundaries(void) {
    uint64_t r = 7;
    QS_CHECK(!qs_add_ovf(0, 0, &r) && r == 0);
    QS_CHECK(!qs_add_ovf(U64MAX, 0, &r) && r == U64MAX);
    QS_CHECK(!qs_add_ovf(U64MAX - 1, 1, &r) && r == U64MAX);
    QS_CHECK(qs_add_ovf(U64MAX, 1, &r) && r == 0);
    QS_CHECK(qs_add_ovf(U64MAX, U64MAX, &r) && r == 0);
    QS_CHECK(qs_add_ovf(UINT64_C(1) << 63, UINT64_C(1) << 63, &r) && r == 0);
    QS_CHECK(!qs_add_ovf((UINT64_C(1) << 63) - 1, UINT64_C(1) << 63, &r) && r == U64MAX);
}

static void mul_ovf_boundaries(void) {
    uint64_t r = 7;
    QS_CHECK(!qs_mul_ovf(0, U64MAX, &r) && r == 0);
    QS_CHECK(!qs_mul_ovf(1, U64MAX, &r) && r == U64MAX);
    QS_CHECK(qs_mul_ovf(2, U64MAX, &r) && r == 0);
    QS_CHECK(!qs_mul_ovf(UINT64_C(0xFFFFFFFF), UINT64_C(0x100000001), &r) && r == U64MAX);
    QS_CHECK(qs_mul_ovf(UINT64_C(0x100000000), UINT64_C(0x100000000), &r) && r == 0);
    QS_CHECK(!qs_mul_ovf(UINT64_C(0x100000000), UINT64_C(0xFFFFFFFF), &r) &&
             r == UINT64_C(0xFFFFFFFF00000000));
    QS_CHECK(!qs_mul_ovf(40, 1000, &r) && r == 40000);
}

static void range_ok_table(void) {
    struct { uint64_t len, off, n; int ok; } t[] = {
        {0, 0, 0, 1}, {0, 0, 1, 0}, {0, 1, 0, 0},
        {10, 0, 10, 1}, {10, 10, 0, 1}, {10, 10, 1, 0}, {10, 9, 1, 1}, {10, 9, 2, 0},
        {10, 11, 0, 0}, {10, U64MAX, 1, 0}, {10, 1, U64MAX, 0}, {10, U64MAX, U64MAX, 0},
        {U64MAX, U64MAX, 0, 1}, {U64MAX, U64MAX - 1, 1, 1}, {U64MAX, U64MAX - 1, 2, 0},
        {U64MAX, 0, U64MAX, 1}, {U64MAX, 1, U64MAX, 0},
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        int got = qs_range_ok(t[i].len, t[i].off, t[i].n) ? 1 : 0;
        if (got != t[i].ok) {
            fprintf(stdout, "    case %zu: len=%llu off=%llu n=%llu\n", i,
                    (unsigned long long)t[i].len, (unsigned long long)t[i].off,
                    (unsigned long long)t[i].n);
        }
        QS_CHECK_EQ_U64(got, t[i].ok);
    }
}

/* Reference: x64 is little-endian, so memcpy into an integer is an independent oracle. */
static uint64_t ref_le(const uint8_t *p, unsigned n) {
    uint64_t v = 0;
    memcpy(&v, p, n);
    return v;
}

static void readers_all_offsets_and_widths(void) {
    uint8_t src[16];
    for (int i = 0; i < 16; i++) src[i] = (uint8_t)(0xA0 + i * 7);
    const uint64_t far_offs[] = {U64MAX, U64MAX - 1, U64MAX - 3, U64MAX - 7, UINT64_C(1) << 63};
    for (uint64_t len = 0; len <= 16; len++) {
        qs_buf b;
        QS_REQUIRE(qs_buf_make(src, len, &b) == QS_RC_OK);
        uint64_t offs[32];
        size_t no = 0;
        for (uint64_t o = 0; o <= len + 2; o++) offs[no++] = o;
        for (size_t k = 0; k < sizeof far_offs / sizeof far_offs[0]; k++) offs[no++] = far_offs[k];
        for (size_t k = 0; k < no; k++) {
            uint64_t off = offs[k];
            uint8_t v8 = 0x55; uint16_t v16 = 0x55; uint32_t v32 = 0x55; uint64_t v64 = 0x55;
            qs_rc r8 = qs_rd_u8(b, off, &v8);
            qs_rc r16 = qs_rd_u16le(b, off, &v16);
            qs_rc r32 = qs_rd_u32le(b, off, &v32);
            qs_rc r64 = qs_rd_u64le(b, off, &v64);
            int ok1 = off < len, ok2 = off + 2 <= len && off < len, ok4 = off + 4 <= len && off < len,
                ok8 = off + 8 <= len && off < len;
            QS_CHECK_EQ_U64(r8, ok1 ? QS_RC_OK : QS_RC_RANGE);
            QS_CHECK_EQ_U64(r16, ok2 ? QS_RC_OK : QS_RC_RANGE);
            QS_CHECK_EQ_U64(r32, ok4 ? QS_RC_OK : QS_RC_RANGE);
            QS_CHECK_EQ_U64(r64, ok8 ? QS_RC_OK : QS_RC_RANGE);
            QS_CHECK_EQ_U64(v8, ok1 ? ref_le(src + off, 1) : 0);
            QS_CHECK_EQ_U64(v16, ok2 ? ref_le(src + off, 2) : 0);
            QS_CHECK_EQ_U64(v32, ok4 ? ref_le(src + off, 4) : 0);
            QS_CHECK_EQ_U64(v64, ok8 ? ref_le(src + off, 8) : 0);
        }
    }
}

static void readers_reject_bad_args(void) {
    qs_buf bad = {NULL, 4};
    qs_buf empty = {NULL, 0};
    uint32_t v = 9;
    QS_CHECK_EQ_U64(qs_rd_u32le(bad, 0, &v), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(v, 0);
    QS_CHECK_EQ_U64(qs_rd_u32le(empty, 0, &v), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_rd_u32le(empty, 0, NULL), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_buf_make(NULL, 1, &empty), QS_RC_BAD_ARG);
    QS_CHECK(empty.ptr == NULL && empty.len == 0);
    QS_CHECK_EQ_U64(qs_buf_make(NULL, 0, &empty), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_buf_make((const uint8_t *)"x", 1, NULL), QS_RC_BAD_ARG);
}

static void rd_bytes_and_sub(void) {
    const uint8_t src[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    qs_buf b, s;
    QS_REQUIRE(qs_buf_make(src, 8, &b) == QS_RC_OK);
    uint8_t dst[8] = {0};
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 2, 4, dst), QS_RC_OK);
    QS_CHECK_MEM_EQ(dst, src + 2, 4);
    memset(dst, 0xEE, sizeof dst);
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 5, 4, dst), QS_RC_RANGE);
    QS_CHECK(dst[0] == 0xEE); /* untouched on error */
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 8, 0, NULL), QS_RC_OK);
    QS_CHECK_EQ_U64(qs_rd_bytes(b, 0, 1, NULL), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_rd_bytes(b, U64MAX, 2, dst), QS_RC_RANGE);

    QS_CHECK_EQ_U64(qs_buf_sub(b, 3, 5, &s), QS_RC_OK);
    QS_CHECK(s.ptr == src + 3 && s.len == 5);
    uint8_t v = 0;
    QS_CHECK_EQ_U64(qs_rd_u8(s, 4, &v), QS_RC_OK);
    QS_CHECK_EQ_U64(v, 8);
    QS_CHECK_EQ_U64(qs_rd_u8(s, 5, &v), QS_RC_RANGE);
    QS_CHECK_EQ_U64(qs_buf_sub(b, 8, 0, &s), QS_RC_OK);
    QS_CHECK(s.ptr == NULL && s.len == 0);
    QS_CHECK_EQ_U64(qs_buf_sub(b, 3, 6, &s), QS_RC_RANGE);
    QS_CHECK(s.ptr == NULL && s.len == 0);
    QS_CHECK_EQ_U64(qs_buf_sub(b, U64MAX, U64MAX, &s), QS_RC_RANGE);
}

static void rc_names_are_stable(void) {
    QS_CHECK_STR_EQ(qs_rc_name(QS_RC_OK), "QS_RC_OK");
    QS_CHECK_STR_EQ(qs_rc_name(QS_RC_TOO_LARGE), "QS_RC_TOO_LARGE");
    QS_CHECK_STR_EQ(qs_rc_name((qs_rc)999), "QS_RC_UNKNOWN");
}

QS_TEST_MAIN(
    QS_T(add_ovf_boundaries),
    QS_T(mul_ovf_boundaries),
    QS_T(range_ok_table),
    QS_T(readers_all_offsets_and_widths),
    QS_T(readers_reject_bad_args),
    QS_T(rd_bytes_and_sub),
    QS_T(rc_names_are_stable))
