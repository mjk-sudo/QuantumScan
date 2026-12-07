/* Built only with -DQS_SELFTEST_FAIL=ON. Proves end to end that
 *  (1) a failing check turns CTest red (exit code -> ctest -> build.cmd), and
 *  (2) under msvc-asan, AddressSanitizer is really active (heap overflow canary).
 * Never enabled in CI. */
#include "qs_test.h"

static volatile int one = 1;

static void deliberately_fails(void) { QS_CHECK_EQ_U64(one, 2); }

#if defined(__SANITIZE_ADDRESS__)
static void asan_canary_heap_overflow(void) {
    volatile char *p = (volatile char *)malloc(16);
    QS_REQUIRE(p != NULL);
    p[16] = 1; /* one byte past the allocation: ASan must abort here */
    free((void *)p);
    QS_CHECK(!"ASan did not catch the overflow");
}
#endif

#if defined(__SANITIZE_ADDRESS__)
QS_TEST_MAIN(QS_T(deliberately_fails), QS_T(asan_canary_heap_overflow))
#else
QS_TEST_MAIN(QS_T(deliberately_fails))
#endif
