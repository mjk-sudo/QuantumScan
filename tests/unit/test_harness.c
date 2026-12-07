/* Self-tests for tests/qs_test.h: a harness that cannot fail is worthless. */
#include "qs_test.h"

/* volatile: keep conditions non-constant (C4127 under /W4 /WX). */
static volatile int one = 1, two = 2;

static void passing_checks_record_nothing(void) {
    QS__CAPTURE_BEGIN();
    QS_CHECK(one == 1);
    QS_CHECK_EQ_U64(42, 42);
    QS_CHECK_STR_EQ("abc", "abc");
    QS_CHECK_MEM_EQ("xyz", "xyz", 3);
    int n = QS__CAPTURE_END();
    QS_CHECK_EQ_U64(n, 0);
}

static void failing_checks_are_counted(void) {
    QS__CAPTURE_BEGIN();
    QS_CHECK(one == two);
    QS_CHECK_EQ_U64(1, 2);
    QS_CHECK_EQ_U64(0xFFFFFFFFFFFFFFFFull, 0);
    QS_CHECK_STR_EQ("abc", "abd");
    QS_CHECK_STR_EQ(NULL, "abc");
    QS_CHECK_MEM_EQ("xyz", "xya", 3);
    int n = QS__CAPTURE_END();
    QS_CHECK_EQ_U64(n, 6);
}

static int require_helper_reached_end;
static void require_helper(void) {
    QS_REQUIRE(one == two);
    require_helper_reached_end = 1;
}

static void require_returns_early(void) {
    require_helper_reached_end = 0;
    QS__CAPTURE_BEGIN();
    require_helper();
    int n = QS__CAPTURE_END();
    QS_CHECK_EQ_U64(n, 1);
    QS_CHECK(require_helper_reached_end == 0);
}

static void check_evaluates_operands_once(void) {
    int i = 0;
    QS_CHECK_EQ_U64(++i, 1);
    QS_CHECK_EQ_U64(i, 1);
}

QS_TEST_MAIN(
    QS_T(passing_checks_record_nothing),
    QS_T(failing_checks_are_counted),
    QS_T(require_returns_early),
    QS_T(check_evaluates_operands_once))
