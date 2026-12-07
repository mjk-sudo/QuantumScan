#include "qs_test.h"
#include "qs/version.h"

static void version_string_is_stable(void) {
    const char *v = qs_version_string();
    QS_REQUIRE(v != NULL);
    QS_CHECK_STR_EQ(v, QS_VERSION_STRING);
    QS_CHECK(strlen(v) > 0 && strlen(v) < 64);
}

QS_TEST_MAIN(QS_T(version_string_is_stable))
