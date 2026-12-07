/* Minimal C test harness for QuantumScan. Header-only; include in exactly one
 * translation unit per test executable, then end that file with QS_TEST_MAIN(...).
 *
 * Exit status: 0 = all selected tests passed, 1 = at least one failure,
 *              2 = no test selected (bad filter), 3 = harness misuse.
 * Usage: test_x.exe [substring-filter]
 */
#ifndef QS_TEST_H
#define QS_TEST_H

#include <windows.h>
#include <crtdbg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct qs_test_case {
    const char *name;
    void (*fn)(void);
} qs_test_case;

static int qs__test_failed;   /* failures in the current test */
static int qs__capture;       /* >0: count failures silently (harness self-test) */
static int qs__captured;      /* failures counted while capturing */

static void qs__fail(const char *file, int line, const char *msg) {
    if (qs__capture > 0) {
        qs__captured++;
        return;
    }
    qs__test_failed++;
    fprintf(stdout, "    %s(%d): check failed: %s\n", file, line, msg);
}

static void qs__fail_u64(const char *file, int line, const char *a_txt, const char *b_txt,
                         unsigned long long a, unsigned long long b) {
    char buf[512];
    _snprintf_s(buf, sizeof buf, _TRUNCATE, "%s == %s (0x%llX vs 0x%llX)", a_txt, b_txt, a, b);
    qs__fail(file, line, buf);
}

#define QS_CHECK(expr)                                                  \
    do {                                                                \
        if (!(expr)) qs__fail(__FILE__, __LINE__, #expr);               \
    } while (0)

/* Like QS_CHECK but returns from the (void) test function on failure. */
#define QS_REQUIRE(expr)                                                \
    do {                                                                \
        if (!(expr)) { qs__fail(__FILE__, __LINE__, #expr); return; }   \
    } while (0)

#define QS_CHECK_EQ_U64(a, b)                                           \
    do {                                                                \
        unsigned long long qs__a = (unsigned long long)(a);             \
        unsigned long long qs__b = (unsigned long long)(b);             \
        if (qs__a != qs__b)                                             \
            qs__fail_u64(__FILE__, __LINE__, #a, #b, qs__a, qs__b);     \
    } while (0)

#define QS_CHECK_STR_EQ(a, b)                                           \
    do {                                                                \
        const char *qs__sa = (a), *qs__sb = (b);                        \
        if (!qs__sa || !qs__sb || strcmp(qs__sa, qs__sb) != 0)          \
            qs__fail(__FILE__, __LINE__, #a " streq " #b);              \
    } while (0)

#define QS_CHECK_MEM_EQ(a, b, n)                                        \
    do {                                                                \
        if (memcmp((a), (b), (n)) != 0)                                 \
            qs__fail(__FILE__, __LINE__, "memeq(" #a ", " #b ", " #n ")"); \
    } while (0)

/* Harness self-test support: run checks whose failures are counted, not reported. */
#define QS__CAPTURE_BEGIN() (qs__capture++, qs__captured = 0)
#define QS__CAPTURE_END()   (qs__capture--, qs__captured)

static void qs__quiet_crash_dialogs(void) {
    /* Unattended runs must never block on a dialog: report to stderr instead. */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
}

static int qs_test_run(const qs_test_case *cases, size_t n, int argc, char **argv) {
    const char *filter = argc > 1 ? argv[1] : NULL;
    size_t ran = 0, failed = 0;
    qs__quiet_crash_dialogs();
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t i = 0; i < n; i++) {
        if (filter && !strstr(cases[i].name, filter)) continue;
        qs__test_failed = 0;
        fprintf(stdout, "[ RUN  ] %s\n", cases[i].name);
        cases[i].fn();
        if (qs__capture != 0) {
            fprintf(stdout, "[ MISUSE ] %s left capture mode open\n", cases[i].name);
            return 3;
        }
        fprintf(stdout, "%s %s\n", qs__test_failed ? "[ FAIL ]" : "[  OK  ]", cases[i].name);
        ran++;
        if (qs__test_failed) failed++;
    }
    fprintf(stdout, "== %zu run, %zu passed, %zu failed\n", ran, ran - failed, failed);
    if (ran == 0) return 2;
    return failed ? 1 : 0;
}

#define QS_T(fn) { #fn, fn }
#define QS_TEST_MAIN(...)                                                       \
    int main(int argc, char **argv) {                                           \
        static const qs_test_case qs__cases[] = { __VA_ARGS__ };                \
        return qs_test_run(qs__cases, sizeof qs__cases / sizeof qs__cases[0],   \
                           argc, argv);                                         \
    }

#endif /* QS_TEST_H */
