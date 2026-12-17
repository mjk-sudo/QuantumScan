/* T2: input loader (SPEC §3.1, §5.1). Files are created in a private temp dir. */
#include "qs_test.h"
#include "qs/input.h"
#include "core/input_internal.h"

#include <winioctl.h>

static wchar_t g_dir[MAX_PATH];
static void ensure_dir(void);

static void make_path(wchar_t *out, size_t cap, const wchar_t *name) {
    ensure_dir();
    _snwprintf_s(out, cap, _TRUNCATE, L"%s\\%s", g_dir, name);
}

static int write_file(const wchar_t *path, const void *data, DWORD n) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD w = 0;
    BOOL ok = n == 0 || WriteFile(h, data, n, &w, NULL);
    CloseHandle(h);
    return (ok && w == n) ? 0 : -1;
}

static void cleanup_dir(void);

/* Created on first use and removed at exit, so a test filter can never leave
 * g_dir empty (an empty g_dir would point cleanup at the drive root). */
static void ensure_dir(void) {
    if (g_dir[0]) return;
    wchar_t tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) abort();
    _snwprintf_s(g_dir, MAX_PATH, _TRUNCATE, L"%sqs_test_input_%lu_%llu", tmp,
                 GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    if (!CreateDirectoryW(g_dir, NULL)) abort();
    atexit(cleanup_dir);
}

static void cleanup_dir(void) {
    if (!g_dir[0]) return;
    wchar_t pat[MAX_PATH], p[MAX_PATH];
    WIN32_FIND_DATAW fd;
    make_path(pat, MAX_PATH, L"*");
    HANDLE f = FindFirstFileW(pat, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                make_path(p, MAX_PATH, fd.cFileName);
                DeleteFileW(p);
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    make_path(p, MAX_PATH, L"subdir");
    RemoveDirectoryW(p);
    RemoveDirectoryW(g_dir);
}

static void loads_small_file_read_only_with_hash(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"small.bin");
    const char content[] = "abc";
    QS_REQUIRE(write_file(p, content, 3) == 0);
    qs_input in;
    QS_REQUIRE(qs_input_load_file(p, 0, &in) == QS_RC_OK);
    QS_CHECK_EQ_U64(in.len, 3);
    QS_CHECK_MEM_EQ(in.data, content, 3);
    uint8_t want[32];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, (const uint8_t *)content, 3, want, 32), QS_RC_OK);
    QS_CHECK_MEM_EQ(in.sha256, want, 32);
    MEMORY_BASIC_INFORMATION mbi;
    QS_REQUIRE(VirtualQuery(in.data, &mbi, sizeof mbi) == sizeof mbi);
    QS_CHECK_EQ_U64(mbi.Protect, PAGE_READONLY);
    qs_input_free(&in);
    QS_CHECK(in.data == NULL && in.len == 0 && in.alloc_base_ == NULL);
    qs_input_free(&in); /* double free is safe */
}

static void empty_file_is_valid_and_empty(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"empty.bin");
    QS_REQUIRE(write_file(p, NULL, 0) == 0);
    qs_input in;
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_OK);
    QS_CHECK(in.data == NULL && in.len == 0);
    uint8_t want[32];
    QS_CHECK_EQ_U64(qs_hash(QS_HASH_SHA256, NULL, 0, want, 32), QS_RC_OK);
    QS_CHECK_MEM_EQ(in.sha256, want, 32);
    qs_input_free(&in);
}

static void missing_directory_device_and_bad_args(void) {
    wchar_t p[MAX_PATH];
    qs_input in;
    make_path(p, MAX_PATH, L"does_not_exist.bin");
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_NOT_FOUND);
    QS_CHECK(in.win32_error == ERROR_FILE_NOT_FOUND);
    make_path(p, MAX_PATH, L"subdir");
    QS_REQUIRE(CreateDirectoryW(p, NULL));
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_NOT_FILE);
    QS_CHECK_EQ_U64(qs_input_load_file(L"NUL", 0, &in), QS_RC_NOT_FILE);
    QS_CHECK_EQ_U64(qs_input_load_file(NULL, 0, &in), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_input_load_file(L"", 0, &in), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, NULL), QS_RC_BAD_ARG);
}

static void refuses_file_open_for_writing(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"locked.bin");
    QS_REQUIRE(write_file(p, "data", 4) == 0);
    /* Another handle with write access, sharing everything: we must still refuse. */
    HANDLE w = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(w != INVALID_HANDLE_VALUE);
    qs_input in;
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_SHARING);
    QS_CHECK(in.win32_error == ERROR_SHARING_VIOLATION);
    QS_CHECK(in.data == NULL);
    CloseHandle(w);
    /* A concurrent read-only handle is fine. */
    HANDLE r = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(r != INVALID_HANDLE_VALUE);
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_OK);
    qs_input_free(&in);
    CloseHandle(r);
}

static void max_size_is_enforced_and_only_lowered(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"hundred.bin");
    uint8_t data[100];
    memset(data, 0x5A, sizeof data);
    QS_REQUIRE(write_file(p, data, sizeof data) == 0);
    qs_input in;
    QS_CHECK_EQ_U64(qs_input_load_file(p, 99, &in), QS_RC_TOO_LARGE);
    QS_CHECK_EQ_U64(qs_input_load_file(p, 100, &in), QS_RC_OK);
    qs_input_free(&in);
    QS_CHECK_EQ_U64(qs_input_load_file(p, UINT64_MAX, &in), QS_RC_OK); /* clamped, still loads */
    qs_input_free(&in);
    QS_CHECK_EQ_U64(qs_input_from_memory(data, 100, 99, &in), QS_RC_TOO_LARGE);
    QS_CHECK_EQ_U64(qs_input_from_memory(data, 100, 100, &in), QS_RC_OK);
    qs_input_free(&in);
}

/* A sparse file one byte over 2 GiB: refused from metadata alone, nothing allocated. */
static void sparse_file_over_2gib_is_too_large(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"sparse.bin");
    HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    DWORD br = 0;
    BOOL sparse = DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &br, NULL);
    LARGE_INTEGER sz;
    sz.QuadPart = (LONGLONG)QS_MAX_INPUT_SIZE + 1;
    BOOL ok = SetFilePointerEx(h, sz, NULL, FILE_BEGIN) && SetEndOfFile(h);
    CloseHandle(h);
    QS_REQUIRE(sparse && ok);
    qs_input in;
    QS_CHECK_EQ_U64(qs_input_load_file(p, 0, &in), QS_RC_TOO_LARGE);
    QS_CHECK(in.data == NULL && in.len == 0);
    DeleteFileW(p);
}

/* Size changes between size query and read, simulated through the internal reader. */
static void size_change_during_read_is_io_error(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"ten.bin");
    QS_REQUIRE(write_file(p, "0123456789", 10) == 0);
    qs_input in;

    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    QS_CHECK_EQ_U64(qs__input_read_handle(h, 20, 0, &in), QS_RC_IO); /* shrank */
    QS_CHECK(in.data == NULL && in.win32_error == ERROR_HANDLE_EOF);
    CloseHandle(h);

    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    QS_CHECK_EQ_U64(qs__input_read_handle(h, 5, 0, &in), QS_RC_IO); /* grew */
    QS_CHECK(in.data == NULL);
    CloseHandle(h);

    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    QS_CHECK_EQ_U64(qs__input_read_handle(h, 10, 0, &in), QS_RC_OK); /* exact */
    QS_CHECK_MEM_EQ(in.data, "0123456789", 10);
    qs_input_free(&in);
    CloseHandle(h);

    QS_CHECK_EQ_U64(qs__input_read_handle(INVALID_HANDLE_VALUE, 1, 0, &in), QS_RC_BAD_ARG);
}

/* The worker's path: the controller opens the file and hands over the handle. */
static void load_handle_reads_and_leaves_handle_open(void) {
    wchar_t p[MAX_PATH];
    make_path(p, MAX_PATH, L"handle.bin");
    QS_REQUIRE(write_file(p, "abcdef", 6) == 0);
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    qs_input in;
    QS_REQUIRE(qs_input_load_handle(h, 0, &in) == QS_RC_OK);
    QS_CHECK_EQ_U64(in.len, 6);
    QS_CHECK_MEM_EQ(in.data, "abcdef", 6);
    qs_input_free(&in);
    DWORD flags = 0;
    QS_CHECK(GetHandleInformation(h, &flags)); /* not closed by the loader */
    CloseHandle(h);

    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    QS_REQUIRE(h != INVALID_HANDLE_VALUE);
    QS_CHECK_EQ_U64(qs_input_load_handle(h, 5, &in), QS_RC_TOO_LARGE); /* max_size still applies */
    QS_CHECK(in.data == NULL && in.len == 0);
    CloseHandle(h);
    DeleteFileW(p);

    HANDLE r = NULL, w = NULL;
    QS_REQUIRE(CreatePipe(&r, &w, NULL, 0));
    QS_CHECK_EQ_U64(qs_input_load_handle(r, 0, &in), QS_RC_NOT_FILE); /* pipes are not files */
    CloseHandle(r);
    CloseHandle(w);
    QS_CHECK_EQ_U64(qs_input_load_handle(NULL, 0, &in), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_input_load_handle(INVALID_HANDLE_VALUE, 0, &in), QS_RC_BAD_ARG);
}

static void from_memory_copies_and_validates(void) {
    uint8_t src[4] = {1, 2, 3, 4};
    qs_input in;
    QS_CHECK_EQ_U64(qs_input_from_memory(NULL, 1, 0, &in), QS_RC_BAD_ARG);
    QS_CHECK_EQ_U64(qs_input_from_memory(NULL, 0, 0, &in), QS_RC_OK);
    QS_CHECK(in.data == NULL && in.len == 0);
    qs_input_free(&in);
    QS_REQUIRE(qs_input_from_memory(src, 4, 0, &in) == QS_RC_OK);
    src[0] = 99; /* the input is a private copy */
    QS_CHECK_EQ_U64(in.data[0], 1);
    QS_CHECK(in.data != src);
    qs_buf b = qs_input_buf(&in);
    uint32_t v = 0;
    QS_CHECK_EQ_U64(qs_rd_u32le(b, 0, &v), QS_RC_OK);
    QS_CHECK_EQ_U64(v, 0x04030201);
    qs_input_free(&in);
}

QS_TEST_MAIN(
    QS_T(loads_small_file_read_only_with_hash),
    QS_T(empty_file_is_valid_and_empty),
    QS_T(missing_directory_device_and_bad_args),
    QS_T(refuses_file_open_for_writing),
    QS_T(max_size_is_enforced_and_only_lowered),
    QS_T(sparse_file_over_2gib_is_too_large),
    QS_T(size_change_during_read_is_io_error),
    QS_T(load_handle_reads_and_leaves_handle_open),
    QS_T(from_memory_copies_and_validates))
