#include "input_internal.h"

#include <string.h>

/* ReadFile takes a DWORD count; read in chunks. */
#define QS_READ_CHUNK (16u * 1024u * 1024u)

static uint64_t effective_max(uint64_t max_size) {
    return (max_size == 0 || max_size > QS_MAX_INPUT_SIZE) ? QS_MAX_INPUT_SIZE : max_size;
}

static void zero_out(qs_input *out, DWORD err) {
    memset(out, 0, sizeof *out);
    out->win32_error = err;
}

static qs_rc map_win32(DWORD err) {
    switch (err) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_NETPATH:
    case ERROR_DIRECTORY: /* 267: a file used as a folder, e.g. "x.dll\" (no such path) */
        return QS_RC_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
        return QS_RC_ACCESS;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return QS_RC_SHARING;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return QS_RC_NO_MEMORY;
    default:
        return QS_RC_IO;
    }
}

static qs_rc alloc_private(uint64_t len, uint8_t **p) {
    *p = NULL;
    if (len == 0) return QS_RC_OK;
    void *m = VirtualAlloc(NULL, (SIZE_T)len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (m == NULL) return QS_RC_NO_MEMORY;
    *p = (uint8_t *)m;
    return QS_RC_OK;
}

/* Make the buffer read-only, hash it, and publish it in *out. */
static qs_rc seal(uint8_t *buf, uint64_t len, qs_input *out) {
    if (len != 0) {
        DWORD old = 0;
        if (!VirtualProtect(buf, (SIZE_T)len, PAGE_READONLY, &old)) {
            DWORD err = GetLastError();
            VirtualFree(buf, 0, MEM_RELEASE);
            zero_out(out, err);
            return QS_RC_NO_MEMORY;
        }
    }
    uint8_t digest[QS_SHA256_LEN];
    qs_rc rc = qs_hash(QS_HASH_SHA256, buf, len, digest, sizeof digest);
    if (rc != QS_RC_OK) {
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        zero_out(out, 0);
        return rc;
    }
    memset(out, 0, sizeof *out);
    out->data = buf;
    out->len = len;
    memcpy(out->sha256, digest, sizeof digest);
    out->alloc_base_ = buf;
    return QS_RC_OK;
}

qs_rc qs__input_read_handle(HANDLE h, uint64_t size, uint64_t max_size, qs_input *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    zero_out(out, 0);
    if (h == NULL || h == INVALID_HANDLE_VALUE) return QS_RC_BAD_ARG;
    if (size > effective_max(max_size)) return QS_RC_TOO_LARGE;

    uint8_t *buf = NULL;
    qs_rc rc = alloc_private(size, &buf);
    if (rc != QS_RC_OK) return rc;

    uint64_t got = 0;
    while (got < size) {
        uint64_t left = size - got;
        DWORD want = (DWORD)(left < QS_READ_CHUNK ? left : QS_READ_CHUNK);
        DWORD n = 0;
        if (!ReadFile(h, buf + got, want, &n, NULL)) {
            DWORD err = GetLastError();
            VirtualFree(buf, 0, MEM_RELEASE);
            zero_out(out, err);
            return QS_RC_IO;
        }
        if (n == 0) { /* EOF before the expected size: file shrank */
            VirtualFree(buf, 0, MEM_RELEASE);
            zero_out(out, ERROR_HANDLE_EOF);
            return QS_RC_IO;
        }
        got += n;
    }

    /* Must be at EOF now; any extra byte means the size changed. */
    uint8_t probe = 0;
    DWORD extra = 0;
    if (!ReadFile(h, &probe, 1, &extra, NULL) || extra != 0) {
        DWORD err = extra ? ERROR_FILE_INVALID : GetLastError();
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        zero_out(out, err);
        return QS_RC_IO;
    }
    return seal(buf, size, out);
}

qs_rc qs_input_load_file(const wchar_t *path, uint64_t max_size, qs_input *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    zero_out(out, 0);
    if (path == NULL || path[0] == L'\0') return QS_RC_BAD_ARG;

    /* FILE_SHARE_READ only: fails with a sharing violation if any other handle
     * has write or delete access, and blocks such handles while we read. */
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        qs_rc rc = map_win32(err);
        if (rc == QS_RC_ACCESS || rc == QS_RC_NOT_FOUND) {
            /* A directory fails to open with ACCESS_DENIED ("C:\dir") or PATH_NOT_FOUND
             * ("C:\dir\", "C:\"): report it as not-a-file, not as missing. */
            DWORD attr = GetFileAttributesW(path);
            if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) rc = QS_RC_NOT_FILE;
        }
        zero_out(out, err);
        return rc;
    }

    qs_rc rc = qs_input_load_handle(h, max_size, out);
    CloseHandle(h);
    return rc;
}

qs_rc qs_input_load_handle(void *handle, uint64_t max_size, qs_input *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    zero_out(out, 0);
    HANDLE h = (HANDLE)handle;
    if (h == NULL || h == INVALID_HANDLE_VALUE) return QS_RC_BAD_ARG;
    qs_rc rc;
    FILE_STANDARD_INFO si;
    if (GetFileType(h) != FILE_TYPE_DISK) {
        zero_out(out, 0);
        rc = QS_RC_NOT_FILE;
    } else if (!GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si)) {
        zero_out(out, GetLastError());
        rc = QS_RC_IO;
    } else if (si.Directory) {
        zero_out(out, 0);
        rc = QS_RC_NOT_FILE;
    } else if (si.EndOfFile.QuadPart < 0) {
        zero_out(out, 0);
        rc = QS_RC_IO;
    } else {
        rc = qs__input_read_handle(h, (uint64_t)si.EndOfFile.QuadPart, max_size, out);
    }
    return rc;
}

qs_rc qs_input_from_memory(const uint8_t *data, uint64_t len, uint64_t max_size, qs_input *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    zero_out(out, 0);
    if (data == NULL && len != 0) return QS_RC_BAD_ARG;
    if (len > effective_max(max_size)) return QS_RC_TOO_LARGE;
    uint8_t *buf = NULL;
    qs_rc rc = alloc_private(len, &buf);
    if (rc != QS_RC_OK) return rc;
    if (len) memcpy(buf, data, (size_t)len);
    return seal(buf, len, out);
}

void qs_input_free(qs_input *in) {
    if (in == NULL) return;
    if (in->alloc_base_) VirtualFree(in->alloc_base_, 0, MEM_RELEASE);
    memset(in, 0, sizeof *in);
}
