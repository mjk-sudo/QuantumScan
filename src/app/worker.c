/* qs-worker.exe: analyses ONE file inside the controller's sandbox (SPEC §3.1).
 *
 *   qs-worker.exe --input-handle HEX --now UNIX --impl masm|c   (DB arrives on stdin)
 *   qs-worker.exe --input PATH ...   only when the controller could not open the file
 *
 *   --member 3/0        analyse member 0 of member 3 of the input, an archive (SPEC D58)
 *   --list-members 1    write the list of members to scan instead of a report
 *
 * Reads the DB frame from stdin, verifies it again with the embedded trusted key, loads the
 * input into a private buffer (never mapped as an image, never executed), runs the analysis
 * and writes one report frame to stdout. Built a second time with QS_WORKER_FAULTS as
 * qs-worker-faulty.exe for the controller's failure tests (--fault NAME); the product worker
 * has no fault code at all.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "proto.h"
#include "qs/analyze.h"
#include "qs/input.h"
#include "qs/report.h"
#include "qs/sigdb.h"
#include "qs/cab.h"
#include "qs/zip.h"
#include "trusted_key.h"

static int read_all(HANDLE h, uint8_t *p, DWORD n) {
    while (n) {
        DWORD got = 0;
        if (!ReadFile(h, p, n, &got, NULL) || got == 0) return -1;
        p += got;
        n -= got;
    }
    return 0;
}

static int write_all(HANDLE h, const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    while (n) {
        DWORD chunk = n > (1u << 20) ? (1u << 20) : (DWORD)n, put = 0;
        if (!WriteFile(h, b, chunk, &put, NULL) || put == 0) return -1;
        b += put;
        n -= put;
    }
    return 0;
}

static int send_frame(const char *json, size_t len) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t l = (uint32_t)len;
    if (len > QS_PROTO_MAX_REPORT) return -1;
    if (write_all(out, QS_PROTO_REPORT_MAGIC, 4) || write_all(out, &l, 4) || write_all(out, json, len) ||
        write_all(out, QS_PROTO_END_MAGIC, 4))
        return -1;
    return 0;
}

static const char *load_reason(qs_rc rc) {
    switch (rc) {
    case QS_RC_NOT_FOUND: return "NOT_FOUND";
    case QS_RC_ACCESS: return "ACCESS_DENIED";
    case QS_RC_SHARING: return "SHARING_VIOLATION";
    case QS_RC_TOO_LARGE: return "TOO_LARGE";
    case QS_RC_NOT_FILE: return "NOT_A_FILE";
    case QS_RC_NO_MEMORY: return "NO_MEMORY";
    default: return "IO_ERROR";
    }
}

static qs_msi_names g_names; /* of the installer that holds the archive now open */

/* Replaces *in by the member that the path "i/j/..." names. NULL, or why it could not be read. */
static const char *open_member(const wchar_t *path, qs_input *in) {
    for (int depth = 0; *path; depth++) {
        wchar_t *end;
        unsigned long i = wcstoul(path, &end, 10);
        if (end == path || (*end && *end != L'/') || depth == QS_PROTO_MAX_DEPTH) return "ARCHIVE_MEMBER_DAMAGED";
        path = *end ? end + 1 : end;
        qs_zip z;
        uint8_t *b = NULL;
        uint64_t len = 0;
        qs_buf f = qs_input_buf(in);
        qs_rc rc = qs_zip_open_quick(f, &z);
        qs_msi_free(&g_names);
        if (rc == QS_RC_OK && z.format == QS_AF_CFB) rc = qs_msi_read(f, &g_names);
        if (rc == QS_RC_OK) rc = qs_zip_extract(f, &z, i, &b, &len);
        qs_zip_free(&z);
        qs_input_free(in);
        if (rc == QS_RC_OK) rc = qs_input_from_memory(b, len, 0, in);
        free(b);
        if (rc != QS_RC_OK) return rc == QS_RC_NO_MEMORY ? "NO_MEMORY" : "ARCHIVE_MEMBER_DAMAGED";
    }
    return NULL;
}

static int send_members(const qs_input *in) {
    qs_zip z;
    qs_buf f = qs_input_buf(in);
    uint32_t len = 0, at = 8;
    if (qs_zip_open(f, &z) != QS_RC_OK) return QS_WORKER_EXIT_NOMEM;
    for (uint32_t i = 0; i < z.n; i++)
        if (z.e[i].kind == QS_ZK_FILE || z.e[i].kind == QS_ZK_ARCHIVE) len += 8u + QS_PROTO_MAX_NAME; /* at most 20,000 */
    uint8_t *b = (uint8_t *)malloc((size_t)len + 12);
    if (b == NULL) return QS_WORKER_EXIT_NOMEM;
    for (uint32_t i = 0; i < z.n; i++) {
        const qs_zip_entry *e = &z.e[i];
        if (e->kind != QS_ZK_FILE && e->kind != QS_ZK_ARCHIVE) continue;
        const uint8_t *name = qs_zip_name(f, &z, i);
        uint32_t name_len = e->name_len;
        uint8_t full[256 + QS_PROTO_MAX_NAME + 1];
        const struct qs_msi_name *real = z.format == QS_AF_CAB && name_len <= 256 ? qs_msi_find(&g_names, name, name_len) : NULL;
        if (real && real->name_len && real->name_len <= QS_PROTO_MAX_NAME && (real->name_len != name_len || memcmp(g_names.text + real->name, name, name_len) != 0)) {
            memcpy(full, name, name_len), full[name_len] = '/'; /* the key keeps files of one name apart */
            memcpy(full + name_len + 1, g_names.text + real->name, real->name_len);
            name = full, name_len += 1 + real->name_len;
        }
        uint16_t cut = name_len > QS_PROTO_MAX_NAME ? (uint16_t)(name_len - QS_PROTO_MAX_NAME) : 0, nl = (uint16_t)(name_len - cut);
        memcpy(b + at, &i, 4);
        b[at + 4] = e->kind == QS_ZK_ARCHIVE ? 2 : 1;
        memcpy(b + at + 7, name + cut, nl);
        if (nl == 0) b[at + 7] = '?', nl = 1;
        memcpy(b + at + 5, &nl, 2);
        at += 7u + nl;
    }
    qs_zip_free(&z);
    len = at - 8;
    memcpy(b, QS_PROTO_LIST_MAGIC, 4), memcpy(b + 4, &len, 4), memcpy(b + at, QS_PROTO_END_MAGIC, 4);
    int r = write_all(GetStdHandle(STD_OUTPUT_HANDLE), b, (size_t)at + 4) ? QS_WORKER_EXIT_IO : QS_WORKER_OK;
    free(b);
    return r;
}

#ifdef QS_WORKER_FAULTS
/* Test-only faults. Each must make the controller report ANALYSIS_FAILED (exit 3), except
 * the sandbox probes, which emit garbage only if the sandbox FAILED to block them. */
static int fault(const wchar_t *f, const char *good_json, size_t good_len) {
    if (wcscmp(f, L"crash") == 0) {
        volatile int *p = NULL;
        *p = 1;
    }
    if (wcscmp(f, L"hang") == 0) {
        for (;;) Sleep(1000);
    }
    if (wcscmp(f, L"garbage") == 0) return write_all(GetStdHandle(STD_OUTPUT_HANDLE), "garbage!garbage!", 16), 0;
    if (wcscmp(f, L"noframe") == 0) return 0;
    if (wcscmp(f, L"bigframe") == 0) {
        uint32_t l = 0xFFFFFFFFu;
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        write_all(out, QS_PROTO_REPORT_MAGIC, 4), write_all(out, &l, 4), write_all(out, good_json, good_len);
        return 0;
    }
    if (wcscmp(f, L"trailing") == 0) {
        send_frame(good_json, good_len);
        return write_all(GetStdHandle(STD_OUTPUT_HANDLE), "X", 1), 0;
    }
    if (wcscmp(f, L"lie") == 0) { /* claim a cleaner exit class than the content */
        char *c = (char *)malloc(good_len);
        if (c == NULL) return QS_WORKER_EXIT_NOMEM;
        memcpy(c, good_json, good_len);
        for (size_t i = 0; i + 13 < good_len; i++)
            if (memcmp(c + i, "\"exit_class\":", 13) == 0) c[i + 13] = c[i + 13] == '0' ? '1' : '0';
        send_frame(c, good_len);
        free(c);
        return 0;
    }
    if (wcscmp(f, L"oom") == 0) { /* exceed the job memory limit */
        for (size_t total = 0; total < ((size_t)64 << 30); total += (size_t)64 << 20) {
            uint8_t *p = (uint8_t *)VirtualAlloc(NULL, (size_t)64 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (p == NULL) return QS_WORKER_EXIT_NOMEM;
            memset(p, 1, (size_t)64 << 20);
        }
        return send_frame(good_json, good_len), 0;
    }
    if (wcscmp(f, L"child") == 0) { /* the job allows one active process: this must fail */
        STARTUPINFOW si = {sizeof si};
        PROCESS_INFORMATION pi;
        wchar_t cmd[] = L"cmd.exe /c exit 0";
        if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            TerminateProcess(pi.hProcess, 0);
            return write_all(GetStdHandle(STD_OUTPUT_HANDLE), "SANDBOX-ESCAPE:child", 20), 0;
        }
        return send_frame(good_json, good_len), 0;
    }
    if (wcscmp(f, L"write") == 0) { /* low integrity: writing to the user's medium-IL temp dir must fail */
        wchar_t p[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"QS_FAULT_WRITE_PATH", p, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return QS_WORKER_EXIT_USAGE;
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            return write_all(GetStdHandle(STD_OUTPUT_HANDLE), "SANDBOX-ESCAPE:write", 20), 0;
        }
        return send_frame(good_json, good_len), 0;
    }
    return -1; /* unknown fault: behave normally */
}
#endif

int wmain(int argc, wchar_t **argv) {
    const wchar_t *input = NULL, *input_handle = NULL, *now_s = NULL, *impl_s = L"masm", *member = L"";
    int list = 0;
#ifdef QS_WORKER_FAULTS
    const wchar_t *fault_s = NULL;
#endif
    int call_graph = 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (wcscmp(argv[i], L"--input") == 0) input = argv[i + 1];
        else if (wcscmp(argv[i], L"--input-handle") == 0) input_handle = argv[i + 1];
        else if (wcscmp(argv[i], L"--member") == 0) member = argv[i + 1];
        else if (wcscmp(argv[i], L"--list-members") == 0) list = 1;
        else if (wcscmp(argv[i], L"--now") == 0) now_s = argv[i + 1];
        else if (wcscmp(argv[i], L"--impl") == 0) impl_s = argv[i + 1];
        else if (wcscmp(argv[i], L"--call-graph") == 0) call_graph = wcscmp(argv[i + 1], L"1") == 0;
#ifdef QS_WORKER_FAULTS
        else if (wcscmp(argv[i], L"--fault") == 0) fault_s = argv[i + 1];
#endif
        else return QS_WORKER_EXIT_USAGE;
    }
    if ((input == NULL) == (input_handle == NULL) || now_s == NULL) return QS_WORKER_EXIT_USAGE;
    uint64_t now = _wcstoui64(now_s, NULL, 10);
    qs_impl_request req = wcscmp(impl_s, L"c") == 0 ? QS_IMPL_SCALAR_C : QS_IMPL_SCALAR_ASM;
    const qs_scan_impl *impl = NULL;
    if (qs_select_impl(req, &impl) != QS_DONE) return QS_WORKER_EXIT_USAGE;

    /* DB frame */
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    uint8_t hdr[8];
    uint32_t dblen;
    if (read_all(in, hdr, 8) || memcmp(hdr, QS_PROTO_DB_MAGIC, 4)) return QS_WORKER_EXIT_DB;
    memcpy(&dblen, hdr + 4, 4);
    if (dblen == 0 || dblen > QS_PROTO_MAX_DB) return QS_WORKER_EXIT_DB;
    uint8_t *dbb = (uint8_t *)malloc(dblen);
    if (dbb == NULL) return QS_WORKER_EXIT_NOMEM;
    if (read_all(in, dbb, dblen)) return QS_WORKER_EXIT_DB;
    qs_trusted_key keys[1];
    unsigned nk = qs_trusted_keys(keys);
    qs_sigdb db;
    qs_sigdb_rc dbrc = qs_sigdb_load(dbb, dblen, keys, nk, now, 0, &db);
    free(dbb);
    if (dbrc != QS_DB_OK) return QS_WORKER_EXIT_DB;

    /* input: private buffer. Normally the controller opened the file (share-read only) and
     * passed the handle (SPEC §3.1 broker): this process opens no path itself. --input PATH is
     * the fallback when the controller could not open the file, so the reason is reported. */
    qs_input inp;
    qs_rc lrc;
    if (input_handle) {
        wchar_t *end = NULL;
        unsigned long long hv = _wcstoui64(input_handle, &end, 16);
        lrc = (end && *end == 0 && hv != 0) ? qs_input_load_handle((void *)(uintptr_t)hv, 0, &inp) : QS_RC_BAD_ARG;
    } else {
        lrc = qs_input_load_file(input, 0, &inp);
    }
    const char *why = lrc == QS_RC_OK ? open_member(member, &inp) : load_reason(lrc);
    if (list) return why ? QS_WORKER_EXIT_IO : send_members(&inp);
    qs_analysis *a = (qs_analysis *)calloc(1, sizeof *a);
    if (a == NULL) return QS_WORKER_EXIT_NOMEM;
    qs_analyze_opts aopts = {call_graph};
    qs_rc rc = qs_analyze_ex(why ? NULL : &inp, why, &db, impl,
                             &aopts, a);
    if (rc == QS_RC_NO_MEMORY) return QS_WORKER_EXIT_NOMEM;
    if (rc != QS_RC_OK) return QS_WORKER_EXIT_INTERNAL;
    qs_report_info info;
    qs_analysis_info(a, &db, &info);
    qs_json j;
    qs_json_init(&j, QS_PROTO_MAX_REPORT, 0);
    if (qs_report_write(&j, &a->m, &info, 1) != QS_RC_OK || qs_json_finish(&j) != QS_RC_OK)
        return QS_WORKER_EXIT_INTERNAL;
    int ret = QS_WORKER_OK;
#ifdef QS_WORKER_FAULTS
    if (fault_s) {
        int fr = fault(fault_s, j.buf, j.len);
        if (fr >= 0) ret = fr;
        else ret = send_frame(j.buf, j.len) ? QS_WORKER_EXIT_IO : QS_WORKER_OK;
    } else
#endif
        ret = send_frame(j.buf, j.len) ? QS_WORKER_EXIT_IO : QS_WORKER_OK;
    qs_json_free(&j);
    qs_analysis_free(a);
    free(a);
    qs_input_free(&inp);
    qs_sigdb_free(&db);
    return ret;
}
