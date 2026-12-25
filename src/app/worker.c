/* qs-worker.exe: analyses ONE file, or members of ONE archive, inside the controller's sandbox (SPEC §3.1, D74).
 *
 *   qs-worker.exe --input-handle HEX --now UNIX --impl masm|c   (DB and requests arrive on stdin, proto.h)
 *   qs-worker.exe --input PATH ...   only when the controller could not open the file
 *
 *   --list-members 1    write the lists of members to scan instead of reports
 *   --snapshot 1        another program may write to the file: read it once, never map it
 *
 * Reads the DB frame from stdin, verifies it again with the embedded trusted key and answers each request with one
 * report frame on stdout. A program or key file is loaded into a private buffer; an archive on disk is mapped read-only as
 * data, so that several workers share its pages. Nothing is ever mapped as an image or executed. What was unpacked on the
 * way to a member stays in memory for the next request. Built a second time with QS_WORKER_FAULTS as qs-worker-faulty.exe
 * for the controller's failure tests (--fault NAME); the product worker has no fault code at all.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "proto.h"
#include "qs/analyze.h"
#include "qs/hash.h"
#include "qs/input.h"
#include "qs/report.h"
#include "qs/sigdb.h"
#include "qs/cab.h"
#include "qs/carrier.h"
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

/* ---- the input and the archives opened on the way to a member ---- */
#define MAX_MAPPED (UINT64_C(64) << 30) /* of an archive on disk */
typedef struct level {
    uint32_t index;    /* place in the level before */
    qs_buf f;
    uint8_t *own;      /* its bytes, unpacked; NULL for the file on disk */
    qs_zip z;
    int full;          /* z was opened to see what each member is */
    char name[QS_PROTO_MAX_NAME + 1];
} level;
static level g_lv[QS_PROTO_MAX_DEPTH + 1];
static int g_n;                                       /* levels open; 0: not even the file on disk */
static uint8_t *g_last;                               /* the member unpacked last: often the next level */
static int g_last_view;                               /* it lies inside the level before and is not freed */
static uint64_t g_last_len;
static uint32_t g_last_index;
static int g_last_depth;                              /* the number of levels it lies under; 0: none */
static char g_last_name[QS_PROTO_MAX_NAME + 1];
static HANDLE g_file;
static char g_name[QS_PROTO_MAX_NAME + 1];            /* of the file on disk */
static int g_snapshot;

static void drop_last(void) {
    if (!g_last_view) free(g_last);
    g_last = NULL, g_last_depth = 0, g_last_view = 0;
}
static void drop_levels(int keep) {
    if (g_last_depth > keep) drop_last();
    while (g_n > keep) {
        level *l = &g_lv[--g_n];
        qs_zip_free(&l->z);
        free(l->own);
        memset(l, 0, sizeof *l);
    }
}

static qs_input g_top; /* the file on disk, when it was read and not mapped; lives as long as the process */
/* the file on disk as an archive: mapped, or read when somebody else may write to it. NULL or the reason */
static const char *open_top(void) {
    LARGE_INTEGER size;
    if (g_n) return NULL;
    memset(&g_lv[0], 0, sizeof g_lv[0]);
    if (g_snapshot) {
        LARGE_INTEGER zero = {0};
        SetFilePointerEx(g_file, zero, NULL, FILE_BEGIN);
        qs_rc rc = qs_input_load_handle(g_file, 0, &g_top);
        if (rc != QS_RC_OK) return load_reason(rc);
        g_lv[0].f = qs_input_buf(&g_top);
    } else {
        static const uint8_t *view;
        if (!GetFileSizeEx(g_file, &size)) return "IO_ERROR";
        if ((uint64_t)size.QuadPart > MAX_MAPPED) return "TOO_LARGE";
        if (view == NULL && size.QuadPart > 0) {
            HANDLE m = CreateFileMappingW(g_file, NULL, PAGE_READONLY, 0, 0, NULL);
            if (m) view = (const uint8_t *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0), CloseHandle(m);
            if (view == NULL) return "NO_MEMORY";
        }
        g_lv[0].f = (qs_buf){view, (uint64_t)size.QuadPart};
    }
    memcpy(g_lv[0].name, g_name, sizeof g_name);
    g_n = 1;
    return NULL;
}

static const char *open_level(level *l, int full) {
    if (l->z.e && (l->full || !full)) return NULL;
    qs_zip_free(&l->z);
    qs_rc rc = qs_zip_open_as(l->f, full, (const uint8_t *)l->name, (uint32_t)strlen(l->name), &l->z);
    if (rc != QS_RC_OK) return rc == QS_RC_NO_MEMORY ? "NO_MEMORY" : "ARCHIVE_MEMBER_DAMAGED";
    l->full = full, l->z.keep = 1; /* a solid block that was unpacked holds other members too */
    return NULL;
}

static level *last_as_level(uint32_t index) { /* the member unpacked last is an archive to go into */
    level *l = &g_lv[g_n++];
    memset(l, 0, sizeof *l);
    l->index = index, l->own = g_last_view ? NULL : g_last, l->f = (qs_buf){g_last, g_last_len};
    memcpy(l->name, g_last_name, sizeof l->name);
    g_last = NULL, g_last_depth = 0, g_last_view = 0;
    return l;
}

/* Unpacks the member that idx[0..n) names; it is then in g_last. NULL, or why it could not be read. */
static const char *reach(const uint32_t *idx, int n) {
    const char *why = open_top();
    if (why) return why;
    int same = 0;
    while (same < n - 1 && same + 1 < g_n && g_lv[same + 1].index == idx[same]) same++;
    drop_levels(same + 1);
    for (int d = same; d < n; d++) {
        level *up = &g_lv[d];
        if (g_last_depth != d + 1 || g_last_index != idx[d]) {
            uint8_t *b;
            uint64_t len;
            qs_buf v;
            drop_last();
            if ((why = open_level(up, 0)) != NULL) return why;
            if (qs_zip_view(up->f, &up->z, idx[d], &v)) b = (uint8_t *)(uintptr_t)v.ptr, len = v.len, g_last_view = 1; /* only read */
            else {
                qs_rc rc = qs_zip_extract(up->f, &up->z, idx[d], &b, &len);
                if (rc != QS_RC_OK) return rc == QS_RC_NO_MEMORY ? "NO_MEMORY" : "ARCHIVE_MEMBER_DAMAGED";
            }
            g_last = b, g_last_len = len, g_last_index = idx[d], g_last_depth = d + 1;
            uint32_t nl = up->z.e[idx[d]].name_len, cut = nl > QS_PROTO_MAX_NAME ? nl - QS_PROTO_MAX_NAME : 0;
            memcpy(g_last_name, qs_zip_name(up->f, &up->z, idx[d]) + cut, nl - cut), g_last_name[nl - cut] = 0;
        }
        if (d < n - 1) last_as_level(idx[d]);
    }
    return NULL;
}

/* "3/0" -> {3, 0}; the number of places, or -1 */
static int parse_place(const char *s, uint32_t *idx) {
    int n = 0;
    if (*s == 0) return 0;
    for (;; s++) {
        char *end;
        unsigned long v = strtoul(s, &end, 10);
        if (end == s || *s < '0' || *s > '9' || n == QS_PROTO_MAX_DEPTH || (*end && *end != '/')) return -1;
        idx[n++] = v, s = end;
        if (*s == 0) return n;
    }
}

/* ---- the members of an archive and of the archives inside it ---- */
static qs_msi_names g_names; /* of the installer around the archive now listed */

static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static int send_list(qs_buf f, const qs_zip *z, int bad) {
    uint32_t n = 0, at = 8 + QS_PROTO_LIST_HEAD;
    for (uint32_t i = 0; !bad && i < z->n; i++) n += z->e[i].kind == QS_ZK_FILE || z->e[i].kind == QS_ZK_ARCHIVE; /* at most 20,000 */
    uint8_t *b = (uint8_t *)malloc((size_t)n * (QS_PROTO_RECORD + QS_PROTO_MAX_NAME) + at + 4);
    if (b == NULL) return QS_WORKER_EXIT_NOMEM;
    int program = f.len > 4 && !qs_zip_is(f);
    uint32_t run = 0; /* members before it share one solid block of so many bytes */
    uint64_t block = 0;
    for (uint32_t i = 0; n && i < z->n; i++) {
        const qs_zip_entry *e = &z->e[i];
        if (i == run && (z->format == QS_AF_7Z || z->format == QS_AF_CAB))
            for (block = 0; run < z->n && z->e[run].data_off == e->data_off; run++)
                if (z->e[run].csize + z->e[run].usize > block) block = z->e[run].csize + z->e[run].usize;
        if (z->format == QS_AF_EXE) block = qs_carrier_block(z, i);
        if (e->kind != QS_ZK_FILE && e->kind != QS_ZK_ARCHIVE) continue;
        const uint8_t *name = qs_zip_name(f, z, i);
        uint32_t name_len = e->name_len;
        uint8_t full[256 + QS_PROTO_MAX_NAME + 1];
        const struct qs_msi_name *real = z->format == QS_AF_CAB && name_len <= 256 ? qs_msi_find(&g_names, name, name_len) : NULL;
        if (real && real->name_len && real->name_len <= QS_PROTO_MAX_NAME && (real->name_len != name_len || memcmp(g_names.text + real->name, name, name_len) != 0)) {
            memcpy(full, name, name_len), full[name_len] = '/'; /* the key keeps files of one name apart */
            memcpy(full + name_len + 1, g_names.text + real->name, real->name_len);
            name = full, name_len += 1 + real->name_len;
        }
        uint16_t cut = name_len > QS_PROTO_MAX_NAME ? (uint16_t)(name_len - QS_PROTO_MAX_NAME) : 0, nl = (uint16_t)(name_len - cut);
        memcpy(b + at, &i, 4);
        b[at + 4] = e->kind == QS_ZK_ARCHIVE ? 2 : e->carries ? 3 : 1;
        put64(b + at + 5, e->usize), put64(b + at + 13, block);
        memcpy(b + at + 21, &nl, 2);
        if (nl) memcpy(b + at + QS_PROTO_RECORD, name + cut, nl);
        at += QS_PROTO_RECORD + nl;
    }
    uint32_t len = at - 8;
    memcpy(b, QS_PROTO_LIST_MAGIC, 4), memcpy(b + 4, &len, 4), memcpy(b + at, QS_PROTO_END_MAGIC, 4);
    b[8] = (uint8_t)((bad ? QS_PROTO_LIST_BAD : 0) | (program ? QS_PROTO_LIST_PROGRAM : 0)), put64(b + 9, f.len);
    int r = write_all(GetStdHandle(STD_OUTPUT_HANDLE), b, (size_t)at + 4) ? QS_WORKER_EXIT_IO : QS_WORKER_OK;
    free(b);
    return r;
}

/* idx[0..n) names an archive */
static int list_members(uint32_t *idx, int n) {
    level tmp = {0}, *l = &tmp;
    const char *why = n ? reach(idx, n) : open_top();
    int r;
    if (why && strcmp(why, "NO_MEMORY") == 0) return QS_WORKER_EXIT_NOMEM;
    if (why) return send_list((qs_buf){NULL, 0}, &tmp.z, 1);
    l = n ? last_as_level(idx[n - 1]) : &g_lv[0];
    why = open_level(l, 1);
    if (why && strcmp(why, "NO_MEMORY") == 0) return QS_WORKER_EXIT_NOMEM;
    if ((r = send_list(l->f, &l->z, why != NULL)) != QS_WORKER_OK || why || n + 1 >= QS_PROTO_MAX_DEPTH) return r; /* nothing inside its members can be asked for */
    qs_msi_names outer = g_names;
    memset(&g_names, 0, sizeof g_names);
    if (l->z.format == QS_AF_CFB && qs_msi_read(l->f, &g_names) != QS_RC_OK) return QS_WORKER_EXIT_NOMEM;
    for (uint32_t i = 0; i < l->z.n && r == QS_WORKER_OK; i++) {
        if (l->z.e[i].kind != QS_ZK_ARCHIVE && !(l->z.e[i].kind == QS_ZK_FILE && l->z.e[i].carries)) continue;
        idx[n] = i;
        r = list_members(idx, n + 1);
        drop_levels(n + 1);
    }
    qs_msi_free(&g_names);
    g_names = outer;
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
    const wchar_t *input = NULL, *input_handle = NULL, *now_s = NULL, *impl_s = L"masm";
    int list = 0, closed = 0;
#ifdef QS_WORKER_FAULTS
    const wchar_t *fault_s = NULL;
#endif
    int call_graph = 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (wcscmp(argv[i], L"--input") == 0) input = argv[i + 1];
        else if (wcscmp(argv[i], L"--input-handle") == 0) input_handle = argv[i + 1];
        else if (wcscmp(argv[i], L"--snapshot") == 0) g_snapshot = 1;
        else if (wcscmp(argv[i], L"--list-members") == 0) list = 1;
        else if (wcscmp(argv[i], L"--closed") == 0) closed = 1;
        else if (wcscmp(argv[i], L"--name") == 0) {
            if (WideCharToMultiByte(CP_UTF8, 0, argv[i + 1], -1, g_name, sizeof g_name, NULL, NULL) <= 0) g_name[0] = 0;
        }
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

    /* Normally the controller opened the file (share-read only) and passed the handle (SPEC §3.1 broker): this process opens no
     * path itself. --input PATH is the fallback when the controller could not open the file, so the reason is reported. */
    if (input_handle) {
        wchar_t *end = NULL;
        unsigned long long hv = _wcstoui64(input_handle, &end, 16);
        if (end == NULL || *end || hv == 0) return QS_WORKER_EXIT_USAGE;
        g_file = (HANDLE)(uintptr_t)hv;
    }
    int ret = QS_WORKER_OK;
    for (;;) {
        char place[QS_PROTO_MAX_PLACE + 1];
        uint32_t idx[QS_PROTO_MAX_DEPTH + 1], pl;
        if (read_all(in, hdr, 8)) break; /* no more requests */
        memcpy(&pl, hdr + 4, 4);
        if (memcmp(hdr, QS_PROTO_ASK_MAGIC, 4) != 0 || pl > QS_PROTO_MAX_PLACE || read_all(in, (uint8_t *)place, pl)) return QS_WORKER_EXIT_USAGE;
        place[pl] = 0;
        int n = parse_place(place, idx);
        if (n < 0 || (n && !input_handle)) return QS_WORKER_EXIT_USAGE;
        if (list) return input_handle ? list_members(idx, n) : QS_WORKER_EXIT_IO;
        qs_input inp;
        const char *why = NULL;
        memset(&inp, 0, sizeof inp);
        if (n) {
            why = reach(idx, n);
            if (why == NULL && g_last_view) { /* an archive stored as it is: analysed where it lies */
                inp.data = g_last, inp.len = g_last_len;
                if (qs_hash(QS_HASH_SHA256, inp.data, inp.len, inp.sha256, sizeof inp.sha256) != QS_RC_OK) why = "IO_ERROR";
            } else if (why == NULL) {
                qs_rc rc = qs_input_from_memory(g_last, g_last_len, 0, &inp);
                if (rc == QS_RC_NO_MEMORY) return QS_WORKER_EXIT_NOMEM;
                if (rc != QS_RC_OK) why = load_reason(rc);
            }
        } else if (!input_handle) {
            qs_rc rc = qs_input_load_file(input, 0, &inp);
            if (rc != QS_RC_OK) why = load_reason(rc);
        } else {
            why = open_top();
            if (why == NULL && g_snapshot) {
                inp = g_top, inp.alloc_base_ = NULL;
            } else if (why == NULL && qs_zip_is(g_lv[0].f)) { /* an archive: analysed where it is mapped */
                inp.data = g_lv[0].f.ptr, inp.len = g_lv[0].f.len;
                if (qs_hash(QS_HASH_SHA256, inp.data, inp.len, inp.sha256, sizeof inp.sha256) != QS_RC_OK) why = "IO_ERROR";
            } else if (why == NULL || strcmp(why, "NO_MEMORY") == 0) {
                LARGE_INTEGER zero = {0};
                SetFilePointerEx(g_file, zero, NULL, FILE_BEGIN);
                qs_rc rc = qs_input_load_handle(g_file, 0, &inp);
                why = rc == QS_RC_OK ? NULL : load_reason(rc);
            }
        }
        if (why && strcmp(why, "NO_MEMORY") == 0 && n) return QS_WORKER_EXIT_NOMEM;
        qs_analysis *a = (qs_analysis *)calloc(1, sizeof *a);
        if (a == NULL) return QS_WORKER_EXIT_NOMEM;
        qs_analyze_opts aopts = {call_graph, n ? g_last_name : g_name, NULL, closed ? 1 : n == QS_PROTO_MAX_DEPTH ? 2 : 0};
        if (why == NULL && input_handle && (qs_zip_is(qs_input_buf(&inp)) || qs_carrier_may(inp.data, inp.len, inp.len))) {
            const char *no = n ? NULL : open_top(); /* kept open: the requests for its members come next */
            level *l = no ? NULL : n ? last_as_level(idx[n - 1]) : &g_lv[0];
            if (l && (no = open_level(l, 1)) == NULL) aopts.inside = &l->z;
            if (no && strcmp(no, "NO_MEMORY") == 0) return QS_WORKER_EXIT_NOMEM;
            if (n) aopts.name = l->name;
        } else if (n) drop_last(); /* no requests for something inside it will come */
        qs_rc rc = qs_analyze_ex(why ? NULL : &inp, why, &db, impl, &aopts, a);
        if (rc == QS_RC_NO_MEMORY) return QS_WORKER_EXIT_NOMEM;
        if (rc != QS_RC_OK) return QS_WORKER_EXIT_INTERNAL;
        qs_report_info info;
        qs_analysis_info(a, &db, &info);
        qs_json j;
        qs_json_init(&j, QS_PROTO_MAX_REPORT, 0);
        if (qs_report_write(&j, &a->m, &info, 1) != QS_RC_OK || qs_json_finish(&j) != QS_RC_OK)
            return QS_WORKER_EXIT_INTERNAL;
#ifdef QS_WORKER_FAULTS
        int fr = fault_s ? fault(fault_s, j.buf, j.len) : -1;
        if (fr >= 0) return fr;
#endif
        if (send_frame(j.buf, j.len)) ret = QS_WORKER_EXIT_IO;
        qs_json_free(&j);
        qs_analysis_free(a);
        free(a);
        qs_input_free(&inp);
        if (ret != QS_WORKER_OK) return ret;
    }
    qs_sigdb_free(&db);
    return ret;
}
