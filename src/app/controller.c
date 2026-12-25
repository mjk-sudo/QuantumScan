/* quantumscan.exe: the CLI controller (SPEC §3).
 *
 *   quantumscan [options] FILE...
 *     --db PATH         signed DB (default: m1.qsdb next to quantumscan.exe)
 *     --json-dir DIR    write one JSON report per input into DIR
 *     --jsonl           write JSON reports to stdout, one per line (human summary -> stderr)
 *     --cbom-dir DIR    also write one CycloneDX 1.6 CBOM per input into DIR (cbom.h)
 *     --call-graph      add the interprocedural call graph to each report (callgraph.h, SPEC D24)
 *     --heatmap         print the evidence coverage heatmap of each file (heatmap.h, SPEC D27)
 *     --html FILE       also write one self-contained HTML page with every report (offline viewer)
 *     --report-dir DIR  everything in one folder: DIR\json, DIR\cbom, DIR\dependency-map.json and
 *                       DIR\report.html (turns --call-graph on; DIR is created)
 *     --recurse         accepted for older scripts: a folder always stands for every program, key and archive file
 *                       below it (files.c; links not followed)
 *     --files-from FILE the inputs are the lines of FILE (UTF-8; - is standard input)
 *     --exclude NAME    leave out files and folders with this name; * and ? are allowed, a name with a \ is matched
 *                       against the end of the path; may be repeated
 *     --dep-map FILE    write the cross-module dependency map of all inputs to FILE (depmap.h, SPEC D26;
 *                       turns --call-graph on)
 *     --impl masm|c     scanner kernel (default masm); never changes the canonical report
 *     --jobs N          files analysed at the same time, 1..64 (default: from the CPU count and free memory);
 *                       never changes the output, which keeps the input order
 *     --timeout-ms N    wall-clock limit per file (default 120000)
 *     --mem-mb N        worker memory limit (default 4096)
 *     --cpu-s N         worker CPU-time limit (default 300)
 *     --state-dir DIR   where the DB rollback counter lives (default %LOCALAPPDATA%\QuantumScan)
 *     --worker PATH     worker executable (tests)          --worker-fault NAME (tests, faulty worker only)
 *
 * The controller never parses an input file. Each file is analysed by qs-worker.exe in a Job
 * Object (memory, CPU time, one active process, kill-on-close, no error UI) under a
 * restricted, low-integrity token, with an explicit inheritable-handle list containing only
 * its pipes and the input file, which the controller opens read-only and hands over (broker).
 * Worker output is parsed as hostile input (report_check.h).
 *
 * Exit codes (SPEC §3.2): 0 complete, no SUPPORTED finding; 1 complete with a SUPPORTED
 * finding; 2 partial; 3 failed / unsupported; 64 usage; 65 DB refused. Precedence 64+ > 3 > 2 > 1 > 0.
 */
#include <windows.h>
#include <io.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

#include "files.h"
#include "proto.h"
#include "qs/analyze.h"
#include "qs/cbom.h"
#include "qs/depmap.h"
#include "qs/gate.h"
#include "qs/impact.h"
#include "qs/inventory.h"
#include "qs/heatmap.h"
#include "qs/pqc.h"
#include "qs/input.h"
#include "qs/json.h"
#include "qs/model.h"
#include "qs/report.h"
#include "qs/report_check.h"
#include "qs/sigdb.h"
#include "qs/version.h"
#include "trusted_key.h"
#include "qs/pe_il.h"
#include "qs/java.h"

#define EXIT_POLICY 4
#define EXIT_USAGE 64
#define EXIT_DB 65

typedef struct opts {
    const wchar_t *db, *json_dir, *worker, *fault, *state_dir, *cbom_dir, *dep_map, *html, *cbom;
    const wchar_t *policy, *baseline, *write_baseline, *sarif;
    int jsonl;
    const wchar_t *impl;
    int call_graph;
    int cg_in_json; /* the call graph is also written to the JSON files */
    int heatmap;
    uint32_t jobs;
    uint32_t timeout_ms;
    uint64_t mem_mb, cpu_s;
} opts;

static FILE *g_human; /* stdout, or stderr with --jsonl */
/* SPEC D67: more than BRIEF_FROM inputs without --verbose: one line per file with something to say, details only in the reports */
#define BRIEF_FROM 20
#define CG_JSON_AUTO 50u  /* SPEC D70: --report-dir writes the call graphs into the JSON files up to this many inputs, */
#define DEPMAP_AUTO 500u   /* and makes a dependency map up to this many */
static FILE *g_nul;
static int g_verbose;
static struct { char alg[24]; uint32_t sup, weak; } g_tally[16];
static uint32_t g_tallied, g_quiet;
static FILE *g_cbom; /* --cbom: one CBOM for the whole scan */
static uint32_t g_cbom_n;
static qs_gate g_gate;        /* --policy, --baseline, --write-baseline, --sarif (SPEC D40) */
static int g_gate_on;
static int g_no_archives;      /* --no-archives */
static volatile LONG g_stop;   /* Ctrl+C: no new files are started, the outputs are finished */
static int g_progress;         /* a line on the terminal that says how far the scan is (standard error is a console) */
static int g_no_heat;          /* large scans: the HTML page goes without heatmaps */

static BOOL WINAPI on_ctrl(DWORD kind) {
    if (kind != CTRL_C_EVENT && kind != CTRL_BREAK_EVENT) return FALSE;
    return InterlockedExchange(&g_stop, 1) == 0; /* the second time Windows ends the program */
}

static int g_progress_shown;
static void progress_clear(void) {
    if (g_progress_shown) fprintf(stderr, "\r%60s\r", ""), fflush(stderr), g_progress_shown = 0;
}
static void progress(const char *what, uint32_t done, uint32_t total) {
    static ULONGLONG last;
    ULONGLONG t = GetTickCount64();
    if (!g_progress || t - last < 300) return;
    last = t;
    fprintf(stderr, "\r%s %u of %u (%u%%), Ctrl+C stops  ", what, done, total, (unsigned)((uint64_t)done * 100u / (total ? total : 1)));
    fflush(stderr);
    g_progress_shown = 1;
}
static int g_write_failed;    /* an output file is missing or incomplete: exit 3 in policy mode too */

/* ---- --html: the offline viewer (an RCDATA resource) with the documents embedded, written as the
 * scan goes so that memory does not grow with the number of files ---- */
static FILE *g_html;
static uint32_t g_html_docs;
static int g_html_bad;
static const char *g_viewer; /* resource bytes, not NUL-terminated */
static size_t g_viewer_len, g_viewer_at;
static const char HTML_MARK[] = "<script>\n\"use strict\";"; /* the data goes just before this */

/* JSON text inside a <script> element: '<' occurs only inside JSON strings, where \u003c means the
 * same character, so no report content can close the element or open a comment. */
static void html_json(const char *s, size_t n) {
    size_t from = 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] == '<') {
            g_html_bad |= fwrite(s + from, 1, i - from, g_html) != i - from;
            g_html_bad |= fputs("\\u003c", g_html) < 0;
            from = i + 1;
        }
    g_html_bad |= fwrite(s + from, 1, n - from, g_html) != n - from;
}

static int html_open(const wchar_t *path) {
    HRSRC r = FindResourceW(NULL, L"QS_VIEWER", MAKEINTRESOURCEW(10)); /* 10 = RT_RCDATA */
    HGLOBAL g = r ? LoadResource(NULL, r) : NULL;
    g_viewer = g ? (const char *)LockResource(g) : NULL;
    g_viewer_len = g_viewer ? SizeofResource(NULL, r) : 0;
    const size_t ml = sizeof HTML_MARK - 1;
    g_viewer_at = 0;
    for (size_t i = 0; i + ml <= g_viewer_len; i++)
        if (memcmp(g_viewer + i, HTML_MARK, ml) == 0) { g_viewer_at = i; break; }
    if (g_viewer_at == 0) return -1;
    if (_wfopen_s(&g_html, path, L"wb") != 0) g_html = NULL;
    if (g_html == NULL) return -1;
    g_html_bad |= fwrite(g_viewer, 1, g_viewer_at, g_html) != g_viewer_at;
    g_html_bad |= fputs("<script id=\"qs-embedded\" type=\"application/json\">[", g_html) < 0;
    return 0;
}

/* json[skip_from, skip_to) is left out: the viewer does not show the call graph, which is most of a
 * large report (it stays in the JSON file). Exposure paths and findings are all kept. */
static void html_add(const char *name8, const char *json, size_t len, size_t skip_from, size_t skip_to) {
    if (g_html == NULL) return;
    qs_json nj;
    qs_json_init(&nj, 0, 0);
    qs_json_obj_begin(&nj);
    qs_json_key(&nj, "name"), qs_json_utf8(&nj, name8);
    qs_json_obj_end(&nj);
    if (qs_json_finish(&nj) == QS_RC_OK && nj.len > 2) {
        if (g_html_docs++) g_html_bad |= fputc(',', g_html) == EOF;
        html_json(nj.buf, nj.len - 1); /* {"name":"..."  without the closing brace */
        g_html_bad |= fputs(",\"doc\":", g_html) < 0;
        html_json(json, skip_from);
        html_json(json + skip_to, len - skip_to);
        g_html_bad |= fputc('}', g_html) == EOF;
    } else {
        g_html_bad = 1;
    }
    qs_json_free(&nj);
}

static int html_close(void) {
    size_t rest = g_viewer_len - g_viewer_at;
    g_html_bad |= fputs("]</script>\n", g_html) < 0;
    g_html_bad |= fwrite(g_viewer + g_viewer_at, 1, rest, g_html) != rest;
    g_html_bad |= fclose(g_html) != 0;
    g_html = NULL;
    return g_html_bad ? -1 : 0;
}

/* A file name for the terminal: UTF-8 control characters and the marks that reorder or hide text become '?'
 * (a name can end in "exe.png" on screen and in ".exe" on disk). Reports keep the real name. */
static const char *shown_name(const char *s, char *out, size_t cap) {
    size_t n = 0;
    while (*s && n + 1 < cap) {
        const unsigned char *u = (const unsigned char *)s;
        size_t k = (u[0] == 0xC2 && u[1] >= 0x80 && u[1] < 0xA0) ? 2
                   : (u[0] == 0xE2 && u[1] == 0x80 && ((u[2] >= 0x8B && u[2] <= 0x8F) || (u[2] >= 0xA8 && u[2] <= 0xAE))) ||
                             (u[0] == 0xE2 && u[1] == 0x81 && u[2] >= 0xA0 && u[2] <= 0xAF) || (u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF)
                       ? 3
                       : 0;
        out[n++] = k || u[0] < 0x20 || u[0] == 0x7F ? '?' : *s;
        s += k ? k : 1;
    }
    out[n] = 0;
    return out;
}

static FILE *open_out(const wchar_t *dir, uint32_t index, const wchar_t *name, const wchar_t *ext) { /* DIR\\0001_NAME.EXT */
    size_t cap = wcslen(dir) + 300;
    wchar_t *p = (wchar_t *)malloc(cap * sizeof *p), *q = NULL;
    FILE *f = NULL;
    if (p && swprintf(p, cap, L"%s\\%04u_%.200s%s", dir, index, name, ext) > 0 && (q = os_path(p)) != NULL && _wfopen_s(&f, q, L"wb") != 0) f = NULL;
    free(p), free(q);
    return f;
}

static void utc_now(char *out, size_t cap) {
    SYSTEMTIME t;
    GetSystemTime(&t);
    snprintf(out, cap, "%04u-%02u-%02uT%02u:%02u:%02uZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
}

static void to_utf8(const wchar_t *w, char *out, int cap) {
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL) <= 0) snprintf(out, (size_t)cap, "?");
}

static uint8_t *read_small(const wchar_t *path, uint64_t max, uint64_t *len) {
    HANDLE h = open_for(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    uint8_t *b = NULL;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && (uint64_t)sz.QuadPart <= max) {
        b = (uint8_t *)malloc((size_t)sz.QuadPart);
        DWORD got = 0;
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart)) {
            free(b);
            b = NULL;
        }
        *len = (uint64_t)sz.QuadPart;
    }
    CloseHandle(h);
    return b;
}

/* ---- DB rollback counter (per user) ---- */
static void state_path(const opts *o, wchar_t *out) {
    if (o->state_dir) {
        swprintf(out, MAX_PATH, L"%s\\db_last_seen.txt", o->state_dir);
        return;
    }
    PWSTR base = NULL;
    out[0] = 0;
    if (SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &base))) {
        wchar_t dir[MAX_PATH];
        swprintf(dir, MAX_PATH, L"%s\\QuantumScan", base);
        CreateDirectoryW(dir, NULL);
        swprintf(out, MAX_PATH, L"%s\\db_last_seen.txt", dir);
    }
    CoTaskMemFree(base);
}

static uint64_t last_seen_read(const wchar_t *p) {
    uint64_t len = 0, v = 0;
    uint8_t *b = read_small(p, 32, &len);
    if (b == NULL) return 0;
    for (uint64_t i = 0; i < len && b[i] >= '0' && b[i] <= '9' && v < UINT64_MAX / 10 - 9; i++) v = v * 10 + (b[i] - '0');
    free(b);
    return v;
}

static void last_seen_write(const wchar_t *p, uint64_t v) {
    char s[32];
    int n = snprintf(s, sizeof s, "%llu\n", (unsigned long long)v);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD put;
    WriteFile(h, s, (DWORD)n, &put, NULL);
    CloseHandle(h);
}

/* ---- sandboxed worker ---- */
typedef struct reader {
    HANDLE h;
    uint8_t *buf;
    size_t len, cap;
    int overflow;
} reader;

static DWORD WINAPI reader_main(LPVOID arg) {
    reader *r = (reader *)arg;
    uint8_t tmp[65536];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(r->h, tmp, sizeof tmp, &got, NULL) || got == 0) break;
        if (r->overflow || r->len + got > QS_PROTO_MAX_REPORT + 12u) { r->overflow = 1; continue; } /* drain */
        if (r->len + got > r->cap) {
            size_t nc = r->cap ? r->cap * 2 : 1u << 20;
            while (nc < r->len + got) nc *= 2;
            uint8_t *q = (uint8_t *)realloc(r->buf, nc);
            if (q == NULL) { r->overflow = 1; continue; }
            r->buf = q;
            r->cap = nc;
        }
        memcpy(r->buf + r->len, tmp, got);
        r->len += got;
    }
    return 0;
}

typedef struct wres {
    int launched, timed_out, shared; /* shared: another program had the input open for writing */
    DWORD exit_code, launch_error;
    uint64_t peak_mem;
    reader out;
} wres;

static HANDLE low_integrity_token(void) {
    HANDLE tok = NULL, rtok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                          &tok))
        return NULL;
    BOOL ok = CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &rtok);
    CloseHandle(tok);
    if (!ok) return NULL;
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID low = NULL;
    if (!AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low)) {
        CloseHandle(rtok);
        return NULL;
    }
    TOKEN_MANDATORY_LABEL tml;
    memset(&tml, 0, sizeof tml);
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    tml.Label.Sid = low;
    ok = SetTokenInformation(rtok, TokenIntegrityLevel, &tml, (DWORD)(sizeof tml + GetLengthSid(low)));
    FreeSid(low);
    if (!ok) {
        CloseHandle(rtok);
        return NULL;
    }
    return rtok;
}

static void append_arg(wchar_t *cmd, size_t cap, const wchar_t *a) {
    /* CommandLineToArgvW quoting: backslashes before a quote are doubled */
    size_t n = wcslen(cmd);
    if (n && n + 1 < cap) cmd[n++] = L' ';
    if (n + 1 < cap) cmd[n++] = L'"';
    size_t bs = 0;
    for (const wchar_t *p = a; *p && n + 4 < cap; p++) {
        if (*p == L'\\') { bs++; cmd[n++] = L'\\'; continue; }
        if (*p == L'"') {
            for (size_t k = 0; k < bs + 1 && n + 2 < cap; k++) cmd[n++] = L'\\';
        }
        bs = 0;
        cmd[n++] = *p;
    }
    for (size_t k = 0; k < bs && n + 2 < cap; k++) cmd[n++] = L'\\';
    if (n + 1 < cap) cmd[n++] = L'"';
    cmd[n] = 0;
}

/* member: a place inside the archive "input", or NULL; list: ask for its members instead of a report (SPEC D58) */
static void run_worker(const opts *o, const wchar_t *worker, const wchar_t *input, const char *member, int list, uint64_t now, const uint8_t *db,
                       uint32_t dblen, wres *w) {
    memset(w, 0, sizeof *w);
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL, nul = INVALID_HANDLE_VALUE, job = NULL, tok = NULL;
    HANDLE fh = INVALID_HANDLE_VALUE; /* the input, opened here and handed to the worker */
    LPPROC_THREAD_ATTRIBUTE_LIST al = NULL;
    PROCESS_INFORMATION pi = {0};
    HANDLE th = NULL;
    w->out.h = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, dblen + 64) || !CreatePipe(&out_r, &out_w, &sa, 1u << 16)) goto fail;
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    if (nul == INVALID_HANDLE_VALUE) goto fail;
    /* Broker (SPEC §3.1): open the input here, read-only and share-read only (no other writer
     * or deleter while it is held), and pass ONLY this handle to the worker, which opens no path
     * itself. If it cannot be opened (missing, directory, device...), the worker gets the path
     * instead and reports the reason, so failure reasons stay in one place. */
    fh = open_for(input, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
    if (fh == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) { /* SPEC D70: another program has it open for writing. The worker
        reads it once into its own memory, so a change meanwhile can only make the result inexact, which the report says */
        fh = open_for(input, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
        w->shared = fh != INVALID_HANDLE_VALUE;
    }
    if (fh != INVALID_HANDLE_VALUE && GetFileType(fh) != FILE_TYPE_DISK) {
        CloseHandle(fh);
        fh = INVALID_HANDLE_VALUE;
    }

    job = CreateJobObjectW(NULL, NULL);
    if (job == NULL) goto fail;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim;
    memset(&lim, 0, sizeof lim);
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_PROCESS_TIME |
                                           JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                           JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    lim.BasicLimitInformation.ActiveProcessLimit = 1;
    lim.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = (LONGLONG)(o->cpu_s * 10000000ull);
    lim.ProcessMemoryLimit = (SIZE_T)(o->mem_mb << 20);
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof lim)) goto fail;
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                                          JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                                          JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                                          JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_WRITECLIPBOARD};
    SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof ui);

    tok = low_integrity_token();
    if (tok == NULL) goto fail;
    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
    al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, asz);
    if (al == NULL || !InitializeProcThreadAttributeList(al, 1, 0, &asz)) goto fail;
    HANDLE inherit[4] = {in_r, out_w, nul, fh};
    size_t n_inherit = fh != INVALID_HANDLE_VALUE ? 4 : 3;
    if (!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, n_inherit * sizeof(HANDLE), NULL,
                                   NULL))
        goto fail;
    STARTUPINFOEXW si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = in_r;
    si.StartupInfo.hStdOutput = out_w;
    si.StartupInfo.hStdError = nul;
    si.lpAttributeList = al;

    wchar_t cmd[PATH_CAP + 4 * MAX_PATH + 256]; /* not static: several workers start at once */
    cmd[0] = 0;
    wchar_t nows[32];
    swprintf(nows, 32, L"%llu", (unsigned long long)now);
    append_arg(cmd, _countof(cmd), worker);
    if (fh != INVALID_HANDLE_VALUE) {
        wchar_t hs[32]; /* inherited handles keep their value in the child */
        swprintf(hs, 32, L"%llX", (unsigned long long)(uintptr_t)fh);
        append_arg(cmd, _countof(cmd), L"--input-handle");
        append_arg(cmd, _countof(cmd), hs);
    } else {
        append_arg(cmd, _countof(cmd), L"--input");
        append_arg(cmd, _countof(cmd), input);
    }
    append_arg(cmd, _countof(cmd), L"--now");
    append_arg(cmd, _countof(cmd), nows);
    append_arg(cmd, _countof(cmd), L"--impl");
    append_arg(cmd, _countof(cmd), o->impl);
    if (member) {
        wchar_t ms[64];
        swprintf(ms, 64, L"%hs", member);
        append_arg(cmd, _countof(cmd), L"--member");
        append_arg(cmd, _countof(cmd), ms);
    }
    if (list) {
        append_arg(cmd, _countof(cmd), L"--list-members");
        append_arg(cmd, _countof(cmd), L"1");
    }
    if (o->call_graph) {
        append_arg(cmd, _countof(cmd), L"--call-graph");
        append_arg(cmd, _countof(cmd), L"1");
    }
    if (o->fault) {
        append_arg(cmd, _countof(cmd), L"--fault");
        append_arg(cmd, _countof(cmd), o->fault);
    }
    if (!CreateProcessAsUserW(tok, worker, cmd, NULL, NULL, TRUE,
                              CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS |
                                  CREATE_UNICODE_ENVIRONMENT,
                              NULL, NULL, &si.StartupInfo, &pi)) {
        w->launch_error = GetLastError();
        goto fail;
    }
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        w->launch_error = GetLastError();
        TerminateProcess(pi.hProcess, 1);
        goto fail;
    }
    w->launched = 1;
    CloseHandle(in_r), in_r = NULL;
    CloseHandle(out_w), out_w = NULL;
    CloseHandle(nul), nul = INVALID_HANDLE_VALUE;
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh), fh = INVALID_HANDLE_VALUE; /* the worker holds its copy */
    w->out.h = out_r;
    th = CreateThread(NULL, 0, reader_main, &w->out, 0, NULL);
    ResumeThread(pi.hThread);
    uint8_t hdr[8];
    memcpy(hdr, QS_PROTO_DB_MAGIC, 4);
    memcpy(hdr + 4, &dblen, 4);
    DWORD put;
    WriteFile(in_w, hdr, 8, &put, NULL); /* fits the pipe buffer: never blocks */
    WriteFile(in_w, db, dblen, &put, NULL);
    CloseHandle(in_w), in_w = NULL;
    if (WaitForSingleObject(pi.hProcess, o->timeout_ms) == WAIT_TIMEOUT) {
        w->timed_out = 1;
        TerminateJobObject(job, 0xDEAD);
        WaitForSingleObject(pi.hProcess, 10000);
    }
    GetExitCodeProcess(pi.hProcess, &w->exit_code);
    if (th) WaitForSingleObject(th, 10000);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION acct;
    if (QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &acct, sizeof acct, NULL))
        w->peak_mem = acct.PeakProcessMemoryUsed;
fail:
    if (th) CloseHandle(th);
    if (pi.hThread) CloseHandle(pi.hThread);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (al) {
        DeleteProcThreadAttributeList(al);
        HeapFree(GetProcessHeap(), 0, al);
    }
    if (tok) CloseHandle(tok);
    if (job) CloseHandle(job); /* kill-on-close */
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    if (in_r) CloseHandle(in_r);
    if (in_w) CloseHandle(in_w);
    if (out_w) CloseHandle(out_w);
    if (out_r) CloseHandle(out_r);
}

/* ---- per-file processing ---- */
typedef struct db_ctx {
    const qs_sigdb *db;
    const uint8_t *bytes;
    uint32_t len;
    uint64_t now;
    char checked_utc[32];
} db_ctx;

static void fill_db(qs_report_info *info, const qs_sigdb *db) {
    info->db.present = 1;
    info->db.version = db->db_version;
    memcpy(info->db.sha256, db->file_sha256, 32);
    snprintf(info->db.signer_id, sizeof info->db.signer_id, "%s", db->signer);
    info->db.expiry = db->expiry;
}

/* Report for a file the worker could not analyse: FAILED, never empty or clean. */
static char *failed_report(const db_ctx *dc, const char *reason, qs_cov_reason cr, const qs_report_run *run, size_t *len) {
    qs_model m;
    qs_model_init(&m, 0);
    qs_model_add_coverage(&m, QS_STAGE_HEADERS, QS_COV_UNANALYZED, cr, 0, 0, NULL);
    qs_model_finalize(&m);
    qs_report_info info;
    memset(&info, 0, sizeof info);
    info.result = QS_FILE_FAILED;
    info.result_reason = reason;
    fill_db(&info, dc->db);
    info.options.max_input_size = QS_MAX_INPUT_SIZE;
    info.run = *run;
    qs_json j;
    qs_json_init(&j, 0, 0);
    char *out = NULL;
    if (qs_report_write(&j, &m, &info, 0) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK) {
        out = _strdup(j.buf);
        *len = j.len;
    }
    qs_json_free(&j);
    qs_model_free(&m);
    return out;
}

static void print_finding(const qs_jv *d, uint32_t f, uint32_t ev_arr) {
    char alg[32], ac[32], oc[16], st[16], re[32], rt[16];
    qs_jv_str_copy(d, qs_jv_get(d, f, "algorithm"), alg, sizeof alg);
    qs_jv_str_copy(d, qs_jv_get(d, f, "asset_class"), ac, sizeof ac);
    qs_jv_str_copy(d, qs_jv_get(d, f, "outcome"), oc, sizeof oc);
    qs_jv_str_copy(d, qs_jv_get(d, f, "strength"), st, sizeof st);
    qs_jv_str_copy(d, qs_jv_get(d, f, "reachability"), re, sizeof re);
    qs_jv_str_copy(d, qs_jv_get(d, f, "runtime"), rt, sizeof rt);
    uint32_t pn = qs_jv_get(d, f, "param"), rl = qs_jv_get(d, f, "rule"), ri = rl ? qs_jv_get(d, rl, "id") : 0;
    if (pn && d->v[pn].type == QS_JV_INT && d->v[pn].u) { /* SPEC D36 */
        size_t al = strlen(alg);
        snprintf(alg + al, sizeof alg - al, "-%llu%s", (unsigned long long)d->v[pn].u,
                 ri && d->v[ri].type == QS_JV_INT && d->v[ri].u == QS_RULE_PRIVATE_KEY ? " PRIVATE" : "");
    }
    uint32_t evs = qs_jv_get(d, f, "evidence");
    uint32_t nev = evs ? d->v[evs].count : 0;
    (void)rt; /* always NOT_TESTED: the file is never run (stated once, below the results) */
    fprintf(g_human, "    %-10s %-15s %-15s %-8s evidence=%-3u reach=%s\n", oc, ac, alg, st, nev, re);
    uint32_t shown = 0;
    for (uint32_t e = evs ? d->v[evs].first : 0; e && shown < 3; e = d->v[e].next, shown++) {
        if (d->v[e].type != QS_JV_INT) continue;
        for (uint32_t x = d->v[ev_arr].first; x; x = d->v[x].next) {
            uint32_t id = qs_jv_get(d, x, "id");
            if (id && d->v[id].type == QS_JV_INT && d->v[id].u == d->v[e].u) {
                char text[96], kind[24];
                uint32_t kf = qs_jv_get(d, x, "key_form"), ke = qs_jv_get(d, x, "key_encoding");
                qs_jv_str_copy(d, kf ? kf : qs_jv_get(d, x, "text"), text, sizeof text);
                if (kf && ke) {
                    size_t tl = strlen(text);
                    text[tl] = ' ';
                    qs_jv_str_copy(d, ke, text + tl + 1, sizeof text - tl - 1);
                    uint32_t na = qs_jv_get(d, x, "cert_not_after");
                    if (na) { /* SPEC D56 */
                        char day[11];
                        qs_jv_str_copy(d, na, day, sizeof day);
                        tl = strlen(text);
                        snprintf(text + tl, sizeof text - tl, ", valid to %.10s", day);
                    }
                }
                qs_jv_str_copy(d, qs_jv_get(d, x, "kind"), kind, sizeof kind);
                uint32_t loc = qs_jv_get(d, x, "location"), fo = qs_jv_get(d, loc, "file_offset");
                fprintf(g_human, strcmp(kind, "BUILT_STRING") == 0 ? "        %-13s \"%s\" written by the function at file offset 0x%llX (not stored as text)\n"
                                                                     : "        %-13s \"%s\" at file offset 0x%llX\n", kind, text,
                        fo && d->v[fo].type == QS_JV_INT ? (unsigned long long)d->v[fo].u : 0ull);
                break;
            }
        }
    }
    if (nev > 3) fprintf(g_human, "        ... %u more\n", nev - 3);
}

/* SPEC D48 */
static void print_locked_keys(const qs_report_view *v, uint32_t ev_arr) {
    const qs_jv *d = &v->doc;
    uint32_t n[2] = {0, 0};
    uint64_t at[2] = {0, 0};
    for (uint32_t x = ev_arr ? d->v[ev_arr].first : 0; x; x = d->v[x].next) {
        uint32_t f = qs_jv_get(d, x, "key_form"), o = qs_jv_get(d, qs_jv_get(d, x, "location"), "file_offset");
        int store = f && qs_jv_str_is(d, f, "PKCS12");
        if (!f || (!store && !qs_jv_str_is(d, f, "PKCS8_ENCRYPTED") && !qs_jv_str_is(d, f, "PEM_ENCRYPTED"))) continue;
        if (n[store]++ == 0 && o && d->v[o].type == QS_JV_INT) at[store] = d->v[o].u;
    }
    if (n[0]) fprintf(g_human, "  note: %u encrypted private key(s), first at file offset 0x%llX. Algorithm and size cannot be read without the password.\n", n[0], (unsigned long long)at[0]);
    if (n[1]) fprintf(g_human, "  note: %u PKCS#12 key store(s), first at file offset 0x%llX. Encrypted parts are not read; they often include a private key.\n", n[1], (unsigned long long)at[1]);
}

/* SPEC D61: post-quantum keys are no findings, so they are listed here */
static void print_pq_keys(const qs_report_view *v, uint32_t ev_arr) {
    const qs_jv *d = &v->doc;
    uint32_t n = 0;
    for (uint32_t x = ev_arr ? d->v[ev_arr].first : 0; x; x = d->v[x].next) {
        uint32_t ps = qs_jv_get(d, x, "key_parameter_set"), sg = qs_jv_get(d, x, "cert_signature"), na = qs_jv_get(d, x, "cert_not_after");
        uint32_t o = qs_jv_get(d, qs_jv_get(d, x, "location"), "file_offset");
        if (!ps || n++ >= 5) continue;
        char set[24], form[24], sig[32], day[11];
        qs_jv_str_copy(d, ps, set, sizeof set), qs_jv_str_copy(d, qs_jv_get(d, x, "key_form"), form, sizeof form);
        fprintf(g_human, "  post-quantum %s: %s", strcmp(form, "X509_CERTIFICATE") == 0 ? "certificate" : strcmp(form, "PKCS10_REQUEST") == 0 ? "certificate request" : strcmp(form, "SPKI") == 0 || strstr(form, "PUBLIC") ? "public key" : strstr(form, "ENCRYPTED") ? "encrypted private key" : "PRIVATE key", set);
        if (sg) {
            qs_jv_str_copy(d, sg, sig, sizeof sig);
            int pq = strncmp(sig, "ML-DSA", 6) == 0 || strncmp(sig, "SLH-DSA", 7) == 0;
            fprintf(g_human, ", signed with %s%s", sig, pq || strcmp(sig, "OTHER") == 0 ? "" : " (a quantum computer can forge this)");
        }
        if (na) qs_jv_str_copy(d, na, day, sizeof day), fprintf(g_human, ", valid to %.10s", day);
        fprintf(g_human, ", at file offset 0x%llX\n", o && d->v[o].type == QS_JV_INT ? (unsigned long long)d->v[o].u : 0ull);
    }
    if (n > 5) fprintf(g_human, "  ... %u more post-quantum keys\n", n - 5);
}

/* SPEC D44 */
static void print_pq(const qs_report_view *v) {
    const qs_jv *d = &v->doc;
    uint32_t l = qs_jv_get(d, v->pq, "items");
    if (!d->v[l].count) return;
    fputs("  post-quantum algorithms in the file (present, not shown to be used):\n", g_human);
    for (uint32_t s = d->v[l].first; s;) {
        char alg[16], ev[16], a2[16], e2[16], set[32];
        qs_jv_str_copy(d, qs_jv_get(d, s, "algorithm"), alg, sizeof alg);
        qs_jv_str_copy(d, qs_jv_get(d, s, "evidence"), ev, sizeof ev);
        const char *what = strcmp(ev, "NTT_TABLE") == 0 ? "library code (its number table)" : strcmp(ev, "OID") == 0 ? "object identifier"
                           : strcmp(ev, "NAME") == 0 ? "name" : strcmp(ev, "KEY") == 0 ? "key or certificate" : "hybrid key exchange name";
        fprintf(g_human, "    %-8s %s", alg, what);
        int k = 0;
        do { /* the parameter sets of one kind of evidence on one line */
            uint32_t p = qs_jv_get(d, s, "parameter_set");
            if (p) qs_jv_str_copy(d, p, set, sizeof set), fprintf(g_human, "%s %s", k++ ? "," : ":", set);
            s = d->v[s].next;
            if (s) qs_jv_str_copy(d, qs_jv_get(d, s, "algorithm"), a2, sizeof a2), qs_jv_str_copy(d, qs_jv_get(d, s, "evidence"), e2, sizeof e2);
        } while (s && strcmp(alg, a2) == 0 && strcmp(ev, e2) == 0);
        fputc('\n', g_human);
    }
}

/* SPEC D46: one line per different call, with one method that makes it */
static void print_java(const qs_report_view *v) { /* SPEC D59 */
    const qs_jv *d = &v->doc;
    uint32_t n = 0;
    uint64_t un = d->v[qs_jv_get(d, v->java, "algorithm_not_constant")].u;
    fprintf(g_human, "  Java code: %llu class files read, %llu call(s) with public-key algorithms\n", (unsigned long long)d->v[qs_jv_get(d, v->java, "classes")].u,
            (unsigned long long)d->v[qs_jv_get(d, v->java, "calls")].u);
    for (uint32_t s = d->v[qs_jv_get(d, v->java, "listed")].first; s; s = d->v[s].next) {
        if (n++ == 12) { fprintf(g_human, "    ... more in the JSON report\n"); break; }
        char what[QS_JAVA_CALL], where[QS_JAVA_WHERE], size[32] = "";
        uint32_t k = qs_jv_get(d, s, "key_bits");
        qs_jv_str_copy(d, qs_jv_get(d, s, "calls"), what, sizeof what);
        qs_jv_str_copy(d, qs_jv_get(d, s, "first_in"), where, sizeof where);
        char *o = what;
        for (const char *p = what; *p; p++) if (*p != '\\') *o++ = *p; /* the JSON text's escapes; a name holds no backslash */
        *o = 0;
        if (k) snprintf(size, sizeof size, ", %llu bits", (unsigned long long)d->v[k].u);
        fprintf(g_human, what[0] == '"' ? "    holds the name %s%s: %llu class(es), first %s\n" : "    %s%s: %llu call(s), first in %s\n", what, size, (unsigned long long)d->v[qs_jv_get(d, s, "count")].u, where);
    }
    if (un) fprintf(g_human, "    %llu more call(s) get their algorithm name from somewhere else: not determined\n", (unsigned long long)un);
}
static void print_managed(const qs_report_view *v) {
    const qs_jv *d = &v->doc;
    struct { char what[QS_IL_NAME], where[QS_IL_NAME]; uint64_t bits, n; } *row = calloc(12, sizeof *row);
    uint32_t n = 0, more = 0;
    uint64_t all = d->v[qs_jv_get(d, v->il, "calls")].u;
    if (!row) return;
    fprintf(g_human, "  .NET code: %llu method bodies read, %llu call(s) to public-key types\n", (unsigned long long)d->v[qs_jv_get(d, v->il, "bodies")].u,
            (unsigned long long)all);
    for (uint32_t s = d->v[qs_jv_get(d, v->il, "listed")].first; s; s = d->v[s].next) {
        uint32_t k = qs_jv_get(d, s, "key_bits"), w = qs_jv_get(d, s, "method"), i = 0;
        char what[QS_IL_NAME];
        uint64_t bits = k ? d->v[k].u : 0;
        qs_jv_str_copy(d, qs_jv_get(d, s, "calls"), what, sizeof what);
        while (i < n && (row[i].bits != bits || strcmp(row[i].what, what) != 0)) i++;
        if (i == n) {
            if (n == 12) { more++; continue; }
            memcpy(row[n].what, what, sizeof what);
            if (w) qs_jv_str_copy(d, w, row[n].where, sizeof row[n].where);
            row[n++].bits = bits;
        }
        row[i].n++;
    }
    for (uint32_t i = 0; i < n; i++) {
        char size[32] = "";
        if (row[i].bits) snprintf(size, sizeof size, ", %llu bits", (unsigned long long)row[i].bits);
        fprintf(g_human, "    %.80s%s: %llu call(s)%s%.120s\n", row[i].what, size, (unsigned long long)row[i].n, row[i].where[0] ? ", first in " : "", row[i].where);
    }
    if (more || all > QS_IL_MAX_LISTED) fprintf(g_human, "    ... more in the JSON report\n");
    free(row);
}

static void print_calls(const qs_report_view *v) {
    const qs_jv *d = &v->doc;
    struct { char alg[32]; uint64_t bits, n, rva, path; } row[16];
    uint32_t n = 0, more = 0, l = qs_jv_get(d, v->calls, "listed");
    uint64_t all = d->v[qs_jv_get(d, v->calls, "calls")].u;
    if (!all) return;
    fprintf(g_human, "  calls to Windows key functions: %llu (%llu pass another algorithm, %llu not determined)\n", (unsigned long long)all,
            (unsigned long long)d->v[qs_jv_get(d, v->calls, "other_algorithm")].u, (unsigned long long)d->v[qs_jv_get(d, v->calls, "undetermined")].u);
    for (uint32_t s = d->v[l].first; s; s = d->v[s].next) {
        uint32_t a = qs_jv_get(d, s, "algorithm"), k = qs_jv_get(d, s, "key_bits"), i = 0;
        char alg[32] = "algorithm not determined";
        if (!a && !k) continue;
        if (a) qs_jv_str_copy(d, a, alg, sizeof alg);
        uint64_t bits = k ? d->v[k].u : 0;
        while (i < n && (row[i].bits != bits || strcmp(row[i].alg, alg) != 0)) i++;
        if (i == n) {
            if (n == 16) { more++; continue; }
            memcpy(row[n].alg, alg, sizeof alg);
            row[n].bits = bits, row[n].n = 0, row[n].path = 0, row[n++].rva = d->v[qs_jv_get(d, s, "rva")].u;
        }
        row[i].n++;
        row[i].path += qs_jv_get(d, s, "followed") != 0;
    }
    for (uint32_t i = 0; i < n; i++) {
        char size[32] = "", way[64] = "";
        if (row[i].path) snprintf(way, sizeof way, " (%llu of them on some path through the code)", (unsigned long long)row[i].path);
        if (row[i].bits) snprintf(size, sizeof size, ", %llu bits", (unsigned long long)row[i].bits);
        fprintf(g_human, "    passes %s%s in %llu call(s)%s, first at RVA 0x%llX\n", row[i].alg, size, (unsigned long long)row[i].n, way,
                (unsigned long long)row[i].rva);
    }
    if (more) fprintf(g_human, "    ... %u more in the JSON report\n", more);
}

static void print_human(const qs_report_view *v, const char *reason) {
    const qs_jv *d = &v->doc;
    uint32_t c = v->canonical;
    fprintf(g_human, "  result: %s%s%s   exit class %d   evidence %u   findings %u (%u SUPPORTED)\n", v->result,
            reason ? " / " : "", reason ? reason : "", v->exit_class, v->n_evidence, v->n_findings, v->n_supported);
    uint32_t fi = qs_jv_get(d, c, "findings"), ev = qs_jv_get(d, c, "evidence");
    for (uint32_t f = fi ? d->v[fi].first : 0; f; f = d->v[f].next) print_finding(d, f, ev);
    uint32_t cov = qs_jv_get(d, c, "coverage");
    for (uint32_t s = cov ? d->v[cov].first : 0; s; s = d->v[s].next) {
        if (qs_jv_str_is(d, qs_jv_get(d, s, "status"), "ANALYZED")) continue;
        char stg[24], st[16], rs[32];
        qs_jv_str_copy(d, qs_jv_get(d, s, "stage"), stg, sizeof stg);
        qs_jv_str_copy(d, qs_jv_get(d, s, "status"), st, sizeof st);
        qs_jv_str_copy(d, qs_jv_get(d, s, "reason"), rs, sizeof rs);
        fprintf(g_human, "    coverage: %s %s (%s)\n", stg, st, rs);
    }
    if (qs_jv_str_is(d, qs_jv_get(d, c, "file_format"), "ARCHIVE") && cov) { /* SPEC D58: what is inside and what was not read */
        char dt[320];
        uint32_t t = qs_jv_get(d, d->v[cov].first, "label");
        if (t && d->v[t].type == QS_JV_STR) qs_jv_str_copy(d, t, dt, sizeof dt), fprintf(g_human, "    %s\n", dt);
    }
}

/* "C:\dir\x.dll\" names no file (Win32 error 267), but the user meant x.dll: if dropping the
 * trailing separators leaves an existing non-directory, use that path and say so. A drive root
 * ("C:\") and real directories are left alone. Returns 1 if *out was changed. */
static int trim_trailing_separator(const wchar_t *path, wchar_t *out, size_t cap) {
    size_t n = wcslen(path);
    if (n == 0 || n >= cap || (path[n - 1] != L'\\' && path[n - 1] != L'/')) return 0;
    wcscpy_s(out, cap, path);
    while (n > 1 && (out[n - 1] == L'\\' || out[n - 1] == L'/') && out[n - 2] != L':') out[--n] = 0;
    if (n == wcslen(path)) return 0;
    DWORD a = GetFileAttributesW(out);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static char *g_dm_json[QS_DEPMAP_MAX_MODULES];
static size_t g_dm_len[QS_DEPMAP_MAX_MODULES];
static char *g_dm_name[QS_DEPMAP_MAX_MODULES];
static uint32_t g_dm_n;

/* One input being analysed. scan_one fills it (on any thread); finish_file reports it (main thread). */
typedef struct scan_slot {
    char started[32], finished[32], path8[3 * PATH_CAP];
    wchar_t full[PATH_CAP];
    int was_trimmed;
    uint64_t ms;
    wres w;
    qs_report_view v;
    const char *fail; /* NULL, a literal, or why_buf */
    char why_buf[160];
    qs_cov_reason cr;
    HANDLE done;
    LONG64 held; /* bytes this result holds until it is reported */
} scan_slot;

static void scan_one(const opts *o, const wchar_t *worker, const file_list *in, uint32_t idx, const db_ctx *dc, scan_slot *t) {
    const wchar_t *path_arg = in->v[idx];
    const uint32_t arc = in->arc[idx];
    wchar_t trimmed[PATH_CAP];
    t->was_trimmed = !arc && trim_trailing_separator(path_arg, trimmed, _countof(trimmed));
    const wchar_t *path = t->was_trimmed ? trimmed : path_arg;
    utc_now(t->started, sizeof t->started);
    ULONGLONG t0 = GetTickCount64();
    to_utf8(path, t->path8, sizeof t->path8);
    if (arc) wcsncpy_s(trimmed, PATH_CAP, path_arg, arc), path = trimmed; /* the archive on disk */
    DWORD fl = GetFullPathNameW(path, PATH_CAP, t->full, NULL);
    if (fl == 0 || fl >= PATH_CAP) wcsncpy_s(t->full, PATH_CAP, path, _TRUNCATE);
    run_worker(o, worker, t->full, in->member[idx], 0, dc->now, dc->bytes, dc->len, &t->w);
    if (arc) wcsncat_s(t->full, PATH_CAP, path_arg + arc, _TRUNCATE); /* the name in the reports */
    utc_now(t->finished, sizeof t->finished);
    t->ms = GetTickCount64() - t0;

    const wres *w = &t->w;
    t->fail = NULL;
    t->cr = QS_CR_WORKER_FAILED;
    memset(&t->v, 0, sizeof t->v);
    uint32_t jl = 0;
    if (!w->launched) {
        snprintf(t->why_buf, sizeof t->why_buf, "WORKER_LAUNCH_FAILED (Win32 error %lu)", w->launch_error);
        t->fail = t->why_buf;
    } else if (w->timed_out) {
        t->fail = "WORKER_TIMEOUT";
    } else if (w->exit_code == ERROR_NOT_ENOUGH_QUOTA) {
        t->fail = "WORKER_CPU_LIMIT";
    } else if (w->exit_code == QS_WORKER_EXIT_NOMEM) {
        t->fail = "WORKER_OUT_OF_MEMORY";
    } else if (w->exit_code != QS_WORKER_OK) {
        snprintf(t->why_buf, sizeof t->why_buf, "WORKER_EXIT_0x%08lX", w->exit_code);
        t->fail = t->why_buf;
    } else if (w->out.overflow || qs_proto_check_report_frame(w->out.buf, w->out.len, &jl) != 0) {
        t->fail = "WORKER_PROTOCOL: bad frame";
        t->cr = QS_CR_WORKER_PROTOCOL;
    } else {
        const char *why = NULL;
        if (qs_report_check((const char *)w->out.buf + 8, jl, &t->v, &why) != 0) {
            snprintf(t->why_buf, sizeof t->why_buf, "WORKER_PROTOCOL: %s", why ? why : "invalid report");
            t->fail = t->why_buf;
            t->cr = QS_CR_WORKER_PROTOCOL;
        }
    }
}

/* Reports one analysed input: text, JSON, CBOM, HTML. Consumes the slot; returns the exit class. */
/* rel: path relative to the scanned folder, NULL for a single file (its name is used). */
/* One line per file: algorithms with SUPPORTED findings, then those with weak evidence only. Counts files per algorithm. */
static void brief(const qs_report_view *v, const char *result, const char *path, uint32_t index, uint32_t total) {
    const qs_jv *d = &v->doc;
    char sup[300] = "", weak[300] = "";
    uint32_t fs = qs_jv_get(d, v->canonical, "findings"), seen_s = 0, seen_w = 0;
    for (int pass = 0; pass < 2; pass++)
        for (uint32_t f = fs ? d->v[fs].first : 0; f; f = d->v[f].next) {
            int s = qs_jv_str_is(d, qs_jv_get(d, f, "outcome"), "SUPPORTED");
            char a[24];
            uint32_t t = 0;
            if (s != !pass) continue;
            qs_jv_str_copy(d, qs_jv_get(d, f, "algorithm"), a, sizeof a);
            while (t < g_tallied && strcmp(g_tally[t].alg, a) != 0) t++;
            if (t == _countof(g_tally)) continue;
            if (t == g_tallied) strcpy_s(g_tally[g_tallied++].alg, sizeof a, a);
            if ((seen_s | seen_w) >> t & 1) continue;
            char *l = s ? sup : weak;
            size_t n = strlen(l);
            snprintf(l + n, sizeof sup - n, "%s%s", n ? ", " : "", a);
            if (s) seen_s |= 1u << t, g_tally[t].sup++;
            else seen_w |= 1u << t, g_tally[t].weak++;
        }
    int done = strcmp(result, "COMPLETE") == 0;
    if (!sup[0] && !weak[0] && done) { g_quiet++; return; }
    char shown[2048]; /* container layers are named by 64 hex digits: 12 tell them apart */
    size_t n = 0;
    for (const char *p = path; *p && n + 1 < sizeof shown;) {
        size_t h = strspn(p, "0123456789abcdef");
        if (h == 64) memcpy(shown + n, p, n + 12 < sizeof shown ? 12 : 0), n += n + 12 < sizeof shown ? 12 : 0, p += 64;
        else if (!h) shown[n++] = *p++;
        else for (; h && n + 1 < sizeof shown; h--) shown[n++] = *p++;
    }
    shown[n] = 0;
    progress_clear();
    fprintf(g_human, "[%u/%u] %s\n       %s%s%s%s%s%s\n", index, total, shown, sup, weak[0] ? (sup[0] ? "; weak evidence: " : "weak evidence: ") : "", weak,
            done ? "" : sup[0] || weak[0] ? "; " : "", done ? "" : result, done ? "" : " (see the report)");
}

static uint32_t g_not_ours;

/* found: in a folder or an archive, not named by the user */
static int finish_file(const opts *o, const db_ctx *dc, scan_slot *t, const wchar_t *rel, int found, uint32_t index, uint32_t total) {
    char host[256] = "?";
    wchar_t hw[128];
    DWORD hl = 128;
    if (GetComputerNameW(hw, &hl)) to_utf8(hw, host, sizeof host);
    const char *path8 = t->path8, *fail = t->fail;
    const wchar_t *full = t->full;
    const uint8_t *b = t->w.out.buf;
    qs_report_view v = t->v;
    qs_report_run run = {path8, t->started, t->finished, host, wcscmp(o->impl, L"c") == 0 ? "scalar-c" : "scalar-masm",
                         t->ms, dc->checked_utc, t->w.exit_code, t->w.launched, t->w.shared};
    size_t cg_from = 0, cg_to = 0, ht_from = 0, ht_to = 0; /* the call graph's bytes in json: left out of the HTML page */

    char *json = NULL;
    size_t json_len = 0;
    int cls;
    char shown[3 * PATH_CAP];
    FILE *all = g_human;
    if (g_nul) {
        if (fail) progress_clear(), fprintf(g_human, "[%u/%u] %s\n       FAILED / %s (NOT a clean result)\n", index, total, shown_name(path8, shown, sizeof shown), fail);
        g_human = g_nul;
    }
    fprintf(g_human, "[%u/%u] %s\n", index, total, shown_name(path8, shown, sizeof shown));
    if (t->was_trimmed) fputs("  note: trailing path separator removed (the path names a file, not a folder)\n", g_human);
    if (t->w.shared) fputs("  note: another program had the file open for writing; if it changed meanwhile, scan it again\n", g_human);
    if (fail) {
        json = failed_report(dc, fail, t->cr, &run, &json_len);
        cls = 3;
        fprintf(g_human, "  result: FAILED / %s   exit class 3 (analysis failed: NOT a clean result)\n", fail);
    } else {
        qs_json j;
        qs_json_init(&j, 0, 0);
        qs_json_obj_begin(&j);
        qs_json_kstr(&j, "schema", QS_REPORT_SCHEMA);
        qs_json_key(&j, "canonical");
        const qs_jv_node *cn = &v.doc.v[v.canonical];
        qs_json_raw(&j, (const char *)b + 8 + cn->off, cn->len);
        cg_from = cg_to = j.len;
        if (v.call_graph) {
            const qs_jv_node *gn = &v.doc.v[v.call_graph];
            cg_from = j.len;
            qs_json_key(&j, "call_graph");
            qs_json_raw(&j, (const char *)b + 8 + gn->off, gn->len);
            cg_to = j.len;
        }
        ht_from = j.len;
        if (v.heatmap) {
            const qs_jv_node *hn = &v.doc.v[v.heatmap];
            qs_json_key(&j, "heatmap");
            qs_json_raw(&j, (const char *)b + 8 + hn->off, hn->len);
        }
        ht_to = j.len;
        qs_json_key(&j, "pqc_assessment"); /* derived from canonical only (pqc.h, SPEC D30) */
        qs_pqc_write(&j, &v.doc, v.canonical);
        qs_json_key(&j, "run_metadata");
        qs_report_write_run_metadata(&j, &run);
        qs_json_obj_end(&j);
        if (qs_json_finish(&j) == QS_RC_OK) {
            json = _strdup(j.buf);
            json_len = j.len;
        }
        qs_json_free(&j);
        cls = v.exit_class;
        char rr[64] = "";
        uint32_t rn = qs_jv_get(&v.doc, v.canonical, "result_reason");
        if (rn && v.doc.v[rn].type == QS_JV_STR) qs_jv_str_copy(&v.doc, rn, rr, sizeof rr);
        if (found && cls == 3 && strcmp(rr, "NOT_PE") == 0) cls = 2, g_not_ours++; /* SPEC D70: picked by its name in a folder, but neither program nor key */
        if (v.unpacked) {
            char um[16];
            uint32_t us = qs_jv_get(&v.doc, v.unpacked, "size");
            qs_jv_str_copy(&v.doc, qs_jv_get(&v.doc, v.unpacked, "method"), um, sizeof um);
            if (strcmp(um, "EMULATION") == 0)
                fprintf(g_human, "  note: packed file. Its start-up code was interpreted in software (never run on this PC) and unpacked a program of\n"
                        "        %llu bytes. File offsets and RVAs below are in that image, not in the file on disk. It may be incomplete.\n",
                        (unsigned long long)v.doc.v[us].u);
            else fprintf(g_human, "  note: UPX file (%s), unpacked in memory to %llu bytes without running it. File offsets and RVAs below are\n"
                    "        in the unpacked image, not in the file on disk.\n", um, (unsigned long long)v.doc.v[us].u);
        }
        print_human(&v, rr[0] ? rr : NULL);
        print_locked_keys(&v, qs_jv_get(&v.doc, v.canonical, "evidence"));
        print_pq_keys(&v, qs_jv_get(&v.doc, v.canonical, "evidence"));
        if (v.pq) print_pq(&v);
        for (uint32_t s = v.libs ? v.doc.v[v.libs].first : 0; s; s = v.doc.v[s].next) { /* SPEC D57 */
            char nm[16], ve[16], si[8];
            uint32_t pb = qs_jv_get(&v.doc, s, "post_quantum");
            qs_jv_str_copy(&v.doc, qs_jv_get(&v.doc, s, "library"), nm, sizeof nm);
            qs_jv_str_copy(&v.doc, qs_jv_get(&v.doc, s, "version"), ve, sizeof ve);
            qs_jv_str_copy(&v.doc, qs_jv_get(&v.doc, s, "post_quantum_since"), si, sizeof si);
            fprintf(g_human, "  library text: %s %s", nm, ve);
            if (pb && v.doc.v[pb].type == QS_JV_TRUE) fprintf(g_human, " (this version offers post-quantum algorithms)\n");
            else if (pb) fprintf(g_human, " (no post-quantum algorithms before %s: update it)\n", si);
            else fprintf(g_human, "\n");
        }
        if (v.calls) print_calls(&v);
        if (v.java) print_java(&v);
        if (v.il) print_managed(&v);
        if (v.bn_regions)
            fprintf(g_human, "  note: big-number multiplication code in %u place(s) (%u reachable). RSA, DH and elliptic-curve code has this\n"
                    "        shape; so do Poly1305, Argon2, big-integer libraries and some other code. Not a finding: no algorithm is shown by it.\n",
                    v.bn_regions, v.bn_reachable);
        if (v.call_graph)
            fprintf(g_human, "  call graph: %u functions (%u reachable from entry/exports), %u edges\n", v.cg_functions,
                    v.cg_reachable, v.cg_edges);
        g_human = all;
        if (g_nul) brief(&v, v.result, shown_name(path8, shown, sizeof shown), index, total);
        qs_report_view_free(&v);
    }
    g_human = all;
    free(t->w.out.buf);
    t->w.out.buf = NULL;
    if (json == NULL) {
        g_write_failed = 1;
        g_gate.bad = 1;
        return 3;
    }
    if (!g_nul) qs_pqc_print(g_human, json, json_len);
    if (o->heatmap && !g_nul) qs_heatmap_print(g_human, json, json_len);
    if (g_gate_on) {
        const wchar_t *base = wcsrchr(full, L'\\');
        char r8[3 * PATH_CAP];
        to_utf8(rel ? rel : base ? base + 1 : full, r8, sizeof r8);
        for (char *p = r8; *p; p++)
            if (*p == '\\') *p = '/';
        qs_gate_add(&g_gate, r8, json, json_len, g_human);
    }
    if (o->jsonl) {
        fwrite(json, 1, json_len, stdout);
        fputc('\n', stdout);
    }
    if (o->json_dir) {
        const wchar_t *base = wcsrchr(full, L'\\');
        base = base ? base + 1 : full;
        FILE *f = open_out(o->json_dir, index, base, L".json");
        size_t skip = o->cg_in_json ? 0 : cg_to - cg_from;
        int bad = f == NULL;
        if (f) {
            bad |= fwrite(json, 1, skip ? cg_from : json_len, f) != (skip ? cg_from : json_len);
            if (skip) bad |= fwrite(json + cg_to, 1, json_len - cg_to, f) != json_len - cg_to;
            bad |= fclose(f) != 0; /* a full disk shows here */
        }
        if (bad) {
            fprintf(all, "  (could not write the JSON report of %s)\n", shown_name(path8, shown, sizeof shown));
            g_write_failed = 1;
            cls = cls < 3 ? 3 : cls;
        }
    }
    if (o->cbom_dir) {
        /* built from the same report text that was just written: nothing new is concluded */
        unsigned char rnd[16];
        char serial[46];
        qs_json cb;
        const char *why = NULL;
        int have_serial = BCryptGenRandom(NULL, rnd, sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
        if (have_serial) qs_cbom_uuid_urn(rnd, serial);
        if (qs_cbom_from_report(json, json_len, have_serial ? serial : NULL, &cb, &why) == 0) {
            const wchar_t *base = wcsrchr(full, L'\\');
            base = base ? base + 1 : full;
            FILE *f = open_out(o->cbom_dir, index, base, L".cdx.json");
            int bad = f == NULL;
            if (f) bad |= fwrite(cb.buf, 1, cb.len, f) != cb.len, bad |= fclose(f) != 0;
            if (bad) {
                fprintf(all, "  (could not write the CBOM of %s)\n", shown_name(path8, shown, sizeof shown));
                g_write_failed = 1;
                cls = cls < 3 ? 3 : cls;
            }
            qs_json_free(&cb);
        } else {
            fprintf(g_human, "  (CBOM not written: %s)\n", why ? why : "?");
            g_write_failed = 1;
            cls = cls < 3 ? 3 : cls;
        }
    }
    if (g_cbom) {
        qs_json cf;
        char *p8 = _strdup(path8);
        for (char *q = p8; q && *q; q++)
            if (*q == '\\') *q = '/';
        if (p8 && qs_cbom_scan_file(json, json_len, index, p8, &cf) == 0) {
            if (g_cbom_n++) fputs(",\n", g_cbom);
            fwrite(cf.buf, 1, cf.len, g_cbom);
            qs_json_free(&cf);
        } else {
            fprintf(g_human, "  (not in the CBOM of the scan: %s)\n", path8);
            g_write_failed = 1;
            cls = cls < 3 ? 3 : cls;
        }
        free(p8);
    }
    if (g_html) {
        const wchar_t *base = wcsrchr(full, L'\\');
        char n8[3 * MAX_PATH], tag[3 * MAX_PATH + 16];
        to_utf8(base ? base + 1 : full, n8, sizeof n8);
        snprintf(tag, sizeof tag, "%04u_%s.json", index, n8); /* the name --json-dir gives it */
        html_add(tag, json, json_len, cg_from, g_no_heat && ht_to ? ht_to : cg_to);
    }
    if (o->dep_map && g_dm_n < QS_DEPMAP_MAX_MODULES) { /* kept for the dependency map (SPEC D26) */
        const wchar_t *base = wcsrchr(full, L'\\');
        char name8[3 * MAX_PATH];
        to_utf8(base ? base + 1 : full, name8, sizeof name8);
        g_dm_json[g_dm_n] = json, g_dm_len[g_dm_n] = json_len, g_dm_name[g_dm_n] = _strdup(name8);
        g_dm_n++;
        return cls;
    }
    free(json);
    return cls;
}

/* ---- several files at once: threads take inputs in order, each into its own slot; the main thread
 * reports the slots in input order. At most n_slots results wait, and no new file is started while they hold more
 * than HELD_MAX bytes, so memory stays bounded; one slow file does not keep the other workers idle. ---- */
#define SLOTS_MAX 512u
#define HELD_MAX (256ll << 20)
typedef struct scan_pool {
    const opts *o;
    const wchar_t *worker;
    const db_ctx *dc;
    const file_list *in;
    scan_slot *slots;
    uint32_t n_slots;
    HANDLE room; /* counts free slots */
    volatile LONG next;
    volatile LONG64 held; /* bytes of finished, unreported results */
} scan_pool;

static unsigned __stdcall pool_main(void *arg) {
    scan_pool *p = (scan_pool *)arg;
    for (;;) {
        WaitForSingleObject(p->room, INFINITE);
        while (p->held > HELD_MAX && !g_stop) Sleep(20); /* the input that is waited for was taken before: it is being worked on */
        uint32_t i = g_stop ? p->in->n : (uint32_t)InterlockedIncrement(&p->next) - 1;
        if (i >= p->in->n) {
            ReleaseSemaphore(p->room, 1, NULL); /* let the next thread see the end too */
            return 0;
        }
        scan_slot *t = &p->slots[i % p->n_slots]; /* free: fewer than n_slots inputs are unreported */
        scan_one(p->o, p->worker, p->in, i, p->dc, t);
        t->held = (LONG64)(t->w.out.cap + (uint64_t)t->v.doc.cap * sizeof(qs_jv_node));
        InterlockedAdd64(&p->held, t->held);
        SetEvent(t->done);
    }
}

/* half the logical CPUs, one job per 512 MB of free memory, at most 16 */
static uint32_t default_jobs(void) {
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    MEMORYSTATUSEX m;
    m.dwLength = sizeof m;
    uint64_t by_mem = GlobalMemoryStatusEx(&m) ? m.ullAvailPhys >> 29 : 1;
    uint64_t j = si.dwNumberOfProcessors / 2;
    if (j > by_mem) j = by_mem;
    return j < 1 ? 1 : j > 16 ? 16 : (uint32_t)j;
}

/* SPEC D58: puts the members of every archive right after it in the list. The list of members comes from the sandboxed worker
 * and is checked like a report; names are only shown and used in report file names, with the characters Windows reserves replaced. */
#define MAX_MEMBERS 200000u /* per run */
static uint32_t g_members_left = MAX_MEMBERS;
static int add_members(file_list *l, const opts *o, const wchar_t *worker, const db_ctx *dc, uint32_t at, int depth) {
    wchar_t disk[PATH_CAP];
    wcsncpy_s(disk, PATH_CAP, l->v[at], l->arc[at] ? l->arc[at] : _TRUNCATE);
    wres w;
    run_worker(o, worker, disk, l->member[at], 1, dc->now, dc->bytes, dc->len, &w);
    int bad = !w.launched || w.timed_out || w.exit_code != QS_WORKER_OK || w.out.overflow || qs_proto_check_list_frame(w.out.buf, w.out.len) < 0;
    uint32_t len = bad ? 0 : (uint32_t)w.out.len - 12;
    for (uint32_t p = 0; p < len && !l->oom;) {
        qs_proto_member m = qs_proto_next_member(w.out.buf, &p);
        if (g_members_left == 0 || (m.kind == 2 && depth == QS_PROTO_MAX_DEPTH)) { bad = 1; continue; }
        g_members_left--;
        wchar_t name[QS_PROTO_MAX_NAME + 1], full[PATH_CAP + QS_PROTO_MAX_NAME + 4];
        int nl = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)m.name, m.name_len, name, QS_PROTO_MAX_NAME);
        if (nl <= 0) nl = MultiByteToWideChar(437, 0, (const char *)m.name, m.name_len, name, QS_PROTO_MAX_NAME);
        name[nl > 0 ? nl : 0] = 0;
        for (wchar_t *c = name; *c; c++)
            if (*c == L'/') *c = L'\\';
            else if (*c < 0x20 || wcschr(L"<>:\"|?*", *c)) *c = L'_';
        swprintf(full, _countof(full), L"%s!\\%s", l->v[at], name);
        if (wcslen(full) >= PATH_CAP) { bad = 1; continue; }
        l->root = l->rel[at];
        if (!l->root && !l->arc[at]) { /* named on the command line: relative to its own folder */
            const wchar_t *b = wcsrchr(l->v[at], L'\\'), *s = wcsrchr(l->v[at], L'/');
            if (s > b) b = s;
            l->root = b ? (uint32_t)(b - l->v[at]) + 1 : 0;
        }
        uint32_t k = l->n;
        list_add(l, full);
        if (l->n == k) break;
        char place[48];
        snprintf(place, sizeof place, "%s%s%u", l->member[at] ? l->member[at] : "", l->member[at] ? "/" : "", m.index);
        l->arc[k] = l->arc[at] ? l->arc[at] : (uint32_t)wcslen(l->v[at]);
        l->member[k] = _strdup(place);
        if (l->member[k] == NULL) l->oom = 1;
        else if (m.kind == 2) bad |= add_members(l, o, worker, dc, k, depth + 1);
    }
    free(w.out.buf);
    return bad;
}

static void expand_archives(file_list *l, const opts *o, const wchar_t *worker, const db_ctx *dc) {
    file_list r = {0};
    for (uint32_t i = 0; i < l->n; i++) {
        const wchar_t *e = wcsrchr(l->v[i], L'.');
        if (g_stop) break;
        progress("opening archives:", i, l->n);
        r.root = l->rel[i];
        list_add(&r, l->v[i]);
        if (r.oom) break;
        if (l->rel[i] && !(e && is_archive(e))) continue; /* found by --recurse */
        if (!zip_start(l->v[i])) continue;
        uint32_t k = r.n - 1;
        if (add_members(&r, o, worker, dc, k, 1)) {
            r.unread_archives++;
        }
    }
    progress_clear();
    r.unread_dirs = l->unread_dirs, r.empty = l->empty, r.online = l->online, r.excluded = l->excluded, r.oom |= l->oom;
    list_free(l);
    *l = r;
}

static int scan_all(const opts *o, const wchar_t *worker, const db_ctx *dc, const file_list *in, uint32_t per_class[4]) {
    int worst = 0;
    uint32_t jobs = o->jobs ? o->jobs : default_jobs(), started = 0;
    if (jobs > in->n) jobs = in->n;
    scan_pool p = {o, worker, dc, in, NULL, jobs < 2 ? 1 : in->n < SLOTS_MAX ? in->n : SLOTS_MAX, NULL, 0, 0};
    HANDLE th[64];
    p.slots = (scan_slot *)calloc(p.n_slots, sizeof *p.slots);
    if (p.slots == NULL) return 3;
    if (jobs > 1) {
        int ok = (p.room = CreateSemaphoreW(NULL, 0, (LONG)p.n_slots + 64, NULL)) != NULL;
        for (uint32_t i = 0; i < p.n_slots && ok; i++) ok = (p.slots[i].done = CreateEventW(NULL, FALSE, FALSE, NULL)) != NULL;
        for (uint32_t i = 0; i < jobs && ok; i++) {
            HANDLE h = (HANDLE)_beginthreadex(NULL, 0, pool_main, &p, 0, NULL);
            if (h == NULL) break;
            th[started++] = h;
        }
        if (started) ReleaseSemaphore(p.room, (LONG)p.n_slots, NULL);
    }
    uint32_t i = 0;
    for (; i < in->n; i++) {
        scan_slot *t = &p.slots[i % p.n_slots];
        if (!started && g_stop) break;
        if (started) {
            DWORD w;
            while ((w = WaitForSingleObject(t->done, 300)) == WAIT_TIMEOUT) {
                progress("scanning:", i, in->n);
                if (g_stop && WaitForMultipleObjects(started, th, TRUE, 0) == WAIT_OBJECT_0 && WaitForSingleObject(t->done, 0) != WAIT_OBJECT_0) break;
            }
            if (w == WAIT_TIMEOUT) break; /* stopped, and nobody took this input */
            /* many workers at once can run the machine out of memory: such a failure says nothing
               about the file, so try once more before reporting it */
            if (t->fail && (!t->w.launched || t->w.exit_code == QS_WORKER_EXIT_NOMEM)) {
                free(t->w.out.buf);
                scan_one(o, worker, in, i, dc, t);
            }
        } else {
            scan_one(o, worker, in, i, dc, t);
        }
        int c = finish_file(o, dc, t, in->rel[i] || in->arc[i] ? in->v[i] + in->rel[i] : NULL, in->rel[i] || in->arc[i], i + 1, in->n);
        if (c >= 0 && c < 4) per_class[c]++;
        if (c > worst) worst = c;
        if (started) InterlockedAdd64(&p.held, -t->held), ReleaseSemaphore(p.room, 1, NULL);
        progress("scanning:", i + 1, in->n);
    }
    progress_clear();
    if (i < in->n) {
        fprintf(g_human, "STOPPED: %u of %u files were scanned; the rest is NOT covered\n", i, in->n);
        worst = 3, g_write_failed = 1;
    }
    for (uint32_t k = 0; k < started; k++) WaitForSingleObject(th[k], INFINITE), CloseHandle(th[k]);
    for (uint32_t k = 0; k < p.n_slots; k++)
        if (p.slots[k].done) CloseHandle(p.slots[k].done);
    if (p.room) CloseHandle(p.room);
    free(p.slots);
    return worst;
}

static int print_usage(FILE *to) {
    fputs("usage: quantumscan [OPTIONS] FILE_OR_FOLDER...\n"
          "Finds public-key cryptography that a quantum computer breaks, in programs, keys, certificates and archives. Files are only read, never run.\n"
          "A folder stands for every program, key and archive file below it; *.dll works; Ctrl+C stops and keeps the results so far.\n"
          "\n"
          "results\n"
          "  --report-dir DIR       everything in one folder: report.html to read, JSON per file, CBOM, dependency map\n"
          "  --html FILE            one page for all files          --json-dir DIR    one JSON report per file\n"
          "  --cbom FILE            one CycloneDX 1.6 CBOM         --cbom-dir DIR    one CBOM per file\n"
          "  --sarif FILE           findings for code-scanning     --jsonl           JSON reports on standard output\n"
          "  --dep-map FILE         which file uses whose crypto   --call-graph, --heatmap   more detail in the reports\n"
          "  --verbose              full text for every file, also when there are many\n"
          "what to scan\n"
          "  --files-from FILE      names, one per line; - reads them from standard input\n"
          "  --exclude NAME         leave out files and folders of this name (node_modules, *.pdb); may be repeated\n"
          "  --no-archives          do not look into .zip, .jar, .msi, .tar.gz and the like\n"
          , to);
    fputs("a build that must fail (docs: CI guide)\n"
          "  --policy FILE          exit 4 when a rule is broken   --baseline FILE   only what is new since then\n"
          "  --write-baseline FILE  record today's findings\n"
          "limits and settings\n"
          "  --jobs N               files at the same time         --timeout-ms N, --cpu-s N, --mem-mb N   per file\n"
          "  --db FILE              signature database             --state-dir DIR, --impl masm|c\n"
          "other uses\n"
          "  quantumscan --compare OLD_REPORT.json NEW_REPORT.json [--out FILE]\n"
          "  quantumscan --inventory FOLDER_WITH_REPORTS... [--out FILE.json] [--csv FILE] [--html FILE]\n"
          "  quantumscan --help | --version\n"
          "\n"
          "exit code: 0 complete, no SUPPORTED finding (NOT 'no crypto')   1 SUPPORTED finding   2 partly analyzed\n"
          "           3 a file could not be read or analyzed   64 wrong use   65 signature database refused\n"
          "--policy:  0 passed   4 failed   3 an output file could not be written\n"
          "--compare: 0 nothing changed   1 a finding was added, removed or changed   3 a report is invalid\n"
          "--inventory: 0 every report was used   2 some could not be used   3 nothing usable, or output not written\n",
          to);
    return EXIT_USAGE;
}
static int usage(void) { return print_usage(stderr); }

#define MAX_REPORT_BYTES (256u << 20)
/* reads a saved report; NULL if unreadable or too large */
static char *read_report(const wchar_t *path, size_t *len) {
    FILE *f = _wfopen(path, L"rb");
    if (!f) return NULL;
    char *buf = NULL;
    size_t cap = 0, n = 0;
    for (;;) {
        if (n == cap) {
            if (cap >= MAX_REPORT_BYTES) { free(buf); fclose(f); return NULL; }
            cap = cap ? cap * 2 : 1u << 16;
            char *nb = (char *)realloc(buf, cap + 1);
            if (!nb) { free(buf); fclose(f); return NULL; }
            buf = nb;
        }
        size_t r = fread(buf + n, 1, cap - n, f);
        n += r;
        if (r == 0) break;
    }
    fclose(f);
    buf[n] = 0;
    *len = n;
    return buf;
}

/* Loads --policy / --baseline into the gate; the text stays allocated, the gate points into it. */
static int gate_load(const wchar_t *path, const char *what, int (*load)(qs_gate *, const char *, size_t, const char **)) {
    size_t n = 0;
    const char *why = "cannot be read";
    char *t = read_report(path, &n);
    if (t && load(&g_gate, t, n, &why) == 0) return 0;
    fprintf(stderr, "quantumscan: %s %ls: %s\n", what, path, why ? why : "?");
    return -1;
}

static void gate_save(const wchar_t *path, const char *what, qs_rc rc, qs_json *j) {
    FILE *f = rc == QS_RC_OK ? _wfopen(path, L"wb") : NULL;
    int ok = f && fwrite(j->buf, 1, j->len, f) == j->len;
    if (f && fclose(f) != 0) ok = 0;
    fprintf(g_human, "%s: %s%ls\n", what, ok ? "" : "NOT written: ", path);
    if (!ok) g_write_failed = 1;
    qs_json_free(j);
}

/* SPEC D28: quantumscan --compare OLD NEW [--out FILE] */
static int compare_main(int argc, wchar_t **argv) {
    const wchar_t *paths[2] = {NULL, NULL}, *out = NULL;
    int np = 0;
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--compare") == 0) continue;
        if (wcscmp(argv[i], L"--state-dir") == 0 && i + 1 < argc) { i++; continue; } /* not used here */
        if (wcscmp(argv[i], L"--out") == 0) {
            if (i + 1 >= argc || wcsncmp(argv[i + 1], L"--", 2) == 0) {
                fputs("quantumscan: option --out needs a value\n", stderr);
                return usage();
            }
            out = argv[++i];
        } else if (wcsncmp(argv[i], L"--", 2) == 0 || np == 2) {
            fwprintf(stderr, L"quantumscan: unexpected argument %ls\n", argv[i]);
            return usage();
        } else {
            paths[np++] = argv[i];
        }
    }
    if (np != 2) return usage();
    char *txt[2] = {NULL, NULL};
    size_t len[2] = {0, 0};
    qs_report_view v[2];
    memset(v, 0, sizeof v);
    char names[2][3 * MAX_PATH];
    int rc = 3, ok = 1;
    for (int k = 0; k < 2 && ok; k++) {
        to_utf8(paths[k], names[k], sizeof names[k]);
        const char *why = NULL;
        txt[k] = read_report(paths[k], &len[k]);
        if (!txt[k]) fprintf(stderr, "quantumscan: cannot read report %s\n", names[k]), ok = 0;
        else if (qs_report_check_saved(txt[k], len[k], &v[k], &why) != 0)
            fprintf(stderr, "quantumscan: %s is not a valid QuantumScan report: %s\n", names[k], why ? why : "?"), ok = 0;
    }
    if (ok) {
        qs_json j;
        qs_json_init(&j, 0, 0);
        qs_impact_summary s;
        if (qs_impact_write(&j, &v[0].doc, names[0], &v[1].doc, names[1], &s) == QS_RC_OK && qs_json_finish(&j) == QS_RC_OK) {
            printf("compare %s -> %s\n", names[0], names[1]);
            printf("  findings: %u added, %u removed, %u changed, %u unchanged; SUPPORTED %u -> %u\n", s.added, s.removed,
                   s.changed, s.unchanged, s.supported_before, s.supported_after);
            qs_jv d;
            if (qs_jv_parse(&d, j.buf, j.len, 0) == 0) { /* one line per change, from the document itself */
                uint32_t ch = qs_jv_get(&d, 0, "changes");
                for (uint32_t c = ch ? d.v[ch].first : 0; c; c = d.v[c].next) {
                    char kind[16], alg[48], cls[48], df[160] = "";
                    qs_jv_str_copy(&d, qs_jv_get(&d, c, "change"), kind, sizeof kind);
                    qs_jv_str_copy(&d, qs_jv_get(&d, c, "algorithm"), alg, sizeof alg);
                    qs_jv_str_copy(&d, qs_jv_get(&d, c, "asset_class"), cls, sizeof cls);
                    uint32_t dl = qs_jv_get(&d, c, "differences");
                    for (uint32_t x = dl ? d.v[dl].first : 0; x; x = d.v[x].next) {
                        char one[24];
                        qs_jv_str_copy(&d, x, one, sizeof one);
                        strncat_s(df, sizeof df, df[0] ? ", " : " (", _TRUNCATE);
                        strncat_s(df, sizeof df, one, _TRUNCATE);
                    }
                    if (df[0]) strncat_s(df, sizeof df, ")", _TRUNCATE);
                    printf("  %-8s %-24s %s%s\n", kind, alg, cls, df);
                }
                if (!qs_jv_get(&d, 0, "same_db") || d.v[qs_jv_get(&d, 0, "same_db")].type != QS_JV_TRUE)
                    printf("  note: the two reports used different signature DBs; a change may come from the DB\n");
                if (d.v[qs_jv_get(&d, 0, "same_tool")].type != QS_JV_TRUE)
                    printf("  note: the two reports come from different QuantumScan versions\n");
                if (d.v[qs_jv_get(&d, 0, "same_input")].type == QS_JV_TRUE)
                    printf("  note: both reports describe the same file (same SHA-256)\n");
                qs_jv_free(&d);
            }
            rc = s.added || s.removed || s.changed ? 1 : 0;
            if (out) {
                FILE *f = _wfopen(out, L"wb");
                if (!(f && fwrite(j.buf, 1, j.len, f) == j.len && fclose(f) == 0)) {
                    if (f) fclose(f);
                    fputs("quantumscan: impact report NOT written\n", stderr);
                    rc = 3;
                }
            }
        }
        qs_json_free(&j);
    }
    for (int k = 0; k < 2; k++) {
        if (v[k].doc.v) qs_report_view_free(&v[k]);
        free(txt[k]);
    }
    return rc;
}

/* SPEC D41: quantumscan --inventory FOLDER... : merges the saved reports of several computers */
static int inventory_main(int argc, wchar_t **argv) {
    const wchar_t *out = NULL, *csv = NULL, *html = NULL;
    file_list l = {0};
    l.reports = 1;
    int only_files = 0, named = 0;
    for (int i = 1; i < argc; i++) {
        const wchar_t *a = argv[i], *val = i + 1 < argc ? argv[i + 1] : NULL;
        if (!only_files && wcscmp(a, L"--inventory") == 0) continue;
        if (!only_files && wcscmp(a, L"--") == 0) { only_files = 1; continue; }
        if (only_files || wcsncmp(a, L"--", 2) != 0) {
            DWORD at = GetFileAttributesW(a);
            named++;
            if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) list_dir(&l, a, 0);
            else list_add(&l, a);
            continue;
        }
        int known = wcscmp(a, L"--out") == 0 ? 1 : wcscmp(a, L"--csv") == 0 ? 2 : wcscmp(a, L"--html") == 0 ? 3 :
                    wcscmp(a, L"--state-dir") == 0 ? 4 : 0; /* --state-dir: not used here */
        if (!known || val == NULL || wcsncmp(val, L"--", 2) == 0) {
            fwprintf(stderr, known ? L"quantumscan: option %ls needs a value\n" : L"quantumscan: option %ls does not go with --inventory\n", a);
            return usage();
        }
        if (known == 1) out = val;
        else if (known == 2) csv = val;
        else if (known == 3) html = val;
        i++;
    }
    if (named == 0) return usage();
    qs_inventory v;
    qs_json j;
    qs_inv_init(&v);
    qs_json_init(&j, (size_t)1 << 30, 0);
    for (uint32_t i = 0; i < l.n && !v.oom; i++) {
        char name[3 * MAX_PATH];
        size_t n = 0;
        to_utf8(l.v[i], name, sizeof name);
        char *t = read_report(l.v[i], &n);
        if (t) qs_inv_add(&v, name, t, n);
        else qs_inv_reject(&v, name, "cannot be read, or larger than 256 MB");
        free(t);
    }
    int code = v.n_bad || l.unread_dirs ? 2 : 0;
    if (l.oom || qs_inv_finish(&v) != QS_RC_OK || qs_inv_write_json(&v, qs_version_string(), &j) != QS_RC_OK) {
        fputs("quantumscan: not enough memory for this many reports\n", stderr);
        code = 3;
    } else {
        qs_inv_print(&v, stdout);
        if (l.unread_dirs) printf("  %u folder(s) could not be listed; their reports are missing here\n", l.unread_dirs);
        if (v.n_rec == 0) fputs("quantumscan: no usable report found\n", stderr), code = 3;
        if (csv) {
            FILE *f = _wfopen(csv, L"wb");
            int ok = f && qs_inv_write_csv(&v, f) == 0;
            if (f && fclose(f) != 0) ok = 0;
            printf("CSV: %s%ls\n", ok ? "" : "NOT written: ", csv);
            if (!ok) code = 3;
        }
        if (html) {
            int ok = html_open(html) == 0;
            if (ok) html_add("inventory.json", j.buf, j.len, 0, 0), ok = html_close() == 0;
            printf("HTML report: %s%ls\n", ok ? "" : "NOT written: ", html);
            if (!ok) code = 3;
        }
        if (out) {
            gate_save(out, "inventory", QS_RC_OK, &j);
            if (g_write_failed) code = 3;
        }
    }
    qs_json_free(&j);
    qs_inv_free(&v);
    return code;
}

/* DIR exists or can be made (one level) */
static int folder(const wchar_t *opt, const wchar_t *dir) {
    wchar_t *p = os_path(dir);
    DWORD a = p ? (CreateDirectoryW(p, NULL), GetFileAttributesW(p)) : INVALID_FILE_ATTRIBUTES;
    free(p);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) return 1;
    fwprintf(stderr, L"quantumscan: %ls: cannot create the folder %ls\n", opt, dir);
    return 0;
}

/* a whole decimal number in [lo, hi], or a message and 0 */
static int number(const wchar_t *opt, const wchar_t *s, uint64_t lo, uint64_t hi, uint64_t *v) {
    uint64_t n = 0;
    size_t i = 0;
    for (; s[i] >= L'0' && s[i] <= L'9' && i < 18; i++) n = n * 10 + (uint64_t)(s[i] - L'0');
    if (i == 0 || s[i] || n < lo || n > hi) {
        fwprintf(stderr, L"quantumscan: %ls needs a whole number from %llu to %llu, not \"%ls\"\n", opt, lo, hi, s);
        return 0;
    }
    *v = n;
    return 1;
}

int wmain(int argc, wchar_t **argv) {
    opts o = {0};
    o.impl = L"masm", o.timeout_ms = 120000, o.mem_mb = 4096, o.cpu_s = 300;
    const wchar_t *report_dir = NULL;
    g_human = stdout;
    for (int i = 1; i < argc && wcscmp(argv[i], L"--") != 0; i++)
        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0 || wcscmp(argv[i], L"/?") == 0) {
            print_usage(stdout);
            return 0;
        }
    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        printf("QuantumScan %s\n", qs_version_string());
        return 0;
    }
    for (int i = 1; i < argc && wcscmp(argv[i], L"--") != 0; i++) /* compare mode, wherever --compare is */
        if (wcscmp(argv[i], L"--compare") == 0) return compare_main(argc, argv);
        else if (wcscmp(argv[i], L"--inventory") == 0) return inventory_main(argc, argv);
    /* Options may come before or after the files; "--" ends option parsing. An option whose
       value is missing (end of line, or another "--option") is a usage error, never a file. */
    wchar_t **files = (wchar_t **)calloc((size_t)argc + 1, sizeof *files);
    if (files == NULL) return EXIT_USAGE;
    const wchar_t **skips = (const wchar_t **)calloc((size_t)argc + 1, sizeof *skips), **lists = (const wchar_t **)calloc((size_t)argc + 1, sizeof *lists);
    if (skips == NULL || lists == NULL) return EXIT_USAGE;
    uint32_t n_skips = 0, n_lists = 0;
    int nfiles = 0, only_files = 0;
    for (int i = 1; i < argc; i++) {
        const wchar_t *a = argv[i], *val = i + 1 < argc ? argv[i + 1] : NULL;
        if (!only_files && a[0] == L'-' && a[1] && a[1] != L'-' && GetFileAttributesW(a) == INVALID_FILE_ATTRIBUTES) {
            fwprintf(stderr, L"quantumscan: unknown option %ls (a file whose name starts with - goes after --)\n", a);
            return usage();
        }
        if (only_files || wcsncmp(a, L"--", 2) != 0) { files[nfiles++] = argv[i]; continue; }
        if (wcscmp(a, L"--") == 0) { only_files = 1; continue; }
        if (wcscmp(a, L"--jsonl") == 0) { o.jsonl = 1; continue; }
        if (wcscmp(a, L"--call-graph") == 0) { o.call_graph = 1; continue; }
        if (wcscmp(a, L"--heatmap") == 0) { o.heatmap = 1; continue; }
        if (wcscmp(a, L"--no-archives") == 0) { g_no_archives = 1; continue; }
        if (wcscmp(a, L"--recurse") == 0) continue; /* a folder always stands for the files below it (SPEC D70) */
        if (wcscmp(a, L"--verbose") == 0) { g_verbose = 1; continue; }
        if (val == NULL || wcsncmp(val, L"--", 2) == 0) {
            fwprintf(stderr, L"quantumscan: option %ls needs a value\n", a);
            return usage();
        }
        if (wcscmp(a, L"--exclude") == 0) skips[n_skips++] = val;
        else if (wcscmp(a, L"--files-from") == 0) lists[n_lists++] = val;
        else if (wcscmp(a, L"--db") == 0) o.db = val;
        else if (wcscmp(a, L"--json-dir") == 0) o.json_dir = val;
        else if (wcscmp(a, L"--cbom-dir") == 0) o.cbom_dir = val;
        else if (wcscmp(a, L"--cbom") == 0) o.cbom = val;
        else if (wcscmp(a, L"--dep-map") == 0) o.dep_map = val;
        else if (wcscmp(a, L"--html") == 0) o.html = val;
        else if (wcscmp(a, L"--sarif") == 0) o.sarif = val;
        else if (wcscmp(a, L"--policy") == 0) o.policy = val;
        else if (wcscmp(a, L"--baseline") == 0) o.baseline = val;
        else if (wcscmp(a, L"--write-baseline") == 0) o.write_baseline = val;
        else if (wcscmp(a, L"--report-dir") == 0) report_dir = val;
        else if (wcscmp(a, L"--impl") == 0) o.impl = val;
        else if (wcscmp(a, L"--worker") == 0) o.worker = val;
        else if (wcscmp(a, L"--worker-fault") == 0) o.fault = val;
        else if (wcscmp(a, L"--state-dir") == 0) o.state_dir = val;
        else if (wcscmp(a, L"--jobs") == 0) {
            uint64_t n;
            if (!number(a, val, 1, 64, &n)) return EXIT_USAGE;
            o.jobs = (uint32_t)n;
        }
        else if (wcscmp(a, L"--timeout-ms") == 0) {
            uint64_t n;
            if (!number(a, val, 1, 86400000, &n)) return EXIT_USAGE;
            o.timeout_ms = (uint32_t)n;
        }
        else if (wcscmp(a, L"--mem-mb") == 0) {
            if (!number(a, val, 64, 1u << 20, &o.mem_mb)) return EXIT_USAGE;
        }
        else if (wcscmp(a, L"--cpu-s") == 0) {
            if (!number(a, val, 1, 86400, &o.cpu_s)) return EXIT_USAGE;
        }
        else {
            fwprintf(stderr, L"quantumscan: unknown option %ls\n", a);
            return usage();
        }
        i++;
    }
    if ((nfiles == 0 && n_lists == 0) || (wcscmp(o.impl, L"masm") != 0 && wcscmp(o.impl, L"c") != 0))
        return usage();
    if (o.jsonl) g_human = stderr;
    if (o.baseline && !o.policy) {
        fputs("quantumscan: --baseline needs --policy\n", stderr);
        return usage();
    }
    g_gate_on = o.policy || o.write_baseline || o.sarif;
    qs_gate_init(&g_gate);
    if ((o.policy && gate_load(o.policy, "policy", qs_gate_policy) != 0) ||
        (o.baseline && gate_load(o.baseline, "baseline", qs_gate_baseline) != 0))
        return EXIT_USAGE;

    file_list in = {0};
    in.skip = skips, in.n_skip = n_skips;
    in.no_archives = g_no_archives;
    for (int i = 0; i < nfiles; i++) {
        const char *why = list_arg(&in, files[i]);
        if (why) {
            fprintf(stderr, "quantumscan: %s\n", why);
            return EXIT_USAGE;
        }
    }
    for (uint32_t i = 0; i < n_lists; i++) {
        const char *why = list_from(&in, lists[i]);
        if (why) {
            fprintf(stderr, "quantumscan: --files-from %ls %s\n", lists[i], why);
            return EXIT_USAGE;
        }
    }
    if (in.oom) {
        fputs("quantumscan: out of memory while listing the inputs\n", stderr);
        return 3;
    }
    if (in.unread_dirs) fprintf(g_human, "warning: %u folder(s) could not be listed and are NOT covered\n", in.unread_dirs);
    if (in.online) fprintf(g_human, "warning: %u file(s) are only in the cloud (OneDrive or similar) and are NOT covered: make them available on this device first\n", in.online);
    if (in.excluded) fprintf(g_human, "note: %u file(s) or folder(s) left out by --exclude\n", in.excluded);
    if (in.archives_out) fprintf(g_human, "note: %u archive(s) left out by --no-archives\n", in.archives_out);
    if (in.n == 0) {
        fputs("quantumscan: no program, key, certificate or archive files found\n", stderr);
        return 3;
    }

    int dep_auto = 0; /* the dependency map comes with --report-dir; nobody asked for it by name */
    static wchar_t rd_all[MAX_PATH], rd_json[MAX_PATH], rd_cbom[MAX_PATH], rd_dep[MAX_PATH], rd_html[MAX_PATH];
    if ((o.json_dir && !folder(L"--json-dir", o.json_dir)) || (o.cbom_dir && !folder(L"--cbom-dir", o.cbom_dir))) return EXIT_USAGE;
    if (report_dir) {
        if (wcslen(report_dir) > MAX_PATH - 32) {
            fputs("quantumscan: the --report-dir path is too long\n", stderr);
            return EXIT_USAGE;
        }
        swprintf(rd_json, MAX_PATH, L"%s\\json", report_dir);
        swprintf(rd_cbom, MAX_PATH, L"%s\\cbom", report_dir);
        swprintf(rd_all, MAX_PATH, L"%s\\cbom-all.cdx.json", report_dir);
        if (!o.cbom) o.cbom = rd_all;
        swprintf(rd_dep, MAX_PATH, L"%s\\dependency-map.json", report_dir);
        swprintf(rd_html, MAX_PATH, L"%s\\report.html", report_dir);
        CreateDirectoryW(report_dir, NULL); /* may exist; the two below tell whether it is usable */
        int made = (CreateDirectoryW(rd_json, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) &&
                   (CreateDirectoryW(rd_cbom, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
        if (!made) {
            fprintf(stderr, "quantumscan: cannot create the report folder %ls\n", report_dir);
            return EXIT_USAGE;
        }
        if (!o.json_dir) o.json_dir = rd_json;
        if (!o.cbom_dir) o.cbom_dir = rd_cbom;
        if (!o.dep_map) o.dep_map = rd_dep, dep_auto = 1;
        if (!o.html) o.html = rd_html;
    }
    wchar_t self[MAX_PATH], dir[MAX_PATH], wpath[MAX_PATH], dbpath[MAX_PATH];
    DWORD sl = GetModuleFileNameW(NULL, self, MAX_PATH);
    if (sl == 0 || sl >= MAX_PATH) return EXIT_USAGE;
    wcscpy_s(dir, MAX_PATH, self);
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash) *slash = 0;
    swprintf(wpath, MAX_PATH, L"%s\\qs-worker.exe", dir);
    swprintf(dbpath, MAX_PATH, L"%s\\m1.qsdb", dir);
    const wchar_t *worker = o.worker ? o.worker : wpath;

    /* signature DB: verified here (refusal => 65), and again inside every worker */
    uint64_t dlen = 0;
    uint8_t *dbb = read_small(o.db ? o.db : dbpath, QS_PROTO_MAX_DB, &dlen);
    if (dbb == NULL) {
        fprintf(stderr, "quantumscan: cannot read the signature DB (%ls)\n", o.db ? o.db : dbpath);
        return EXIT_DB;
    }
    qs_trusted_key keys[1];
    unsigned nk = qs_trusted_keys(keys);
    wchar_t sp[MAX_PATH];
    state_path(&o, sp);
    uint64_t last = sp[0] ? last_seen_read(sp) : 0;
    db_ctx dc = {NULL, dbb, (uint32_t)dlen, (uint64_t)time(NULL), ""};
    utc_now(dc.checked_utc, sizeof dc.checked_utc);
    qs_sigdb db;
    qs_sigdb_rc dr = qs_sigdb_load(dbb, dlen, keys, nk, dc.now, last, &db);
    if (dr != QS_DB_OK) {
        fprintf(stderr, "quantumscan: signature DB refused: %s%s\n", qs_sigdb_rc_name(dr),
                nk == 0 ? " (this build trusts no DB key: configure it with QS_RELEASE_PUB, docs/RELEASE.md)" : "");
        free(dbb);
        return EXIT_DB;
    }
    if (sp[0] && db.db_version > last) last_seen_write(sp, db.db_version);
    dc.db = &db;
    fprintf(g_human, "QuantumScan %s  DB v%llu (%u entries, signer %s)  scanner %s\n", qs_version_string(),
            (unsigned long long)db.db_version, db.n, db.signer, wcscmp(o.impl, L"c") == 0 ? "scalar-c" : "scalar-masm");
    {
        time_t ex = (time_t)db.expiry;
        struct tm t;
        if (gmtime_s(&t, &ex) == 0) {
            uint64_t days = (db.expiry - dc.now) / 86400u; /* the loader refused an expired DB */
            fprintf(g_human, "  DB valid until %04d-%02d-%02d%s\n", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
                    days < 30 ? "  WARNING: expires in less than 30 days, get a new DB" : "");
        }
    }

    g_progress = in.n > BRIEF_FROM && !g_verbose && !o.jsonl && _isatty(2);
    SetConsoleCtrlHandler(on_ctrl, TRUE);
    if (!g_no_archives) {
        expand_archives(&in, &o, worker, &dc);
        if (in.oom) {
            fputs("quantumscan: out of memory while listing the inputs\n", stderr);
            return 3;
        }
        if (in.unread_archives) fprintf(g_human, "warning: %u archive(s) have members that are NOT covered\n", in.unread_archives);
    }
    if (o.dep_map && in.n > (dep_auto ? DEPMAP_AUTO : QS_DEPMAP_MAX_MODULES)) {
        if (dep_auto) fprintf(g_human, "note: no call graphs, exposure paths and dependency map for more than %u files; scan a smaller folder, or add --call-graph\n", DEPMAP_AUTO);
        else fprintf(g_human, "note: no dependency map: %u inputs, at most %u can be linked\n", in.n, QS_DEPMAP_MAX_MODULES);
        o.dep_map = NULL;
    }
    o.cg_in_json = o.call_graph || !report_dir || in.n <= CG_JSON_AUTO; /* call graphs are most of a report: large scans keep them out of the files */
    if (o.dep_map) o.call_graph = 1;
    g_no_heat = in.n > DEPMAP_AUTO;
    g_progress = in.n > BRIEF_FROM && !g_verbose && !o.jsonl && _isatty(2);

    int worst = in.unread_dirs || in.unread_archives || in.online ? 2 : 0; /* folders or members not listed: the scan is partial */
    if (o.html && html_open(o.html) != 0) {
        fprintf(stderr, "quantumscan: cannot write the HTML report %ls\n", o.html);
        qs_sigdb_free(&db);
        free(dbb);
        return EXIT_USAGE;
    }
    if (o.cbom) {
        unsigned char rnd[16];
        char serial[46], utc[32], what[3 * PATH_CAP];
        qs_json h;
        int have = BCryptGenRandom(NULL, rnd, sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
        if (have) qs_cbom_uuid_urn(rnd, serial);
        utc_now(utc, sizeof utc);
        to_utf8(files[0], what, sizeof what);
        if (_wfopen_s(&g_cbom, o.cbom, L"wb") != 0) g_cbom = NULL;
        if (!g_cbom || qs_cbom_scan_head(have ? serial : NULL, utc, qs_version_string(), what, &h) != 0) {
            fprintf(stderr, "quantumscan: cannot write the CBOM %ls\n", o.cbom);
            return EXIT_USAGE;
        }
        fwrite(h.buf, 1, h.len, g_cbom);
        qs_json_free(&h);
    }
    if (in.n > BRIEF_FROM && !g_verbose) {
        if (fopen_s(&g_nul, "NUL", "w") != 0) g_nul = NULL;
    }
    uint32_t per_class[4] = {0};
    int sw = scan_all(&o, worker, &dc, &in, per_class);
    if (sw > worst) worst = sw;
    if (g_cbom) {
        int bad = fputs("]}\n", g_cbom) < 0 || ferror(g_cbom);
        if (fclose(g_cbom) != 0 || bad) {
            fprintf(g_human, "CBOM of the scan: NOT written completely\n");
            worst = 3, g_write_failed = 1;
        } else fprintf(g_human, "CBOM of the scan: %ls\n", o.cbom);
    }
    if (g_nul) {
        fclose(g_nul), g_nul = NULL;
        fprintf(g_human, "\nfiles per algorithm           SUPPORTED   weak evidence only\n");
        for (uint32_t k = 0; k < g_tallied; k++) fprintf(g_human, "  %-24s %10u %20u\n", g_tally[k].alg, g_tally[k].sup, g_tally[k].weak);
        fprintf(g_human, "%u file(s) without a finding are not listed above. --verbose prints the details of every file.\n", g_quiet);
    }
    if (in.empty) fprintf(g_human, "note: %u empty file(s) skipped\n", in.empty);
    if (in.n > 1)
        if (g_not_ours) fprintf(g_human, "%u file(s) have the name of a program or key but are neither; they count as partial\n", g_not_ours);
        fprintf(g_human, "%u files: %u with a SUPPORTED finding, %u without, %u partial, %u failed or unsupported\n", in.n,
                per_class[1], per_class[0], per_class[2], per_class[3]);
    if (o.dep_map) {
        qs_json dj;
        qs_json_init(&dj, 0, 0);
        int ok = qs_depmap_write(&dj, (const char *const *)g_dm_json, g_dm_len, (const char *const *)g_dm_name, g_dm_n) ==
                     QS_RC_OK &&
                 qs_json_finish(&dj) == QS_RC_OK;
        FILE *f = ok ? _wfopen(o.dep_map, L"wb") : NULL;
        if (f && fwrite(dj.buf, 1, dj.len, f) == dj.len && fclose(f) == 0) {
            fprintf(g_human, "dependency map: %u modules written\n", g_dm_n);
            qs_depmap_print(g_human, dj.buf, dj.len, 25);
            html_add("dependency-map.json", dj.buf, dj.len, 0, 0);
        } else {
            if (f) fclose(f);
            fprintf(g_human, "dependency map: NOT written\n");
            worst = 3, g_write_failed = 1;
        }
        qs_json_free(&dj);
        for (uint32_t i = 0; i < g_dm_n; i++) free(g_dm_json[i]), free(g_dm_name[i]);
    }
    if (g_html) {
        if (html_close() == 0) fprintf(g_human, "HTML report: %ls\n", o.html);
        else {
            fprintf(g_human, "HTML report: NOT written completely\n");
            worst = 3, g_write_failed = 1;
        }
    }
    if (g_gate_on) {
        qs_json gj;
        qs_gate_unread(&g_gate, in.unread_dirs + in.unread_archives + in.online, g_human);
        qs_gate_print(&g_gate, g_human);
        if (o.write_baseline) {
            qs_json_init(&gj, 0, 1);
            qs_rc rc = qs_gate_write_baseline(&g_gate, &gj);
            gate_save(o.write_baseline, "baseline", rc, &gj);
            if (g_gate.n_incomplete)
                fprintf(g_human, "  note: %u input(s) were not completely analysed; what they hide is not in the baseline\n",
                        g_gate.n_incomplete);
        }
        if (g_gate.bad) g_write_failed = 1;
        int code = g_write_failed ? 3 : o.policy ? (qs_gate_violated(&g_gate) ? EXIT_POLICY : 0) : worst;
        if (o.sarif) {
            qs_json_init(&gj, 0, 0);
            qs_rc rc = qs_gate_write_sarif(&g_gate, qs_version_string(), code, &gj);
            gate_save(o.sarif, "SARIF", rc, &gj);
        }
        if (g_write_failed) worst = 3;
    }
    static const char *const meaning[] = {
        "analysis complete, no SUPPORTED finding in scope (this is NOT a statement that no crypto exists)",
        "analysis complete, at least one SUPPORTED finding", "partial analysis for at least one input",
        "analysis failed or input unsupported for at least one input"};
    fprintf(g_human, "%s %d: %s\nnot performed in this version: indirect call/jump resolution (except switch tables), "
                     "data flow beyond the constants passed to Windows crypto functions, "
                     "keys on other curves and encrypted keys, .NET data flow and crypto code written in .NET itself, runtime observation, non-ASCII strings, signature validity\n"
                     "reachability: NO_REFERENCE_FOUND is not proof of unreachable code\n"
                     "runtime: not tested by design: QuantumScan never runs a scanned file (it may be hostile); "
                     "every finding is static evidence\n",
            o.policy ? "scan result" : "exit", worst, meaning[worst]);
    if (o.policy) {
        worst = g_write_failed ? 3 : qs_gate_violated(&g_gate) ? EXIT_POLICY : 0;
        fprintf(g_human, "exit %d (policy mode): %s\n", worst,
                worst == 3 ? "an output is missing or incomplete"
                : worst    ? "the policy is not met"
                           : "the policy is met (this is NOT a statement that no crypto exists)");
    }
    qs_sigdb_free(&db);
    free(dbb);
    return worst;
}
