/* The sandboxed worker process: start, requests, answers, limits (SPEC §3.1, D74). */
#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "files.h"
#include "proto.h"

/* The frames that the worker writes, read by a thread of its own: the next one when the last was taken. */
typedef enum { R_NONE = 0, R_FRAME, R_END, R_CUT, R_WRONG } reader_state; /* the output ended; ended inside a frame; is no frame */
struct session {
    const worker_opts *o;
    HANDLE in_w, out_r, job, process, reader, ready, taken;
    uint8_t *buf;
    size_t len;
    volatile LONG state;
    int shared, launched, list;
    DWORD launch_error;
    uint32_t answers;
};

static size_t read_full(HANDLE h, uint8_t *p, size_t n) {
    size_t at = 0;
    while (at < n) {
        DWORD got = 0, want = n - at > (1u << 20) ? (1u << 20) : (DWORD)(n - at);
        if (!ReadFile(h, p + at, want, &got, NULL) || got == 0) break;
        at += got;
    }
    return at;
}

static DWORD WINAPI reader_main(LPVOID arg) {
    session *s = (session *)arg;
    for (;;) {
        uint8_t h[8];
        uint32_t len = 0;
        size_t got = read_full(s->out_r, h, 8);
        LONG st = R_WRONG;
        s->buf = NULL, s->len = 0;
        if (got == 0) st = R_END;
        else if (got < 8) st = R_CUT;
        else {
            memcpy(&len, h + 4, 4);
            int known = memcmp(h, s->list ? QS_PROTO_LIST_MAGIC : QS_PROTO_REPORT_MAGIC, 4) == 0;
            if (known && len <= QS_PROTO_MAX_REPORT && (s->buf = (uint8_t *)malloc((size_t)len + 12)) != NULL) {
                memcpy(s->buf, h, 8);
                got = read_full(s->out_r, s->buf + 8, (size_t)len + 4);
                s->len = 8 + got;
                st = got == (size_t)len + 4 ? R_FRAME : R_CUT;
            }
        }
        s->state = st;
        SetEvent(s->ready);
        if (st != R_FRAME) return 0;
        WaitForSingleObject(s->taken, INFINITE);
        if (s->state == R_END) return 0; /* session_close */
    }
}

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

static int set_limits(session *s, uint64_t used_100ns) {
    const worker_opts *o = s->o;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim;
    memset(&lim, 0, sizeof lim);
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_PROCESS_TIME |
                                           JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                           JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    lim.BasicLimitInformation.ActiveProcessLimit = 1;
    lim.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart = (LONGLONG)(used_100ns + o->cpu_s * 10000000ull);
    lim.ProcessMemoryLimit = (SIZE_T)(o->mem_mb << 20);
    return SetInformationJobObject(s->job, JobObjectExtendedLimitInformation, &lim, sizeof lim);
}

session *session_open(const worker_opts *o, const wchar_t *input, const char *name, int list) {
    session *s = (session *)calloc(1, sizeof *s);
    if (s == NULL) return NULL;
    s->o = o, s->list = list;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE in_r = NULL, out_w = NULL, nul = INVALID_HANDLE_VALUE, tok = NULL;
    HANDLE fh = INVALID_HANDLE_VALUE; /* the input, opened here and handed to the worker */
    LPPROC_THREAD_ATTRIBUTE_LIST al = NULL;
    PROCESS_INFORMATION pi = {0};
    if ((s->ready = CreateEventW(NULL, FALSE, FALSE, NULL)) == NULL || (s->taken = CreateEventW(NULL, FALSE, FALSE, NULL)) == NULL) goto done;
    if (!CreatePipe(&in_r, &s->in_w, &sa, o->db_len + 256) || !CreatePipe(&s->out_r, &out_w, &sa, 1u << 16)) goto done;
    SetHandleInformation(s->in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(s->out_r, HANDLE_FLAG_INHERIT, 0);
    nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    if (nul == INVALID_HANDLE_VALUE) goto done;
    /* Broker (SPEC §3.1): open the input here, read-only and share-read only (no other writer
     * or deleter while it is held), and pass ONLY this handle to the worker, which opens no path
     * itself. If it cannot be opened (missing, directory, device...), the worker gets the path
     * instead and reports the reason, so failure reasons stay in one place. */
    fh = open_for(input, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
    if (fh == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) { /* SPEC D70: another program has it open for writing. The worker
        reads it once into its own memory, so a change meanwhile can only make the result inexact, which the report says */
        fh = open_for(input, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
        s->shared = fh != INVALID_HANDLE_VALUE;
    }
    if (fh != INVALID_HANDLE_VALUE && GetFileType(fh) != FILE_TYPE_DISK) {
        CloseHandle(fh);
        fh = INVALID_HANDLE_VALUE;
    }

    s->job = CreateJobObjectW(NULL, NULL);
    if (s->job == NULL) goto done;
    if (!set_limits(s, 0)) goto done;
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                                          JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                                          JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                                          JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_WRITECLIPBOARD};
    SetInformationJobObject(s->job, JobObjectBasicUIRestrictions, &ui, sizeof ui);

    tok = low_integrity_token();
    if (tok == NULL) goto done;
    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
    al = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, asz);
    if (al == NULL || !InitializeProcThreadAttributeList(al, 1, 0, &asz)) goto done;
    HANDLE inherit[4] = {in_r, out_w, nul, fh};
    size_t n_inherit = fh != INVALID_HANDLE_VALUE ? 4 : 3;
    if (!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, n_inherit * sizeof(HANDLE), NULL,
                                   NULL))
        goto done;
    STARTUPINFOEXW si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = in_r;
    si.StartupInfo.hStdOutput = out_w;
    si.StartupInfo.hStdError = nul;
    si.lpAttributeList = al;

    wchar_t cmd[PATH_CAP + 4 * MAX_PATH + 512], v[32], wide[MAX_PATH]; /* not static: several workers start at once */
    cmd[0] = 0;
#define ARG(a, b) (append_arg(cmd, _countof(cmd), a), append_arg(cmd, _countof(cmd), b))
    append_arg(cmd, _countof(cmd), o->path);
    if (fh != INVALID_HANDLE_VALUE) { /* inherited handles keep their value in the child */
        swprintf(v, _countof(v), L"%llX", (unsigned long long)(uintptr_t)fh);
        ARG(L"--input-handle", v);
    } else ARG(L"--input", input);
    swprintf(v, _countof(v), L"%llu", (unsigned long long)o->now);
    ARG(L"--now", v);
    ARG(L"--impl", o->impl);
    if (s->shared) ARG(L"--snapshot", L"1");
    if (list) ARG(L"--list-members", L"1");
    if (name && *name && MultiByteToWideChar(CP_UTF8, 0, name, -1, wide, MAX_PATH) > 0) ARG(L"--name", wide);
    if (o->call_graph) ARG(L"--call-graph", L"1");
    if (o->closed) ARG(L"--closed", L"1");
    if (o->fault) ARG(L"--fault", o->fault);
#undef ARG
    if (!CreateProcessAsUserW(tok, o->path, cmd, NULL, NULL, TRUE,
                              CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS |
                                  CREATE_UNICODE_ENVIRONMENT,
                              NULL, NULL, &si.StartupInfo, &pi)) {
        s->launch_error = GetLastError();
        goto done;
    }
    s->process = pi.hProcess;
    if (!AssignProcessToJobObject(s->job, pi.hProcess)) {
        s->launch_error = GetLastError();
        TerminateProcess(pi.hProcess, 1);
        goto done;
    }
    CloseHandle(out_w), out_w = NULL; /* or the end of the output would never be seen */
    s->reader = CreateThread(NULL, 0, reader_main, s, 0, NULL);
    if (s->reader == NULL) {
        s->launch_error = GetLastError();
        TerminateJobObject(s->job, 1);
        goto done;
    }
    s->launched = 1;
    ResumeThread(pi.hThread);
    uint8_t hdr[8];
    DWORD put;
    memcpy(hdr, QS_PROTO_DB_MAGIC, 4);
    memcpy(hdr + 4, &o->db_len, 4);
    WriteFile(s->in_w, hdr, 8, &put, NULL); /* fits the pipe buffer: never blocks */
    WriteFile(s->in_w, o->db, o->db_len, &put, NULL);
done:
    if (!s->launched && s->launch_error == 0) s->launch_error = GetLastError();
    if (pi.hThread) CloseHandle(pi.hThread);
    if (al) {
        DeleteProcThreadAttributeList(al);
        HeapFree(GetProcessHeap(), 0, al);
    }
    if (tok) CloseHandle(tok);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh); /* the worker holds its copy */
    if (in_r) CloseHandle(in_r);
    if (out_w) CloseHandle(out_w);
    return s;
}

static void end_input(session *s) {
    if (s->in_w) CloseHandle(s->in_w);
    s->in_w = NULL;
}

/* what the reader found next, R_NONE when nothing came in time */
static LONG next_state(session *s) { return WaitForSingleObject(s->ready, s->o->timeout_ms) == WAIT_OBJECT_0 ? s->state : R_NONE; }

void session_ask(session *s, const char *place, int last, wres *w) {
    memset(w, 0, sizeof *w);
    w->launched = s->launched, w->launch_error = s->launch_error, w->shared = s->shared;
    if (!s->launched) return;
    uint32_t len = (uint32_t)strlen(place);
    uint8_t rq[8 + QS_PROTO_MAX_PLACE];
    DWORD put;
    if (len > QS_PROTO_MAX_PLACE) { w->no_frame = 1; return; }
    if (s->answers) { /* the CPU limit holds for each answer */
        FILETIME c, e, k, u;
        if (GetProcessTimes(s->process, &c, &e, &k, &u)) set_limits(s, (uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime);
    }
    memcpy(rq, QS_PROTO_ASK_MAGIC, 4), memcpy(rq + 4, &len, 4), memcpy(rq + 8, place, len);
    WriteFile(s->in_w, rq, 8 + len, &put, NULL); /* a worker that has died shows below */
    if (last) end_input(s);
    LONG st = next_state(s);
    if (st == R_FRAME) {
        w->buf = s->buf, w->len = s->len, s->buf = NULL;
        SetEvent(s->taken);
        if (!last || s->list) { s->answers++; return; }
        st = next_state(s);
        if (st == R_FRAME || st == R_CUT) st = R_WRONG; /* more than was asked for */
    }
    if (st == R_NONE || st == R_WRONG) TerminateJobObject(s->job, 0xDEAD);
    WaitForSingleObject(s->process, 10000);
    GetExitCodeProcess(s->process, &w->exit_code);
    w->timed_out = st == R_NONE;
    w->no_frame = st == R_WRONG || (w->exit_code == QS_WORKER_OK && w->buf == NULL);
    if (w->timed_out || w->no_frame || w->exit_code != QS_WORKER_OK) free(w->buf), w->buf = NULL;
    else s->answers++;
}

uint8_t *session_next(session *s, size_t *len, int *ended_well) {
    LONG st = next_state(s);
    *ended_well = 0;
    if (st == R_FRAME) {
        uint8_t *b = s->buf;
        *len = s->len, s->buf = NULL;
        SetEvent(s->taken);
        return b;
    }
    DWORD code = 1;
    if (st == R_END && WaitForSingleObject(s->process, 10000) == WAIT_OBJECT_0) GetExitCodeProcess(s->process, &code);
    *ended_well = code == QS_WORKER_OK;
    return NULL;
}

uint32_t session_answers(const session *s) { return s ? s->answers : 0; }

void session_close(session *s) {
    if (s == NULL) return;
    end_input(s);
    if (s->process) {
        if (WaitForSingleObject(s->process, 2000) == WAIT_TIMEOUT) TerminateJobObject(s->job, 0xDEAD), WaitForSingleObject(s->process, 10000);
    }
    if (s->reader) {
        HANDLE h[2] = {s->reader, s->ready};
        while (WaitForMultipleObjects(2, h, FALSE, 10000) == WAIT_OBJECT_0 + 1)
            if (s->state == R_FRAME) { /* an answer nobody waited for */
                free(s->buf), s->buf = NULL, s->state = R_END;
                SetEvent(s->taken);
            }
        CloseHandle(s->reader);
    }
    free(s->buf);
    if (s->process) CloseHandle(s->process);
    if (s->job) CloseHandle(s->job); /* kill-on-close */
    if (s->in_w) CloseHandle(s->in_w);
    if (s->out_r) CloseHandle(s->out_r);
    if (s->ready) CloseHandle(s->ready);
    if (s->taken) CloseHandle(s->taken);
    free(s);
}
