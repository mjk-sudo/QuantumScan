/* One sandboxed worker (SPEC §3.1, D74): it analyses a file, or one member after the other of ONE archive on disk. */
#ifndef QS_APP_SESSION_H
#define QS_APP_SESSION_H
#include <windows.h>
#include <stdint.h>

typedef struct worker_opts {
    const wchar_t *path, *impl, *fault; /* worker executable; masm or c; a test fault or NULL */
    int call_graph;
    uint32_t timeout_ms;                /* longest wait for one answer */
    uint64_t mem_mb, cpu_s;             /* of the process; cpu_s is for each answer */
    uint64_t now;
    const uint8_t *db;
    uint32_t db_len;
    int closed;                         /* --no-archives: files inside archives and programs are not scanned */
} worker_opts;

/* what came back for one request */
typedef struct wres {
    int launched, timed_out;
    int shared;                    /* another program had the input open for writing */
    int no_frame;                  /* the worker ended well but did not answer, or answered too much or something else */
    DWORD exit_code, launch_error;
    uint8_t *buf;                  /* the frame (proto.h); the caller frees it. NULL when anything above went wrong */
    size_t len;
} wres;

typedef struct session session; /* NULL: no worker */

/* Starts a worker for the file "input" (list: to list members). NULL only when memory is short. */
session *session_open(const worker_opts *o, const wchar_t *input, const char *name, int list);
/* Sends one request ("" or "3/0") and waits for the answer. last: no other request follows, so the worker must also end
 * properly. After last, or when w->buf is NULL, the worker is gone: call session_close. */
void session_ask(session *s, const char *place, int last, wres *w);
/* list mode, after session_ask(): the next frame, NULL at the end. The caller frees it. */
uint8_t *session_next(session *s, size_t *len, int *ended_well);
uint32_t session_answers(const session *s); /* good answers so far */
void session_close(session *s); /* ends the worker if it still runs */
#endif
