/* Controller <-> worker protocol (SPEC §3.1). Little-endian, length-prefixed, bounded.
 *
 *   controller -> worker (stdin):  "QSDB" u32 len  db_bytes[len]
 *   worker -> controller (stdout): "QSR1" u32 len  json[len]  "QEND"     and nothing else
 *
 * json is {"schema":..., "canonical":{...}} (canonical only). The controller parses every
 * byte of it as hostile input (report_check.h). Worker exit code 0 = frame sent.
 */
#ifndef QS_PROTO_H
#define QS_PROTO_H

#define QS_PROTO_DB_MAGIC "QSDB"
#define QS_PROTO_REPORT_MAGIC "QSR1"
#define QS_PROTO_END_MAGIC "QEND"
#define QS_PROTO_MAX_DB (16u * 1024u * 1024u + 65536u)
#define QS_PROTO_MAX_REPORT (64u * 1024u * 1024u)

/* worker exit codes (anything else, e.g. an exception code, is a crash) */
#define QS_WORKER_OK 0
#define QS_WORKER_EXIT_USAGE 10
#define QS_WORKER_EXIT_DB 11
#define QS_WORKER_EXIT_NOMEM 12
#define QS_WORKER_EXIT_INTERNAL 13
#define QS_WORKER_EXIT_IO 14

#include <stdint.h>
#include <string.h>

/* Controller side: checks the framing of everything the worker wrote (untrusted). On success
 * returns 0 and sets *json_len; the JSON starts at b + 8. Shared with fuzz/fuzz_worker_proto.c. */
static inline int qs_proto_check_report_frame(const uint8_t *b, size_t n, uint32_t *json_len) {
    uint32_t jl;
    if (b == NULL || n < 12 || memcmp(b, QS_PROTO_REPORT_MAGIC, 4) != 0) return -1;
    memcpy(&jl, b + 4, 4);
    if (jl > QS_PROTO_MAX_REPORT || n != 12u + (size_t)jl) return -1;
    if (memcmp(b + 8 + jl, QS_PROTO_END_MAGIC, 4) != 0) return -1;
    *json_len = jl;
    return 0;
}

#endif /* QS_PROTO_H */
