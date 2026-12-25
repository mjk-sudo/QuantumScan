/* Controller <-> worker protocol (SPEC §3.1, D74). Little-endian, length-prefixed, bounded.
 *
 *   controller -> worker (stdin):  "QSDB" u32 len  db_bytes[len], then requests: "QSRQ" u32 len  path[len]
 *   worker -> controller (stdout): for each request "QSR1" u32 len  json[len]  "QEND"     and nothing else
 *
 * path is "" for the input itself, "3/0" for member 0 of member 3 of the input, an archive (SPEC D58). The next request
 * is sent when the answer has arrived; the worker ends when stdin does.
 *
 *   with --list-members 1 and one request: one frame for that archive, then one for each archive (and each program that may
 *   carry files, SPEC D75) inside it, depth first, as long as its members have places of at most QS_PROTO_MAX_DEPTH parts:
 *   "QSA2" u32 len  body[len]  "QEND"
 *   body: u8 flags (1: it could not be read, 2: it is a program), u64 size of the archive, records: u32 index,
 *   u8 kind (1 file, 2 archive, 3 program that may carry files: a frame follows as for an archive),
 *   u64 size, u64 block (bytes that must be unpacked before it can be reached inside its archive), u16 name_len, name[name_len]
 *
 * json is {"schema":..., "canonical":{...}} (canonical only). The controller parses every
 * byte of it as hostile input (report_check.h). Worker exit code 0 = all frames sent.
 */
#ifndef QS_PROTO_H
#define QS_PROTO_H

#define QS_PROTO_DB_MAGIC "QSDB"
#define QS_PROTO_REPORT_MAGIC "QSR1"
#define QS_PROTO_LIST_MAGIC "QSA2"
#define QS_PROTO_ASK_MAGIC "QSRQ"
#define QS_PROTO_MAX_PLACE 95u /* characters of a path */
#define QS_PROTO_LIST_HEAD 9u
#define QS_PROTO_LIST_BAD 1u /* flags */
#define QS_PROTO_LIST_PROGRAM 2u
#define QS_PROTO_RECORD 23u /* without the name */
#define QS_PROTO_MAX_NAME 1000u
#define QS_PROTO_MAX_DEPTH 8 /* archives inside archives; "x.tar.xz" is two of them */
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

typedef struct qs_proto_member { uint32_t index; uint8_t kind; uint64_t size, block; uint16_t name_len; const uint8_t *name; } qs_proto_member;

/* Checks a whole member list (untrusted) and returns the number of records, or -1. */
static inline int64_t qs_proto_check_list_frame(const uint8_t *b, size_t n) {
    uint32_t l;
    if (b == NULL || n < 12 + QS_PROTO_LIST_HEAD || memcmp(b, QS_PROTO_LIST_MAGIC, 4) != 0) return -1;
    memcpy(&l, b + 4, 4);
    if (l > QS_PROTO_MAX_REPORT || l < QS_PROTO_LIST_HEAD || n != 12u + (size_t)l || memcmp(b + 8 + l, QS_PROTO_END_MAGIC, 4) != 0) return -1;
    int64_t k = 0;
    for (uint32_t at = QS_PROTO_LIST_HEAD; at < l; k++) {
        uint16_t nl;
        if (l - at < QS_PROTO_RECORD) return -1;
        memcpy(&nl, b + 8 + at + 21, 2);
        uint8_t kind = b[8 + at + 4];
        if (kind < 1 || kind > 3 || nl > QS_PROTO_MAX_NAME || l - at - QS_PROTO_RECORD < nl) return -1;
        at += QS_PROTO_RECORD + nl;
    }
    return k;
}
/* Record at *at (first: QS_PROTO_LIST_HEAD) of a list that passed the check; moves *at. A name may be empty. */
static inline qs_proto_member qs_proto_next_member(const uint8_t *b, uint32_t *at) {
    qs_proto_member m;
    const uint8_t *p = b + 8 + *at;
    memcpy(&m.index, p, 4);
    m.kind = p[4];
    memcpy(&m.size, p + 5, 8), memcpy(&m.block, p + 13, 8);
    memcpy(&m.name_len, p + 21, 2);
    m.name = p + QS_PROTO_RECORD;
    *at += QS_PROTO_RECORD + m.name_len;
    return m;
}

#endif /* QS_PROTO_H */
