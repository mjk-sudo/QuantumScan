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

#endif /* QS_PROTO_H */
