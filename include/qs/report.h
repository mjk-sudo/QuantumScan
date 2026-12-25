#ifndef QS_REPORT_H
#define QS_REPORT_H

/* T6: canonical JSON report (SPEC §4.1, §8; schema: schemas/report.schema.json).
 *
 * "canonical" holds only what follows from input bytes + DB + tool version + options:
 * no path, time, host, user, duration or scanner implementation. Those go to
 * "run_metadata", which tests comparing canonical output never read. */

#include <stdint.h>

#include "qs/pqscan.h"
#include "qs/protocol.h"
#include "qs/json.h"
#include "qs/libver.h"
#include "qs/model.h"
#include "qs/pe.h"

#define QS_REPORT_SCHEMA "quantumscan-report/1"

typedef enum qs_file_result {
    QS_FILE_COMPLETE = 1,     /* every coverage record ANALYZED */
    QS_FILE_PARTIAL,          /* some region PARTIAL / UNANALYZED */
    QS_FILE_UNSUPPORTED,      /* input not supported (arch, PE32, hybrid, not a PE, too large) */
    QS_FILE_FAILED            /* I/O error, worker crash/timeout/limit, protocol violation */
} qs_file_result;

typedef struct qs_report_db {
    int present;
    uint64_t version;
    uint8_t sha256[32];      /* of the whole DB container as loaded */
    char signer_id[64];
    uint64_t expiry;         /* as stated in the DB (seconds since 1970, UTC) */
} qs_report_db;

typedef struct qs_report_options {
    uint32_t min_string_chars;
    uint64_t max_input_size;
} qs_report_options;

typedef struct qs_report_run {   /* run_metadata: never part of canonical */
    const char *input_path_utf8; /* as given */
    const char *started_utc, *finished_utc;
    const char *host;
    const char *scanner_impl;
    uint64_t duration_ms;
    const char *db_expiry_checked_utc;
    uint32_t worker_exit_code;
    int has_worker_exit_code;
    int open_for_writing; /* another program had the input open for writing (SPEC D70) */
} qs_report_run;

typedef struct qs_report_unpacked { /* SPEC D38: written as canonical "unpacked" when present */
    int present;
    uint32_t format_version;
    char method[8];          /* "NRV2B", "NRV2D", "NRV2E", "LZMA" */
    uint8_t sha256[32];      /* of the rebuilt image: every location in the report is in this image */
    uint64_t size;
    int signature_dropped;   /* the packed file's certificate table is not part of the image */
    int emulated;            /* SPEC D39: rebuilt by emulation; the fields above except sha256 and size are unused */
    uint32_t layers, entry_rva;
    uint64_t insns;
    const char *stop;        /* qs_emu_stop_name: why the emulation ended */
} qs_report_unpacked;

typedef struct qs_report_info {
    qs_file_result result;
    const char *result_reason;   /* e.g. "IO_ERROR", "ARCH", NULL */
    int has_input;               /* input bytes were read (size/sha256 valid) */
    uint64_t input_size;
    uint8_t input_sha256[32];
    const qs_pe *pe;             /* NULL if not parsed */
    const char *format;          /* SPEC D56: canonical "file_format" when not NULL */
    uint32_t elf_machine;
    const struct qs_java *java;  /* SPEC D59: "java_code", when classes were read */
    const qs_libvers *libs;      /* SPEC D57: canonical "crypto_libraries" when it holds any */
    const qs_protocols *prot;    /* SPEC D76: canonical "protocols" when not NULL */
    qs_report_db db;
    qs_report_options options;
    qs_report_run run;
    const char *call_graph_json; /* SPEC D24: written as top-level "call_graph" when not NULL */
    size_t call_graph_len;
    const qs_pq_result *pq;      /* SPEC D44: canonical "post_quantum" when not NULL */
    const char *calls_json;      /* SPEC D42: canonical "crypto_calls" when not NULL */
    size_t calls_len;
    const char *il_json;         /* SPEC D46: canonical "managed_code" when not NULL */
    size_t il_len;
    const char *bignum_json;     /* SPEC D37: written as canonical "bignum_code" when not NULL */
    size_t bignum_len;
    qs_report_unpacked unpacked;
    const char *heatmap_json;    /* SPEC D27: written as top-level "heatmap" when not NULL */
    size_t heatmap_len;
} qs_report_info;

#ifdef __cplusplus
extern "C" {
#endif

/* Exit class for one file per SPEC §3.2 (0..3), from result + finalized model. */
int qs_report_exit_class(const qs_model *m, qs_file_result result);

/* Writes {"schema":..., "canonical":{...}, "run_metadata":{...}}. canonical_only omits
 * run_metadata (used by determinism tests and for hashing the canonical body). */
qs_rc qs_report_write(qs_json *j, const qs_model *m, const qs_report_info *info, int canonical_only);

const char *qs_file_result_name(uint32_t r);

/* The run_metadata object alone (the controller wraps a validated worker canonical body). */
void qs_report_write_run_metadata(qs_json *j, const qs_report_run *r);

#ifdef __cplusplus
}
#endif

#endif /* QS_REPORT_H */
