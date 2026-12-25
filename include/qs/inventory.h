/* Inventory of several computers (SPEC D41): merges saved reports into one picture.
 *
 * Reads "quantumscan-report/1" files as quantumscan saved them; adds no analysis. A computer is the
 * run_metadata.host of a report: the computer that ran the scan, not proof of who wrote the file.
 *
 * Scans of the same file are counted once: for the same computer and the same path only the report
 * with the newest finished_utc counts. A relative path may name different files in different scans, so
 * there the SHA-256 must be the same too. The result does not depend on the order of the reports. */
#ifndef QS_INVENTORY_H
#define QS_INVENTORY_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "qs/json.h"
#include "qs/jsonv.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif

#define QS_INVENTORY_SCHEMA "quantumscan-inventory/1"
#define QS_INV_NONE UINT32_MAX

typedef struct qs_inv_str { uint32_t off, len; } qs_inv_str; /* JSON-escaped text in the pool */

typedef struct qs_inv_find { uint8_t alg, cls, outcome, reach; uint32_t param; } qs_inv_find;
typedef struct qs_inv_key { qs_inv_str sha; uint32_t bits, rec; } qs_inv_key; /* a private RSA key */

typedef struct qs_inv_rec {
    qs_inv_str host, path, src, when, sha, reason, db; /* sha: empty if the file was not read */
    uint64_t size;
    uint32_t f0, nf, k0, nk;
    uint32_t host_i;
    uint8_t result; /* 0 COMPLETE, 1 PARTIAL, 2 UNSUPPORTED, 3 FAILED */
    uint64_t prot[5]; /* SPEC D76: by qs_pr_basis, a bit for each qs_pr_item */
} qs_inv_rec;

typedef struct qs_inv_host {
    qs_inv_str name, first, last;
    uint32_t files, result[4], with_findings, supported, with_private_key;
} qs_inv_host;

typedef struct qs_inventory {
    char *pool;
    size_t pool_n, pool_cap;
    qs_inv_rec *rec; /* after qs_inv_finish: only the ones that count, by computer and path */
    qs_inv_find *find;
    qs_inv_key *key;
    qs_inv_host *host;
    qs_inv_str *bad, *bad_why;
    uint32_t n_rec, cap_rec, n_find, cap_find, n_key, cap_key, n_host, n_bad, cap_bad;
    uint32_t n_reports, n_other, n_superseded;
    int oom, finished;
} qs_inventory;

void qs_inv_init(qs_inventory *v);
void qs_inv_free(qs_inventory *v);
/* One file. src: its UTF-8 name. 1: a report, taken; 0: valid JSON but not a report (a CBOM, a dependency map,
   ...); -1: damaged or not JSON, listed as rejected. */
int qs_inv_add(qs_inventory *v, const char *src, const char *text, size_t len);
/* The same for a parsed document whose structure was already checked. */
int qs_inv_add_doc(qs_inventory *v, const char *src, const qs_jv *d);
/* A file that could not be read. */
void qs_inv_reject(qs_inventory *v, const char *src, const char *why);
qs_rc qs_inv_finish(qs_inventory *v); /* once, after the last report; the writers need it */

qs_rc qs_inv_write_json(const qs_inventory *v, const char *tool_version, qs_json *j);
/* One line per finding and per computer; UTF-8 with a byte-order mark. 0 if written. */
int qs_inv_write_csv(const qs_inventory *v, FILE *f);
void qs_inv_print(const qs_inventory *v, FILE *f);

#ifdef __cplusplus
}
#endif
#endif
