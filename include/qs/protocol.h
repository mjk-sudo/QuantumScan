/* SPEC D76: protocols that bring public-key cryptography with them (TLS, SSH, IKE, QUIC, WireGuard) and checks of signatures: which
 * of them a program uses or contains, through what, and who has to change it.
 *   CALLS     the program imports the functions, or its .NET or Java code names the classes
 *   CONTAINS  the functions are in this file under their names (exported, in a symbol table, or in a Go program)
 *   NAME      a function's name stands in the file: it is looked up when the program runs, or only mentioned
 *   CODE      texts that every implementation of the protocol needs for its keys (RFC 5246, 8446, 5764, 9001, 7296, 4253)
 * Which algorithms are used is agreed when the program runs and is not in the file, so none of this is a finding.
 * Names and texts: docs/sources.md S95-S97. */
#ifndef QS_PROTOCOL_H
#define QS_PROTOCOL_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { QS_PR_CALLS = 1, QS_PR_CONTAINS, QS_PR_NAME, QS_PR_CODE } qs_pr_basis;
typedef struct qs_pr_item {
    const char *protocol, *version; /* version: NULL unless the text belongs to one */
    const char *through;            /* library or system part; NULL: code in this file */
    const char *update;             /* OPERATING_SYSTEM, RUNTIME, LIBRARY; NULL: this file */
    uint8_t https_only;             /* an HTTP client: TLS only for https addresses */
} qs_pr_item;
#define QS_PR_ITEMS 40u
#define QS_PR_NAMES 128u
#define QS_PR_SUITES 400u
#define QS_PR_KEX 40u
typedef struct qs_protocols {
    uint8_t name[QS_PR_NAMES];      /* bits 1 << qs_pr_basis, by index of the name */
    uint32_t text;                  /* texts found, one bit each */
    uint64_t text_at[32];           /* where first */
    uint8_t suite[QS_PR_SUITES], kex[QS_PR_KEX];
} qs_protocols;

/* A function name (or, with a dot or slash in it, a class: "System.Net.Security.SslStream", "javax/net/ssl/SSLContext"). */
void qs_pr_name(qs_protocols *r, qs_pr_basis basis, const uint8_t *s, uint64_t n);
/* a function of a Go program: crypto/tls, golang.org/x/crypto/ssh */
void qs_pr_go(qs_protocols *r, const char *name);
/* Texts, names, cipher suites and key exchange methods in the bytes; nothing that begins in [skip_lo, skip_hi). */
qs_rc qs_pr_scan(qs_buf f, uint64_t skip_lo, uint64_t skip_hi, qs_protocols *r);
int qs_pr_any(const qs_protocols *r);

uint32_t qs_pr_n_items(void);
const qs_pr_item *qs_pr_item_at(uint32_t i);
const char *qs_pr_basis_name(uint32_t basis); /* NULL: no such basis */
/* basis of item i in r, 0: not there */
uint32_t qs_pr_state(const qs_protocols *r, uint32_t i);
int qs_pr_name_of(const char *s, uint32_t item); /* s is a name of this item */
/* suites in order of their number; kx: how the key is agreed */
uint32_t qs_pr_n_suites(void);
const char *qs_pr_suite(uint32_t i, uint16_t *code, const char **kx);
uint32_t qs_pr_n_kex(void);
const char *qs_pr_kex(uint32_t i, int *post_quantum);
void qs_pr_write(qs_json *j, const qs_protocols *r); /* the report's canonical "protocols" */
#ifdef __cplusplus
}
#endif
#endif
