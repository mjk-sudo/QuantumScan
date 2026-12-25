/* SPEC D59: calls of Java class files to the Java crypto API and to BouncyCastle, with the algorithm name, key size or curve when the
 * code passes a constant. Class files and bytecode: JVM Specification 4.1, 4.4, 4.7.3, 6.5 (docs/sources.md S57); algorithm names:
 * Java Security Standard Algorithm Names (S58). Nothing is run; a call in a class does not show that the method is ever called. */
#ifndef QS_JAVA_H
#define QS_JAVA_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/protocol.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif
#define QS_JAVA_MAX_ROWS 256u
#define QS_JAVA_CALL 96u
#define QS_JAVA_WHERE 160u

typedef struct qs_java_row {      /* equal calls, counted */
    char calls[QS_JAVA_CALL];     /* KeyPairGenerator.getInstance("RSA"); a name only, in quotes: a string constant that no call is seen to take */
    char where[QS_JAVA_WHERE];    /* the first one: class and method */
    uint64_t off;                 /* that class's data in the archive */
    uint32_t len, n;
    uint16_t bits;                /* 0: none, or not a constant */
    uint8_t algorithm;            /* qs_algorithm */
} qs_java_row;

typedef struct qs_java {
    uint32_t classes, undecodable, calls, unknown; /* unknown: the algorithm name passed is not a constant */
    int truncated;                /* more than QS_JAVA_MAX_ROWS different calls */
    uint32_t n_rows;
    qs_java_row *rows;
    qs_protocols *prot;           /* SPEC D76: set by the caller, or NULL: names of classes go there */
    struct qs_java_work *work;
} qs_java;

/* One unpacked class file; off, len: where it lies in the archive. A bad class is counted, never an error. */
/* After the last class: drops the names of algorithms that a call uses. */
void qs_java_done(qs_java *r);
qs_rc qs_java_class(qs_java *r, qs_buf c, uint64_t off, uint32_t len);
void qs_java_free(qs_java *r);
int qs_java_is_name(const char *calls); /* the row is only a name; calls: as stored, or as JSON text (quotes escaped) */
void qs_java_text(const char *calls, uint32_t algorithm, uint32_t bits, char *out, uint32_t cap); /* the evidence text */
void qs_java_write(qs_json *j, const qs_java *r); /* the report's canonical "java_code" */
/* Algorithm of a name given to the getInstance of a class ("Signature", "SHA256withRSA"); 0: not a quantum-vulnerable public-key one. */
uint32_t qs_java_algorithm(const char *service, const char *name);
#ifdef __cplusplus
}
#endif
#endif
