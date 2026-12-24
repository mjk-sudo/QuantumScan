/* SPEC D57: version texts of crypto libraries in a file ("OpenSSL 3.5.4 30 Sep 2025", Go's build information).
 * An observation, not a finding: a program built against a library also carries its text. */
#ifndef QS_LIBVER_H
#define QS_LIBVER_H
#include <stdint.h>
#include "qs/bytes.h"
#include "qs/json.h"
#include "qs/status.h"
#ifdef __cplusplus
extern "C" {
#endif
#define QS_LIBVER_MAX 16u
typedef enum { QS_LIB_OPENSSL = 1, QS_LIB_LIBRESSL, QS_LIB_MBEDTLS, QS_LIB_WOLFSSL, QS_LIB_GO, QS_LIB_COUNT_ } qs_lib_id;
typedef struct qs_libver { uint8_t lib; char version[16]; uint64_t off; } qs_libver;
typedef struct qs_libvers { uint32_t n; qs_libver v[QS_LIBVER_MAX]; } qs_libvers; /* each (library, version) once, by offset */
void qs_libver_scan(qs_buf f, qs_libvers *r);
const char *qs_libver_name(uint32_t lib);
/* First version with ML-KEM and ML-DSA (OpenSSL) or ML-KEM (Go), NULL when no source was read; *has: v is that version or later. */
const char *qs_libver_pq_since(const qs_libver *v, int *has);
qs_rc qs_libver_write(qs_json *j, const qs_libvers *r); /* canonical "crypto_libraries" */
#ifdef __cplusplus
}
#endif
#endif
