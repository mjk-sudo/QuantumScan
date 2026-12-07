#ifndef QS_VERSION_H
#define QS_VERSION_H

/* Tool version. Every finding's provenance carries this string (SPEC §4). */
#define QS_VERSION_MAJOR 0
#define QS_VERSION_MINOR 0
#define QS_VERSION_PATCH 1
#define QS_VERSION_STRING "0.0.1-m1"

#ifdef __cplusplus
extern "C" {
#endif

/* Returns a static, NUL-terminated version string; never NULL. */
const char *qs_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* QS_VERSION_H */
