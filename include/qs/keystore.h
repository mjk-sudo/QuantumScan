/* SPEC D64: what a key store holds, counted from its structure. Nothing is decrypted.
 * JKS, JCEKS: the "KEYSTORE FORMAT" comments of OpenJDK's JavaKeyStore.java and JceKeyStore.java (S75).
 * PKCS#12: RFC 7292 Sec. 4 (AuthenticatedSafe, SafeContents, SafeBag). */
#ifndef QS_KEYSTORE_H
#define QS_KEYSTORE_H
#include "qs/bytes.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { QS_KS_NONE = 0, QS_KS_JKS, QS_KS_JCEKS, QS_KS_PKCS12 } qs_ks_kind;
typedef struct qs_keystore {
    uint8_t kind, complete; /* complete: read to its end */
    uint32_t keys;          /* private keys, encrypted */
    uint32_t open_keys;     /* PKCS#12 keyBag: private keys, not encrypted */
    uint32_t certs, secrets, locked; /* certificates; secret keys; PKCS#12: encrypted parts whose content is not known */
} qs_keystore;
int qs_keystore_jks(qs_buf f, qs_keystore *k);              /* the file is a JKS or JCEKS store: 1, and *k is filled */
void qs_keystore_pkcs12(qs_buf f, uint64_t at, qs_keystore *k); /* a PFX accepted by qs_rsa_next starts at `at` */
#ifdef __cplusplus
}
#endif
#endif
