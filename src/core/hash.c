#include "qs/hash.h"

#include <windows.h>
#include <bcrypt.h>

/* BCryptHashData takes a ULONG length; hash in chunks well below that. */
#define QS_HASH_CHUNK (64u * 1024u * 1024u)

size_t qs_hash_len(qs_hash_alg alg) {
    switch (alg) {
    case QS_HASH_SHA256: return QS_SHA256_LEN;
    case QS_HASH_SHA384: return QS_SHA384_LEN;
    case QS_HASH_SHA1: return 20;
    }
    return 0;
}

static LPCWSTR alg_id(qs_hash_alg alg) {
    switch (alg) {
    case QS_HASH_SHA256: return BCRYPT_SHA256_ALGORITHM;
    case QS_HASH_SHA384: return BCRYPT_SHA384_ALGORITHM;
    case QS_HASH_SHA1: return BCRYPT_SHA1_ALGORITHM;
    }
    return NULL;
}

qs_rc qs_hash(qs_hash_alg alg, const uint8_t *data, uint64_t len, uint8_t *out, size_t out_len) {
    size_t dlen = qs_hash_len(alg);
    if (dlen == 0 || out == NULL || out_len != dlen) return QS_RC_BAD_ARG;
    if (data == NULL && len != 0) return QS_RC_BAD_ARG;

    BCRYPT_ALG_HANDLE ha = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    qs_rc rc = QS_RC_CRYPTO;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&ha, alg_id(alg), NULL, 0))) goto done;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(ha, &hh, NULL, 0, NULL, 0, 0))) goto done;
    for (uint64_t off = 0; off < len;) {
        uint64_t left = len - off;
        ULONG n = (ULONG)(left < QS_HASH_CHUNK ? left : QS_HASH_CHUNK);
        /* BCryptHashData does not modify its input; the cast only drops const. */
        if (!BCRYPT_SUCCESS(BCryptHashData(hh, (PUCHAR)(data + off), n, 0))) goto done;
        off += n;
    }
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hh, out, (ULONG)out_len, 0))) goto done;
    rc = QS_RC_OK;

done:
    if (hh) BCryptDestroyHash(hh);
    if (ha) BCryptCloseAlgorithmProvider(ha, 0);
    if (rc != QS_RC_OK) SecureZeroMemory(out, out_len);
    return rc;
}
