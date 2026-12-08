/* ECDSA P-384 / SHA-384 via CNG. Facts used: docs/sources.md §8. */
#include "qs/ecdsa.h"
#include "qs/hash.h"

#include <windows.h>
#include <bcrypt.h>
#include <string.h>

_Static_assert(sizeof(BCRYPT_ECCKEY_BLOB) == 8, "BCRYPT_ECCKEY_BLOB is {ULONG magic, ULONG cbKey}");
_Static_assert(QS_P384_PUB_BLOB == 8 + 2 * QS_P384_COORD, "public blob size");
_Static_assert(QS_P384_PRIV_BLOB == 8 + 3 * QS_P384_COORD, "private blob size");

static int blob_ok(const uint8_t *b, ULONG magic) {
    if (b == NULL) return 0;
    BCRYPT_ECCKEY_BLOB h;
    memcpy(&h, b, sizeof h);
    return h.dwMagic == magic && h.cbKey == QS_P384_COORD;
}

int qs_p384_pub_blob_ok(const uint8_t pub[QS_P384_PUB_BLOB]) { return blob_ok(pub, BCRYPT_ECDSA_PUBLIC_P384_MAGIC); }
int qs_p384_priv_blob_ok(const uint8_t priv[QS_P384_PRIV_BLOB]) {
    return blob_ok(priv, BCRYPT_ECDSA_PRIVATE_P384_MAGIC);
}

static BCRYPT_ALG_HANDLE open_alg(void) {
    BCRYPT_ALG_HANDLE ha = NULL;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&ha, BCRYPT_ECDSA_P384_ALGORITHM, NULL, 0))) return NULL;
    return ha;
}

qs_rc qs_p384_generate(uint8_t priv[QS_P384_PRIV_BLOB], uint8_t pub[QS_P384_PUB_BLOB]) {
    if (priv == NULL || pub == NULL) return QS_RC_BAD_ARG;
    qs_rc rc = QS_RC_CRYPTO;
    BCRYPT_KEY_HANDLE hk = NULL;
    BCRYPT_ALG_HANDLE ha = open_alg();
    ULONG got = 0;
    if (ha == NULL) goto done;
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(ha, &hk, 384, 0))) goto done;
    if (!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(hk, 0))) goto done;
    if (!BCRYPT_SUCCESS(BCryptExportKey(hk, NULL, BCRYPT_ECCPRIVATE_BLOB, priv, QS_P384_PRIV_BLOB, &got, 0)) ||
        got != QS_P384_PRIV_BLOB)
        goto done;
    if (!BCRYPT_SUCCESS(BCryptExportKey(hk, NULL, BCRYPT_ECCPUBLIC_BLOB, pub, QS_P384_PUB_BLOB, &got, 0)) ||
        got != QS_P384_PUB_BLOB)
        goto done;
    if (!qs_p384_priv_blob_ok(priv) || !qs_p384_pub_blob_ok(pub)) goto done;
    rc = QS_RC_OK;
done:
    if (hk) BCryptDestroyKey(hk);
    if (ha) BCryptCloseAlgorithmProvider(ha, 0);
    if (rc != QS_RC_OK) SecureZeroMemory(priv, QS_P384_PRIV_BLOB);
    return rc;
}

qs_rc qs_p384_sign(const uint8_t priv[QS_P384_PRIV_BLOB], const uint8_t *msg, uint64_t len, uint8_t *sig,
                   size_t sig_cap, size_t *sig_len) {
    if (sig_len) *sig_len = 0;
    if (!qs_p384_priv_blob_ok(priv) || (msg == NULL && len) || sig == NULL || sig_len == NULL) return QS_RC_BAD_ARG;
    uint8_t h[QS_SHA384_LEN];
    if (qs_hash(QS_HASH_SHA384, msg, len, h, sizeof h) != QS_RC_OK) return QS_RC_CRYPTO;
    qs_rc rc = QS_RC_CRYPTO;
    BCRYPT_KEY_HANDLE hk = NULL;
    BCRYPT_ALG_HANDLE ha = open_alg();
    ULONG need = 0;
    if (ha == NULL) goto done;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(ha, NULL, BCRYPT_ECCPRIVATE_BLOB, &hk, (PUCHAR)priv, QS_P384_PRIV_BLOB, 0)))
        goto done;
    if (!BCRYPT_SUCCESS(BCryptSignHash(hk, NULL, h, sizeof h, NULL, 0, &need, 0)) || need > sig_cap) goto done;
    if (!BCRYPT_SUCCESS(BCryptSignHash(hk, NULL, h, sizeof h, sig, (ULONG)sig_cap, &need, 0))) goto done;
    *sig_len = need;
    rc = QS_RC_OK;
done:
    if (hk) BCryptDestroyKey(hk);
    if (ha) BCryptCloseAlgorithmProvider(ha, 0);
    return rc;
}

qs_rc qs_p384_verify(const uint8_t pub[QS_P384_PUB_BLOB], const uint8_t *msg, uint64_t len, const uint8_t *sig,
                     size_t sig_len) {
    if (!qs_p384_pub_blob_ok(pub) || (msg == NULL && len) || sig == NULL || sig_len == 0 || sig_len > 4096)
        return QS_RC_BAD_ARG;
    uint8_t h[QS_SHA384_LEN];
    if (qs_hash(QS_HASH_SHA384, msg, len, h, sizeof h) != QS_RC_OK) return QS_RC_CRYPTO;
    qs_rc rc = QS_RC_CRYPTO;
    BCRYPT_KEY_HANDLE hk = NULL;
    BCRYPT_ALG_HANDLE ha = open_alg();
    if (ha == NULL) goto done;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(ha, NULL, BCRYPT_ECCPUBLIC_BLOB, &hk, (PUCHAR)pub, QS_P384_PUB_BLOB, 0)))
        goto done;
    /* dwFlags 0 => pPaddingInfo must be NULL (sources.md §8). Any failure status = not verified. */
    if (BCRYPT_SUCCESS(BCryptVerifySignature(hk, NULL, h, sizeof h, (PUCHAR)sig, (ULONG)sig_len, 0))) rc = QS_RC_OK;
done:
    if (hk) BCryptDestroyKey(hk);
    if (ha) BCryptCloseAlgorithmProvider(ha, 0);
    return rc;
}
