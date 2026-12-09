/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include <string.h>
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/entropy.h"

const char qs_marker[] = "QS-CORPUS-DRIVER mbedtls_ecc";

int main(void) {
    mbedtls_entropy_context e;
    mbedtls_ctr_drbg_context d;
    mbedtls_ecdsa_context k;
    mbedtls_ecdh_context x;
    unsigned char hash[32] = {0}, sig[MBEDTLS_ECDSA_MAX_LEN], pub[200];
    size_t slen = 0, plen = 0;
    mbedtls_entropy_init(&e);
    mbedtls_ctr_drbg_init(&d);
    mbedtls_ecdsa_init(&k);
    mbedtls_ecdh_init(&x);
    int r = mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, (const unsigned char *)qs_marker, strlen(qs_marker));
    if (r == 0) r = mbedtls_ecdsa_genkey(&k, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &d);
    if (r == 0)
        r = mbedtls_ecdsa_write_signature(&k, MBEDTLS_MD_SHA256, hash, 32, sig, sizeof sig, &slen, mbedtls_ctr_drbg_random, &d);
    if (r == 0) r = mbedtls_ecdh_setup(&x, MBEDTLS_ECP_DP_SECP384R1);
    if (r == 0) r = mbedtls_ecdh_make_public(&x, &plen, pub, sizeof pub, mbedtls_ctr_drbg_random, &d);
    mbedtls_ecdh_free(&x);
    mbedtls_ecdsa_free(&k);
    mbedtls_ctr_drbg_free(&d);
    mbedtls_entropy_free(&e);
    return r != 0;
}