/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include <string.h>
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/rsa.h"

const char qs_marker[] = "QS-CORPUS-DRIVER mbedtls_rsa";

int main(void) {
    mbedtls_entropy_context e;
    mbedtls_ctr_drbg_context d;
    mbedtls_rsa_context rsa;
    unsigned char hash[32] = {0}, sig[512];
    mbedtls_entropy_init(&e);
    mbedtls_ctr_drbg_init(&d);
    mbedtls_rsa_init(&rsa);
    int r = mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, (const unsigned char *)qs_marker, strlen(qs_marker));
    if (r == 0) r = mbedtls_rsa_gen_key(&rsa, mbedtls_ctr_drbg_random, &d, 2048, 65537);
    if (r == 0) r = mbedtls_rsa_pkcs1_sign(&rsa, mbedtls_ctr_drbg_random, &d, MBEDTLS_MD_SHA256, 32, hash, sig);
    mbedtls_rsa_free(&rsa);
    mbedtls_ctr_drbg_free(&d);
    mbedtls_entropy_free(&e);
    return r != 0;
}