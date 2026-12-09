/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include "sodium.h"

const char qs_marker[] = "QS-CORPUS-DRIVER sodium_sign";

int main(void) {
    unsigned char pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], sig[crypto_sign_BYTES];
    unsigned long long slen = 0;
    if (sodium_init() < 0) return 1;
    if (crypto_sign_keypair(pk, sk) != 0) return 1;
    if (crypto_sign_detached(sig, &slen, (const unsigned char *)qs_marker, sizeof qs_marker, sk) != 0) return 1;
    return crypto_sign_verify_detached(sig, (const unsigned char *)qs_marker, sizeof qs_marker, pk) != 0;
}