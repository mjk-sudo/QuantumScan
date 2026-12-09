/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include "sodium.h"

const char qs_marker[] = "QS-CORPUS-DRIVER sodium_kx";

int main(void) {
    unsigned char apk[crypto_kx_PUBLICKEYBYTES], ask[crypto_kx_SECRETKEYBYTES];
    unsigned char bpk[crypto_box_PUBLICKEYBYTES], bsk[crypto_box_SECRETKEYBYTES];
    unsigned char rx[crypto_kx_SESSIONKEYBYTES], tx[crypto_kx_SESSIONKEYBYTES], q[crypto_scalarmult_BYTES];
    if (sodium_init() < 0) return 1;
    crypto_kx_keypair(apk, ask);
    crypto_box_keypair(bpk, bsk);
    if (crypto_kx_client_session_keys(rx, tx, apk, ask, bpk) != 0) return 1;
    return crypto_scalarmult(q, ask, bpk) != 0;
}