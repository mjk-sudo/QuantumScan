/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>

const char qs_marker[] = "QS-CORPUS-DRIVER wolf_ecc";

int main(void) {
    WC_RNG rng;
    ecc_key a, b;
    byte hash[32] = {0}, sig[160], shared[66];
    word32 slen = sizeof sig, olen = sizeof shared;
    if (wc_InitRng(&rng) != 0) return 1;
    wc_ecc_init(&a);
    wc_ecc_init(&b);
    int r = wc_ecc_make_key(&rng, 32, &a);
    if (r == 0) r = wc_ecc_make_key(&rng, 32, &b);
    if (r == 0) r = wc_ecc_sign_hash(hash, sizeof hash, sig, &slen, &rng, &a);
    if (r == 0) r = wc_ecc_set_rng(&a, &rng);
    if (r == 0) r = wc_ecc_shared_secret(&a, &b, shared, &olen);
    wc_ecc_free(&b);
    wc_ecc_free(&a);
    wc_FreeRng(&rng);
    return r != 0;
}