/* QuantumScan T12 corpus driver. Built only, NEVER executed: it exists so the linker pulls
 * a known set of library functions into a PE whose ground truth comes from the MAP file. */
#include <stdio.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rsa.h>

const char qs_marker[] = "QS-CORPUS-DRIVER wolf_rsa";

/* IDE/WIN/user_settings.h has no WOLFSSL_KEY_GEN, so: decode a public key (DER from stdin),
 * encrypt with it and verify a signature with it. */
int main(void) {
    WC_RNG rng;
    RsaKey key;
    byte der[1024], msg[32] = {0}, out[512], sig[512] = {0}, plain[512];
    word32 idx = 0, n = (word32)fread(der, 1, sizeof der, stdin);
    if (wc_InitRng(&rng) != 0) return 1;
    int r = wc_InitRsaKey(&key, NULL);
    if (r == 0) r = wc_RsaPublicKeyDecode(der, &idx, &key, n);
    if (r == 0) r = wc_RsaPublicEncrypt(msg, sizeof msg, out, sizeof out, &key, &rng) < 0;
    if (r == 0) r = wc_RsaSSL_Verify(sig, sizeof sig, plain, sizeof plain, &key) < 0;
    wc_FreeRsaKey(&key);
    wc_FreeRng(&rng);
    return r != 0;
}