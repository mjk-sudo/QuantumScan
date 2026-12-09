/* QuantumScan T12 corpus driver. Built only, NEVER executed. */
/* Negative control: no cryptography. Adler-style checksum of stdin (not a cryptographic hash). */
#include <stdio.h>

const char qs_marker[] = "QS-CORPUS-DRIVER neg_checksum";

int main(void) {
    unsigned long a = 1, b = 0;
    int c;
    while ((c = getchar()) != EOF) {
        a = (a + (unsigned char)c) % 65521u;
        b = (b + a) % 65521u;
    }
    printf("%08lx %s\n", (b << 16) | a, qs_marker);
    return 0;
}