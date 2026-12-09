/* QuantumScan T12 corpus driver. Built only, NEVER executed. */
/* Negative control: no cryptography. Sorts its command-line arguments. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char qs_marker[] = "QS-CORPUS-DRIVER neg_sort";

static int cmp(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

int main(int argc, char **argv) {
    qsort(argv + 1, (size_t)(argc > 0 ? argc - 1 : 0), sizeof *argv, cmp);
    for (int i = 1; i < argc; i++) puts(argv[i]);
    return 0;
}