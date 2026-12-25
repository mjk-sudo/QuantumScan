/* Development tool: unpacks .gz, .xz, .zst, .bz2 and .lzma files with src/core/streams.c and prints what came out, for tools/check_streams.py.
 *   streamcheck LIST_FILE     one path per line; prints  kind result length sha256
 *   streamcheck --max N ...   stop after N bytes (result 2) */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "qs/hash.h"
#include "qs/streams.h"

int main(int argc, char **argv) {
    uint64_t max = (uint64_t)1 << 30;
    if (argc == 4 && strcmp(argv[1], "--max") == 0) max = strtoull(argv[2], NULL, 10), argv += 2, argc -= 2;
    FILE *l = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (!l) return fprintf(stderr, "usage: streamcheck [--max N] LIST_FILE\n"), 64;
    char path[1024];
    while (fgets(path, sizeof path, l)) {
        path[strcspn(path, "\r\n")] = 0;
        FILE *f = fopen(path, "rb");
        if (!f) { puts("no file"); continue; }
        _fseeki64(f, 0, SEEK_END);
        size_t n = (size_t)_ftelli64(f);
        rewind(f);
        uint8_t *b = (uint8_t *)malloc(n ? n : 1), d[32] = {0}; /* exact size: a sanitizer or page heap sees reads beyond it */
        if (!b || fread(b, 1, n, f) != n) return 3;
        fclose(f);
        qs_sink o = {0};
        o.max = max;
        qs_stream s = qs_stream_of((qs_buf){b, n});
        qs_up r = qs_unstream(s, (qs_buf){b, n}, &o);
        qs_hash(QS_HASH_SHA256, o.p ? o.p : b, (size_t)o.n, d, sizeof d);
        printf("%d %d %llu ", (int)s, (int)r, (unsigned long long)o.n);
        for (int i = 0; i < 32; i++) printf("%02x", d[i]);
        puts("");
        free(o.p), free(b);
    }
    fclose(l);
    return 0;
}
