/* Test helper for tools/check_installers.py: what qs_carrier_open() finds in a program, and the SHA-256 of every member.
 *   carriercheck list FILE...    one line per file:   F path what members files archives unreadable encrypted damaged opaque bytecode ms
 *   carriercheck hash FILE...    and one per member:  M index kind size sha256-or-"-" name          (all separated by tabs)
 * The files are only read. */
#include "qs/carrier.h"
#include "qs/hash.h"
#include "qs/input.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void one(const wchar_t *path, int hash) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size = {0};
    char name[4096];
    WideCharToMultiByte(CP_UTF8, 0, path, -1, name, sizeof name, NULL, NULL);
    if (h == INVALID_HANDLE_VALUE || !GetFileSizeEx(h, &size) || size.QuadPart == 0) { printf("X\t%s\n", name); return; }
    HANDLE m = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
    const uint8_t *p = m ? (const uint8_t *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
    if (m) CloseHandle(m);
    CloseHandle(h);
    if (!p) { printf("X\t%s\n", name); return; }
    qs_buf f = {p, (uint64_t)size.QuadPart};
    uint64_t t0 = GetTickCount64();
    qs_zip z;
    qs_rc rc = qs_zip_is(f) ? qs_zip_open(f, &z) : qs_carrier_open(f, 1, &z);
    if (rc != QS_RC_OK) { printf("E\t%s\t%d\n", name, (int)rc); UnmapViewOfFile(p); return; }
    printf("F\t%s\t%s\t%u\t%u\t%u\t%u\t%u\t%d\t%llu\t%u\t%llu\n", name, z.what, z.n, z.files, z.archives, z.unreadable, z.encrypted, (int)z.damaged, (unsigned long long)z.opaque, z.bytecode,
           (unsigned long long)(GetTickCount64() - t0));
    z.keep = 1;
    for (uint32_t i = 0; hash && i < z.n; i++) {
        uint8_t kind = z.e[i].kind, *b = NULL, d[32];
        uint64_t len = 0;
        z.e[i].kind = QS_ZK_FILE; /* read all of them */
        rc = qs_zip_extract(f, &z, i, &b, &len);
        printf("M\t%u\t%u\t%llu\t", i, kind, (unsigned long long)(rc == QS_RC_OK ? len : z.e[i].usize));
        if (rc == QS_RC_OK && qs_hash(QS_HASH_SHA256, b, len, d, sizeof d) == QS_RC_OK)
            for (int k = 0; k < 32; k++) printf("%02x", d[k]);
        else printf("-");
        printf("\t%.*s\n", (int)z.e[i].name_len, (const char *)qs_zip_name(f, &z, i));
        if (rc == QS_RC_OK) free(b);
    }
    qs_zip_free(&z);
    UnmapViewOfFile(p);
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 3) return fprintf(stderr, "usage: carriercheck list|hash FILE...\n"), 2;
    int hash = wcscmp(argv[1], L"hash") == 0;
    if (wcscmp(argv[2], L"-") == 0) { /* paths on standard input, UTF-8, one per line */
        static char line[8192];
        static wchar_t w[8192];
        while (fgets(line, sizeof line, stdin)) {
            line[strcspn(line, "\r\n")] = 0;
            if (*line && MultiByteToWideChar(CP_UTF8, 0, line, -1, w, 8192) > 0) one(w, hash), fflush(stdout);
        }
        return 0;
    }
    for (int i = 2; i < argc; i++) one(argv[i], hash);
    return 0;
}
