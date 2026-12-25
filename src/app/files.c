/* Which files a scan covers; contract: files.h. */
#include "files.h"
#include "qs/carrier.h"
#include "qs/macho.h"

#include <io.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void list_add(file_list *l, const wchar_t *p) {
    if (l->n == l->cap) {
        uint32_t nc = l->cap ? l->cap * 2 : 256;
        wchar_t **nv = (wchar_t **)realloc(l->v, (size_t)nc * sizeof *nv);
        if (nv == NULL) { l->oom = 1; return; }
        l->v = nv;
        uint32_t *nr = (uint32_t *)realloc(l->rel, (size_t)nc * sizeof *nr);
        if (nr == NULL) { l->oom = 1; return; }
        l->rel = nr;
        uint32_t *na = (uint32_t *)realloc(l->arc, (size_t)nc * sizeof *na);
        if (na == NULL) { l->oom = 1; return; }
        l->arc = na;
        char **nm = (char **)realloc(l->member, (size_t)nc * sizeof *nm);
        if (nm == NULL) { l->oom = 1; return; }
        l->member = nm;
        uint64_t *ns = (uint64_t *)realloc(l->size, (size_t)nc * sizeof *ns);
        if (ns == NULL) { l->oom = 1; return; }
        l->size = ns;
        uint64_t *no = (uint64_t *)realloc(l->open, (size_t)nc * sizeof *no);
        if (no == NULL) { l->oom = 1; return; }
        l->open = no;
        l->cap = nc;
    }
    wchar_t *c = _wcsdup(p);
    if (c == NULL) { l->oom = 1; return; }
    l->rel[l->n] = l->root, l->arc[l->n] = 0, l->member[l->n] = NULL, l->size[l->n] = l->open[l->n] = 0;
    l->v[l->n++] = c;
}

void list_free(file_list *l) {
    for (uint32_t i = 0; i < l->n; i++) free(l->v[i]), free(l->member[i]);
    free(l->v), free(l->rel), free(l->arc), free(l->member), free(l->size), free(l->open);
    l->v = NULL, l->rel = NULL, l->arc = NULL, l->member = NULL, l->size = l->open = NULL, l->n = l->cap = 0;
}

wchar_t *os_path(const wchar_t *p) {
    DWORD n = wcsncmp(p, L"\\\\?\\", 4) == 0 ? 0 : GetFullPathNameW(p, 0, NULL, NULL);
    if (n < 240) return _wcsdup(p);
    wchar_t *r = (wchar_t *)malloc(((size_t)n + 10) * sizeof *r);
    if (r == NULL) return NULL;
    int unc = (p[0] == L'\\' || p[0] == L'/') && (p[1] == L'\\' || p[1] == L'/');
    wcscpy_s(r, 10, unc ? L"\\\\?\\UNC\\" : L"\\\\?\\");
    size_t at = unc ? 6 : 4; /* \\server -> \\?\UNC\server: one of its two backslashes is overwritten below */
    DWORD got = GetFullPathNameW(p, n, r + at, NULL);
    if (got == 0 || got >= n) { free(r); return _wcsdup(p); }
    if (unc) memcpy(r, L"\\\\?\\UNC", 7 * sizeof *r);
    return r;
}

HANDLE open_for(const wchar_t *path, DWORD access, DWORD share, SECURITY_ATTRIBUTES *sa, DWORD how, DWORD flags) {
    wchar_t *p = os_path(path);
    HANDLE h = p ? CreateFileW(p, access, share, sa, how, flags, NULL) : INVALID_HANDLE_VALUE;
    DWORD e = GetLastError();
    free(p);
    SetLastError(e);
    return h;
}

static int cmp_name(const void *a, const void *b) { return _wcsicmp(*(wchar_t *const *)a, *(wchar_t *const *)b); }

static int one_of(const wchar_t *ext, const wchar_t *const *v, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (_wcsicmp(ext, v[i]) == 0) return 1;
    return 0;
}

int is_program(const wchar_t *ext) {
    static const wchar_t *const E[] = {L".exe", L".dll", L".sys", L".pyd", L".node", L".ocx", L".cpl", L".scr", L".drv", L".ax", L".acm", L".efi", L".com"};
    static const wchar_t *const K[] = {L".pem", L".crt", L".cer", L".der", L".key", L".pfx", L".p12", L".p7b", L".so", L".jks", L".jceks", /* SPEC D56, D64 */
                                       L".p7c", L".p7s", L".spc", L".csr", L".p10", L".pub", L".asc", L".gpg", L".pgp", L".ppk", L".kbx", L".jwk", L".jwks", L".ovpn", L".crl"}; /* D71 */
    return one_of(ext, E, _countof(E)) || one_of(ext, K, _countof(K));
}

/* Text, pictures, sound, documents and resource-only modules: not opened just to look at their first bytes. */
static int never_program(const wchar_t *ext) {
    static const wchar_t *const N[] = {
        L".txt", L".md", L".xml", L".json", L".html", L".htm", L".css", L".js", L".mjs", L".ts", L".map", L".yml", L".yaml", L".ini", L".inf", L".cfg", L".conf", L".log",
        L".csv", L".tsv", L".h", L".hpp", L".c", L".cc", L".cpp", L".cs", L".java", L".py", L".pyi", L".pyc", L".rb", L".go", L".rs", L".php", L".pl", L".pm", L".lua",
        L".sh", L".bat", L".cmd", L".ps1", L".psm1", L".psd1", L".vbs", L".sql", L".resx", L".props", L".targets", L".cmake", L".lib", L".pdb", L".obj", L".ilk", L".pch",
        L".png", L".jpg", L".jpeg", L".gif", L".bmp", L".ico", L".cur", L".svg", L".webp", L".tif", L".tiff", L".psd", L".ttf", L".otf", L".ttc", L".woff", L".woff2", L".fon",
        L".mp3", L".mp4", L".wav", L".avi", L".mkv", L".mov", L".wmv", L".wma", L".flac", L".ogg", L".m4a", L".webm",
        L".pdf", L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".odt", L".ods", L".rtf", L".epub", L".chm", L".hlp",
        L".mui", L".mun", L".winmd", L".nls", L".cat", L".manifest", L".mo", L".po", L".qm", L".pak", L".lnk", L".url", L".etl", L".evtx", L".mof", L".adml", L".admx"};
    return one_of(ext, N, _countof(N));
}

static uint32_t rd32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* Linux and macOS programs, SSH keys and many Windows programs have no telling extension: such files are known by their first bytes. */
static int known_start(const wchar_t *path) {
    unsigned char b[64], pe[4];
    DWORD got = 0;
    HANDLE h = open_for(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int yes = 0;
    if (GetFileType(h) == FILE_TYPE_DISK && ReadFile(h, b, sizeof b, &got, NULL) && got >= 4) {
        static const char *const M[] = {"\x7f" "ELF", "\xFE\xED\xFE\xED", "\xCE\xCE\xCE\xCE", "\xFE\xED\xFA\xCE", "\xFE\xED\xFA\xCF", "\xCE\xFA\xED\xFE", "\xCF\xFA\xED\xFE"};
        for (size_t i = 0; i < _countof(M); i++) yes |= memcmp(b, M[i], 4) == 0;
        yes |= memcmp(b, "\xCA\xFE\xBA\xBE", 4) == 0 && got >= 8 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] < 20; /* a universal macOS file; a Java class has a version there */
        yes |= got >= 11 && memcmp(b, "-----BEGIN ", 11) == 0;
        yes |= got >= 8 && memcmp(b, "ssh-", 4) == 0;
        if (got == sizeof b && b[0] == 'M' && b[1] == 'Z') {
            LARGE_INTEGER at;
            at.QuadPart = rd32le(b + 60);
            yes |= SetFilePointerEx(h, at, NULL, FILE_BEGIN) && ReadFile(h, pe, 4, &got, NULL) && got == 4 && memcmp(pe, "PE\0\0", 4) == 0;
        }
        if (got == sizeof b && b[0] == '#' && b[1] == '!') { /* a shell script that ends like a binary file: an archive is behind it */
            unsigned char t[512];
            LARGE_INTEGER size, at;
            if (GetFileSizeEx(h, &size) && size.QuadPart >= 100 << 10) {
                at.QuadPart = size.QuadPart - (LONGLONG)sizeof t;
                if (SetFilePointerEx(h, at, NULL, FILE_BEGIN) && ReadFile(h, t, sizeof t, &got, NULL) && got == sizeof t)
                    for (size_t i = 0; i < sizeof t; i++) yes |= t[i] < 8;
            }
        }
    }
    CloseHandle(h);
    return yes;
}

/* SPEC D58, D73. Files with these names are opened as archives when they start like one; so is any file named on the command line. */
int is_archive(const wchar_t *ext) {
    static const wchar_t *const ONE[] = {L".gz", L".xz", L".zst", L".bz2", L".lzma"}; /* one compressed file: mostly logs and documents */
    static const wchar_t *const HOLDS[] = {L".tar", L".ko", L".cpio"};
    if (one_of(ext, ONE, _countof(ONE))) { /* ".tar.gz", ".ko.xz", ".dll.gz": what it holds is told by the extension before */
        const wchar_t *s = ext;
        wchar_t in[16];
        while (s[-1] != L'.' && s[-1] != L'\\' && s[-1] != L'/' && s[-1] != L':' && ext - s < 12) s--; /* a path has a separator or drive in front of the name */
        if (s[-1] != L'.') return 0;
        wcsncpy_s(in, _countof(in), s - 1, (size_t)(ext - s) + 1);
        return one_of(in, HOLDS, _countof(HOLDS)) || is_program(in);
    }
    static const wchar_t *const A[] = {L".zip", L".jar", L".war", L".ear", L".aar", L".apk", L".whl", L".nupkg", L".vsix", L".msix", L".appx", L".xpi", L".msi", L".msp", L".msm", L".cab", L".tar", L".tgz", L".crate",
                                       L".7z", L".txz", L".tzst", L".tbz2", L".tbz", L".tlz", L".deb", L".udeb", L".ipk", L".rpm", L".conda", L".crx", L".cpio", L".msixbundle", L".appxbundle", L".snupkg", L".egg", L".pyz", L".pex"};
    return one_of(ext, A, _countof(A));
}

int has_members(const wchar_t *path, int archive) {
    static const struct { uint8_t n; const char *b; } M[] = {{3, "\x1F\x8B\x08"}, {4, "PK\3\4"}, {4, "MSCF"}, {4, "\xD0\xCF\x11\xE0"}, {4, "7z\xBC\xAF"}, {5, "\xFD" "7zXZ"}, {4, "\x28\xB5\x2F\xFD"}, {3, "BZh"},
                                                            {21, "!<arch>\ndebian-binary"}, {4, "\xED\xAB\xEE\xDB"}, {5, "07070"}, {4, "Cr24"}, {3, "\x5D\0\0"}};
    char b[QS_CARRIER_HEAD];
    DWORD got = 0;
    LARGE_INTEGER size = {0};
    HANDLE h = open_for(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BOOL ok = GetFileType(h) == FILE_TYPE_DISK && ReadFile(h, b, sizeof b, &got, NULL) && GetFileSizeEx(h, &size);
    CloseHandle(h);
    if (!ok || got < 21) return 0;
    if (qs_carrier_may((const uint8_t *)b, got, (uint64_t)size.QuadPart)) return 2;
    if (qs_macho_universal((const uint8_t *)b, got)) return 1;
    if (b[0] == '#' && b[1] == '!') return archive || (got >= 512 && size.QuadPart >= 100 << 10 && !memchr(b, 0, 512)); /* a long shell script may have an archive behind it */
    if (!archive) return 0;
    if (got >= 262 && memcmp(b + 257, "ustar", 5) == 0) return 1;
    if ((b[0] & 0xF0) == 0x50 && memcmp(b + 1, "\x2A\x4D\x18", 3) == 0) return 1; /* a skippable frame of Zstandard in front */
    for (size_t i = 0; i < _countof(M); i++)
        if (memcmp(b, M[i].b, M[i].n) == 0) return 1;
    return 0;
}

static wchar_t fold(wchar_t c) { /* LCMapStringEx, not CharLowerW: that one would bring in USER32.dll */
    wchar_t l;
    if (c == L'/') return L'\\';
    if (c < 0x80) return c >= L'A' && c <= L'Z' ? (wchar_t)(c + 32) : c;
    return LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, &c, 1, &l, 1, NULL, NULL, 0) == 1 ? l : c;
}

int glob_match(const wchar_t *p, const wchar_t *s) {
    const wchar_t *star = NULL, *back = NULL;
    while (*s) {
        if (*p == L'*') star = ++p, back = s;
        else if (*p == L'?' || (*p && fold(*p) == fold(*s))) p++, s++;
        else if (star) p = star, s = ++back;
        else return 0;
    }
    while (*p == L'*') p++;
    return *p == 0;
}

/* a pattern without a separator is a file or folder name; one with a separator is matched against the end of the path */
static int is_skipped(const file_list *l, const wchar_t *path, const wchar_t *name) {
    for (uint32_t i = 0; i < l->n_skip; i++) {
        const wchar_t *k = l->skip[i];
        if (!wcschr(k, L'\\') && !wcschr(k, L'/')) {
            if (glob_match(k, name)) return 1;
            continue;
        }
        if (glob_match(k, path)) return 1;
        for (const wchar_t *q = path; *q; q++)
            if ((*q == L'\\' || *q == L'/') && glob_match(k, q + 1)) return 1;
    }
    return 0;
}

#define CLOUD (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN)

static int wanted(file_list *l, const WIN32_FIND_DATAW *fd, const wchar_t *path) {
    const wchar_t *e = wcsrchr(fd->cFileName, L'.');
    if (l->reports) return e && _wcsicmp(e, L".json") == 0;
    if (e && l->no_archives && is_archive(e)) { l->archives_out++; return 0; }
    /* key files that are known by their whole name (SPEC D71) */
    int keys = _wcsicmp(fd->cFileName, L"authorized_keys") == 0 || _wcsicmp(fd->cFileName, L"known_hosts") == 0 || glob_match(L"wg*.conf", fd->cFileName) || glob_match(L"*jwks*.json", fd->cFileName);
    int named = keys || (e && (is_program(e) || is_archive(e)));
    if (!named && e && never_program(e) && !(_wcsicmp(e, L".sh") == 0 && (fd->nFileSizeHigh || fd->nFileSizeLow >= 1u << 20))) return 0; /* Miniconda and others: a program behind a script */
    if (!fd->nFileSizeLow && !fd->nFileSizeHigh) { l->empty += (uint32_t)named; return 0; } /* nothing in it to read */
    if (fd->dwFileAttributes & CLOUD) { l->online += (uint32_t)named; return 0; }
    return named || known_start(path);
}

void list_dir(file_list *l, const wchar_t *dir, int depth) {
    size_t n = wcslen(dir);
    while (n > 0 && (dir[n - 1] == L'\\' || dir[n - 1] == L'/')) n--;
    size_t cap = n + 3 + MAX_PATH;
    wchar_t *p = (wchar_t *)malloc(cap * sizeof *p);
    if (p == NULL) { l->oom = 1; return; }
    if (depth == 0) l->root = (uint32_t)n + 1;
    swprintf(p, cap, L"%.*s\\*", (int)n, dir);
    WIN32_FIND_DATAW fd = {0};
    wchar_t *q = os_path(p);
    HANDLE h = depth > 64 || q == NULL ? INVALID_HANDLE_VALUE : FindFirstFileW(q, &fd);
    free(q);
    if (h == INVALID_HANDLE_VALUE) {
        l->unread_dirs++;
        free(p);
        return;
    }
    file_list files = {0}, subs = {0};
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        swprintf(p, cap, L"%.*s\\%s", (int)n, dir, fd.cFileName);
        if (is_skipped(l, p, fd.cFileName)) { l->excluded++; continue; }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) list_add(&subs, p);
        } else if (wanted(l, &fd, p)) list_add(&files, p);
    } while (FindNextFileW(h, &fd));
    if (GetLastError() != ERROR_NO_MORE_FILES) l->unread_dirs++;
    FindClose(h);
    free(p);
    if (files.n) qsort(files.v, files.n, sizeof *files.v, cmp_name);
    if (subs.n) qsort(subs.v, subs.n, sizeof *subs.v, cmp_name);
    for (uint32_t i = 0; i < files.n; i++) list_add(l, files.v[i]);
    for (uint32_t i = 0; i < subs.n; i++) list_dir(l, subs.v[i], depth + 1);
    l->oom |= files.oom | subs.oom;
    list_free(&files), list_free(&subs);
    if (depth == 0) l->root = 0;
}

const char *list_arg(file_list *l, wchar_t *arg) {
    size_t n = wcslen(arg);
    /* "C:\My Folder\" : the C runtime reads \" as a quotation mark that belongs to the name */
    wchar_t *quote = wcschr(arg, L'"');
    if (quote && quote == arg + n - 1 && n > 1) *quote = 0, n--;
    else if (quote) return "a path in quotation marks must not end with a backslash: write \"C:\\My Folder\", not \"C:\\My Folder\\\"";
    wchar_t *last = arg;
    for (wchar_t *c = arg; *c; c++)
        if (*c == L'\\' || *c == L'/' || (*c == L':' && c == arg + 1)) last = c + 1;
    if (wcspbrk(last, L"*?")) {
        WIN32_FIND_DATAW fd = {0};
        wchar_t *q = os_path(arg);
        HANDLE h = q ? FindFirstFileW(q, &fd) : INVALID_HANDLE_VALUE;
        free(q);
        if (h == INVALID_HANDLE_VALUE) { list_add(l, arg); return NULL; } /* reported as NOT_FOUND */
        file_list m = {0};
        size_t cap = n + MAX_PATH + 2;
        wchar_t *p = (wchar_t *)malloc(cap * sizeof *p);
        do {
            if (!p || (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            swprintf(p, cap, L"%.*s%s", (int)(last - arg), arg, fd.cFileName);
            if (is_skipped(l, p, fd.cFileName)) l->excluded++;
            else list_add(&m, p);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        l->oom |= m.oom | !p;
        free(p);
        if (m.n) qsort(m.v, m.n, sizeof *m.v, cmp_name);
        if (!m.n) list_add(l, arg);
        for (uint32_t i = 0; i < m.n; i++) list_add(l, m.v[i]);
        list_free(&m);
        return NULL;
    }
    wchar_t *q = os_path(arg);
    DWORD a = q ? GetFileAttributesW(q) : INVALID_FILE_ATTRIBUTES;
    free(q);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) list_dir(l, arg, 0);
    else list_add(l, arg);
    return NULL;
}

const char *list_from(file_list *l, const wchar_t *file) {
    HANDLE h = wcscmp(file, L"-") == 0 ? GetStdHandle(STD_INPUT_HANDLE) : open_for(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0);
    if (h == INVALID_HANDLE_VALUE || h == NULL) return "cannot be read";
    char *b = NULL;
    size_t n = 0, cap = 0;
    const char *why = NULL;
    for (;;) {
        if (n + 65536 > cap) {
            char *nb = cap > (64u << 20) ? NULL : (char *)realloc(b, cap = cap ? cap * 2 : 1 << 17);
            if (!nb) { why = "is too large"; break; }
            b = nb;
        }
        DWORD got = 0;
        if (!ReadFile(h, b + n, 65535, &got, NULL) && GetLastError() != ERROR_BROKEN_PIPE) { why = "cannot be read"; break; }
        if (!got) break;
        n += got;
    }
    if (wcscmp(file, L"-") != 0) CloseHandle(h);
    if (!why && memchr(b, 0, n)) why = "is not a UTF-8 text file (in PowerShell use: Out-File -Encoding utf8)";
    size_t at = !why && n >= 3 && memcmp(b, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0;
    wchar_t w[PATH_CAP];
    while (!why && at < n) {
        size_t e = at;
        while (e < n && b[e] != '\n') e++;
        size_t k = e;
        while (k > at && (b[k - 1] == '\r' || b[k - 1] == ' ' || b[k - 1] == '\t')) k--;
        if (k > at) {
            int m = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, b + at, (int)(k - at), w, PATH_CAP - 1);
            if (m <= 0) { why = "has a line that is not UTF-8 or is too long"; break; }
            w[m] = 0;
            why = list_arg(l, w);
        }
        at = e + 1;
    }
    free(b);
    return why;
}
