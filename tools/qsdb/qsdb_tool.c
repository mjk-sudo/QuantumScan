/* qsdb-tool: build, sign, verify and inspect QuantumScan signature DBs (SPEC §7, T9).
 *
 *   qsdb-tool keygen [NAME]                      -> %LOCALAPPDATA%\QuantumScan\keys\NAME-DEV-ONLY.{key,pub}
 *   qsdb-tool keygen NAME --out DIR              -> DIR\NAME.{key,pub}, a release key (docs/RELEASE.md)
 *   qsdb-tool build MANIFEST.tsv OUT --version N [--created UNIX] [--days D]
 *   qsdb-tool sign IN OUT KEYFILE SIGNER
 *   qsdb-tool verify DB PUBFILE SIGNER [--now UNIX] [--last-seen N]
 *   qsdb-tool inspect DB PUBFILE SIGNER [--now UNIX]
 *   qsdb-tool pubkey-header PUBFILE SIGNER OUT.h
 *
 * Manifest: UTF-8 text, one entry per line, 7 TAB-separated fields, '#' comments:
 *   id  kind(ansi|utf16le|oid|oidval|hex|imm)  algorithm  strength  flags(whole|-)  value  source
 *   imm: decimal value of an instruction immediate operand, stored as 8 bytes little-endian
 * The private key never leaves the key file and is wiped from memory after use.
 * Exit codes: 0 ok, 1 usage, 2 I/O or build error, 3 DB refused.
 */
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

#include "qs/ecdsa.h"
#include "qs/model.h"
#include "qs/sigdb.h"

#define EXIT_USAGE 1
#define EXIT_IO 2
#define EXIT_REFUSED 3

static int usage(void) {
    fputs("usage:\n"
          "  qsdb-tool keygen [NAME]          (DEV-ONLY key)\n"
          "  qsdb-tool keygen NAME --out DIR  (release key)\n"
          "  qsdb-tool build MANIFEST.tsv OUT --version N [--created UNIX] [--days D]\n"
          "  qsdb-tool sign IN OUT KEYFILE SIGNER\n"
          "  qsdb-tool verify DB PUBFILE SIGNER [--now UNIX] [--last-seen N]\n"
          "  qsdb-tool inspect DB PUBFILE SIGNER [--now UNIX]\n"
          "  qsdb-tool pubkey-header PUBFILE SIGNER OUT.h\n",
          stderr);
    return EXIT_USAGE;
}

static uint8_t *read_file(const wchar_t *path, uint64_t *len, uint64_t max) {
    FILE *f = _wfopen(path, L"rb");
    if (f == NULL) return NULL;
    uint8_t *buf = NULL;
    if (_fseeki64(f, 0, SEEK_END) == 0) {
        long long n = _ftelli64(f);
        if (n >= 0 && (uint64_t)n <= max && _fseeki64(f, 0, SEEK_SET) == 0) {
            buf = (uint8_t *)malloc((size_t)n + 1);
            if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n) {
                buf[n] = 0;
                *len = (uint64_t)n;
            } else {
                free(buf);
                buf = NULL;
            }
        }
    }
    fclose(f);
    return buf;
}

/* exclusive create: never overwrites */
static int write_file(const wchar_t *path, const void *p, size_t n, int exclusive) {
    FILE *f = _wfopen(path, exclusive ? L"wbx" : L"wb");
    if (f == NULL) return -1;
    int ok = fwrite(p, 1, n, f) == n;
    ok &= fclose(f) == 0;
    return ok ? 0 : -1;
}

static int parse_u64(const wchar_t *s, uint64_t *v) {
    if (s == NULL || *s == 0) return -1;
    uint64_t x = 0;
    for (; *s; s++) {
        if (*s < L'0' || *s > L'9' || x > (UINT64_MAX - 9) / 10) return -1;
        x = x * 10 + (uint64_t)(*s - L'0');
    }
    *v = x;
    return 0;
}

static const wchar_t *opt(int argc, wchar_t **argv, int from, const wchar_t *name) {
    for (int i = from; i + 1 < argc; i++)
        if (wcscmp(argv[i], name) == 0) return argv[i + 1];
    return NULL;
}

static int to_utf8(const wchar_t *w, char *out, int cap) {
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, out, cap, NULL, NULL);
    return n > 0 ? 0 : -1;
}

/* ---- keygen ---- */
static int cmd_keygen(int argc, wchar_t **argv) {
    const wchar_t *name = argc > 2 ? argv[2] : L"qsdb-signing";
    for (const wchar_t *c = name; *c; c++)
        if (!iswalnum(*c) && *c != L'-' && *c != L'_') {
            fputs("keygen: NAME may contain only letters, digits, '-' and '_'\n", stderr);
            return EXIT_USAGE;
        }
    const wchar_t *rel = opt(argc, argv, 3, L"--out"); /* release key: the owner picks the (offline) folder */
    if (argc > 3 && (rel == NULL || argc != 5)) return usage();
    wchar_t dir[MAX_PATH], kpath[MAX_PATH], ppath[MAX_PATH];
    int bad = 0;
    if (rel) {
        bad |= swprintf(kpath, MAX_PATH, L"%s\\%s.key", rel, name) < 0;
        bad |= swprintf(ppath, MAX_PATH, L"%s\\%s.pub", rel, name) < 0;
    } else {
        PWSTR base = NULL;
        if (FAILED(SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, NULL, &base))) return EXIT_IO;
        bad |= swprintf(dir, MAX_PATH, L"%s\\QuantumScan", base) < 0;
        CreateDirectoryW(dir, NULL);
        bad |= swprintf(dir, MAX_PATH, L"%s\\QuantumScan\\keys", base) < 0;
        CreateDirectoryW(dir, NULL);
        bad |= swprintf(kpath, MAX_PATH, L"%s\\%s-DEV-ONLY.key", dir, name) < 0;
        bad |= swprintf(ppath, MAX_PATH, L"%s\\%s-DEV-ONLY.pub", dir, name) < 0;
        CoTaskMemFree(base);
    }
    if (bad) return EXIT_IO;
    uint8_t priv[QS_P384_PRIV_BLOB], pub[QS_P384_PUB_BLOB];
    if (qs_p384_generate(priv, pub) != QS_RC_OK) {
        fputs("keygen: CNG key generation failed\n", stderr);
        return EXIT_IO;
    }
    int rc = EXIT_IO;
    if (write_file(kpath, priv, sizeof priv, 1) != 0) {
        fwprintf(stderr, L"keygen: cannot create %s (already exists?)\n", kpath);
    } else if (write_file(ppath, pub, sizeof pub, 1) != 0) {
        fwprintf(stderr, L"keygen: cannot create %s\n", ppath);
    } else {
        wprintf(L"private key: %s\npublic key:  %s\n(%s: never commit or ship the .key file)\n", kpath, ppath,
                rel ? L"RELEASE KEY, keep it offline with a backup" : L"DEV ONLY");
        rc = 0;
    }
    SecureZeroMemory(priv, sizeof priv);
    return rc;
}

/* ---- build ---- */
static int lookup(const char *s, const char *(*name_fn)(uint32_t), uint32_t lo, uint32_t hi) {
    for (uint32_t v = lo; v < hi; v++) {
        const char *n = name_fn(v);
        if (n && strcmp(n, s) == 0) return (int)v;
    }
    return -1;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int cmd_build(int argc, wchar_t **argv) {
    if (argc < 4) return usage();
    uint64_t version = 0, created = (uint64_t)time(NULL), days = 30;
    if (parse_u64(opt(argc, argv, 4, L"--version"), &version) != 0) {
        fputs("build: --version N is required\n", stderr);
        return EXIT_USAGE;
    }
    const wchar_t *c = opt(argc, argv, 4, L"--created"), *d = opt(argc, argv, 4, L"--days");
    if ((c && parse_u64(c, &created)) || (d && (parse_u64(d, &days) || days == 0 || days > 3650))) return usage();
    uint64_t len = 0;
    char *text = (char *)read_file(argv[2], &len, 4u * 1024 * 1024);
    if (text == NULL) {
        fwprintf(stderr, L"build: cannot read %s\n", argv[2]);
        return EXIT_IO;
    }
    qs_db_builder b;
    qs_dbb_init(&b, version, created, created + days * 86400u);
    int lineno = 0, entries = 0, err = 0;
    for (char *line = text; line && !err;) {
        char *next = strchr(line, '\n');
        if (next) *next++ = 0;
        lineno++;
        size_t ll = strlen(line);
        if (ll && line[ll - 1] == '\r') line[--ll] = 0;
        if (ll == 0 || line[0] == '#') { line = next; continue; }
        char *f[7];
        int nf = 0;
        for (char *p = line; nf < 7;) {
            f[nf++] = p;
            char *t = strchr(p, '\t');
            if (!t) break;
            *t = 0;
            p = t + 1;
        }
        char *extra = nf == 7 ? strchr(f[6], '\t') : NULL;
        if (nf != 7 || extra) { fprintf(stderr, "build: line %d: need exactly 7 TAB-separated fields\n", lineno); err = 1; break; }
        char *endp;
        unsigned long id = strtoul(f[0], &endp, 10);
        int alg = lookup(f[2], qs_algorithm_name, 1, QS_ALG_COUNT_);
        int str = lookup(f[3], qs_strength_name, QS_STR_WEAK, QS_STR_STRONG + 1);
        int whole = strcmp(f[4], "whole") == 0;
        if (*endp || !*f[0] || alg < 0 || str < 0 || (!whole && strcmp(f[4], "-") != 0) || !*f[6] ||
            strlen(f[6]) > 1000) {
            fprintf(stderr, "build: line %d: bad id, algorithm, strength, flags or source\n", lineno);
            err = 1;
            break;
        }
        uint8_t pat[QS_SCAN_MAX_PATTERN_LEN];
        size_t pl = 0;
        int kind;
        if (strcmp(f[1], "ansi") == 0 || strcmp(f[1], "utf16le") == 0 || strcmp(f[1], "clrtype") == 0 || strcmp(f[1], "symbol") == 0) {
            kind = f[1][0] == 'a' ? QS_PK_ANSI : f[1][0] == 'c' ? QS_PK_CLR_TYPE : f[1][0] == 's' ? QS_PK_SYMBOL : QS_PK_UTF16LE;
            for (const char *p = f[5]; *p && !err; p++) {
                if (*p < 0x20 || *p > 0x7E || pl + 2 > sizeof pat) err = 1;
                else {
                    pat[pl++] = (uint8_t)*p;
                    if (kind == QS_PK_UTF16LE) pat[pl++] = 0;
                }
            }
        } else if (strcmp(f[1], "oid") == 0) {
            kind = QS_PK_OID_DER;
            pl = qs_oid_der(f[5], pat, sizeof pat);
        } else if (strcmp(f[1], "oidval") == 0) {
            /* the same encoder as "oid", minus the 2-byte tag and short-form length */
            kind = QS_PK_OID_VALUE;
            uint8_t der[QS_SCAN_MAX_PATTERN_LEN];
            size_t dl = qs_oid_der(f[5], der, sizeof der);
            if (dl < 3 || der[1] >= 0x80 || der[1] != dl - 2) err = 1;
            else {
                pl = dl - 2;
                memcpy(pat, der + 2, pl);
            }
        } else if (strcmp(f[1], "hex") == 0 || strcmp(f[1], "num") == 0) {
            kind = f[1][0] == 'n' ? QS_PK_NUMBER : QS_PK_BYTES;
            size_t hl = strlen(f[5]);
            if (hl % 2 || hl / 2 > sizeof pat) err = 1;
            for (size_t i = 0; i + 1 < hl && !err; i += 2) {
                int hi = hexval(f[5][i]), lo = hexval(f[5][i + 1]);
                if (hi < 0 || lo < 0) err = 1;
                else pat[pl++] = (uint8_t)(hi << 4 | lo);
            }
        } else if (strcmp(f[1], "imm") == 0) {
            kind = QS_PK_IMMEDIATE;
            char *ie = NULL;
            unsigned long long v = _strtoui64(f[5], &ie, 10);
            if (!*f[5] || *ie || f[5][0] == '-') err = 1;
            for (int i = 0; i < 8; i++) pat[pl++] = (uint8_t)(v >> (8 * i));
        } else {
            kind = 0;
        }
        if (err || kind == 0 || pl == 0) {
            fprintf(stderr, "build: line %d: bad kind or value\n", lineno);
            err = 1;
            break;
        }
        qs_dbb_pattern(&b, (uint32_t)id, (uint8_t)kind, (uint8_t)str, (uint8_t)alg, whole ? QS_PATF_WHOLE_STRING : 0, pat,
                       (uint16_t)pl, f[6], (uint16_t)strlen(f[6]));
        entries++;
        line = next;
    }
    free(text);
    int rc = EXIT_IO;
    if (!err && qs_dbb_seal(&b) == QS_RC_OK) {
        if (write_file(argv[3], b.buf, (size_t)b.len, 0) == 0) {
            printf("built %d entries, %llu bytes (unsigned; run 'sign' next)\n", entries, (unsigned long long)b.len);
            rc = 0;
        }
    }
    qs_dbb_free(&b);
    return rc;
}

/* ---- sign ---- */
static int cmd_sign(int argc, wchar_t **argv) {
    if (argc != 6) return usage();
    char signer[QS_SIGDB_MAX_SIGNER + 1];
    if (to_utf8(argv[5], signer, sizeof signer) != 0 || !*signer) return usage();
    uint64_t len = 0, klen = 0;
    uint8_t *in = read_file(argv[2], &len, QS_SIGDB_MAX_PAYLOAD + QS_SIGDB_HEADER);
    uint8_t *key = read_file(argv[4], &klen, QS_P384_PRIV_BLOB);
    int rc = EXIT_IO;
    if (in == NULL || key == NULL || klen != QS_P384_PRIV_BLOB || !qs_p384_priv_blob_ok(key) || len < QS_SIGDB_HEADER) {
        fputs("sign: cannot read the unsigned DB or a P-384 private key blob\n", stderr);
    } else {
        uint64_t plen;
        memcpy(&plen, in + 40, 8);
        if (QS_SIGDB_HEADER + plen != len) {
            fputs("sign: input is not an unsigned, sealed DB (size mismatch)\n", stderr);
        } else {
            qs_db_builder b = {in, len, len, 0};
            qs_dbb_sig_count(&b, 1);
            if (qs_dbb_sign_p384(&b, key, signer) == QS_RC_OK && write_file(argv[3], b.buf, (size_t)b.len, 0) == 0) {
                printf("signed by '%s': %llu bytes\n", signer, (unsigned long long)b.len);
                rc = 0;
            }
            in = b.buf; /* may have moved */
        }
    }
    if (key) SecureZeroMemory(key, (size_t)klen);
    free(key);
    free(in);
    return rc;
}

/* ---- verify / inspect ---- */
static int load_db(int argc, wchar_t **argv, qs_sigdb *db) {
    char signer[QS_SIGDB_MAX_SIGNER + 1];
    if (to_utf8(argv[4], signer, sizeof signer) != 0) return usage();
    uint64_t now = (uint64_t)time(NULL), last = 0, len = 0, plen = 0;
    const wchar_t *n = opt(argc, argv, 5, L"--now"), *l = opt(argc, argv, 5, L"--last-seen");
    if ((n && parse_u64(n, &now)) || (l && parse_u64(l, &last))) return usage();
    uint8_t *data = read_file(argv[2], &len, QS_SIGDB_MAX_PAYLOAD + 64 * 1024);
    uint8_t *pub = read_file(argv[3], &plen, QS_P384_PUB_BLOB);
    int rc = EXIT_IO;
    if (data == NULL || pub == NULL || plen != QS_P384_PUB_BLOB || !qs_p384_pub_blob_ok(pub)) {
        fputs("cannot read the DB or a P-384 public key blob\n", stderr);
    } else {
        qs_trusted_key k = {QS_SIGALG_ECDSA_P384_SHA384, signer, {0}};
        memcpy(k.pub, pub, QS_P384_PUB_BLOB);
        qs_sigdb_rc r = qs_sigdb_load(data, len, &k, 1, now, last, db);
        if (r == QS_DB_OK) {
            printf("DB OK: version %llu, %u entries, signer '%s', expires %llu (unix)\n",
                   (unsigned long long)db->db_version, db->n, db->signer, (unsigned long long)db->expiry);
            rc = 0;
        } else {
            printf("DB REFUSED: %s\n", qs_sigdb_rc_name(r));
            rc = EXIT_REFUSED;
        }
    }
    free(data);
    free(pub);
    return rc;
}

static int cmd_verify(int argc, wchar_t **argv) {
    if (argc < 5) return usage();
    qs_sigdb db;
    int rc = load_db(argc, argv, &db);
    if (rc == 0) {
        printf("sha256 ");
        for (int i = 0; i < 32; i++) printf("%02x", db.file_sha256[i]);
        printf("\n");
    }
    qs_sigdb_free(&db);
    return rc;
}

static int cmd_inspect(int argc, wchar_t **argv) {
    if (argc < 5) return usage();
    qs_sigdb db;
    int rc = load_db(argc, argv, &db);
    for (uint32_t i = 0; rc == 0 && i < db.n; i++) {
        const qs_db_entry *e = &db.entries[i];
        printf("%5u %-7s %-14s %-8s %-5s ", e->id, qs_pat_kind_name(e->kind), qs_algorithm_name(e->algorithm),
               qs_strength_name(e->strength), (e->flags & QS_PATF_WHOLE_STRING) ? "whole" : "-");
        if (e->kind == QS_PK_ANSI || e->kind == QS_PK_UTF16LE) {
            putchar('"');
            for (uint32_t j = 0; j < e->pattern_len; j += e->kind == QS_PK_UTF16LE ? 2 : 1) putchar(e->pattern[j]);
            putchar('"');
        } else {
            for (uint32_t j = 0; j < e->pattern_len; j++) printf("%02X", e->pattern[j]);
        }
        printf("  [%.*s]\n", (int)e->source_len, e->source);
    }
    qs_sigdb_free(&db);
    return rc;
}

/* ---- pubkey-header: generated C header containing ONLY the public key ---- */
static int cmd_pubkey_header(int argc, wchar_t **argv) {
    if (argc != 5) return usage();
    char signer[QS_SIGDB_MAX_SIGNER + 1];
    if (to_utf8(argv[3], signer, sizeof signer) != 0 || !*signer) return usage();
    for (const char *c = signer; *c; c++)
        if (*c < 0x20 || *c > 0x7E || *c == '"' || *c == '\\') return usage();
    uint64_t plen = 0;
    uint8_t *pub = read_file(argv[2], &plen, QS_P384_PUB_BLOB);
    if (pub == NULL || plen != QS_P384_PUB_BLOB || !qs_p384_pub_blob_ok(pub)) {
        free(pub);
        fputs("pubkey-header: not a P-384 public key blob (a private key is refused)\n", stderr);
        return EXIT_IO;
    }
    char out[2048];
    int n = snprintf(out, sizeof out,
                     "/* Generated by qsdb-tool pubkey-header. PUBLIC key only (BCRYPT_ECCPUBLIC_BLOB, P-384). */\n"
                     "#pragma once\n#define QS_DB_SIGNER \"%s\"\nstatic const unsigned char QS_DB_PUBKEY[%u] = {",
                     signer, QS_P384_PUB_BLOB);
    for (uint32_t i = 0; i < QS_P384_PUB_BLOB && n > 0 && n < (int)sizeof out - 16; i++)
        n += snprintf(out + n, sizeof out - (size_t)n, "%s0x%02X", i % 12 ? ", " : (i ? ",\n    " : "\n    "), pub[i]);
    n += snprintf(out + n, sizeof out - (size_t)n, "};\n");
    free(pub);
    return write_file(argv[4], out, (size_t)n, 0) == 0 ? 0 : EXIT_IO;
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) return usage();
    if (wcscmp(argv[1], L"keygen") == 0) return cmd_keygen(argc, argv);
    if (wcscmp(argv[1], L"build") == 0) return cmd_build(argc, argv);
    if (wcscmp(argv[1], L"sign") == 0) return cmd_sign(argc, argv);
    if (wcscmp(argv[1], L"verify") == 0) return cmd_verify(argc, argv);
    if (wcscmp(argv[1], L"inspect") == 0) return cmd_inspect(argc, argv);
    if (wcscmp(argv[1], L"pubkey-header") == 0) return cmd_pubkey_header(argc, argv);
    return usage();
}
