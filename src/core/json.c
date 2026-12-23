/* T6: deterministic JSON writer (see json.h). */
#include "qs/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void qs_json_init(qs_json *j, size_t max, int pretty) {
    memset(j, 0, sizeof *j);
    j->max = max ? max : (size_t)256 << 20;
    j->pretty = pretty;
}

void qs_json_free(qs_json *j) {
    if (j == NULL) return;
    free(j->buf);
    memset(j, 0, sizeof *j);
}

static void put(qs_json *j, const char *s, size_t n) {
    if (j->err) return;
    if (n > j->max || j->len > j->max - n) { j->err = QS_RC_TOO_LARGE; return; }
    if (j->len + n + 1 > j->cap) {
        size_t nc = j->cap ? j->cap : 4096;
        while (nc < j->len + n + 1) nc *= 2;
        char *q = (char *)realloc(j->buf, nc);
        if (q == NULL) { j->err = QS_RC_NO_MEMORY; return; }
        j->buf = q;
        j->cap = nc;
    }
    memcpy(j->buf + j->len, s, n);
    j->len += n;
    j->buf[j->len] = '\0';
}

static void indent(qs_json *j) {
    if (!j->pretty) return;
    put(j, "\n", 1);
    for (int i = 0; i < j->depth; i++) put(j, "  ", 2);
}

/* called before any value or key */
static void pre_value(qs_json *j) {
    if (j->after_key) { j->after_key = 0; return; }
    if (j->depth > 0) {
        if (j->need_comma[j->depth]) put(j, ",", 1);
        j->need_comma[j->depth] = 1;
        indent(j);
    }
}

static void open_(qs_json *j, char c) {
    pre_value(j);
    if (j->depth >= QS_JSON_MAX_DEPTH) { if (!j->err) j->err = QS_RC_TOO_LARGE; return; }
    put(j, &c, 1);
    j->depth++;
    j->need_comma[j->depth] = 0;
    j->open_char[j->depth] = c;
}

static void close_(qs_json *j, char c) {
    if (j->depth <= 0 || j->after_key || j->open_char[j->depth] != (c == '}' ? '{' : '[')) {
        if (!j->err) j->err = QS_RC_BAD_ARG;
        return;
    }
    int had = j->need_comma[j->depth];
    j->depth--;
    if (had) indent(j);
    put(j, &c, 1);
}

void qs_json_obj_begin(qs_json *j) { open_(j, '{'); }
void qs_json_obj_end(qs_json *j) { close_(j, '}'); }
void qs_json_arr_begin(qs_json *j) { open_(j, '['); }
void qs_json_arr_end(qs_json *j) { close_(j, ']'); }

static void str_raw(qs_json *j, const char *s, size_t n) {
    static const char hx[] = "0123456789abcdef";
    put(j, "\"", 1);
    size_t run = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') { run++; continue; }
        put(j, s + i - run, run);
        run = 0;
        if (c == '"') put(j, "\\\"", 2);
        else if (c == '\\') put(j, "\\\\", 2);
        else {
            char e[6] = {'\\', 'u', '0', '0', hx[c >> 4], hx[c & 15]};
            put(j, e, 6);
        }
    }
    put(j, s + n - run, run);
    put(j, "\"", 1);
}

uint32_t qs_utf8_next(const uint8_t *s, size_t n, uint32_t *cp) {
    static const uint32_t low[5] = {0, 0, 0x80, 0x800, 0x10000}; /* shorter forms exist below these */
    if (n == 0) return 0;
    uint32_t c = s[0], k = c < 0x80 ? 1 : c < 0xC0 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF8 ? 4 : 0;
    if (k == 0 || k > n) return 0;
    if (k > 1) c &= 0x7Fu >> k;
    for (uint32_t i = 1; i < k; i++) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        c = c << 6 | (s[i] & 0x3Fu);
    }
    if (c < low[k] || c > 0x10FFFF || (c >= 0xD800 && c < 0xE000)) return 0;
    *cp = c;
    return k;
}

size_t qs_utf16_escape(uint32_t cp, char out[12]) {
    static const char hx[] = "0123456789abcdef";
    uint32_t u[2] = {cp, 0}, n = 1;
    if (cp >= 0x10000) u[0] = 0xD800 + ((cp - 0x10000) >> 10), u[1] = 0xDC00 + ((cp - 0x10000) & 0x3FF), n = 2;
    for (uint32_t i = 0; i < n; i++) {
        char *o = out + 6 * i;
        o[0] = '\\', o[1] = 'u', o[2] = hx[u[i] >> 12], o[3] = hx[u[i] >> 8 & 15], o[4] = hx[u[i] >> 4 & 15], o[5] = hx[u[i] & 15];
    }
    return 6 * (size_t)n;
}

void qs_json_utf8(qs_json *j, const char *s) {
    size_t n = s ? strlen(s) : 0;
    uint32_t c, k;
    for (size_t i = 0; i < n; i += k)
        if ((k = qs_utf8_next((const uint8_t *)s + i, n - i, &c)) == 0) { qs_json_str(j, s); return; }
    if (s == NULL) { qs_json_str(j, s); return; }
    pre_value(j);
    put(j, "\"", 1);
    for (size_t i = 0; i < n; i += k) {
        char e[12];
        k = qs_utf8_next((const uint8_t *)s + i, n - i, &c);
        if (c == '"' || c == '\\') e[0] = '\\', e[1] = (char)c, put(j, e, 2);
        else if (c >= 0x20 && c < 0x7F) put(j, s + i, 1);
        else put(j, e, qs_utf16_escape(c, e));
    }
    put(j, "\"", 1);
}

void qs_json_key(qs_json *j, const char *k) {
    pre_value(j);
    str_raw(j, k, strlen(k));
    put(j, j->pretty ? ": " : ":", j->pretty ? 2 : 1);
    j->after_key = 1;
}

void qs_json_strn(qs_json *j, const char *s, size_t n) {
    pre_value(j);
    str_raw(j, s, n);
}

void qs_json_str(qs_json *j, const char *s) {
    if (s == NULL) { qs_json_null(j); return; }
    qs_json_strn(j, s, strlen(s));
}

void qs_json_u64(qs_json *j, uint64_t v) {
    char b[20]; /* a report holds thousands of numbers: snprintf took most of the fuzzer's time */
    size_t at = sizeof b;
    do b[--at] = (char)('0' + v % 10); while (v /= 10);
    pre_value(j);
    put(j, b + at, sizeof b - at);
}

void qs_json_i64(qs_json *j, int64_t v) {
    char b[24];
    int n = snprintf(b, sizeof b, "%lld", (long long)v);
    pre_value(j);
    put(j, b, (size_t)n);
}

void qs_json_bool(qs_json *j, int v) {
    pre_value(j);
    put(j, v ? "true" : "false", v ? 4 : 5);
}

void qs_json_null(qs_json *j) {
    pre_value(j);
    put(j, "null", 4);
}

void qs_json_hex(qs_json *j, const uint8_t *p, size_t n) {
    static const char hx[] = "0123456789abcdef";
    pre_value(j);
    put(j, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        char e[2] = {hx[p[i] >> 4], hx[p[i] & 15]};
        put(j, e, 2);
    }
    put(j, "\"", 1);
}

void qs_json_raw(qs_json *j, const char *s, size_t n) {
    pre_value(j);
    put(j, s, n);
}

void qs_json_kstr(qs_json *j, const char *k, const char *s) { qs_json_key(j, k); qs_json_str(j, s); }
void qs_json_ku64(qs_json *j, const char *k, uint64_t v) { qs_json_key(j, k); qs_json_u64(j, v); }
void qs_json_kbool(qs_json *j, const char *k, int v) { qs_json_key(j, k); qs_json_bool(j, v); }
void qs_json_khex(qs_json *j, const char *k, const uint8_t *p, size_t n) { qs_json_key(j, k); qs_json_hex(j, p, n); }

qs_rc qs_json_finish(qs_json *j) {
    if (!j->err && (j->depth != 0 || j->after_key)) j->err = QS_RC_BAD_ARG;
    if (!j->err) put(j, j->pretty ? "\n" : "", j->pretty ? 1 : 0);
    if (!j->err && j->buf == NULL) put(j, "", 0);
    return j->err;
}
