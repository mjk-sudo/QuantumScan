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
    char b[24];
    int n = snprintf(b, sizeof b, "%llu", (unsigned long long)v);
    pre_value(j);
    put(j, b, (size_t)n);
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
