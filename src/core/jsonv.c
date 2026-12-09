/* Strict bounded JSON reader for untrusted text. See jsonv.h. */
#include "qs/jsonv.h"

#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 64
#define MAX_KEYS 256u

typedef struct P {
    qs_jv *d;
    size_t i;
    uint32_t max_nodes;
} P;

static void ws(P *p) {
    while (p->i < p->d->len) {
        char c = p->d->text[p->i];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
        p->i++;
    }
}

static int new_node(P *p, uint32_t *idx) {
    qs_jv *d = p->d;
    if (d->n >= p->max_nodes) return -1;
    if (d->n == d->cap) {
        uint32_t nc = d->cap ? d->cap * 2 : 256;
        if (nc > p->max_nodes) nc = p->max_nodes;
        qs_jv_node *q = (qs_jv_node *)realloc(d->v, (size_t)nc * sizeof *q);
        if (q == NULL) return -1;
        d->v = q;
        d->cap = nc;
    }
    memset(&d->v[d->n], 0, sizeof d->v[0]);
    *idx = d->n++;
    return 0;
}

static int hex4(const char *s) {
    for (int k = 0; k < 4; k++) {
        char c = s[k];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return -1;
    }
    return 0;
}

/* p->i at the opening quote; sets off/len of the raw content */
static int string(P *p, uint32_t *off, uint32_t *len) {
    const char *t = p->d->text;
    size_t n = p->d->len, i = p->i + 1;
    size_t start = i;
    while (i < n) {
        unsigned char c = (unsigned char)t[i];
        if (c == '"') break;
        if (c < 0x20 || c >= 0x7F) return -1; /* our writer escapes controls and non-ASCII */
        if (c == '\\') {
            if (i + 1 >= n) return -1;
            char e = t[i + 1];
            if (e == 'u') {
                if (i + 6 > n || hex4(t + i + 2)) return -1;
                i += 6;
            } else if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                i += 2;
            } else {
                return -1;
            }
            continue;
        }
        i++;
    }
    if (i >= n || i - start > UINT32_MAX) return -1;
    *off = (uint32_t)start;
    *len = (uint32_t)(i - start);
    p->i = i + 1;
    return 0;
}

static int value(P *p, uint32_t *out, int depth);

static int container(P *p, uint32_t node, int is_obj, int depth) {
    qs_jv *d = p->d;
    char close = is_obj ? '}' : ']';
    p->i++; /* past the opener */
    ws(p);
    uint32_t prev = 0;
    if (p->i < d->len && d->text[p->i] == close) {
        p->i++;
        return 0;
    }
    for (;;) {
        uint32_t koff = 0, klen = 0, child;
        if (is_obj) {
            ws(p);
            if (p->i >= d->len || d->text[p->i] != '"' || string(p, &koff, &klen)) return -1;
            ws(p);
            if (p->i >= d->len || d->text[p->i] != ':') return -1;
            p->i++;
        }
        if (value(p, &child, depth + 1)) return -1;
        d->v[child].key_off = koff;
        d->v[child].key_len = klen;
        if (is_obj) {
            if (d->v[node].count >= MAX_KEYS) return -1;
            for (uint32_t s = d->v[node].first; s; s = d->v[s].next) /* duplicate keys */
                if (d->v[s].key_len == klen && memcmp(d->text + d->v[s].key_off, d->text + koff, klen) == 0) return -1;
        }
        if (prev) d->v[prev].next = child;
        else d->v[node].first = child;
        prev = child;
        d->v[node].count++;
        ws(p);
        if (p->i >= d->len) return -1;
        char c = d->text[p->i];
        if (c == ',') { p->i++; continue; }
        if (c == close) { p->i++; return 0; }
        return -1;
    }
}

static int number(P *p, qs_jv_node *nd) {
    const char *t = p->d->text;
    size_t n = p->d->len, i = p->i;
    if (t[i] == '-') { nd->neg = 1; i++; }
    if (i >= n || t[i] < '0' || t[i] > '9') return -1;
    if (t[i] == '0' && i + 1 < n && t[i + 1] >= '0' && t[i + 1] <= '9') return -1; /* leading zero */
    uint64_t v = 0;
    while (i < n && t[i] >= '0' && t[i] <= '9') {
        uint64_t d = (uint64_t)(t[i] - '0');
        /* exact: v * 10 + d <= UINT64_MAX (T10 fuzz find: the old (MAX - 9) / 10 bound
         * refused 18446744073709551610..615, which hostile PE headers legitimately carry) */
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
        i++;
    }
    if (i < n && (t[i] == '.' || t[i] == 'e' || t[i] == 'E')) return -1; /* integers only */
    if (nd->neg && v > (uint64_t)INT64_MAX + 1) return -1;
    nd->u = v;
    p->i = i;
    return 0;
}

static int lit(P *p, const char *w) {
    size_t k = strlen(w);
    if (p->d->len - p->i < k || memcmp(p->d->text + p->i, w, k) != 0) return -1;
    p->i += k;
    return 0;
}

static int value(P *p, uint32_t *out, int depth) {
    ws(p);
    if (p->i >= p->d->len) return -1;
    uint32_t idx;
    if (new_node(p, &idx)) return -1;
    *out = idx;
    size_t start = p->i;
    char c = p->d->text[p->i];
    int r;
    uint8_t type;
    uint32_t soff = 0, slen = 0;
    if (c == '{' || c == '[') {
        if (depth >= MAX_DEPTH) return -1; /* at most MAX_DEPTH nested containers (root = depth 0) */
        type = c == '{' ? QS_JV_OBJ : QS_JV_ARR;
        p->d->v[idx].type = type;
        r = container(p, idx, c == '{', depth);
    } else if (c == '"') {
        type = QS_JV_STR;
        r = string(p, &soff, &slen);
    } else if (c == 't') {
        type = QS_JV_TRUE, r = lit(p, "true");
    } else if (c == 'f') {
        type = QS_JV_FALSE, r = lit(p, "false");
    } else if (c == 'n') {
        type = QS_JV_NULL, r = lit(p, "null");
    } else {
        type = QS_JV_INT;
        r = number(p, &p->d->v[idx]);
    }
    if (r) return -1;
    qs_jv_node *nd = &p->d->v[idx]; /* the array may have moved */
    nd->type = type;
    if (type == QS_JV_STR) {
        nd->off = soff;
        nd->len = slen;
    } else {
        if (p->i - start > UINT32_MAX) return -1;
        nd->off = (uint32_t)start;
        nd->len = (uint32_t)(p->i - start);
    }
    return 0;
}

int qs_jv_parse(qs_jv *d, const char *text, size_t len, uint32_t max_nodes) {
    if (d == NULL) return -1;
    memset(d, 0, sizeof *d);
    if (text == NULL || len > UINT32_MAX) return -1;
    d->text = text;
    d->len = len;
    P p = {d, 0, max_nodes ? max_nodes : (4u << 20)};
    uint32_t root;
    if (value(&p, &root, 0) != 0) {
        d->err_off = p.i;
        return -1;
    }
    ws(&p);
    if (p.i != len) { /* trailing bytes */
        d->err_off = p.i;
        return -1;
    }
    return 0;
}

void qs_jv_free(qs_jv *d) {
    if (d == NULL) return;
    free(d->v);
    memset(d, 0, sizeof *d);
}

uint32_t qs_jv_get(const qs_jv *d, uint32_t obj, const char *key) {
    if (d == NULL || obj >= d->n || d->v[obj].type != QS_JV_OBJ) return 0;
    size_t k = strlen(key);
    for (uint32_t s = d->v[obj].first; s; s = d->v[s].next)
        if (d->v[s].key_len == k && memcmp(d->text + d->v[s].key_off, key, k) == 0) return s;
    return 0;
}

int qs_jv_str_is(const qs_jv *d, uint32_t node, const char *s) {
    if (d == NULL || node >= d->n || d->v[node].type != QS_JV_STR) return 0;
    size_t k = strlen(s);
    return d->v[node].len == k && memcmp(d->text + d->v[node].off, s, k) == 0;
}

void qs_jv_str_copy(const qs_jv *d, uint32_t node, char *out, size_t cap) {
    if (cap == 0) return;
    out[0] = 0;
    if (d == NULL || node >= d->n || d->v[node].type != QS_JV_STR) return;
    size_t k = d->v[node].len < cap - 1 ? d->v[node].len : cap - 1;
    memcpy(out, d->text + d->v[node].off, k);
    out[k] = 0;
}
