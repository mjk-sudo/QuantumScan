/* Key stores (SPEC D64); contract: include/qs/keystore.h. */
#include "qs/keystore.h"
#include "qs/der.h"

#include <string.h>

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* a length field of n bytes at *o, then that many bytes; *v, *len: the content */
static int field(qs_buf f, uint64_t *o, uint32_t n, uint64_t *v, uint64_t *len) {
    if (!qs_range_ok(f.len, *o, n)) return 0;
    *len = n == 2 ? (uint64_t)f.ptr[*o] << 8 | f.ptr[*o + 1] : be32(f.ptr + *o);
    *v = *o + n;
    if (!qs_range_ok(f.len, *v, *len)) return 0;
    *o = *v + *len;
    return 1;
}

int qs_keystore_jks(qs_buf f, qs_keystore *k) {
    memset(k, 0, sizeof *k);
    if (f.len < 12 + 20) return 0;
    uint32_t magic = be32(f.ptr), version = be32(f.ptr + 4), n = be32(f.ptr + 8);
    if ((magic != 0xFEEDFEEDu && magic != 0xCECECECEu) || (version != 1 && version != 2)) return 0;
    k->kind = magic == 0xFEEDFEEDu ? QS_KS_JKS : QS_KS_JCEKS;
    qs_buf b = {f.ptr, f.len - 20}; /* a SHA-1 value ends the file */
    uint64_t o = 12, v, len;
    for (; n; n--) {
        if (!qs_range_ok(b.len, o, 4)) return 1;
        uint32_t tag = be32(b.ptr + o), certs = 1;
        o += 4;
        if (!field(b, &o, 2, &v, &len) || !qs_range_ok(b.len, o, 8)) return 1; /* alias, date */
        o += 8;
        if (tag == 3 && k->kind == QS_KS_JCEKS) { k->secrets++; return 1; } /* a Java object without a length: the rest is not reached */
        if (tag == 1) {
            if (!field(b, &o, 4, &v, &len) || !qs_range_ok(b.len, o, 4)) return 1;
            k->keys++;
            certs = be32(b.ptr + o), o += 4;
        } else if (tag != 2) return 1;
        for (; certs; certs--) {
            if (version == 2 && !field(b, &o, 2, &v, &len)) return 1; /* "X.509" */
            if (!field(b, &o, 4, &v, &len)) return 1;
            k->certs++;
        }
    }
    k->complete = o == b.len;
    return 1;
}

typedef struct span { uint64_t val, end; } span;
static int elem(qs_buf f, uint64_t pos, uint64_t end, uint32_t tag, span *t) {
    if (pos >= end || f.ptr[pos] != tag) return 0;
    qs_der_job j;
    memset(&j, 0, sizeof j);
    j.p = f.ptr, j.len = end, j.pos = pos;
    if (qs_der_header_c(&j) != QS_DER_OK) return 0;
    t->val = j.value_off, t->end = j.value_off + j.value_len;
    return 1;
}

void qs_keystore_pkcs12(qs_buf f, uint64_t at, qs_keystore *k) {
    static const uint8_t DATA[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};                /* pkcs-7 data */
    static const uint8_t BAG[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01};           /* bagtypes, RFC 7292 App. D */
    memset(k, 0, sizeof *k);
    k->kind = QS_KS_PKCS12;
    span s, t, a, c, o, x, b;
    if (!elem(f, at, f.len, 0x30, &s) || !elem(f, s.val, s.end, 0x02, &t) || !elem(f, t.end, s.end, 0x30, &c) || !elem(f, c.val, c.end, 0x06, &o) ||
        o.end - o.val != sizeof DATA || memcmp(f.ptr + o.val, DATA, sizeof DATA) != 0 || !elem(f, o.end, c.end, 0xA0, &x) ||
        !elem(f, x.val, x.end, 0x04, &t) || !elem(f, t.val, t.end, 0x30, &a))
        return;
    for (uint64_t p = a.val; p < a.end; p = c.end) { /* ContentInfo */
        if (!elem(f, p, a.end, 0x30, &c) || !elem(f, c.val, c.end, 0x06, &o)) return;
        if (o.end - o.val != sizeof DATA || memcmp(f.ptr + o.val, DATA, sizeof DATA) != 0) { k->locked++; continue; }
        if (!elem(f, o.end, c.end, 0xA0, &x) || !elem(f, x.val, x.end, 0x04, &t) || !elem(f, t.val, t.end, 0x30, &s)) return;
        for (uint64_t q = s.val; q < s.end; q = b.end) { /* SafeBag */
            if (!elem(f, q, s.end, 0x30, &b) || !elem(f, b.val, b.end, 0x06, &o)) return;
            uint8_t kind = o.end - o.val == sizeof BAG + 1 && memcmp(f.ptr + o.val, BAG, sizeof BAG) == 0 ? f.ptr[o.end - 1] : 0;
            if (kind == 1) k->open_keys++;
            else if (kind == 2) k->keys++;
            else if (kind == 3) k->certs++;
            else k->secrets += kind == 5, k->locked += kind != 5; /* 4: revocation list, 6: a nested safe */
        }
    }
    k->complete = 1;
}
