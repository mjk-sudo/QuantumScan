/* T5: Authenticode certificate table (structure only) and overlay composition.
 * Facts: docs/sources.md §4. No signature verification, no PKCS#7 parsing in M1. */
#include "qs/pe_security.h"
#include "qs/hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WINCERT_HEADER 8u

void qs_pe_security_free(qs_pe_security *s) {
    if (s == NULL) return;
    free(s->v);
    memset(s, 0, sizeof *s);
}

static void overlay_composition(qs_pe_security *s, uint64_t cert_lo, uint64_t cert_hi) {
    uint64_t lo = s->overlay_offset, hi = s->overlay_offset + s->overlay_size;
    if (cert_hi <= cert_lo || cert_hi <= lo || cert_lo >= hi) { /* no certificate bytes in the overlay */
        if (s->overlay_size) s->uncovered[0] = (qs_byte_range){lo, s->overlay_size};
        return;
    }
    uint64_t a = cert_lo > lo ? cert_lo : lo, b = cert_hi < hi ? cert_hi : hi;
    s->overlay_cert_bytes = b - a;
    if (a > lo) s->uncovered[0] = (qs_byte_range){lo, a - lo};
    if (b < hi) s->uncovered[1] = (qs_byte_range){b, hi - b};
}

static uint32_t cert_u32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* The bytes are WIN_CERTIFICATE entries (PKCS#7, 8-byte aligned; docs/sources.md section 4) to the end,
 * apart from zero padding. */
int qs_pe_only_certificates(const uint8_t *p, uint64_t n) {
    uint64_t at = 0, found = 0;
    while (n - at >= 9 && cert_u32(p + at) != 0) {
        uint32_t len = cert_u32(p + at), rev = (uint32_t)(p[at + 4] | p[at + 5] << 8);
        if (len < 9 || len > n - at || (rev != 0x200 && rev != 0x100) || p[at + 6] != 2 || p[at + 7] != 0 || p[at + 8] != 0x30) return 0;
        uint64_t next = at + (((uint64_t)len + 7) & ~UINT64_C(7));
        for (uint64_t i = at + len; i < next && i < n; i++)
            if (p[i]) return 0;
        at = next < n ? next : n;
        found = 1;
    }
    for (; at < n; at++)
        if (p[at]) return 0;
    return found != 0;
}

int qs_pe_leftover_signature(qs_buf f, qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID || f.len != pe->file_len || pe->num_dirs <= QS_PE_DIR_SECURITY) return 0;
    qs_pe_dir *d = &pe->dirs[QS_PE_DIR_SECURITY];
    if (d->va && d->size && (uint64_t)d->va + d->size <= f.len) return 0; /* the file still points at a table */
    if (pe->overlay_offset >= f.len || f.len > UINT32_MAX || !qs_pe_only_certificates(f.ptr + pe->overlay_offset, f.len - pe->overlay_offset)) return 0;
    d->va = (uint32_t)pe->overlay_offset, d->size = (uint32_t)(f.len - pe->overlay_offset);
    return 1;
}

qs_rc qs_pe_security_parse(qs_buf f, const qs_pe *pe, uint32_t max_certs, qs_pe_security *out) {
    if (out == NULL) return QS_RC_BAD_ARG;
    memset(out, 0, sizeof *out);
    if (pe == NULL || (f.ptr == NULL && f.len != 0) || f.len != pe->file_len) return QS_RC_BAD_ARG;
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) return QS_RC_BAD_ARG;
    if (max_certs == 0) max_certs = 64;
    out->overlay_offset = pe->overlay_offset;
    out->overlay_size = pe->overlay_size;

    qs_tbl_info *ti = &out->info;
    if (pe->num_dirs <= QS_PE_DIR_SECURITY || pe->dirs[QS_PE_DIR_SECURITY].va == 0) {
        overlay_composition(out, 0, 0);
        return QS_RC_OK; /* ABSENT */
    }
    uint64_t off = pe->dirs[QS_PE_DIR_SECURITY].va; /* FILE OFFSET (sources.md §4) */
    uint64_t size = pe->dirs[QS_PE_DIR_SECURITY].size;
    ti->dir_rva = (uint32_t)off;
    ti->dir_size = (uint32_t)size;
    ti->status = QS_TBL_ANALYZED;
    if (size == 0) ti->flags |= QS_TF_DIR_SIZE_ZERO;
    if (off & 7u) ti->flags |= QS_SF_UNALIGNED;
    if (off < pe->overlay_offset) ti->flags |= QS_SF_NOT_IN_OVERLAY;
    uint64_t end = off + size; /* both < 2^32: no overflow */
    if (end > f.len) ti->flags |= QS_SF_PAST_EOF;
    overlay_composition(out, off, end < f.len ? end : f.len);
    if (off >= f.len) {
        ti->status = QS_TBL_MALFORMED;
        ti->reason = QS_TR_DIR_UNMAPPED;
        return QS_RC_OK;
    }

    uint32_t cap = 0;
    for (uint64_t pos = off; pos < end;) {
        if (out->n >= max_certs) {
            ti->status = QS_TBL_PARTIAL;
            ti->reason = QS_TR_BUDGET_EXHAUSTED;
            break;
        }
        uint32_t len = 0;
        uint16_t rev = 0, type = 0;
        if (end - pos < WINCERT_HEADER || qs_rd_u32le(f, pos, &len) != QS_RC_OK ||
            qs_rd_u16le(f, pos + 4, &rev) != QS_RC_OK || qs_rd_u16le(f, pos + 6, &type) != QS_RC_OK) {
            ti->status = QS_TBL_MALFORMED;
            ti->reason = QS_TR_CERT_TRUNCATED;
            break;
        }
        if (len < WINCERT_HEADER) {
            ti->status = QS_TBL_MALFORMED;
            ti->reason = QS_TR_CERT_BAD_LENGTH;
            break;
        }
        if (len > end - pos || !qs_range_ok(f.len, pos, len)) {
            ti->status = QS_TBL_MALFORMED;
            ti->reason = QS_TR_CERT_TRUNCATED;
            break;
        }
        if (out->n == cap) {
            uint32_t nc = cap ? cap * 2 : 4;
            void *q = realloc(out->v, (size_t)nc * sizeof *out->v);
            if (q == NULL) { qs_pe_security_free(out); return QS_RC_NO_MEMORY; }
            out->v = (qs_cert_entry *)q;
            cap = nc;
        }
        qs_cert_entry *e = &out->v[out->n++];
        memset(e, 0, sizeof *e);
        e->file_offset = pos;
        e->length = len;
        e->revision = rev;
        e->type = type;
        if (rev != 0x0100 && rev != 0x0200) e->flags |= QS_CF_UNKNOWN_REVISION;
        if (type != 0x0001 && type != 0x0002 && type != 0x0004) e->flags |= QS_CF_UNKNOWN_TYPE;
        if (qs_hash(QS_HASH_SHA256, f.ptr + pos + WINCERT_HEADER, len - WINCERT_HEADER, e->sha256,
                    sizeof e->sha256) != QS_RC_OK) {
            qs_pe_security_free(out);
            return QS_RC_CRYPTO;
        }
        uint64_t next = pos + (((uint64_t)len + 7u) & ~UINT64_C(7)); /* entries are 8-byte aligned */
        if (next > end) {
            ti->flags |= QS_SF_PAD_PAST_SIZE;
            break;
        }
        pos = next;
    }
    return QS_RC_OK;
}

void qs_pe_security_dump(void *fpv, const qs_pe_security *s) {
    FILE *fp = (FILE *)fpv;
    static const uint32_t tb[] = {QS_TF_DIR_SIZE_ZERO, QS_SF_NOT_IN_OVERLAY, QS_SF_UNALIGNED, QS_SF_PAST_EOF,
                                  QS_SF_PAD_PAST_SIZE};
    static const char *const tn[] = {"DIR_SIZE_ZERO", "NOT_IN_OVERLAY", "UNALIGNED", "PAST_EOF", "PAD_PAST_SIZE"};
    fprintf(fp, "security status=%s reason=%s flags=", qs_tbl_status_name((qs_tbl_status)s->info.status),
            qs_tbl_reason_name((qs_tbl_reason)s->info.reason));
    uint32_t fl = s->info.flags;
    if (!fl) fputc('-', fp);
    for (size_t i = 0, first = 1; i < sizeof tb / sizeof tb[0]; i++)
        if (fl & tb[i]) { fprintf(fp, "%s%s", first ? "" : "|", tn[i]); first = 0; }
    fprintf(fp, " offset=0x%X size=0x%X entries=%u context=CODE_SIGNING\n", s->info.dir_rva, s->info.dir_size, s->n);
    for (uint32_t i = 0; i < s->n; i++) {
        const qs_cert_entry *e = &s->v[i];
        fprintf(fp, "cert off=0x%llX len=0x%X rev=0x%X type=0x%X flags=%s%s%s sha256=",
                (unsigned long long)e->file_offset, e->length, e->revision, e->type, e->flags ? "" : "-",
                (e->flags & QS_CF_UNKNOWN_REVISION) ? "UNKNOWN_REVISION" : "",
                (e->flags & QS_CF_UNKNOWN_TYPE) ? ((e->flags & QS_CF_UNKNOWN_REVISION) ? "|UNKNOWN_TYPE" : "UNKNOWN_TYPE") : "");
        for (int k = 0; k < 32; k++) fprintf(fp, "%02x", e->sha256[k]);
        fputc('\n', fp);
    }
    fprintf(fp, "overlay off=0x%llX size=0x%llX cert_bytes=0x%llX", (unsigned long long)s->overlay_offset,
            (unsigned long long)s->overlay_size, (unsigned long long)s->overlay_cert_bytes);
    for (int k = 0; k < 2; k++) {
        if (s->uncovered[k].len)
            fprintf(fp, " other=0x%llX+0x%llX", (unsigned long long)s->uncovered[k].off,
                    (unsigned long long)s->uncovered[k].len);
    }
    fputc('\n', fp);
}
