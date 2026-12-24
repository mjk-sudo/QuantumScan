/* Post-quantum algorithm evidence; contract and sources: include/qs/pqscan.h, docs/sources.md S35. */
#include "qs/pqscan.h"

#include <string.h>

#define KEM "ML-KEM"
#define DSA "ML-DSA"
#define SLH "SLH-DSA"
static const qs_pq_item ITEMS[] = {
    {KEM, "NTT_TABLE", NULL}, {DSA, "NTT_TABLE", NULL},
    /* 2: 2.16.840.1.101.3.4.4.1-3 (RFC 9935), 5: 2.16.840.1.101.3.4.3.17-19 (RFC 9881), 8: .20-31 (RFC 9909) */
    {KEM, "OID", "ML-KEM-512"}, {KEM, "OID", "ML-KEM-768"}, {KEM, "OID", "ML-KEM-1024"},
    {DSA, "OID", "ML-DSA-44"}, {DSA, "OID", "ML-DSA-65"}, {DSA, "OID", "ML-DSA-87"},
    {SLH, "OID", "SLH-DSA-SHA2-128s"}, {SLH, "OID", "SLH-DSA-SHA2-128f"}, {SLH, "OID", "SLH-DSA-SHA2-192s"},
    {SLH, "OID", "SLH-DSA-SHA2-192f"}, {SLH, "OID", "SLH-DSA-SHA2-256s"}, {SLH, "OID", "SLH-DSA-SHA2-256f"},
    {SLH, "OID", "SLH-DSA-SHAKE-128s"}, {SLH, "OID", "SLH-DSA-SHAKE-128f"}, {SLH, "OID", "SLH-DSA-SHAKE-192s"},
    {SLH, "OID", "SLH-DSA-SHAKE-192f"}, {SLH, "OID", "SLH-DSA-SHAKE-256s"}, {SLH, "OID", "SLH-DSA-SHAKE-256f"},
    /* 20 */
    {KEM, "NAME", NULL}, {KEM, "NAME", "ML-KEM-512"}, {KEM, "NAME", "ML-KEM-768"}, {KEM, "NAME", "ML-KEM-1024"},
    {DSA, "NAME", NULL}, {DSA, "NAME", "ML-DSA-44"}, {DSA, "NAME", "ML-DSA-65"}, {DSA, "NAME", "ML-DSA-87"},
    {SLH, "NAME", NULL},
    /* 29 */
    {KEM, "HYBRID_NAME", "ML-KEM-512"}, {KEM, "HYBRID_NAME", "ML-KEM-768"}, {KEM, "HYBRID_NAME", "ML-KEM-1024"},
    /* 32: keys and certificates (SPEC D61), counted by the caller; the order of the OID items */
    {KEM, "KEY", "ML-KEM-512"}, {KEM, "KEY", "ML-KEM-768"}, {KEM, "KEY", "ML-KEM-1024"},
    {DSA, "KEY", "ML-DSA-44"}, {DSA, "KEY", "ML-DSA-65"}, {DSA, "KEY", "ML-DSA-87"},
    {SLH, "KEY", "SLH-DSA-SHA2-128s"}, {SLH, "KEY", "SLH-DSA-SHA2-128f"}, {SLH, "KEY", "SLH-DSA-SHA2-192s"},
    {SLH, "KEY", "SLH-DSA-SHA2-192f"}, {SLH, "KEY", "SLH-DSA-SHA2-256s"}, {SLH, "KEY", "SLH-DSA-SHA2-256f"},
    {SLH, "KEY", "SLH-DSA-SHAKE-128s"}, {SLH, "KEY", "SLH-DSA-SHAKE-128f"}, {SLH, "KEY", "SLH-DSA-SHAKE-192s"},
    {SLH, "KEY", "SLH-DSA-SHAKE-192f"}, {SLH, "KEY", "SLH-DSA-SHAKE-256s"}, {SLH, "KEY", "SLH-DSA-SHAKE-256f"}};
#define N_ITEMS ((uint32_t)(sizeof ITEMS / sizeof ITEMS[0]))
enum { I_OID_KEM = 2, I_OID_DSA = 5, I_NAME_KEM = 20, I_NAME_DSA = 24, I_NAME_SLH = 28, I_HYBRID = 29, I_KEY = 32 };

uint32_t qs_pq_key_item(uint32_t set) { return I_KEY + set - 1; }
uint32_t qs_pq_n_items(void) { return N_ITEMS; }
const qs_pq_item *qs_pq_item_at(uint32_t i) { return i < N_ITEMS ? &ITEMS[i] : NULL; }

uint32_t qs_pq_table(uint32_t form, uint8_t out[64]) {
    /* FIPS 203 Sec. 4.3: 17^BitRev7(i) mod 3329; FIPS 204 Sec. 7.5: 1753^BitRev8(i) mod 8380417.
     * form bit 0: times 2^16 (2^32) mod q, the Montgomery form; bit 1: centred, -q/2..q/2 */
    int dsa = form >= 4;
    uint32_t q = dsa ? 8380417u : 3329u, zeta = dsa ? 1753u : 17u, nb = dsa ? 8 : 7, w = dsa ? 4 : 2;
    for (uint32_t i = 1; i <= 16; i++) {
        uint32_t e = 0;
        for (uint32_t b = 0; b < nb; b++) e |= (i >> b & 1u) << (nb - 1 - b);
        uint64_t v = 1;
        while (e--) v = v * zeta % q;
        if (form & 1) v = (v << (dsa ? 32 : 16)) % q;
        uint32_t x = (uint32_t)v;
        if ((form & 2) && x > q / 2) x -= q;
        for (uint32_t b = 0; b < w; b++) out[(i - 1) * w + b] = (uint8_t)(x >> (8 * b));
    }
    return 16 * w;
}

/* text at i with one byte (st = 1) or two (UTF-16LE, st = 2) per character; -1 outside or not such text */
static int ch(qs_buf f, uint64_t i, int64_t k, uint32_t st) {
    if (k < 0 && (uint64_t)-k * st > i) return -1;
    uint64_t at = k < 0 ? i - (uint64_t)-k * st : i + (uint64_t)k * st;
    if (at >= f.len || f.len - at < st || (st == 2 && f.ptr[at + 1])) return -1;
    return f.ptr[at];
}
static int is(qs_buf f, uint64_t i, int64_t k, uint32_t st, const char *s) {
    for (; *s; s++, k++)
        if (ch(f, i, k, st) != *s) return 0;
    return 1;
}
static int digit(int c) { return c >= '0' && c <= '9'; }
static int letter(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/* a curve's name ends right before position 0 (one separator allowed) */
static int after_curve(qs_buf f, uint64_t i, uint32_t st) {
    static const char *const C[] = {"X25519", "x25519", "P256", "P384", "p256", "p384", "256r1", "384r1", "256R1", "384R1"};
    int p = ch(f, i, -1, st);
    int64_t end = p == '_' || p == '-' ? -1 : 0;
    for (size_t k = 0; k < sizeof C / sizeof C[0]; k++)
        if (is(f, i, end - (int64_t)strlen(C[k]), st, C[k])) return 1;
    return 0;
}

/* item index of the name at i, or -1 */
static int name_at(qs_buf f, uint64_t i, uint32_t st) {
    if (is(f, i, 0, st, "SLH-DSA")) return letter(ch(f, i, 7, st)) ? -1 : I_NAME_SLH;
    int64_t k = is(f, i, 0, st, "ML-") ? 3 : 2;
    int low = is(f, i, 0, st, "mlkem");
    if (!low && !is(f, i, 0, st, "ML")) return -1;
    int kem = low || is(f, i, k, st, "KEM");
    if (!kem && !is(f, i, k, st, "DSA")) return -1;
    k += 3;
    static const char *const SET[2][3] = {{"44", "65", "87"}, {"512", "768", "1024"}};
    int sep = ch(f, i, k, st);
    int64_t d = k + (sep == '-' || sep == '_' || sep == ':');
    for (int s = 0; s < 3; s++) {
        int64_t e = d + (int64_t)strlen(SET[kem][s]);
        if (!is(f, i, d, st, SET[kem][s]) || digit(ch(f, i, e, st))) continue;
        /* TLS groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024; SSH mlkem768x25519-sha256 */
        if (kem && (after_curve(f, i, st) || is(f, i, e, st, "x25519") || is(f, i, e, st, "nistp"))) return I_HYBRID + s;
        return low ? -1 : (kem ? I_NAME_KEM : I_NAME_DSA) + 1 + s;
    }
    /* without a parameter set: the hyphenated name as a word, or a CNG blob name (MLKEMPUBLICBLOB) */
    if (low || (k == 6 ? letter(sep) || digit(sep) : !is(f, i, k, st, "PUBLIC") && !is(f, i, k, st, "PRIVATE"))) return -1;
    return kem ? I_NAME_KEM : I_NAME_DSA;
}

qs_rc qs_pq_scan(qs_buf f, uint64_t skip_lo, uint64_t skip_hi, qs_pq_result *r) {
    if (!r || (!f.ptr && f.len)) return QS_RC_BAD_ARG;
    memset(r, 0, sizeof *r);
    static const uint8_t OID[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04}; /* 2.16.840.1.101.3.4 */
    uint8_t tab[QS_PQ_FORMS][64], cls[256] = {0};
    uint32_t len[QS_PQ_FORMS];
    for (uint32_t k = 0; k < QS_PQ_FORMS; k++) len[k] = qs_pq_table(k, tab[k]), cls[tab[k][0]] |= 1;
    cls[0x60] |= 2, cls['M'] |= 4, cls['m'] |= 4, cls['S'] |= 4;
    for (uint64_t i = 0; i < f.len; i++) {
        uint8_t c = cls[f.ptr[i]];
        if (!c) continue;
        int hit = -1;
        uint64_t left = f.len - i;
        if (c & 1)
            for (uint32_t k = 0; k < QS_PQ_FORMS && hit < 0; k++)
                if (left >= len[k] && f.ptr[i + 1] == tab[k][1] && memcmp(f.ptr + i, tab[k], len[k]) == 0) hit = k >= 4;
        if (hit < 0 && (c & 2) && left >= 9 && memcmp(f.ptr + i, OID, sizeof OID) == 0) {
            uint8_t arc = f.ptr[i + 7], n = f.ptr[i + 8];
            if (arc == 4 && n >= 1 && n <= 3) hit = I_OID_KEM + n - 1;
            if (arc == 3 && n >= 17 && n <= 31) hit = I_OID_DSA + n - 17;
        }
        if (hit < 0 && (c & 4) && left >= 6) {
            uint8_t b = f.ptr[i + 1];
            if (b == 'L' || b == 'l') hit = name_at(f, i, 1);
            else if (!b) hit = name_at(f, i, 2);
        }
        if (hit < 0 || (i >= skip_lo && i < skip_hi)) continue;
        if (!r->count[hit]++) r->first[hit] = i;
    }
    return QS_RC_OK;
}

int qs_pq_any(const qs_pq_result *r) {
    for (uint32_t i = 0; i < N_ITEMS; i++)
        if (r->count[i]) return 1;
    return 0;
}

const char *qs_pq_status(int vulnerable, int pq) {
    return vulnerable ? pq ? "BOTH" : "VULNERABLE_ONLY" : pq ? "POST_QUANTUM_ONLY" : "NO_EVIDENCE";
}

void qs_pq_write(qs_json *j, const qs_pq_result *r, int vulnerable) {
    qs_json_obj_begin(j);
    qs_json_kstr(j, "status", qs_pq_status(vulnerable, qs_pq_any(r)));
    qs_json_key(j, "items");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; i < N_ITEMS; i++) {
        if (!r->count[i]) continue;
        qs_json_obj_begin(j);
        qs_json_kstr(j, "algorithm", ITEMS[i].algorithm);
        qs_json_kstr(j, "evidence", ITEMS[i].evidence);
        if (ITEMS[i].set) qs_json_kstr(j, "parameter_set", ITEMS[i].set);
        qs_json_ku64(j, "count", r->count[i]);
        qs_json_ku64(j, "first_file_offset", r->first[i]);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);
    qs_json_obj_end(j);
}
