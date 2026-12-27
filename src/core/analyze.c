/* T11 analysis pipeline. See analyze.h for the classification rules. */
#include "qs/analyze.h"
#include "qs/gotab.h"
#include "qs/strdec.h"
#include "qs/emu.h"
#include "qs/callgraph.h"
#include "qs/code.h"
#include "qs/heatmap.h"
#include "qs/pe_clr.h"
#include "qs/pe_il.h"
#include "qs/pe_packing.h"
#include "qs/upx.h"
#include "qs/pe_pdata.h"
#include "qs/pe_security.h"
#include "qs/numscan.h"
#include "qs/elf.h"
#include "qs/elf_code.h"
#include "qs/macho.h"
#include "qs/carrier.h"
#include "qs/zip.h"
#include "qs/keystore.h"
#include "qs/keytext.h"
#include "qs/rsakey.h"
#include "qs/pe_tables.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void qs_analysis_free(qs_analysis *a) {
    if (a == NULL) return;
    qs_model_free(&a->m);
    free(a->call_graph_json);
    free(a->heat_dec);
    free(a->heatmap_json);
    free(a->bignum_json);
    free(a->calls_json);
    free(a->il_json);
    qs_java_free(&a->java);
    memset(a, 0, sizeof *a);
}

/* table status -> coverage record for one stage */
static qs_rc cov_table(qs_model *m, qs_stage stage, const qs_tbl_info *t) {
    switch (t->status) {
    case QS_TBL_ABSENT: return qs_model_add_coverage(m, stage, QS_COV_ANALYZED, QS_CR_ABSENT, 0, 0, NULL);
    case QS_TBL_ANALYZED: return qs_model_add_coverage(m, stage, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, NULL);
    case QS_TBL_PARTIAL: return qs_model_add_coverage(m, stage, QS_COV_PARTIAL, QS_CR_BUDGET_EXHAUSTED, 0, 0, NULL);
    case QS_TBL_MALFORMED: return qs_model_add_coverage(m, stage, QS_COV_PARTIAL, QS_CR_MALFORMED, 0, 0, NULL);
    default: return qs_model_add_coverage(m, stage, QS_COV_UNSUPPORTED, QS_CR_NOT_IMPLEMENTED, 0, 0, NULL);
    }
}

static const qs_db_entry *entry_by_id(const qs_sigdb *db, uint32_t id) {
    uint32_t lo = 0, hi = db->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (db->entries[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < db->n && db->entries[lo].id == id ? &db->entries[lo] : NULL;
}

/* Whole-string rule: the unit before (if any) and the unit after must be all zero bytes. */
static int is_whole(qs_buf f, uint64_t off, uint32_t len, uint32_t unit) {
    if (off != 0) {
        if (off < unit) return 0;
        for (uint32_t i = 0; i < unit; i++)
            if (f.ptr[off - unit + i]) return 0;
    }
    uint64_t end = off + len;
    if (end > f.len || f.len - end < unit) return 0;
    for (uint32_t i = 0; i < unit; i++)
        if (f.ptr[end + i]) return 0;
    return 1;
}

static void label(const qs_db_entry *e, char *out, size_t cap) {
    size_t n = 0;
    if (e->kind == QS_PK_ANSI || e->kind == QS_PK_UTF16LE || e->kind == QS_PK_CLR_TYPE || e->kind == QS_PK_SYMBOL) {
        uint32_t step = e->kind == QS_PK_UTF16LE ? 2 : 1;
        for (uint32_t j = 0; j < e->pattern_len && n + 1 < cap; j += step) out[n++] = (char)e->pattern[j];
        out[n] = 0;
    } else {
        int w = snprintf(out, cap, e->kind == QS_PK_OID_VALUE ? "OID" : e->kind == QS_PK_BYTES ? "BYTES" : "DER");
        n = w > 0 ? (size_t)w : 0;
        for (uint32_t j = 0; j < e->pattern_len && n + 4 < cap; j++) {
            w = snprintf(out + n, cap - n, " %02X", e->pattern[j]);
            if (w <= 0) break;
            n += (size_t)w;
        }
    }
}

typedef struct group {
    uint32_t *ev; /* discovery indexes */
    uint32_t n, cap;
    uint8_t strength;
} group;

static int group_add(group *g, uint32_t idx, uint8_t strength) {
    if (g->n == g->cap) {
        uint32_t nc = g->cap ? g->cap * 2 : 16;
        uint32_t *q = (uint32_t *)realloc(g->ev, nc * sizeof *q);
        if (q == NULL) return -1;
        g->ev = q;
        g->cap = nc;
    }
    g->ev[g->n++] = idx;
    if (strength > g->strength) g->strength = strength;
    return 0;
}

/* M3 (SPEC D20): reachability of one hypothesis from the references to its evidence, adding up to
 * QS_CODE_REFS_PER_EVIDENCE reference evidence items (+ REFERENCES relations) per evidence item.
 *   POTENTIALLY_REACHABLE: an instruction decoded from an entry root references the evidence;
 *   REFERENCED: only instructions decoded from .pdata starts (32-bit: code pointers), or
 *     relocated pointers, do;
 *   NO_REFERENCE_FOUND: nothing found (never "unreachable"). */
static qs_rc reach_of(qs_analysis *a, const qs_code_result *code, const uint32_t *ev, uint32_t n, uint8_t *reach) {
    *reach = (uint8_t)QS_REACH_NO_REFERENCE_FOUND;
    if (code == NULL) return QS_RC_OK;
    qs_model *m = &a->m;
    for (uint32_t k = 0; k < n; k++) {
        qs_evidence target = m->ev[ev[k]]; /* copy: adding evidence may move m->ev */
        if (target.kind == QS_EV_CLR_TYPEREF || target.kind == QS_EV_CLR_CALL) { /* this module's metadata names the type, or a method body calls it */
            if (*reach == QS_REACH_NO_REFERENCE_FOUND) *reach = (uint8_t)QS_REACH_REFERENCED;
            continue;
        }
        if (target.kind == QS_EV_CLR_TYPEDEF) {
            if (target.param && *reach == QS_REACH_NO_REFERENCE_FOUND) *reach = (uint8_t)QS_REACH_REFERENCED;
            continue;
        }
        if (target.kind == QS_EV_EXPORT) { /* an exported function is an entry root itself */
            *reach = (uint8_t)QS_REACH_POTENTIALLY_REACHABLE;
            continue;
        }
        if (target.kind == QS_EV_CODE_IMMEDIATE || target.kind == QS_EV_CODE_PATTERN || target.kind == QS_EV_CALL_ARGUMENT || target.kind == QS_EV_BUILT_STRING ||
            target.kind == QS_EV_GO_FUNCTION) { /* the Go linker keeps only functions that something refers to */
            /* the evidence is an instruction itself (SPEC D23): its own decode root decides */
            if (target.flags & QS_EVF_DECODED_FROM_ENTRY) *reach = (uint8_t)QS_REACH_POTENTIALLY_REACHABLE;
            else if (*reach == QS_REACH_NO_REFERENCE_FOUND) *reach = (uint8_t)QS_REACH_REFERENCED;
            continue;
        }
        if (!(target.loc.validity & QS_LOC_HAS_RVA) || target.length == 0) continue;
        uint32_t first, cnt = qs_code_refs_in(code, target.loc.rva, target.length, &first);
        if (cnt == 0) continue;
        uint32_t picked = 0;
        for (int pass = 0; pass < 3 && picked < QS_CODE_REFS_PER_EVIDENCE; pass++)
            for (uint32_t r = first; r < first + cnt && picked < QS_CODE_REFS_PER_EVIDENCE; r++) {
                const qs_code_ref *cr = &code->refs[r];
                int want = pass == 0 ? (cr->kind == QS_CREF_CODE_RIP && cr->reachable)
                         : pass == 1 ? (cr->kind == QS_CREF_CODE_RIP && !cr->reachable)
                                     : cr->kind == QS_CREF_DATA_PTR;
                if (!want) continue;
                if (cr->kind == QS_CREF_CODE_RIP && cr->reachable) *reach = (uint8_t)QS_REACH_POTENTIALLY_REACHABLE;
                else if (*reach == QS_REACH_NO_REFERENCE_FOUND) *reach = (uint8_t)QS_REACH_REFERENCED;
                qs_evidence e;
                memset(&e, 0, sizeof e);
                e.kind = QS_EV_CODE_REFERENCE;
                e.subtype = cr->kind;
                /* strength stays 0 (NONE): a reference is context, not crypto evidence */
                e.rule_id = QS_RULE_CODE_REFERENCE;
                e.rule_version = 1;
                e.length = cr->kind == QS_CREF_CODE_RIP ? cr->ilen : code->is32 ? 4u : 8u;
                if (qs_pe_rva_to_loc(&a->pe, cr->from_rva, &e.loc) != QS_RC_OK) continue;
                char text[128];
                if (cr->kind == QS_CREF_CODE_RIP)
                    snprintf(text, sizeof text, "%s operand -> RVA 0x%X (code decoded from %s)",
                             code->is32 ? "absolute 32-bit" : "RIP-relative", cr->target_rva,
                             cr->reachable ? "an entry root" : code->is32 ? "code pointers only" : ".pdata function starts only");
                else
                    snprintf(text, sizeof text, "pointer (%s relocation) -> RVA 0x%X", code->is32 ? "HIGHLOW" : "DIR64",
                             cr->target_rva);
                uint32_t idx;
                qs_rc rc = qs_model_add_evidence(m, &e, text, &idx);
                if (rc == QS_RC_OK) rc = qs_model_add_relation(m, idx, ev[k], QS_REL_REFERENCES);
                if (rc == QS_RC_TOO_LARGE) { m->truncated = 1; return QS_RC_OK; }
                if (rc != QS_RC_OK) return rc;
                picked++;
            }
        /* a reachable reference beyond the reported ones still counts */
        for (uint32_t r = first; r < first + cnt; r++) {
            if (code->refs[r].kind == QS_CREF_CODE_RIP && code->refs[r].reachable) *reach = (uint8_t)QS_REACH_POTENTIALLY_REACHABLE;
            else if (*reach == QS_REACH_NO_REFERENCE_FOUND) *reach = (uint8_t)QS_REACH_REFERENCED;
        }
    }
    return QS_RC_OK;
}

/* SPEC D35: the CNG name L"DH" is also a two-letter code in C runtime and country tables. Alone it makes a
 * finding only in a module that imports the CNG DLLs (the accuracy survey, docs/m3_log.md). */
static int only_two_letter_names(const qs_model *m, const qs_sigdb *db, const group *g) {
    for (uint32_t i = 0; i < g->n; i++) {
        const qs_evidence *e = &m->ev[g->ev[i]];
        const qs_db_entry *d = entry_by_id(db, (uint32_t)e->rule_id);
        if (!d || d->pattern_len > (d->kind == QS_PK_UTF16LE ? 4u : 2u) ||
            (d->kind != QS_PK_UTF16LE && d->kind != QS_PK_ANSI))
            return 0;
    }
    return 1;
}

/* SPEC D55: names in ASCII (SSH, TLS) say less than code or function names of the same algorithm in the file */
static int only_ascii_names(const qs_model *m, const qs_sigdb *db, const group *g) {
    for (uint32_t i = 0; i < g->n; i++) {
        const qs_db_entry *d = entry_by_id(db, (uint32_t)m->ev[g->ev[i]].rule_id);
        if (!d || d->kind != QS_PK_ANSI) return 0;
    }
    return 1;
}

static int imports_cng(const qs_pe_tables *t) {
    for (uint32_t i = 0; i < t->num_modules; i++) {
        const char *n = qs_pe_str(t, t->modules[i].name);
        if (n && (_stricmp(n, "bcrypt.dll") == 0 || _stricmp(n, "ncrypt.dll") == 0)) return 1;
    }
    return 0;
}

/* SPEC D82: the name of an algorithm says little in a program that holds no function to use its keys with. The
 * names of such functions stand in the file, NUL-terminated, when it imports them, exports them or looks them up. */
enum { KU_SIGN = 1, KU_AGREE = 2, KU_ENCRYPT = 4, KU_ALL = 7 };
static int key_functions(qs_buf f) {
    static const struct { const char *name; int use; } K[] = {
        {"BCryptGenerateKeyPair", KU_ALL}, {"BCryptImportKeyPair", KU_ALL}, {"BCryptSignHash", KU_SIGN}, {"BCryptVerifySignature", KU_SIGN},
        {"BCryptSecretAgreement", KU_AGREE}, /* bcrypt.h */
        {"NCryptCreatePersistedKey", KU_ALL}, {"NCryptImportKey", KU_ALL}, {"NCryptSignHash", KU_SIGN}, {"NCryptVerifySignature", KU_SIGN},
        {"NCryptSecretAgreement", KU_AGREE}, {"NCryptEncrypt", KU_ENCRYPT}, {"NCryptDecrypt", KU_ENCRYPT}, /* ncrypt.h */
        {"CryptGenKey", KU_ALL}, {"CryptSignHashA", KU_SIGN}, {"CryptSignHashW", KU_SIGN}, {"CryptVerifySignatureA", KU_SIGN}, {"CryptVerifySignatureW", KU_SIGN},
        {"CryptImportPublicKeyInfo", KU_ALL}, {"CryptImportPublicKeyInfoEx", KU_ALL}, {"CryptImportPublicKeyInfoEx2", KU_ALL}, /* wincrypt.h */
        /* what a provider of CNG exports: the export table of bcryptprimitives.dll 10.0.26100 */
        {"GetSignatureInterface", KU_SIGN}, {"GetSecretAgreementInterface", KU_AGREE}, {"GetAsymmetricEncryptionInterface", KU_ENCRYPT}};
    int use = 0;
    for (uint64_t i = 0; i + 12 <= f.len && use != KU_ALL; i++) {
        uint8_t b = f.ptr[i], c = f.ptr[i + 1];
        if (!((b == 'C' && c == 'r') || ((b == 'B' || b == 'N') && c == 'C') || (b == 'G' && c == 'e'))) continue;
        for (size_t k = 0; k < sizeof K / sizeof K[0]; k++) {
            size_t n = strlen(K[k].name) + 1;
            if (K[k].name[0] == (char)b && f.len - i >= n && memcmp(f.ptr + i, K[k].name, n) == 0) use |= K[k].use;
        }
    }
    return use;
}
static int key_use_of(uint32_t alg) {
    return alg == QS_ALG_RSA ? KU_SIGN | KU_ENCRYPT : alg == QS_ALG_ECDSA || alg == QS_ALG_DSA ? KU_SIGN : alg == QS_ALG_ECDH || alg == QS_ALG_FFDH ? KU_AGREE : KU_ALL;
}
/* 0: other evidence than names; 1: names, among them ASCII ones; 2: only the UTF-16 names of CNG */
static int only_names(const qs_model *m, const group *g) {
    int r = 2;
    for (uint32_t i = 0; i < g->n; i++) {
        const qs_evidence *e = &m->ev[g->ev[i]];
        if (e->kind != QS_EV_STRING_ANSI && e->kind != QS_EV_STRING_UTF16 && e->kind != QS_EV_BUILT_STRING) return 0;
        if (e->subtype != QS_PK_UTF16LE) r = 1;
    }
    return r;
}

/* SPEC D83: 1 if the group holds object identifiers alone. They name an algorithm, as text does; they are not code of it. */
static int only_ids(const qs_model *m, const group *g) {
    for (uint32_t i = 0; i < g->n; i++) {
        const qs_evidence *e = &m->ev[g->ev[i]];
        if (e->kind != QS_EV_BYTE_PATTERN || (e->subtype != QS_PK_OID_DER && e->subtype != QS_PK_OID_VALUE)) return 0;
    }
    return 1;
}

static int only_padding(const qs_model *m, const group *g) {
    for (uint32_t i = 0; i < g->n; i++)
        if (m->ev[g->ev[i]].rule_id != QS_RULE_RSA_PADDING) return 0;
    return 1;
}

/* SPEC D88: numbers of one curve in a form that only calculating with them needs: times R mod p (Montgomery), cut into limbs, and
 * for edwards25519 also d, 2d and sqrt(-1) as such. Standards, keys and names have numbers highest byte first, so the base point
 * with b or n as machine words, lowest first, counts too. Curve = (DB id - 2000) / 10, number = the last digit; bits by number. */
#define CURVES 16u
#define CURVE_25519 9u
typedef struct curve_use {
    uint16_t calc[CURVES], words[CURVES], code[CURVES]; /* code: an instruction refers to it */
    int a24, dom4, order448;             /* X25519's ladder constant; the prefix and the group order of Ed448, both used by code */
    int ffdhe, rsa_oid;                  /* SPEC D89: used by code: an RFC 7919 prime as words, an OID of RSA */
    uint32_t headers;                    /* SPEC D89, D90: which hashes' DigestInfo prefixes code uses */
    uint32_t first[CURVES];              /* SPEC D90: rva + 1 of the lowest number of the curve */
} curve_use;

/* An instruction refers to the bytes, or (deep) to a table of at most 256 bytes that holds a pointer to them. */
static int code_refers(const qs_code_result *code, uint32_t rva, uint32_t len, int deep) {
    uint32_t first = 0, n = qs_code_refs_in(code, rva, len, &first);
    for (uint32_t i = 0; i < n; i++) {
        const qs_code_ref *r = &code->refs[first + i];
        if (r->kind == QS_CREF_CODE_RIP) return 1;
        if (deep && code_refers(code, r->from_rva > 255 ? r->from_rva - 255 : 0, 256, 0)) return 1;
    }
    return 0;
}
static int used_by_code(const qs_code_result *code, const qs_evidence *ev) {
    return code && (ev->loc.validity & QS_LOC_HAS_RVA) && code_refers(code, ev->loc.rva, (uint32_t)ev->length, 1);
}

/* SPEC D89: ev is the highest 24 bytes of an RFC 7919 prime, stored lowest byte first. Code uses the number when something refers to its
 * very first byte, for one of the five sizes: an instruction, a table that code refers to, or a table of pointers to such records. */
static int ffdhe_used(const qs_code_result *code, const qs_evidence *ev) {
    static const uint32_t SIZE[5] = {256, 384, 512, 768, 1024};
    if (!code || !(ev->loc.validity & QS_LOC_HAS_RVA)) return 0;
    const uint64_t end = (uint64_t)ev->loc.rva + ev->length;
    for (int i = 0; i < 5; i++) {
        if (end < SIZE[i] || end - SIZE[i] > UINT32_MAX) continue;
        const uint32_t start = (uint32_t)(end - SIZE[i]);
        if (code_refers(code, start, 1, 1)) return 1;
        uint32_t first = 0, n = qs_code_refs_in(code, start, 1, &first);
        for (uint32_t k = 0; k < n; k++) {
            uint32_t f2 = 0, record = code->refs[first + k].from_rva, n2 = qs_code_refs_in(code, record, 1, &f2);
            for (uint32_t j = 0; j < n2; j++) {
                const uint32_t slot = code->refs[f2 + j].from_rva;
                if (code->refs[f2 + j].kind == QS_CREF_DATA_PTR && code_refers(code, slot > 1023 ? slot - 1023 : 0, 1024, 0)) return 1;
            }
        }
    }
    return 0;
}

static int three_bits(uint32_t v) {
    v &= v - 1;
    return (v & (v - 1)) != 0;
}

static void curve_note(curve_use *u, const qs_db_entry *e, const qs_num_hit *h, int by_code, const qs_location *loc) {
    uint32_t curve, digit;
    if (e->id == 421 && by_code) u->dom4 = 1; /* "SigEd448" */
    if (e->id == 2151 && by_code) u->order448 = 1;
    if (e->id >= 400 && e->id <= 405) { /* d, 2d, sqrt(-1) in 10 and in 5 limbs */
        static const uint8_t D[3] = {2, 4, 5};
        curve = CURVE_25519, digit = D[(e->id - 400) % 3];
    } else {
        if (!h || e->id < 2000 || e->id >= 2000 + 10 * CURVES || (e->algorithm != QS_ALG_EC_UNSPECIFIED && e->algorithm != QS_ALG_CURVE25519_UNSPECIFIED)) return;
        curve = (e->id - 2000) / 10, digit = e->id % 10;
        if (by_code) u->code[curve] |= (uint16_t)(1u << digit);
        if (loc->validity & QS_LOC_HAS_RVA && (!u->first[curve] || loc->rva + 1 < u->first[curve])) u->first[curve] = loc->rva + 1;
        if (!h->word && h->bits != QS_NUM_LE && h->bits != QS_NUM_WORDS32 && h->bits != QS_NUM_WORDS64) return; /* text, or as standards print it */
        u->words[curve] |= (uint16_t)(1u << digit);
        if (!h->word && (digit < 5 || digit > 7) && !(curve == CURVE_25519 && digit >= 2)) return;
        if (h->word && curve == CURVE_25519 && digit == 1) return;
    }
    if (by_code) u->code[curve] |= (uint16_t)(1u << digit);
    u->calc[curve] |= (uint16_t)(1u << digit);
}

/* 2: clear with short loops of word products (then the form itself says that it is calculated with); 1: only with big-number code */
static int curve_code(const curve_use *u, uint32_t from, uint32_t to) {
    int best = 0;
    for (uint32_t c = from; c < to; c++) {
        const uint32_t calc = u->calc[c], all = calc | u->words[c];
        if (!u->code[c]) continue;
        if (calc && ((all & (all - 1)) || (c == CURVE_25519 && u->a24))) return 2;
        if (c != CURVE_25519 && (all & 0x18) == 0x18 && (all & 6)) best = 1; /* Gx, Gy and n or b */
        if (c != CURVE_25519 && (u->code[c] & 0x18) == 0x18 && (u->code[c] & 6)) best = 1; /* SPEC D90: the same in any form, if code uses each of them */
    }
    return best;
}
static int curve_proved(const curve_use *u, uint32_t alg, const qs_code_result *code) {
    const int math = code->bn.n ? 1 : code->bn.word_loops ? 2 : 3, ed = curve_code(u, CURVE_25519, CURVE_25519 + 1);
    if (alg == QS_ALG_EC_UNSPECIFIED) return curve_code(u, 0, CURVE_25519) >= math || curve_code(u, CURVE_25519 + 1, CURVES) >= math;
    if (alg == QS_ALG_CURVE25519_UNSPECIFIED) return ed >= math;
    if (alg == QS_ALG_X25519) return u->a24 && (math == 1 || ed >= math); /* SPEC D90: the constant of its ladder in code, with big-number code */
    return alg == QS_ALG_ED448 && math == 1 && u->dom4 && u->order448;
}

static const qs_db_entry *symbol_entry(const qs_sigdb *db, const qs_pe_tables *t, qs_str name) {
    const char *s = qs_pe_str(t, name);
    if (!s || !name.len) return NULL;
    for (uint32_t k = 0; k < db->n; k++) {
        const qs_db_entry *e = &db->entries[k];
        if (e->kind == QS_PK_SYMBOL && e->pattern_len == name.len && memcmp(e->pattern, s, name.len) == 0) return e;
    }
    return NULL;
}

/* SPEC D56: function names of an ELF file; each DB name once, first in .dynsym */
static qs_rc elf_symbols(qs_analysis *a, qs_buf f, const qs_elf *elf, const qs_sigdb *db, group *api, group *impl_g, uint8_t *exported, int *budget_hit);

static qs_rc add_symbol(qs_analysis *a, const qs_db_entry *e, qs_ev_kind kind, const qs_location *loc, uint32_t length,
                        const char *other, group *g, int *budget_hit) {
    if (++a->n_matches > QS_ANALYZE_MAX_MATCHES) { *budget_hit = 1; return QS_RC_OK; }
    qs_evidence ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = (uint16_t)kind;
    ev.subtype = e->kind;
    ev.strength = e->strength;
    ev.rule_id = e->id;
    ev.rule_version = QS_RULE_DB_MATCH_VERSION;
    ev.loc = *loc;
    ev.length = length;
    char name[128], text[256];
    label(e, name, sizeof name);
    snprintf(text, sizeof text, "%s%s%.100s", name, !other ? "" : kind == QS_EV_FORWARDER ? " -> " : " from ", other ? other : "");
    for (char *c = text; *c; c++)
        if (*c < 0x20 || *c > 0x7E) *c = '?'; /* the DLL name comes from the file */
    uint32_t idx;
    qs_rc rc = qs_model_add_evidence(&a->m, &ev, text, &idx);
    if (rc == QS_RC_TOO_LARGE) { *budget_hit = 1; return QS_RC_OK; }
    if (rc == QS_RC_OK && group_add(g, idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
    return rc;
}

static qs_rc elf_symbols(qs_analysis *a, qs_buf f, const qs_elf *elf, const qs_sigdb *db, group *api, group *impl_g, uint8_t *exported, int *budget_hit) {
    uint8_t *seen = (uint8_t *)calloc((size_t)db->n + 1, 1), *want = (uint8_t *)calloc(65536, 1); /* by length and first byte */
    qs_rc rc = seen && want ? QS_RC_OK : QS_RC_NO_MEMORY;
    for (uint32_t k = 0; rc == QS_RC_OK && k < db->n; k++)
        if (db->entries[k].kind == QS_PK_SYMBOL && db->entries[k].pattern_len && db->entries[k].pattern_len <= QS_ELF_MAX_NAME)
            want[db->entries[k].pattern_len << 8 | db->entries[k].pattern[0]] = 1;
    for (int tab = 0; tab < 2; tab++) {
        const qs_elf_table *t = tab ? &elf->sym : &elf->dyn;
        const uint8_t *s;
        uint32_t len;
        uint64_t off;
        for (uint32_t i = 0; rc == QS_RC_OK && !*budget_hit && i < t->n; i++) {
            int kind = qs_elf_symbol(f, elf, t, i, &s, &len, &off);
            if (kind) qs_pr_name(&a->prot, kind == 2 ? QS_PR_CALLS : QS_PR_CONTAINS, s, len);
            if (!kind || !want[len << 8 | s[0]]) continue;
            for (uint32_t k = 0; k < db->n; k++) {
                const qs_db_entry *e = &db->entries[k];
                if (e->kind != QS_PK_SYMBOL || e->pattern_len != len || memcmp(e->pattern, s, len) != 0) continue;
                if (seen[k]) break;
                seen[k] = 1;
                qs_location loc;
                memset(&loc, 0, sizeof loc);
                loc.file_offset = off, loc.validity = QS_LOC_HAS_FILE_OFFSET, loc.section_id = QS_SECTION_NONE;
                rc = add_symbol(a, e, kind == 2 ? QS_EV_IMPORT : tab ? QS_EV_SYMBOL : QS_EV_EXPORT, &loc, elf->mac ? (elf->is64 ? 16u : 12u) : elf->is64 ? 24u : 16u, NULL,
                                kind == 2 ? &api[e->algorithm] : &impl_g[e->algorithm], budget_hit);
                if (kind == 1) exported[e->algorithm] = 1;
                break;
            }
        }
    }
    free(seen);
    free(want);
    return rc;
}

/* SPEC D36, D43: keys and certificates in the file. One finding per (algorithm, kind of asset, private or not,
 * size). Keys that only serve code signing stay evidence (principle 8). */
typedef struct key_group { uint32_t bits; uint8_t alg, cert, priv; group g; } key_group;
typedef struct key_groups { key_group *v; uint32_t n, keys; } key_groups;
/* SPEC D82: where the binary keys and certificates lie (in order, apart from each other), and the Authenticode signatures */
typedef struct key_spans { uint64_t (*v)[2]; uint32_t n; qs_rsa_cursor cur; } key_spans;
static int in_key(const key_spans *s, uint64_t off) {
    uint32_t lo = 0, hi = s->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (s->v[mid][0] <= off) lo = mid + 1;
        else hi = mid;
    }
    return lo && off < s->v[lo - 1][1];
}
static int in_signature(const key_spans *s, uint64_t off) {
    for (uint32_t i = 0; i < s->cur.n_auth; i++)
        if (off >= s->cur.auth[i][0] && off < s->cur.auth[i][1]) return 1;
    return 0;
}

/* evidence for one key; an addition to its group. *stop: a budget is used up */
static qs_rc add_key(qs_analysis *a, const qs_pe_security *sec, qs_rsa_key k, key_groups *kg, int *stop) {
    qs_model *m = &a->m;
    if (++kg->keys > QS_ANALYZE_MAX_KEYS) { *stop = 1; return QS_RC_OK; }
    qs_evidence ev;
    memset(&ev, 0, sizeof ev);
    if (qs_pe_off_to_loc(&a->pe, k.off, &ev.loc) != QS_RC_OK) {
        ev.loc.file_offset = k.off;
        ev.loc.validity = QS_LOC_HAS_FILE_OFFSET;
        ev.loc.section_id = QS_SECTION_NONE;
    }
    for (uint32_t c = 0; c < sec->n; c++)
        if (k.off >= sec->v[c].file_offset && k.off - sec->v[c].file_offset < sec->v[c].length) k.signing = 1;
    uint8_t priv = (uint8_t)qs_key_is_private(k.form), cert = k.form == QS_KEY_X509_CERTIFICATE;
    ev.kind = QS_EV_KEY_MATERIAL;
    ev.subtype = (uint16_t)(k.form | (k.pem ? QS_KEY_PEM : 0) | (k.alg ? k.alg - 1u : 0u) << QS_KEY_ALG_SHIFT);
    ev.strength = QS_STR_STRONG;
    ev.rule_id = k.pq ? QS_RULE_PQ_KEY : !k.bits ? QS_RULE_ENCRYPTED_KEY : priv ? QS_RULE_PRIVATE_KEY : QS_RULE_KEY;
    ev.rule_version = 1;
    ev.length = k.len;
    ev.param = k.bits | (uint32_t)k.curve << QS_KEY_CURVE_SHIFT | (uint32_t)k.pq << QS_KEY_PQ_SHIFT;
    ev.has_sha256 = 1;
    memcpy(ev.sha256, k.sha256, 32);
    ev.cert_sig = k.sig, ev.not_before = k.not_before, ev.not_after = k.not_after;
    if (k.signing) ev.flags |= QS_EVF_CODE_SIGNING_CONTEXT;
    uint32_t idx;
    qs_rc rc = qs_model_add_evidence(m, &ev, NULL, &idx);
    if (rc == QS_RC_TOO_LARGE) { *stop = 1; return QS_RC_OK; }
    if (rc == QS_RC_OK && k.pq && !k.signing) { /* D61: no finding, unless what signed the certificate can be forged */
        uint32_t it = qs_pq_key_item(k.pq);
        if (!a->pq.count[it]++) a->pq.first[it] = k.off;
        k.alg = (uint8_t)qs_cert_sig_algorithm(k.sig);
    }
    if (rc != QS_RC_OK || k.signing || (!k.bits && !(k.pq && k.alg))) return rc; /* D48: an encrypted key shows no algorithm and size */
    uint32_t i = 0;
    while (i < kg->n && !(kg->v[i].alg == k.alg && kg->v[i].bits == k.bits && kg->v[i].cert == cert && kg->v[i].priv == priv)) i++;
    if (i == kg->n) {
        key_group *q = (key_group *)realloc(kg->v, ((size_t)kg->n + 1) * sizeof *q);
        if (!q) return QS_RC_NO_MEMORY;
        kg->v = q;
        memset(&q[i], 0, sizeof q[0]);
        q[i].alg = k.alg, q[i].bits = k.bits, q[i].cert = cert, q[i].priv = priv;
        kg->n++;
    }
    return group_add(&kg->v[i].g, idx, QS_STR_STRONG) != 0 ? QS_RC_NO_MEMORY : QS_RC_OK;
}

/* kt: the text formats of the file (SPEC D71), the caller frees them; whole: it is neither a program nor an archive */
static qs_rc find_keys(qs_analysis *a, qs_buf f, const qs_scan_impl *impl, const qs_pe_security *sec, const qs_code_result *code,
                       int whole, qs_keytext *kt, key_spans *spans, int *budget_hit) {
    qs_model *m = &a->m;
    int use_asm = strcmp(qs_impl_name(impl), "scalar-masm") == 0, stop = 0;
    key_groups kg = {0};
    qs_rsa_cursor cur = {0};
    qs_rc rc = qs_keytext_scan(f, use_asm, whole, kt);
    for (uint32_t i = 0; i < kt->n && rc == QS_RC_OK && !stop; i++) rc = add_key(a, sec, kt->k[i], &kg, &stop);
    if (kt->limited) stop = 1;
    while (rc == QS_RC_OK && !stop) {
        qs_rsa_key k;
        int found = 0;
        rc = qs_rsa_next(f, use_asm, &cur, &k, &found);
        if (rc != QS_RC_OK || !found) break;
        rc = add_key(a, sec, k, &kg, &stop);
        if (rc == QS_RC_OK && spans && !stop && !k.pem && k.form != QS_KEY_PKCS12) {
            if (!spans->v && !(spans->v = malloc((size_t)QS_ANALYZE_MAX_KEYS * sizeof *spans->v))) rc = QS_RC_NO_MEMORY;
            else if (spans->n < QS_ANALYZE_MAX_KEYS) spans->v[spans->n][0] = k.off, spans->v[spans->n++][1] = k.off + k.len;
        }
    }
    if (spans) spans->cur = cur;
    if (stop) *budget_hit = 1;
    if (cur.limited) *budget_hit = 1;
    for (uint32_t i = 0; i < kg.n && rc == QS_RC_OK; i++) {
        qs_hypothesis h;
        memset(&h, 0, sizeof h);
        h.algorithm = kg.v[i].alg;
        h.asset_class = (uint16_t)(kg.v[i].cert ? QS_AC_CERTIFICATE : QS_AC_KEY_MATERIAL);
        h.param = kg.v[i].bits;
        h.strength = QS_STR_STRONG;
        h.outcome = QS_OUT_SUPPORTED; /* the claim: the file holds a key of this size, not that it is used */
        rc = reach_of(a, code, kg.v[i].g.ev, kg.v[i].g.n, &h.reach);
        if (rc != QS_RC_OK) break;
        h.runtime = QS_RT_NOT_TESTED;
        h.rule_id = !kg.v[i].bits ? QS_RULE_CERT_SIGNATURE : kg.v[i].priv ? QS_RULE_PRIVATE_KEY : QS_RULE_KEY;
        h.rule_version = 1;
        rc = qs_model_add_hypothesis(m, &h, kg.v[i].g.ev, kg.v[i].g.n, NULL);
        if (rc == QS_RC_TOO_LARGE) rc = QS_RC_OK, m->truncated = 1;
    }
    for (uint32_t i = 0; i < kg.n; i++) free(kg.v[i].g.ev);
    free(kg.v);
    return rc;
}

/* SPEC D46: evidence for the calls of .NET method bodies, one item per different text (the first place), then the
 * report section. A call without evidence (budget) is marked, so that the section lists none that the findings lack. */
#define MAX_IL_EVIDENCE 256u
static qs_rc managed_calls(qs_analysis *a, qs_buf f, const qs_pe_clr *clr, qs_il_result *il, group *api) {
    qs_rc rc = QS_RC_OK;
    char (*seen)[180] = NULL;
    uint32_t n_seen = 0;
    if (il->n_calls && !(seen = malloc(MAX_IL_EVIDENCE * sizeof *seen))) return QS_RC_NO_MEMORY;
    for (uint32_t i = 0; rc == QS_RC_OK && i < il->n_calls; i++) {
        qs_il_call *k = &il->calls[i];
        char name[QS_IL_NAME], text[180];
        uint32_t s = 0, idx;
        k->skip = 1;
        if (!qs_il_member_name(f, clr, k->member, name)) continue;
        qs_il_text(name, k->algorithm, k->bits, text, sizeof text);
        while (s < n_seen && strcmp(seen[s], text) != 0) s++;
        if (s < n_seen) { k->skip = 0; continue; }
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        if (n_seen == MAX_IL_EVIDENCE || a->n_matches >= QS_ANALYZE_MAX_MATCHES || qs_pe_rva_to_loc(&a->pe, k->rva, &ev.loc) != QS_RC_OK) continue;
        ev.kind = QS_EV_CLR_CALL;
        ev.strength = QS_STR_STRONG;
        ev.rule_id = QS_RULE_CLR_CALL;
        ev.rule_version = 1;
        ev.length = k->ilen;
        rc = qs_model_add_evidence(&a->m, &ev, text, &idx);
        if (rc == QS_RC_TOO_LARGE) { rc = QS_RC_OK; continue; }
        if (rc != QS_RC_OK) break;
        a->n_matches++;
        k->skip = 0;
        memcpy(seen[n_seen++], text, sizeof text);
        if (group_add(&api[k->algorithm], idx, ev.strength) != 0) rc = QS_RC_NO_MEMORY;
    }
    free(seen);
    if (rc != QS_RC_OK) return rc;
    qs_json j;
    qs_json_init(&j, 0, 0);
    rc = qs_il_write(&j, f, clr, il);
    if (rc == QS_RC_OK) rc = qs_json_finish(&j);
    if (rc == QS_RC_OK && !(a->il_json = (char *)malloc(j.len + 1))) rc = QS_RC_NO_MEMORY;
    if (rc == QS_RC_OK) memcpy(a->il_json, j.buf, j.len + 1), a->il_len = j.len;
    qs_json_free(&j);
    return rc;
}

/* SPEC D47: DB types that this file defines itself, with code (a crypto library, or one merged into a program).
 * Not System.*: those types belong to .NET, whose own assemblies pass the work on to the operating system. */
static uint32_t defined_types(qs_buf f, const qs_pe_clr *clr, const qs_sigdb *db, qs_il_def *defs, uint32_t *rows, const qs_db_entry **out) {
    const qs_db_entry *want[QS_IL_MAX_DEFS];
    uint32_t n_want = 0, n = 0;
    for (uint32_t k = 0; k < db->n && n_want < QS_IL_MAX_DEFS; k++)
        if (db->entries[k].kind == QS_PK_CLR_TYPE && (db->entries[k].pattern_len < 7 || memcmp(db->entries[k].pattern, "System.", 7) != 0))
            want[n_want++] = &db->entries[k];
    const char *ns, *name;
    for (uint32_t i = 0; n_want && qs_il_type_def(f, clr, i, &ns, &name); i++) {
        size_t a = strlen(ns), b = strlen(name);
        for (uint32_t k = 0; a && b && k < n_want; k++) {
            const qs_db_entry *e = want[k];
            size_t en = e->pattern_len > b + 1 ? e->pattern_len - b - 1 : 0; /* length of the entry's namespace */
            /* also behind a prefix: programs that carry a copy rename Org.X to My.App.Org.X */
            if (en == 0 || en > a || (en < a && ns[a - en - 1] != '.') || e->pattern[en] != '.' || memcmp(e->pattern, ns + a - en, en) != 0 ||
                memcmp(e->pattern + en + 1, name, b) != 0) continue;
            qs_il_def_methods(f, clr, i, &defs[n]);
            if (!defs[n].has_body) break;
            rows[n] = i, out[n++] = e;
            want[k] = want[--n_want]; /* one definition is enough */
            break;
        }
    }
    return n;
}

#define RSA_PADDING_MAX 16u /* evidence items; more add nothing */
static qs_rc scan_and_classify(qs_analysis *a, qs_buf f, const qs_sigdb *db, const qs_scan_impl *impl,
                               const qs_pe_security *sec, const qs_pe_packing *pk, const qs_code_result *code,
                               const qs_pe_clr *clr, const qs_pe_tables *t, const uint32_t *starts, uint32_t n_starts, const qs_elf *elf) {
    qs_model *m = &a->m;
    group api[QS_ALG_COUNT_], impl_g[QS_ALG_COUNT_];
    memset(api, 0, sizeof api);
    memset(impl_g, 0, sizeof impl_g);
    int cng = imports_cng(t);
    uint8_t exported[QS_ALG_COUNT_] = {0}; /* SPEC D34: the export table offers this algorithm */
    int budget_hit = 0;
    qs_rc rc = elf ? elf_symbols(a, f, elf, db, api, impl_g, exported, &budget_hit) : QS_RC_OK;
    for (uint32_t i = 0; i < t->num_entries; i++) { /* SPEC D76 */
        const char *s = qs_pe_str(t, t->entries[i].name);
        if (s) qs_pr_name(&a->prot, QS_PR_CALLS, (const uint8_t *)s, strlen(s));
    }
    for (uint32_t i = 0; i < t->num_exports; i++) {
        const char *s = t->exports_v[i].kind == QS_EXPK_CODE ? qs_pe_str(t, t->exports_v[i].name) : NULL;
        if (s) qs_pr_name(&a->prot, QS_PR_CONTAINS, (const uint8_t *)s, strlen(s));
    }

    /* SPEC D23: instructions whose immediate operand is a DB value (decoded by qs_code_analyze) */
    for (uint32_t i = 0; code && rc == QS_RC_OK && !budget_hit && i < code->n_imms; i++) {
        const qs_code_imm *h = &code->imms[i];
        if (h->watch >= a->n_imm_watch) { rc = QS_RC_BAD_ARG; break; }
        const qs_db_entry *e = a->imm_entry[h->watch];
        if (++a->n_matches > QS_ANALYZE_MAX_MATCHES / 2) { budget_hit = 1; break; }
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        if (qs_pe_rva_to_loc(&a->pe, h->rva, &ev.loc) != QS_RC_OK) continue;
        ev.kind = QS_EV_CODE_IMMEDIATE;
        ev.subtype = e->kind;
        ev.strength = e->strength;
        ev.rule_id = e->id;
        ev.rule_version = QS_RULE_DB_MATCH_VERSION;
        ev.length = h->ilen;
        if (h->reachable) ev.flags |= QS_EVF_DECODED_FROM_ENTRY;
        if (pk->outcome != QS_PACK_NOT_INDICATED && (ev.loc.validity & QS_LOC_IN_SECTION))
            for (uint32_t p = 0; p < pk->n_hits; p++)
                if (pk->hits[p].ind == QS_PI_HIGH_ENTROPY_EXEC && pk->hits[p].section == ev.loc.section_id)
                    ev.flags |= QS_EVF_IN_PACKED_REGION;
        char text[160];
        if (a->pe.machine == QS_PE_MACHINE_ARM64) snprintf(text, sizeof text, "immediate %llu (built by moves that end here)", (unsigned long long)a->imm_watch[h->watch]);
        else snprintf(text, sizeof text, "immediate %llu (%u-byte operand at instruction +%u)",
                 (unsigned long long)a->imm_watch[h->watch], h->imm_size, h->imm_off);
        uint32_t idx;
        rc = qs_model_add_evidence(m, &ev, text, &idx);
        if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
        if (rc != QS_RC_OK) break;
        if (group_add(&impl_g[e->algorithm], idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
    }

    int block_head = 0; /* SPEC D85 */
    /* SPEC D63: the padding of an RSA signature block being written, only next to big-number code */
    for (uint32_t i = 0; code && (code->bn.n || code->bn.word_loops) && rc == QS_RC_OK && !budget_hit && i < code->bn.n_marks && i < RSA_PADDING_MAX; i++) {
        const qs_bn_mark *h = &code->bn.marks[i];
        block_head |= h->head;
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        if (qs_pe_rva_to_loc(&a->pe, h->rva, &ev.loc) != QS_RC_OK) continue;
        ev.kind = QS_EV_CODE_PATTERN;
        ev.strength = QS_STR_WEAK;
        ev.rule_id = QS_RULE_RSA_PADDING;
        ev.rule_version = 1;
        ev.length = h->ilen;
        if (h->reachable) ev.flags |= QS_EVF_DECODED_FROM_ENTRY;
        uint32_t idx;
        rc = qs_model_add_evidence(m, &ev, "code that fills with FF next to a 00 01 or 01, as in RSA PKCS #1 v1.5 signature padding", &idx);
        if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
        if (rc == QS_RC_OK && group_add(&impl_g[QS_ALG_RSA], idx, QS_STR_WEAK) != 0) rc = QS_RC_NO_MEMORY;
    }

    /* SPEC D86: code that builds or checks RSA blocks; kinds: which of the shapes were seen */
    uint32_t kinds = 0;
    for (uint32_t i = 0; code && (code->bn.n || code->bn.word_loops) && rc == QS_RC_OK && !budget_hit && i < code->rp.n_hits && i < RSA_PADDING_MAX; i++) {
        static const char *const T[QS_RP_COUNT_] = {"", "code that writes an RSA PKCS #1 v1.5 block (00 01 or 00 02, padding of the right length)",
            "code that checks an RSA PKCS #1 v1.5 block (00 01 or 00 02, at least 8 bytes of padding)",
            "code that uses the RSA identifier 1.2.840.113549.1.1 as numbers",
            "code that handles an RSA-PSS block (last byte BC, unused first bits cut off)"};
        const qs_rp_hit *h = &code->rp.hits[i];
        if (h->kind == QS_RP_OID && !code->bn.n) continue; /* readers of certificates know the number too */
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        if (qs_pe_rva_to_loc(&a->pe, h->rva, &ev.loc) != QS_RC_OK) continue;
        ev.kind = QS_EV_CODE_PATTERN;
        ev.strength = QS_STR_WEAK;
        ev.rule_id = QS_RULE_RSA_PADDING;
        ev.rule_version = 2;
        ev.length = h->ilen;
        if (h->reachable) ev.flags |= QS_EVF_DECODED_FROM_ENTRY;
        uint32_t idx;
        rc = qs_model_add_evidence(m, &ev, T[h->kind], &idx);
        if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
        if (rc == QS_RC_OK && group_add(&impl_g[QS_ALG_RSA], idx, QS_STR_WEAK) != 0) rc = QS_RC_NO_MEMORY;
        block_head = 1;
        if (h->kind != QS_RP_OID) kinds |= 1u << h->kind;
    }
    const int products = code && (code->bn.n || code->bn.word_loops); /* the shapes below say what the products are for */
    int rsa_code = products && (kinds & (kinds - 1)) != 0;            /* two different shapes */
    /* SPEC D90: the block 00 BT with padding of the right length, and the FF of that padding within 64 bytes of it */
    for (uint32_t i = 0; products && !rsa_code && i < code->rp.n_hits; i++)
        for (uint32_t k = 0; code->rp.hits[i].kind == QS_RP_WRITE && k < code->bn.n_marks && !rsa_code; k++) {
            const uint32_t x = code->rp.hits[i].rva, y = code->bn.marks[k].rva;
            rsa_code = (x > y ? x - y : y - x) <= 64;
        }

    /* SPEC D42: calls that pass an algorithm to a crypto function of Windows or (SPEC D80) OpenSSL */
    for (uint32_t i = 0; code && rc == QS_RC_OK && !budget_hit && i < code->n_df; i++) {
        const qs_df_call *h = &code->df[i];
        qs_df_fact w = qs_df_meaning(f, &a->pe, h);
        if (w.cls != QS_DF_PUBLIC_KEY) continue;
        int again = 0; /* two values of one call can mean the same */
        for (uint32_t e = i; e > 0 && code->df[e].alt && !again; e--) {
            qs_df_fact q = qs_df_meaning(f, &a->pe, h - (i - e + 1));
            again = q.cls == QS_DF_PUBLIC_KEY && q.algorithm == w.algorithm && q.bits == w.bits;
        }
        if (again) continue;
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        if (qs_pe_rva_to_loc(&a->pe, h->rva, &ev.loc) != QS_RC_OK) continue;
        ev.kind = QS_EV_CALL_ARGUMENT;
        ev.strength = (uint8_t)(w.writable || h->followed ? QS_STR_MODERATE : QS_STR_STRONG);
        ev.rule_id = QS_RULE_CALL_ARGUMENT;
        ev.rule_version = 1;
        ev.length = h->ilen;
        if (h->reachable) ev.flags |= QS_EVF_DECODED_FROM_ENTRY;
        char text[128];
        int n = snprintf(text, sizeof text, "%s is passed %s", qs_df_api_name(h->api), qs_algorithm_name(w.algorithm));
        if (w.bits) snprintf(text + n, sizeof text - (size_t)n, ", %u bits", w.bits);
        if (h->followed) strcat_s(text, sizeof text, " on a path through the code");
        if (w.writable) strcat_s(text, sizeof text, " (name in writable data)");
        uint32_t idx;
        rc = qs_model_add_evidence(m, &ev, text, &idx);
        if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
        if (rc == QS_RC_OK && group_add(&api[w.algorithm], idx, ev.strength) != 0) rc = QS_RC_NO_MEMORY;
    }

    /* SPEC D34: library functions by name. An import (or a forwarder) means this module asks another
     * one for the algorithm; its evidence is the IAT slot, so code that calls through the slot is a
     * reference to it. An exported code address means this module offers the function itself. */
    for (uint32_t i = 0; rc == QS_RC_OK && !budget_hit && i < t->num_entries; i++) {
        const qs_imp_entry *im = &t->entries[i];
        const qs_db_entry *e = symbol_entry(db, t, im->name);
        if (!e) continue;
        const char *dll = qs_pe_str(t, t->modules[im->module].name);
        rc = add_symbol(a, e, t->modules[im->module].kind == QS_IMPK_DELAY ? QS_EV_DELAY_IMPORT : QS_EV_IMPORT, &im->slot_loc,
                        a->pe.magic == 0x20B ? 8u : 4u, dll, &api[e->algorithm], &budget_hit);
    }
    for (uint32_t i = 0; rc == QS_RC_OK && !budget_hit && i < t->num_exports; i++) {
        const qs_exp_entry *x = &t->exports_v[i];
        if (x->kind != QS_EXPK_CODE && x->kind != QS_EXPK_FORWARDER) continue;
        const qs_db_entry *e = symbol_entry(db, t, x->name);
        if (!e) continue;
        int fwd = x->kind == QS_EXPK_FORWARDER;
        rc = add_symbol(a, e, fwd ? QS_EV_FORWARDER : QS_EV_EXPORT, fwd ? &x->eat_loc : &x->target_loc, fwd ? 4u : 1u,
                        fwd ? qs_pe_str(t, x->forwarder) : NULL, fwd ? &api[e->algorithm] : &impl_g[e->algorithm], &budget_hit);
        if (!fwd) exported[e->algorithm] = 1;
    }

    /* SPEC D54: functions of a Go program by name; the first one of each name */
    qs_go_table go;
    if (rc == QS_RC_OK && !budget_hit && (!elf || a->pe.num_sections) && qs_go_find(f, &a->pe, &go)) {
        uint8_t *seen = (uint8_t *)calloc((size_t)db->n + 1, 1);
        if (!seen) rc = QS_RC_NO_MEMORY;
        char name[QS_GO_MAX_NAME];
        uint64_t off;
        uint32_t rva;
        for (uint32_t i = 0; rc == QS_RC_OK && !budget_hit && i < go.n; i++) {
            if (!qs_go_func(f, &a->pe, &go, i, name, &off, &rva)) continue;
            qs_pr_go(&a->prot, name);
            if (strncmp(name, "crypto/", 7) != 0 && strncmp(name, "golang.org/x/crypto/", 20) != 0) continue;
            size_t len = strlen(name);
            for (uint32_t k = 0; k < db->n; k++) {
                const qs_db_entry *e = &db->entries[k];
                if (e->kind != QS_PK_SYMBOL || e->pattern_len != len || seen[k] || memcmp(e->pattern, name, len) != 0) continue;
                qs_location loc;
                int fn = rva && qs_pe_rva_to_loc(&a->pe, rva, &loc) == QS_RC_OK;
                if (!fn && qs_pe_off_to_loc(&a->pe, off, &loc) != QS_RC_OK) break;
                seen[k] = 1;
                rc = add_symbol(a, e, QS_EV_GO_FUNCTION, &loc, fn ? 1u : (uint32_t)len, NULL, &impl_g[e->algorithm], &budget_hit);
                exported[e->algorithm] = 1;
                break;
            }
        }
        free(seen);
    }

    /* SPEC D33: .NET types of other assemblies that the metadata names */
    int dotnet = clr->info.status == QS_TBL_ANALYZED;
    uint8_t *type_alg = NULL;
    if (rc == QS_RC_OK && dotnet && !(type_alg = (uint8_t *)calloc((size_t)clr->rows + 1, 1))) rc = QS_RC_NO_MEMORY;
    for (uint32_t i = 0; rc == QS_RC_OK && !budget_hit && i < clr->rows; i++) {
        qs_clr_typeref r;
        qs_pe_clr_row(f, clr, i, &r);
        if (r.name_len == QS_CLR_BAD_NAME || r.ns_len == QS_CLR_BAD_NAME) continue;
        uint8_t full[64];
        if (r.ns_len && (uint32_t)r.ns_len + 1u + r.name_len <= sizeof full) {
            memcpy(full, f.ptr + r.ns, r.ns_len), full[r.ns_len] = '.', memcpy(full + r.ns_len + 1, f.ptr + r.name, r.name_len);
            qs_pr_name(&a->prot, QS_PR_CALLS, full, (uint64_t)r.ns_len + 1 + r.name_len);
        }
        for (uint32_t k = 0; k < db->n; k++) {
            const qs_db_entry *e = &db->entries[k];
            if (e->kind != QS_PK_CLR_TYPE || e->pattern_len != (uint32_t)r.ns_len + 1u + r.name_len ||
                e->pattern[r.ns_len] != '.' || memcmp(e->pattern, f.ptr + r.ns, r.ns_len) != 0 ||
                memcmp(e->pattern + r.ns_len + 1, f.ptr + r.name, r.name_len) != 0)
                continue;
            if (type_alg) type_alg[i] = (uint8_t)e->algorithm;
            if (++a->n_matches > QS_ANALYZE_MAX_MATCHES / 2) { budget_hit = 1; break; }
            qs_evidence ev;
            memset(&ev, 0, sizeof ev);
            if (qs_pe_off_to_loc(&a->pe, r.row, &ev.loc) != QS_RC_OK) continue;
            ev.kind = QS_EV_CLR_TYPEREF;
            ev.subtype = e->kind;
            ev.strength = e->strength;
            ev.rule_id = e->id;
            ev.rule_version = QS_RULE_DB_MATCH_VERSION;
            ev.length = clr->row_size;
            char text[160];
            label(e, text, sizeof text);
            uint32_t idx;
            rc = qs_model_add_evidence(m, &ev, text, &idx);
            if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
            if (rc == QS_RC_OK && group_add(&api[e->algorithm], idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
            break; /* ids are unique per pattern */
        }
    }
    int il_no_math = 0; /* SPEC D84 */
    const char *own_ns, *own_name; /* SPEC D76: a library that is one of the watched ones itself */
    for (uint32_t i = 0; rc == QS_RC_OK && dotnet && qs_il_type_def(f, clr, i, &own_ns, &own_name); i++) {
        char full[64];
        int n = own_ns[0] ? snprintf(full, sizeof full, "%s.%s", own_ns, own_name) : 0;
        if (n > 0 && n < (int)sizeof full) qs_pr_name(&a->prot, QS_PR_CONTAINS, (const uint8_t *)full, (uint64_t)n);
    }
    if (rc == QS_RC_OK && dotnet) {
        qs_il_result il;
        qs_il_def defs[QS_IL_MAX_DEFS];
        uint32_t def_row[QS_IL_MAX_DEFS], n_defs = 0;
        const qs_db_entry *def_db[QS_IL_MAX_DEFS];
        if (!budget_hit) n_defs = defined_types(f, clr, db, defs, def_row, def_db);
        rc = qs_il_scan(f, &a->pe, clr, type_alg, defs, n_defs, &il);
        for (uint32_t i = 0; rc == QS_RC_OK && !budget_hit && i < n_defs; i++) {
            const qs_db_entry *e = def_db[i];
            if (++a->n_matches > QS_ANALYZE_MAX_MATCHES / 2) { budget_hit = 1; break; }
            qs_evidence ev;
            memset(&ev, 0, sizeof ev);
            if (qs_pe_off_to_loc(&a->pe, clr->typedef_off + (uint64_t)def_row[i] * clr->typedef_size, &ev.loc) != QS_RC_OK) continue;
            ev.kind = QS_EV_CLR_TYPEDEF;
            ev.subtype = e->kind;
            ev.strength = e->strength;
            ev.rule_id = e->id;
            ev.rule_version = QS_RULE_DB_MATCH_VERSION;
            ev.length = clr->typedef_size;
            ev.param = defs[i].called;
            char text[160];
            label(e, text, sizeof text);
            uint32_t idx;
            rc = qs_model_add_evidence(m, &ev, text, &idx);
            if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
            if (rc == QS_RC_OK && group_add(&impl_g[e->algorithm], idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
            exported[e->algorithm] = 1; /* as for a named export: the library's own name on code in this file */
        }
        if (rc == QS_RC_OK) rc = managed_calls(a, f, clr, &il, api);
        if (rc == QS_RC_OK) {
            char text[160];
            const char *why = (uint64_t)il.undecodable * 4 >= (uint64_t)il.bodies * 3 && il.undecodable >= 16 ? "; probably encrypted by a protector" : "";
            if (il.stripped) snprintf(text, sizeof text, "a reference assembly: its %u methods have no code; programs run with another copy of this library", il.bodies);
            else if (il.layout_ok) snprintf(text, sizeof text, "%u method bodies (%llu bytes of IL), %u not fully decoded, %u methods are machine code%s", il.bodies, (unsigned long long)il.il_bytes, il.undecodable, il.native, why);
            else snprintf(text, sizeof text, "the metadata tables of the method bodies do not fit the file");
            rc = qs_model_add_coverage(m, QS_STAGE_CLR_CODE, il.undecodable || il.budget_hit || !il.layout_ok ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                       il.budget_hit ? QS_CR_BUDGET_EXHAUSTED : il.undecodable || !il.layout_ok ? QS_CR_MALFORMED : QS_CR_NONE, 0, 0, text);
        }
        il_no_math = rc == QS_RC_OK && il.layout_ok && !il.undecodable && !il.budget_hit && !il.native && !il.math;
        qs_il_free(&il);
    }
    free(type_alg);
    if (code && code->imm_budget_hit) budget_hit = 1;
    if (rc == QS_RC_OK) { /* SPEC D44; a code signature's algorithms are the signer's, not the program's */
        uint64_t lo = UINT64_MAX, hi = 0;
        for (uint32_t c = 0; c < sec->n; c++) {
            uint64_t at = sec->v[c].file_offset, to = at + sec->v[c].length;
            if (at < lo) lo = at;
            if (to > hi) hi = to;
        }
        rc = qs_pq_scan(f, lo, hi, &a->pq);
        a->have_pq = rc == QS_RC_OK;
        if (rc == QS_RC_OK) rc = qs_pr_scan(f, lo, hi, &a->prot);
        qs_libver_scan(f, &a->libs);
    }
    key_spans spans;
    memset(&spans, 0, sizeof spans);
    if (rc == QS_RC_OK) {
        qs_keytext kt;
        memset(&kt, 0, sizeof kt);
        rc = find_keys(a, f, impl, sec, code, 0, &kt, &spans, &budget_hit);
        qs_keytext_free(&kt);
    }

    /* Byte patterns last (SPEC D50): anyone can append any number of them to a file, so they must not use up
     * the budget that calls, imports, metadata and keys need. */
    enum { CHUNK = 4096 };
    qs_match *out = (qs_match *)malloc(CHUNK * sizeof *out);
    uint32_t *per_rule = (uint32_t *)calloc((size_t)db->n + 1, sizeof *per_rule);
    if (rc == QS_RC_OK && (out == NULL || per_rule == NULL)) rc = QS_RC_NO_MEMORY;
    const uint32_t left = QS_ANALYZE_MAX_MATCHES > a->n_matches ? QS_ANALYZE_MAX_MATCHES - a->n_matches : 0;
    const uint32_t share = left / 2 / (db->n + 1);
    uint32_t scanned = 0;
    int stop = 0;
    curve_use curves;
    memset(&curves, 0, sizeof curves);
    qs_cursor cur;
    qs_cursor_init(&cur, f.len, &db->scan);
    qs_status st = QS_OUTPUT_FULL;
    uint32_t n_num = 0, next_num = 0; /* SPEC D62: the NUMBER entries, through the same steps */
    int more_num = 0;
    qs_num_hit *num = (qs_num_hit *)malloc(QS_NUM_MAX_HITS * sizeof *num);
    if (rc == QS_RC_OK) rc = num ? qs_num_scan(f, db, num, QS_NUM_MAX_HITS, &n_num, &more_num) : QS_RC_NO_MEMORY;
    if (more_num) budget_hit = 1;
    while (rc == QS_RC_OK && !stop && (st != QS_DONE || next_num < n_num)) {
        uint32_t cnt = 0, req = 0;
        const qs_num_hit *nh = st == QS_DONE ? num + next_num : NULL;
        if (nh)
            for (; cnt < CHUNK && next_num < n_num; next_num++) out[cnt++] = (qs_match){num[next_num].off, db->entries[num[next_num].entry].id, num[next_num].len};
        else st = qs_scan(impl, f.ptr, f.len, &db->scan, &cur, out, CHUNK, &cnt, UINT64_MAX, &req);
        if (st == QS_ERR_OUT_CAP) { budget_hit = 1; break; } /* > 4096 matches in one segment */
        if (st != QS_DONE && st != QS_OUTPUT_FULL && st != QS_BUDGET_EXHAUSTED) { rc = QS_RC_BAD_ARG; break; }
        for (uint32_t i = 0; i < cnt && rc == QS_RC_OK; i++) {
            const qs_db_entry *e = entry_by_id(db, out[i].id);
            if (e == NULL) { rc = QS_RC_BAD_ARG; break; }
            int str = e->kind == QS_PK_ANSI || e->kind == QS_PK_UTF16LE;
            if (!nh && (e->flags & QS_PATF_WHOLE_STRING) &&
                !is_whole(f, out[i].offset, out[i].len, e->kind == QS_PK_UTF16LE ? 2u : 1u)) {
                a->n_whole_rejected++;
                continue;
            }
            /* A bare OID value right after its own DER header (06, length) is the full DER OID,
             * which the OID_DER pattern already reports: count those bytes once. */
            if (e->kind == QS_PK_OID_VALUE && out[i].offset >= 2 && f.ptr[out[i].offset - 2] == 0x06 &&
                f.ptr[out[i].offset - 1] == out[i].len) {
                a->n_oid_value_in_der++;
                continue;
            }
            /* Once half of the budget is used, a rule keeps only its share: a flood of one pattern cannot
             * hide the others. */
            uint32_t *mine = &per_rule[e - db->entries];
            if (scanned >= left / 2 && *mine >= share) { budget_hit = 1; continue; }
            if (scanned == left) { budget_hit = stop = 1; break; }
            scanned++, (*mine)++, a->n_matches++;
            qs_evidence ev;
            memset(&ev, 0, sizeof ev);
            if (qs_pe_off_to_loc(&a->pe, out[i].offset, &ev.loc) != QS_RC_OK) {
                ev.loc.file_offset = out[i].offset;
                ev.loc.validity = QS_LOC_HAS_FILE_OFFSET;
                ev.loc.section_id = QS_SECTION_NONE;
            }
            ev.kind = (uint16_t)(e->kind == QS_PK_ANSI ? QS_EV_STRING_ANSI
                                 : e->kind == QS_PK_UTF16LE ? QS_EV_STRING_UTF16 : QS_EV_BYTE_PATTERN);
            ev.subtype = e->kind;
            ev.strength = e->strength;
            ev.rule_id = e->id;
            ev.rule_version = QS_RULE_DB_MATCH_VERSION;
            ev.length = out[i].len;
            if (!nh && (e->flags & QS_PATF_WHOLE_STRING)) ev.flags |= QS_EVF_WHOLE_STRING;
            int signing = !str && in_signature(&spans, out[i].offset); /* also one in a file carried inside */
            for (uint32_t c = 0; c < sec->n; c++)
                if (out[i].offset >= sec->v[c].file_offset && out[i].offset - sec->v[c].file_offset < sec->v[c].length)
                    signing = 1;
            if (signing && e->id >= 2110 && e->id <= 2115) continue; /* D62: every PKCS #7 signature holds a DigestInfo */
            if (signing) ev.flags |= QS_EVF_CODE_SIGNING_CONTEXT;
            if (pk->outcome != QS_PACK_NOT_INDICATED && (ev.loc.validity & QS_LOC_IN_SECTION))
                for (uint32_t h = 0; h < pk->n_hits; h++)
                    if (pk->hits[h].ind == QS_PI_HIGH_ENTROPY_EXEC && pk->hits[h].section == ev.loc.section_id)
                        ev.flags |= QS_EVF_IN_PACKED_REGION;
            char text[160];
            if (nh) qs_num_label(&nh[i], e, text, sizeof text);
            else label(e, text, sizeof text);
            uint32_t idx;
            rc = qs_model_add_evidence(m, &ev, text, &idx);
            if (rc == QS_RC_TOO_LARGE) { budget_hit = stop = 1; rc = QS_RC_OK; break; }
            if (rc != QS_RC_OK) break;
            if (signing) continue; /* principle 8: never product crypto */
            if (!str && in_key(&spans, out[i].offset)) continue; /* SPEC D82: part of a key or certificate, which has its own finding */
            group *g = str ? &api[e->algorithm] : &impl_g[e->algorithm];
            if (group_add(g, idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
            if (!str) {
                const int by_code = used_by_code(code, &ev);
                curve_note(&curves, e, nh ? &nh[i] : NULL, by_code, &ev.loc);
                if (e->id == 2101 && nh && !nh[i].word && nh[i].bits == QS_NUM_LE && ffdhe_used(code, &ev)) curves.ffdhe = 1;
                if (e->id >= 2110 && e->id <= 2115 && by_code) curves.headers |= 1u << (e->id - 2110);
                if (e->algorithm == QS_ALG_RSA && (e->kind == QS_PK_OID_DER || e->kind == QS_PK_OID_VALUE) && by_code) curves.rsa_oid = 1;
            }
        }
    }
    free(out), free(num);
    /* SPEC D53: names the code builds. Only names that nothing above found are looked for. */
    char built[200] = "";
    if (rc == QS_RC_OK && code) {
        qs_sd_result sd = {0};
        uint8_t *skip = (uint8_t *)calloc((size_t)db->n + 1, 1);
        for (uint32_t i = 0; skip && i < db->n; i++) skip[i] = per_rule[i] != 0;
        for (uint32_t i = 0; skip && i < m->n_ev; i++) {
            const qs_db_entry *e = entry_by_id(db, m->ev[i].rule_id);
            if (e) skip[e - db->entries] = 1;
        }
        rc = skip ? qs_sd_run(f, &a->pe, t, starts, n_starts, db, skip, 0, &sd) : QS_RC_NO_MEMORY;
        free(skip);
        for (uint32_t i = 0; rc == QS_RC_OK && i < sd.n; i++) {
            const qs_db_entry *e = &db->entries[sd.v[i].entry];
            qs_evidence ev;
            memset(&ev, 0, sizeof ev);
            if (qs_pe_rva_to_loc(&a->pe, sd.v[i].func_rva, &ev.loc) != QS_RC_OK) continue;
            ev.kind = QS_EV_BUILT_STRING;
            ev.subtype = e->kind;
            ev.strength = e->strength;
            ev.rule_id = e->id;
            ev.rule_version = QS_RULE_DB_MATCH_VERSION;
            ev.length = 1;
            char text[160];
            label(e, text, sizeof text);
            uint32_t idx;
            rc = qs_model_add_evidence(m, &ev, text, &idx);
            if (rc == QS_RC_TOO_LARGE) { budget_hit = 1; rc = QS_RC_OK; break; }
            if (rc == QS_RC_OK && group_add(&api[e->algorithm], idx, e->strength) != 0) rc = QS_RC_NO_MEMORY;
        }
        if (rc == QS_RC_OK) snprintf(built, sizeof built, "names built by code: %u of %u functions tried, %u found (%llu instructions interpreted)", sd.started, sd.functions, sd.n, (unsigned long long)sd.insns);
        if (skip) qs_sd_free(&sd);
    }
    free(per_rule);
    free(spans.v);

    if (rc == QS_RC_OK)
        rc = qs_model_add_coverage(m, QS_STAGE_BYTE_SCAN, budget_hit ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                   budget_hit ? QS_CR_BUDGET_EXHAUSTED : QS_CR_NONE, 0, 0, NULL);
    if (rc == QS_RC_OK)
        rc = qs_model_add_coverage(m, QS_STAGE_STRINGS, budget_hit ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                   budget_hit ? QS_CR_BUDGET_EXHAUSTED : QS_CR_NONE, 0, 0, built[0] ? built : NULL);
    for (uint32_t i = 0; i < impl_g[QS_ALG_X25519].n; i++)
        if (m->ev[impl_g[QS_ALG_X25519].ev[i]].kind == QS_EV_CODE_IMMEDIATE) curves.a24 = 1;
    /* SPEC D90: numbers kept in one record: code refers to its start, at most 8 bytes before the first number */
    for (uint32_t c = 0; code && c < CURVES; c++)
        if (curves.first[c] > 8 && !curves.code[c] && code_refers(code, curves.first[c] - 9, 9, 1)) curves.code[c] = 1;
    int use = -1; /* key_functions, when it is needed */
    /* SPEC D83: the native code was decoded, most of it, and none of it multiplies big numbers, which every algorithm looked for needs */
    int no_math = code && !code->budget_hit && !code->bn.budget_hit && !code->bn.n && !code->bn.word_loops && clr->info.status == QS_TBL_ABSENT &&
                  pk->outcome == QS_PACK_NOT_INDICATED && (code->code_bytes < 4096 || code->decoded_bytes * 2 >= code->code_bytes);
    if (il_no_math && pk->outcome == QS_PACK_NOT_INDICATED) no_math = 1; /* SPEC D84: the same for .NET, where the methods are IL */
    for (uint32_t alg = 1; alg < QS_ALG_COUNT_ && rc == QS_RC_OK; alg++) {
        int used = 0; /* there is a finding for the use through another library */
        for (int fam = 0; fam < 2 && rc == QS_RC_OK; fam++) {
            group *g = fam ? &impl_g[alg] : &api[alg];
            if (g->n == 0) continue;
            if (!fam && !cng && only_two_letter_names(m, db, g)) continue; /* the evidence stays, without a finding */
            if (!fam && impl_g[alg].n && !(no_math && only_ids(m, &impl_g[alg])) && only_ascii_names(m, db, g)) continue;
            int names = fam ? 0 : only_names(m, g), usable = 1;
            if (names) {
                if (use < 0) use = key_functions(f);
                usable = (use & key_use_of(alg)) != 0;
            }
            if (!usable && names == 2 && g->strength < QS_STR_MODERATE) continue; /* L"RSA" is then a word: the evidence stays */
            qs_hypothesis h;
            memset(&h, 0, sizeof h);
            h.algorithm = (uint16_t)alg;
            h.asset_class = (uint16_t)(fam ? QS_AC_IMPLEMENTATION : QS_AC_API_DEPENDENCY);
            h.strength = g->strength;
            /* code inside the file: constants and OIDs alone stay UNRESOLVED; a named export is the library's own claim */
            h.outcome = (uint8_t)((!fam || exported[alg]) && g->strength >= QS_STR_MODERATE ? QS_OUT_SUPPORTED : QS_OUT_UNRESOLVED);
            rc = reach_of(a, code, g->ev, g->n, &h.reach);
            if (rc != QS_RC_OK) break;
            if (fam && no_math && (used || h.reach == QS_REACH_NO_REFERENCE_FOUND) && only_ids(m, g)) continue; /* the evidence stays */
            if (fam && code && !code->bn.n && !block_head && only_padding(m, g)) continue; /* SPEC D85: 01 FF FF.. is also how flags are set up; the evidence stays */
            /* SPEC D89: one shape of block code with a DigestInfo or (PKCS #1 v1.5) an OID of RSA that code uses; below: or the FF padding */
            if (fam && products &&
                ((curves.headers && kinds) || (curves.rsa_oid && kinds & (1u << QS_RP_WRITE | 1u << QS_RP_CHECK)))) rsa_code = 1;
            /* SPEC D90: or a DigestInfo that code uses, with code for the FF padding anywhere, or those of three hashes; OpenSSH has these too, but calls another library for RSA */
            if (fam && code && code->bn.n && curves.headers && (code->bn.n_marks || (!used && three_bits(curves.headers)))) rsa_code = 1;
            if (fam && ((alg == QS_ALG_RSA && rsa_code) || (alg == QS_ALG_FFDH && curves.ffdhe && code->bn.n))) {
                h.outcome = QS_OUT_SUPPORTED;
                if (h.strength < QS_STR_MODERATE) h.strength = QS_STR_MODERATE;
            }
            if (fam && code && curve_proved(&curves, alg, code)) { /* SPEC D88 */
                h.outcome = QS_OUT_SUPPORTED;
                if (h.strength < QS_STR_MODERATE) h.strength = QS_STR_MODERATE;
            }
            if (!fam) used = 1;
            /* SPEC D82: a name is clear evidence only with a function to use it, and in native code with a reference to it */
            if (names && (!usable || (code && clr->info.status == QS_TBL_ABSENT && h.reach == QS_REACH_NO_REFERENCE_FOUND))) h.outcome = QS_OUT_UNRESOLVED;
            h.runtime = QS_RT_NOT_TESTED;
            h.rule_id = fam ? QS_RULE_IMPLEMENTATION : QS_RULE_API_DEPENDENCY;
            h.rule_version = 9; /* 2: SPEC D34; 3: D82; 4: D83; 5: D85; 6: D86; 7: D88; 8: D89; 9: D90 */
            rc = qs_model_add_hypothesis(m, &h, g->ev, g->n, NULL);
            if (rc == QS_RC_TOO_LARGE) rc = QS_RC_OK, m->truncated = 1;
        }
    }
    for (uint32_t alg = 0; alg < QS_ALG_COUNT_; alg++) free(api[alg].ev), free(impl_g[alg].ev);
    return rc;
}

static int u32_cmp(const void *x, const void *y) {
    uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
    return a < b ? -1 : a > b;
}
/* SPEC D53: where functions start: .pdata (x64), or entry roots, call targets and code pointers (x86); sorted, unique */
static qs_rc function_starts(const qs_pe *pe, const qs_pe_pdata *pd, const qs_code_result *code, uint32_t **out, uint32_t *n) {
    size_t cap = (size_t)pd->n + code->n_calls + code->n_code_ptrs + code->n_roots + 2, k = 0;
    uint32_t *v = (uint32_t *)malloc(cap * sizeof *v);
    if (!v) return QS_RC_NO_MEMORY;
    if (pe->entry_rva) v[k++] = pe->entry_rva;
    for (uint32_t i = 0; i < pd->n; i++)
        if (pd->v[i].status == QS_TBL_ANALYZED && !(pd->v[i].flags & QS_RF_CHAINED)) v[k++] = pd->v[i].begin;
    if (qs_pe_is32(pe)) {
        for (uint32_t i = 0; i < code->n_calls; i++)
            if (code->calls[i].kind == QS_CCALL_CALL) v[k++] = code->calls[i].target;
        for (uint32_t i = 0; i < code->n_code_ptrs; i++) v[k++] = code->code_ptrs[i];
        for (uint32_t i = 0; i < code->n_roots; i++) v[k++] = code->roots[i].rva;
    }
    qsort(v, k, sizeof *v, u32_cmp);
    size_t u = 0;
    for (size_t i = 0; i < k; i++)
        if (u == 0 || v[u - 1] != v[i]) v[u++] = v[i];
    *out = v, *n = (uint32_t)u;
    return QS_RC_OK;
}

/* SPEC D25: sinks = where code uses each finding's evidence; then the call graph is written */
static int sink_cmp(const void *x, const void *y) {
    const qs_cg_sink *a = (const qs_cg_sink *)x, *b = (const qs_cg_sink *)y;
    if (a->finding != b->finding) return a->finding < b->finding ? -1 : 1;
    if (a->kind != b->kind) return a->kind < b->kind ? -1 : 1;
    if (a->site != b->site) return a->site < b->site ? -1 : 1;
    return a->evidence < b->evidence ? -1 : a->evidence > b->evidence;
}

#define MAX_SINKS 1000000u

static qs_rc write_call_graph(qs_analysis *a, const qs_callgraph *g, const qs_code_result *code, const qs_pe_tables *t) {
    const qs_model *m = &a->m;
    qs_cg_sink *s = NULL;
    uint32_t n = 0, cap = 0;
    qs_cg_finding_info *fi = (qs_cg_finding_info *)malloc(((size_t)m->n_hyp + 1) * sizeof *fi);
    if (!fi) return QS_RC_NO_MEMORY;
    qs_rc rc = QS_RC_OK;
    for (uint32_t i = 0; i < m->n_hyp && rc == QS_RC_OK; i++) {
        const qs_hypothesis *h = &m->hyp[i];
        fi[i].id = h->id, fi[i].algorithm = qs_algorithm_name(h->algorithm);
        for (uint32_t k = 0; k < h->n_ev && rc == QS_RC_OK; k++) {
            const qs_evidence *e = &m->ev[m->hyp_ev[h->first_ev + k]];
            if (!(e->loc.validity & QS_LOC_HAS_RVA)) continue;
            uint32_t first = 0, nr = 0;
            int is_code = e->kind == QS_EV_CODE_IMMEDIATE || e->kind == QS_EV_CODE_PATTERN || e->kind == QS_EV_CALL_ARGUMENT || e->kind == QS_EV_BUILT_STRING ||
                          (e->kind == QS_EV_GO_FUNCTION && e->length == 1);
            if (!is_code) nr = qs_code_refs_in(code, e->loc.rva, e->length, &first);
            for (uint32_t r = 0; r < (is_code ? 1u : nr); r++) {
                if (n == MAX_SINKS) break;
                if (n == cap) {
                    uint32_t nc = cap ? cap * 2 : 256;
                    qs_cg_sink *ns = (qs_cg_sink *)realloc(s, (size_t)nc * sizeof *ns);
                    if (!ns) { rc = QS_RC_NO_MEMORY; break; }
                    s = ns, cap = nc;
                }
                qs_cg_sink x = {h->id, e->id, e->loc.rva, QS_SINK_IMMEDIATE, {0, 0, 0}};
                if (!is_code) {
                    const qs_code_ref *cr = &code->refs[first + r];
                    x.site = cr->from_rva;
                    x.kind = cr->kind == QS_CREF_CODE_RIP ? QS_SINK_CODE_REFERENCE : QS_SINK_DATA_POINTER;
                }
                s[n++] = x;
            }
        }
    }
    if (rc == QS_RC_OK) {
        if (n > 1) qsort(s, n, sizeof *s, sink_cmp);
        uint32_t u = 0; /* one sink per (finding, kind, site): the lowest evidence id */
        for (uint32_t i = 0; i < n; i++)
            if (!u || s[u - 1].finding != s[i].finding || s[u - 1].kind != s[i].kind || s[u - 1].site != s[i].site)
                s[u++] = s[i];
        qs_json j;
        qs_json_init(&j, 0, 0);
        qs_callgraph_write(&j, g, &a->pe, t, code->indirect, s, u, fi, m->n_hyp);
        rc = qs_json_finish(&j);
        if (rc == QS_RC_OK) {
            a->call_graph_json = (char *)malloc(j.len + 1);
            if (a->call_graph_json) memcpy(a->call_graph_json, j.buf, j.len + 1), a->call_graph_len = j.len;
            else rc = QS_RC_NO_MEMORY;
        }
        qs_json_free(&j);
    }
    free(s);
    free(fi);
    return rc;
}

qs_rc qs_analyze(const qs_input *in, const char *load_failure_reason, const qs_sigdb *db, const qs_scan_impl *impl,
                 qs_analysis *a) {
    return qs_analyze_ex(in, load_failure_reason, db, impl, NULL, a);
}

/* SPEC D38: what the UPX step has to say about the packing coverage of the bytes analysed. */
typedef struct pack_note {
    int partial;
    char text[400];
} pack_note;

static const char *fate(const qs_analyze_opts *opts) { /* of the files inside an archive or program */
    int c = opts ? opts->closed : 0;
    return c == 0 ? "reported separately" : c == 1 ? "NOT scanned because of --no-archives" : "NOT scanned: too many archives inside each other";
}
/* SPEC D75: what a program carries, for its report; its files have reports of their own */
static qs_rc carried(qs_buf f, const qs_analyze_opts *opts, pack_note *o) {
    qs_zip own, *z = opts ? opts->inside : NULL;
    if (!qs_carrier_may(f.ptr, f.len, f.len)) return QS_RC_OK;
    if (z == NULL) {
        z = &own;
        qs_rc rc = qs_carrier_open(f, 1, z);
        if (rc == QS_RC_NO_MEMORY) {
            o->partial = 1;
            snprintf(o->text, sizeof o->text, "the files it carries could not be listed: not enough memory");
            return QS_RC_OK;
        }
        if (rc != QS_RC_OK) return rc;
    }
    int n = 0, closed = opts && opts->closed && z->files + z->archives, unread = z->unreadable + z->java + z->dex - z->bytecode;
    size_t cap = sizeof o->text;
    if (z->what[0] || z->n)
        n = snprintf(o->text, cap, "%s: %u file(s) inside, %u program or key file(s) and %u archive(s) %s", z->what[0] ? z->what : "Program with files inside", z->n, z->files, z->archives,
                     fate(opts));
    if (unread) n += snprintf(o->text + n, cap - (size_t)n, "; %d could not be read (encrypted: %u; or other compression, damaged, in another file or over a limit)", unread, z->encrypted);
    if (z->bytecode) n += snprintf(o->text + n, cap - (size_t)n, "; its Python bytecode is not read");
    if (z->damaged) n += snprintf(o->text + n, cap - (size_t)n, "; the list of files is damaged or incomplete");
    if (z->opaque) snprintf(o->text + n, cap - (size_t)n, "%s%llu KB behind the last section look compressed or encrypted, in no format known here: not read", n ? "; " : "", (unsigned long long)(z->opaque >> 10));
    o->partial = closed || unread || z->bytecode || z->damaged || z->opaque;
    if (z == &own) qs_zip_free(&own);
    return QS_RC_OK;
}
static qs_rc cov_inside(qs_model *m, const pack_note *o) {
    if (o == NULL || o->text[0] == 0) return QS_RC_OK;
    return qs_model_add_coverage(m, QS_STAGE_OVERLAY, o->partial ? QS_COV_PARTIAL : QS_COV_ANALYZED, o->partial ? QS_CR_OPAQUE : QS_CR_NONE, 0, 0, o->text);
}

static qs_rc finish(qs_analysis *a) {
    qs_rc rc = qs_model_finalize(&a->m);
    a->result = QS_FILE_COMPLETE;
    for (uint32_t i = 0; i < a->m.n_cov; i++)
        if (a->m.cov[i].status != QS_COV_ANALYZED) a->result = QS_FILE_PARTIAL;
    return rc;
}

/* SPEC D59: the class files directly in an archive: calls to the Java crypto API and BouncyCastle; names of post-quantum algorithms. */
static qs_rc java_classes(qs_analysis *a, qs_buf f, qs_zip *z) {
    if (!z->java) return QS_RC_OK;
    qs_rc rc = QS_RC_OK;
    for (uint32_t i = 0; i < z->n && rc == QS_RC_OK; i++) {
        if (z->e[i].kind != QS_ZK_JAVA) continue;
        qs_buf c = {NULL, 0};
        uint8_t *b;
        rc = qs_zip_extract(f, z, i, &b, &c.len);
        if (rc == QS_RC_BAD_ARG) { z->java--, z->unreadable++, rc = QS_RC_OK; continue; }
        if (rc != QS_RC_OK) break;
        c.ptr = b;
        a->java.prot = &a->prot;
        rc = qs_java_class(&a->java, c, z->e[i].data_off, (uint32_t)z->e[i].csize);
        a->java.prot = NULL;
        qs_protocols pr;
        memset(&pr, 0, sizeof pr);
        if (rc == QS_RC_OK) rc = qs_pr_scan(c, 0, 0, &pr);
        for (uint32_t k = 0; rc == QS_RC_OK && k < 32; k++) /* a text lies in the class, which lies here in the archive */
            if ((pr.text >> k & 1) && !(a->prot.text >> k & 1)) a->prot.text |= 1u << k, a->prot.text_at[k] = z->e[i].data_off;
        for (uint32_t k = 0; rc == QS_RC_OK && k < QS_PR_SUITES; k++) a->prot.suite[k] |= pr.suite[k];
        for (uint32_t k = 0; rc == QS_RC_OK && k < QS_PR_KEX; k++) a->prot.kex[k] |= pr.kex[k];
        qs_pq_result pq;
        if (rc == QS_RC_OK) rc = qs_pq_scan(c, 0, 0, &pq);
        for (uint32_t k = 0; rc == QS_RC_OK && k < qs_pq_n_items(); k++) {
            if (pq.count[k] && !a->pq.count[k]) a->pq.first[k] = z->e[i].data_off;
            else if (pq.count[k] && z->e[i].data_off < a->pq.first[k]) a->pq.first[k] = z->e[i].data_off;
            a->pq.count[k] += pq.count[k];
        }
        free(b);
    }
    a->have_pq = 1;
    qs_java_done(&a->java);
    group g[QS_ALG_COUNT_];
    memset(g, 0, sizeof g);
    for (uint32_t i = 0; i < a->java.n_rows && rc == QS_RC_OK; i++) {
        const qs_java_row *w = &a->java.rows[i];
        char text[180];
        uint32_t idx;
        qs_evidence ev;
        memset(&ev, 0, sizeof ev);
        qs_java_text(w->calls, w->algorithm, w->bits, text, sizeof text);
        ev.kind = QS_EV_JAVA_CALL, ev.strength = qs_java_is_name(w->calls) ? QS_STR_WEAK : QS_STR_STRONG, ev.rule_id = QS_RULE_JAVA_CALL, ev.rule_version = 1;
        ev.loc.file_offset = w->off, ev.loc.validity = QS_LOC_HAS_FILE_OFFSET, ev.loc.section_id = QS_SECTION_NONE;
        ev.length = w->len;
        rc = qs_model_add_evidence(&a->m, &ev, text, &idx);
        if (rc == QS_RC_OK && group_add(&g[w->algorithm], idx, ev.strength) != 0) rc = QS_RC_NO_MEMORY;
    }
    for (uint32_t alg = 0; alg < QS_ALG_COUNT_; alg++) {
        if (g[alg].n && rc == QS_RC_OK) {
            qs_hypothesis h;
            memset(&h, 0, sizeof h);
            h.algorithm = (uint16_t)alg, h.asset_class = QS_AC_API_DEPENDENCY, h.strength = g[alg].strength, h.outcome = h.strength == QS_STR_STRONG ? QS_OUT_SUPPORTED : QS_OUT_UNRESOLVED;
            h.reach = h.strength == QS_STR_STRONG ? QS_REACH_REFERENCED : QS_REACH_NO_REFERENCE_FOUND; /* by a method; whether that method is called is not known */
            h.runtime = QS_RT_NOT_TESTED, h.rule_id = QS_RULE_JAVA_CALL, h.rule_version = 1;
            rc = qs_model_add_hypothesis(&a->m, &h, g[alg].ev, g[alg].n, NULL);
        }
        free(g[alg].ev);
    }
    return rc;
}

/* SPEC D56: a file that is not a Windows program. *done = 0 when it is not a kind that can be read. */
static void watch_immediates(qs_analysis *a, const qs_sigdb *db, qs_code_limits *lim) {
    for (uint32_t i = 0; i < db->n && a->n_imm_watch < QS_SIGDB_MAX_IMMEDIATES; i++) {
        const qs_db_entry *e = &db->entries[i];
        if (e->kind != QS_PK_IMMEDIATE || e->pattern_len != 8) continue;
        uint64_t v = 0;
        for (int k = 0; k < 8; k++) v |= (uint64_t)e->pattern[k] << (8 * k);
        a->imm_watch[a->n_imm_watch] = v;
        a->imm_entry[a->n_imm_watch++] = e;
    }
    lim->imm_watch = a->imm_watch;
    lim->n_imm_watch = a->n_imm_watch;
}

static qs_rc keep_bignum(qs_analysis *a, const qs_code_result *code) {
    qs_json bj;
    qs_json_init(&bj, 0, 0);
    qs_rc rc = qs_bn_write(&bj, &code->bn);
    if (rc == QS_RC_OK) rc = qs_json_finish(&bj);
    if (rc == QS_RC_OK) {
        a->bignum_json = (char *)malloc(bj.len + 1);
        if (a->bignum_json) memcpy(a->bignum_json, bj.buf, bj.len + 1), a->bignum_len = bj.len;
        else rc = QS_RC_NO_MEMORY;
    }
    qs_json_free(&bj);
    return rc;
}

/* SPEC D69: *have = 1 if the machine code was decoded; a->pe then holds the layout of the segments, for this analysis only */
static qs_rc elf_machine_code(qs_analysis *a, qs_buf f, const qs_elf *elf, const qs_sigdb *db, const qs_scan_impl *impl, qs_code_result *code, int *have) {
    qs_elf_code ec;
    int k = qs_elf_code_open(f, elf, &a->pe, &ec);
    *have = 0;
    if (k < 0) return QS_RC_NO_MEMORY;
    if (k == 0) {
        int x64 = elf->mac ? elf->mac->cpu == QS_MACHO_CPU_X86_64 || elf->mac->cpu == QS_MACHO_CPU_ARM64 : elf->is64 && (elf->machine == 62 || elf->machine == 183), locked = elf->mac && elf->mac->encrypted;
        memset(&a->pe, 0, sizeof a->pe);
        return qs_model_add_coverage(&a->m, QS_STAGE_INSTRUCTIONS, QS_COV_UNANALYZED, locked ? QS_CR_OPAQUE : QS_CR_NOT_IMPLEMENTED, 0, 0,
                                     locked ? "the program's code is encrypted (App Store)" : x64 ? "no loadable code in this file" :
                                     elf->mac ? "machine code of Mach-O files is read for x86-64 and ARM64 only" : "machine code of ELF files is read for x86-64 and ARM64 only");
    }
    /* a Go program lists its functions in a table of its own (SPEC D54) */
    qs_go_table go;
    int from_go = 0;
    if (qs_go_find(f, &a->pe, &go) && go.n) {
        uint32_t *at = (uint32_t *)malloc((size_t)go.n * sizeof *at), n = 0, rva;
        char name[QS_GO_MAX_NAME];
        uint64_t off;
        for (uint32_t i = 0; at && i < go.n; i++)
            if (qs_go_func(f, &a->pe, &go, i, name, &off, &rva) && rva) at[n++] = rva;
        int ok = at && qs_elf_code_add(&a->pe, &ec, at, n);
        free(at);
        if (!ok) { qs_elf_code_free(&ec); return QS_RC_NO_MEMORY; }
        from_go = n > 0;
    }
    qs_code_limits lim = qs_code_limits_default();
    watch_immediates(a, db, &lim);
    lim.find_bignum = 1, lim.roots = ec.roots, lim.n_roots = ec.n_roots, lim.follow_addresses = 1;
    qs_rc rc = qs_code_analyze(f, &a->pe, NULL, &ec.funcs, strcmp(qs_impl_name(impl), "scalar-masm") == 0, &lim, code);
    if (rc == QS_RC_OK) {
        *have = 1;
        rc = keep_bignum(a, code);
        char text[400];
        /* without a list of functions, code that only pointers in data lead to is not found */
        int known = ec.unwind_table || from_go || a->pe.machine == QS_PE_MACHINE_ARM64 || (elf->mac ? elf->mac->n_named : elf->sym.n); /* ARM64: every word is decoded */
        /* a packed or encrypted program: most of its "code" is not code yet */
        int mostly = code->code_bytes < 4096 || code->decoded_bytes * 2 >= code->code_bytes;
        snprintf(text, sizeof text, "%llu instructions (%llu from the entry point and exported functions), %llu of %llu bytes in executable segments; %u functions listed%s; %u indirect jumps/calls not resolved",
                 (unsigned long long)code->insns, (unsigned long long)code->insns_reachable, (unsigned long long)code->decoded_bytes, (unsigned long long)code->code_bytes,
                 ec.funcs.n, known ? "" : " (no unwind table or symbols: code reached only through pointers in data is missed)", code->indirect);
        if (rc == QS_RC_OK)
            rc = qs_model_add_coverage(&a->m, QS_STAGE_INSTRUCTIONS, code->budget_hit || !known || !mostly ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                       code->budget_hit ? QS_CR_BUDGET_EXHAUSTED : !mostly ? QS_CR_OPAQUE : known ? QS_CR_NONE : QS_CR_UNRESOLVED_INDIRECT, 0, 0, text);
    }
    qs_elf_code_free(&ec);
    return rc;
}

static int cmp_span(const void *a, const void *b) {
    const qs_keyspan *x = (const qs_keyspan *)a, *y = (const qs_keyspan *)b;
    return x->off < y->off ? -1 : x->off > y->off;
}

/* SPEC D56, D64, D71: keys, certificates and key stores. *done = 0: the file is none of these */
static qs_rc key_file(qs_analysis *a, qs_buf f, const qs_scan_impl *impl, const qs_pe_security *sec, int *done) {
    qs_model *m = &a->m;
    int limited = 0, binary = 0;
    qs_keytext kt;
    memset(&kt, 0, sizeof kt);
    qs_rc rc = find_keys(a, f, impl, sec, NULL, 1, &kt, NULL, &limited);
    /* what lies outside the objects read: PEM blocks that could not be read, or bytes that are not text */
    uint32_t blocks = 0, locked = 0, certs = 0, n_span = 0;
    qs_keyspan *span = rc == QS_RC_OK ? (qs_keyspan *)malloc(((size_t)m->n_ev + kt.n_span + 1) * sizeof *span) : NULL;
    if (span == NULL) { qs_keytext_free(&kt); return rc == QS_RC_OK ? QS_RC_NO_MEMORY : rc; }
    for (uint32_t i = 0; i < m->n_ev; i++) {
        span[n_span].off = m->ev[i].loc.file_offset, span[n_span].end = span[n_span].off + m->ev[i].length, n_span++;
        locked += m->ev[i].rule_id == QS_RULE_ENCRYPTED_KEY;
        certs += (m->ev[i].subtype & QS_KEY_FORM_MASK) == QS_KEY_X509_CERTIFICATE;
    }
    for (uint32_t i = 0; i < kt.n_span; i++) span[n_span++] = kt.span[i];
    qsort(span, n_span, sizeof *span, cmp_span);
    span[n_span].off = span[n_span].end = f.len;
    uint64_t pos = 0;
    for (uint32_t i = 0; i <= n_span; i++) {
        for (; pos < span[i].off; pos++) {
            uint8_t c = f.ptr[pos];
            if (c == '-' && span[i].off - pos >= 11 && memcmp(f.ptr + pos, "-----BEGIN ", 11) == 0) blocks++;
            if ((c < 0x20 && c != '\t' && c != '\r' && c != '\n') || c == 0x7F) binary = 1; /* UTF-8 text is text */
        }
        if (span[i].end > pos) pos = span[i].end; /* what a PKCS#12 store holds lies inside it */
    }
    free(span);
    char text[500] = "";
    int n = 0;
    const char *what = kt.what;
    if (kt.bundle) { /* one PKCS #7 structure fills the file: what is not read are its content and certificates of other kinds */
        if (certs < kt.certs) kt.unread += kt.certs - certs;
        binary = kt.bundle == 2, what = "PKCS#7 bundle";
        if (!kt.certs && binary) what = NULL, kt.unread = 0; /* signed data of some other program */
    }
    uint32_t unread = kt.unread, no_key = kt.no_key, symmetric = kt.symmetric;
    qs_keytext_free(&kt);
    qs_keystore ks;
    if (!qs_keystore_jks(f, &ks) && m->n_ev == 0 && !what && (blocks + no_key + unread == 0 || binary)) { *done = 0; return QS_RC_OK; }
    a->format = "KEY_FILE";
    a->have_pq = 1;
    if (what) n += snprintf(text + n, sizeof text - (size_t)n, "%s; ", what);
    if (symmetric) n += snprintf(text + n, sizeof text - (size_t)n, "%u symmetric key(s), which are not public-key cryptography; ", symmetric);
    if (no_key) n += snprintf(text + n, sizeof text - (size_t)n, "%u block(s) that hold no public key; ", no_key);
    if (unread) n += snprintf(text + n, sizeof text - (size_t)n, "%u key(s) or part(s) of a kind that is not read; ", unread);
    if (blocks) n += snprintf(text + n, sizeof text - (size_t)n, "%u PEM block(s) of a kind that is not read; ", blocks);
    if (locked) n += snprintf(text + n, sizeof text - (size_t)n, "%u encrypted object(s); ", locked);
    if (binary) n += snprintf(text + n, sizeof text - (size_t)n, "other data in the file was only searched for keys; ");
    if (n >= 2) text[n - 2] = 0;
    /* SPEC D64: a key store is described by its own structure. The same certificate can be there twice, so evidence counts them all. */
    if (ks.kind || (m->n_ev && m->ev[0].loc.file_offset == 0 && (m->ev[0].subtype & QS_KEY_FORM_MASK) == QS_KEY_PKCS12 && !(m->ev[0].subtype & QS_KEY_PEM))) {
        if (!ks.kind) qs_keystore_pkcs12(f, 0, &ks);
        n = snprintf(text, sizeof text, "%s key store: %u certificate(s), %u encrypted and %u open private key(s), %u secret key(s)", ks.kind == QS_KS_JKS ? "JKS" : ks.kind == QS_KS_JCEKS ? "JCEKS" : "PKCS#12",
                     ks.certs, ks.keys, ks.open_keys, ks.secrets);
        if (ks.locked) n += snprintf(text + n, sizeof text - (size_t)n, ", %u part(s) not read", ks.locked);
        if (!ks.complete) n += snprintf(text + n, sizeof text - (size_t)n, "; not read to its end");
        if (certs < ks.certs) n += snprintf(text + n, sizeof text - (size_t)n, "; %u certificate(s) of a kind that is not read", ks.certs - certs);
        blocks = 0, unread = 0, binary = !ks.complete || certs < ks.certs, locked = ks.keys + ks.secrets + ks.locked;
    }
    int partial = blocks || unread || locked || binary || limited || m->truncated;
    rc = qs_model_add_coverage(m, QS_STAGE_BYTE_SCAN, partial ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                               limited || m->truncated ? QS_CR_BUDGET_EXHAUSTED : partial ? QS_CR_OPAQUE : QS_CR_NONE, 0, 0, n ? text : NULL);
    return rc == QS_RC_OK ? finish(a) : rc;
}

static qs_rc analyze_other(qs_analysis *a, qs_buf f, const qs_analyze_opts *opts, const pack_note *inside, const qs_sigdb *db, const qs_scan_impl *impl, int *done) {
    qs_model *m = &a->m;
    qs_pe_security sec;
    memset(&sec, 0, sizeof sec);
    qs_rc rc = QS_RC_OK;
    qs_elf elf;
    *done = 1;
    qs_macho *mac = NULL;
    qs_cert_entry sig;
    int unix_file = qs_elf_parse(f, &elf) == QS_ELF_OK;
    if (!unix_file && qs_macho_starts(f.ptr, f.len)) {
        if ((mac = (qs_macho *)malloc(sizeof *mac)) == NULL) return QS_RC_NO_MEMORY;
        if (qs_macho_parse(f, mac) == QS_MACHO_OK) {
            memset(&elf, 0, sizeof elf);
            elf.mac = mac, elf.is64 = mac->is64, elf.sections = 1, elf.dyn.n = elf.sym.n = mac->n_sym;
            unix_file = 1;
            memset(&sig, 0, sizeof sig); /* certificates in the signature belong to who signed the file */
            sig.file_offset = mac->sig_off, sig.length = (uint32_t)mac->sig_len;
            if (mac->sig_len) sec.v = &sig, sec.n = 1;
        } else free(mac), mac = NULL;
    }
    if (unix_file) {
        a->format = mac ? "MACHO" : "ELF", a->elf_machine = mac ? mac->cpu : elf.machine;
        qs_pe_tables t;
        qs_pe_clr clr;
        memset(&t, 0, sizeof t), memset(&clr, 0, sizeof clr);
        qs_pe_packing *pk = (qs_pe_packing *)calloc(1, sizeof *pk);
        if (!pk) return QS_RC_NO_MEMORY;
        pk->outcome = QS_PACK_NOT_INDICATED;
        memset(&a->pe, 0, sizeof a->pe);
        char text[160];
        int partial = !elf.sections || elf.dyn.partial || elf.sym.partial || (mac && (mac->partial || mac->encrypted));
        snprintf(text, sizeof text, "ELF: %u dynamic and %u other symbols%s", elf.dyn.n, elf.sym.n,
                 !elf.sections ? "; no section table" : elf.sym.present ? "" : "; stripped, so its own functions have no names");
        if (mac) snprintf(text, sizeof text, "Mach-O (%s): %u functions named, %u names from other files%s", qs_macho_cpu_name(mac->cpu), mac->n_named, mac->n_wanted,
                          mac->encrypted ? "; its code is encrypted (App Store)" : mac->has_symbols ? "" : "; no symbol table");
        rc = qs_model_add_coverage(m, QS_STAGE_HEADERS, partial ? QS_COV_PARTIAL : QS_COV_ANALYZED, partial ? mac && mac->encrypted ? QS_CR_OPAQUE : QS_CR_MALFORMED : QS_CR_NONE, 0, 0, text);
        if (rc == QS_RC_OK) rc = cov_inside(m, inside);
        qs_code_result code;
        memset(&code, 0, sizeof code);
        int have = 0;
        if (rc == QS_RC_OK) rc = elf_machine_code(a, f, &elf, db, impl, &code, &have);
        if (rc == QS_RC_OK) rc = scan_and_classify(a, f, db, impl, &sec, pk, have ? &code : NULL, &clr, &t, NULL, 0, &elf);
        qs_code_free(&code);
        free(pk);
        free(mac);
        for (uint32_t i = 0; i < m->n_ev; i++) { /* places in the report are file offsets: ELF and Mach-O have no RVAs or PE sections */
            m->ev[i].loc.validity &= QS_LOC_HAS_FILE_OFFSET;
            m->ev[i].loc.rva = 0, m->ev[i].loc.section_id = QS_SECTION_NONE;
        }
        memset(&a->pe, 0, sizeof a->pe);
        return rc == QS_RC_OK ? finish(a) : rc;
    }
    if (qs_zip_is(f)) { /* SPEC D58: the members are analysed one by one, each with its own report */
        qs_zip own, *const zp = opts && opts->inside ? opts->inside : &own;
        const char *name = opts ? opts->name : NULL;
        if (zp == &own) rc = qs_zip_open_as(f, 1, (const uint8_t *)name, name ? (uint32_t)strlen(name) : 0, &own);
        if (rc != QS_RC_OK) return rc;
        #define z (*zp)
        /* a compound file can be anything, such as an old Office document: only installers and files with something inside count */
        if (z.format == QS_AF_CFB ? z.msi || z.files || z.archives : z.n || !z.damaged) {
            a->format = "ARCHIVE", z.keep = 1;
            rc = java_classes(a, f, &z);
            if (rc != QS_RC_OK) { if (zp == &own) qs_zip_free(&own); return rc; }
            uint32_t unreadable = z.unreadable + a->java.undecodable;
            char text[400];
            int closed = opts && opts->closed && z.files + z.archives;
            int n = snprintf(text, sizeof text, "%s: %u entries, %u program or key file(s) and %u archive(s) inside, %s",
                             z.what[0] ? z.what : z.format == QS_AF_CFB && !z.msi ? "Compound file" : qs_zip_format_name(z.format), z.n, z.files, z.archives, fate(opts));
            if (z.java) n += snprintf(text + n, sizeof text - (size_t)n, "; %u Java class file(s) read", z.java);
            if (z.dex) n += snprintf(text + n, sizeof text - (size_t)n, "; %u Android code file(s) (.dex) are not read", z.dex);
            if (a->java.unknown) n += snprintf(text + n, sizeof text - (size_t)n, "; %u Java call(s) take their algorithm name from elsewhere", a->java.unknown);
            if (unreadable) n += snprintf(text + n, sizeof text - (size_t)n, "; %u member(s) could not be read (encrypted: %u; or other compression, damaged, split over several files or over a limit)", unreadable, z.encrypted);
            int outside = z.msi_files && !z.archives; /* the installer lists files and holds no cabinet */
            if (outside) n += snprintf(text + n, sizeof text - (size_t)n, "; the files it installs lie outside it, in a .cab file or folder: scan that too");
            if (z.damaged) snprintf(text + n, sizeof text - (size_t)n, "; the directory is damaged");
            int partial = z.dex || unreadable || z.damaged || outside || closed;
            rc = qs_model_add_coverage(m, QS_STAGE_HEADERS, partial ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                       z.damaged ? QS_CR_MALFORMED : partial ? QS_CR_OPAQUE : QS_CR_NONE, 0, 0, text);
            if (zp == &own) qs_zip_free(&own);
            return rc == QS_RC_OK ? finish(a) : rc;
        }
        #undef z
        if (zp == &own) qs_zip_free(&own);
    }
    return key_file(a, f, impl, &sec, done);
}

static qs_rc analyze_inner(const qs_input *in, const char *load_failure_reason, const qs_sigdb *db,
                           const qs_scan_impl *impl, const qs_analyze_opts *opts, const pack_note *note,
                           const pack_note *inside, qs_analysis *a) {
    if (a == NULL || db == NULL || impl == NULL) return QS_RC_BAD_ARG;
    int want_cg = opts && opts->call_graph;
    memset(a, 0, sizeof *a);
    qs_model_init(&a->m, 0);
    if (in == NULL) {
        a->result = QS_FILE_FAILED;
        a->reason = load_failure_reason ? load_failure_reason : "IO_ERROR";
        qs_rc rc = qs_model_add_coverage(&a->m, QS_STAGE_HEADERS, QS_COV_UNANALYZED, QS_CR_IO_ERROR, 0, 0, NULL);
        return rc == QS_RC_OK ? qs_model_finalize(&a->m) : rc;
    }
    a->has_input = 1;
    a->input_size = in->len;
    memcpy(a->input_sha256, in->sha256, 32);
    a->heat_dec = (uint64_t *)calloc((size_t)qs_heat_bin_count(in->len) + 1, sizeof *a->heat_dec);
    if (a->heat_dec == NULL) return QS_RC_NO_MEMORY;
    qs_buf f = qs_input_buf(in);
    qs_rc rc = qs_pe_parse(f, &a->pe);
    if (rc != QS_RC_OK) return rc == QS_RC_NO_MEMORY ? rc : QS_RC_BAD_ARG;
    if (a->pe.reason == QS_PER_NOT_PE) {
        int done;
        rc = analyze_other(a, f, opts, inside, db, impl, &done);
        if (rc != QS_RC_OK || done) return rc;
    }
    a->have_pe = 1;
    if (a->pe.outcome == QS_PE_MALFORMED || a->pe.outcome == QS_PE_UNSUPPORTED) {
        a->result = QS_FILE_UNSUPPORTED;
        a->reason = a->pe.outcome == QS_PE_MALFORMED ? "MALFORMED" : qs_pe_reason_name(a->pe.reason);
        rc = qs_model_add_coverage(&a->m, QS_STAGE_HEADERS, QS_COV_UNSUPPORTED,
                                   a->pe.outcome == QS_PE_MALFORMED ? QS_CR_MALFORMED : QS_CR_ARCH_UNSUPPORTED, 0, 0,
                                   NULL);
        return rc == QS_RC_OK ? qs_model_finalize(&a->m) : rc;
    }
    qs_model *m = &a->m;
    rc = qs_model_add_coverage(m, QS_STAGE_HEADERS, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, NULL);
    if (rc == QS_RC_OK) rc = cov_inside(m, inside);

    qs_pe_tables t;
    qs_pe_pdata pd;
    qs_pe_security sec;
    memset(&t, 0, sizeof t);
    memset(&pd, 0, sizeof pd);
    memset(&sec, 0, sizeof sec);
    qs_pe_packing *pk = (qs_pe_packing *)calloc(1, sizeof *pk);
    if (pk == NULL) return QS_RC_NO_MEMORY;
    qs_pe_leftover_signature(f, &a->pe);
    if (rc == QS_RC_OK) rc = qs_pe_tables_parse(f, &a->pe, NULL, &t);
    if (rc == QS_RC_OK) rc = qs_pe_pdata_parse(f, &a->pe, NULL, &pd);
    if (rc == QS_RC_OK) rc = qs_pe_security_parse(f, &a->pe, 0, &sec);
    if (rc == QS_RC_OK) rc = cov_table(m, QS_STAGE_IMPORTS, &t.imports);
    if (rc == QS_RC_OK) rc = cov_table(m, QS_STAGE_DELAY_IMPORTS, &t.delay);
    if (rc == QS_RC_OK) rc = cov_table(m, QS_STAGE_BOUND_IMPORTS, &t.bound);
    if (rc == QS_RC_OK) rc = cov_table(m, QS_STAGE_EXPORTS, &t.exports);
    int arm = qs_pe_is_arm64(&a->pe); /* SPEC D66, D78: .pdata has another format, which is not read */
    if (rc == QS_RC_OK && !arm) rc = cov_table(m, QS_STAGE_PDATA, &pd.info);
    if (rc == QS_RC_OK) rc = cov_table(m, QS_STAGE_SECURITY, &sec.info);
    if (rc == QS_RC_OK) rc = qs_pe_packing_assess(f, &a->pe, t.num_entries, 0, pk);
    if (rc == QS_RC_OK) {
        static const qs_cov_reason pr[] = {QS_CR_NONE, QS_CR_NONE, QS_CR_PACKED_SUSPECTED, QS_CR_PACKED_CONFIRMED,
                                           QS_CR_OPAQUE};
        int clean = pk->outcome == QS_PACK_NOT_INDICATED;
        a->packing_indicated = !clean;
        int known = note && note->partial;
        rc = qs_model_add_coverage(m, QS_STAGE_PACKING, clean && !known ? QS_COV_ANALYZED : QS_COV_PARTIAL,
                                   known ? QS_CR_PACKED_CONFIRMED : pk->outcome < 5 ? pr[pk->outcome] : QS_CR_OPAQUE, 0, 0,
                                   note ? note->text : NULL);
        for (uint32_t h = 0; h < pk->n_hits && rc == QS_RC_OK; h++) {
            qs_evidence ev;
            memset(&ev, 0, sizeof ev);
            ev.kind = QS_EV_PACKING_INDICATOR;
            ev.subtype = (uint16_t)pk->hits[h].ind;
            ev.strength = QS_STR_WEAK;
            ev.rule_id = pk->hits[h].ind;
            ev.rule_version = 1;
            ev.loc.section_id = QS_SECTION_NONE;
            if (pk->hits[h].section != 0xFFFF && pk->hits[h].section < a->pe.num_sections) {
                ev.loc.section_id = pk->hits[h].section;
                ev.loc.validity = QS_LOC_IN_SECTION;
            }
            char text[64]; /* the indicator's value: entropy milli-bits, count or RVA */
            snprintf(text, sizeof text, "%s value=%u", qs_pack_ind_name(pk->hits[h].ind), pk->hits[h].value);
            rc = qs_model_add_evidence(m, &ev, text, NULL);
        }
    }
    /* M3: decode code and index references (SPEC D20); same MASM/C choice as the scanner */
    qs_code_result code;
    memset(&code, 0, sizeof code);
    int have_code = 0;
    qs_callgraph cg;
    memset(&cg, 0, sizeof cg);
    int have_cg = 0;
    if (rc == QS_RC_OK) {
        int use_asm = strcmp(qs_impl_name(impl), "scalar-masm") == 0;
        /* SPEC D23: the DB's IMMEDIATE entries are matched on decoded instructions */
        qs_code_limits lim = qs_code_limits_default();
        watch_immediates(a, db, &lim);
        lim.record_calls = want_cg || qs_pe_is32(&a->pe); /* 32-bit: call targets are the function starts */
        qs_df_import *dfi = NULL;
        rc = qs_df_imports(&t, &dfi, &lim.n_df_imports);
        lim.df_imports = dfi;
        lim.find_bignum = 1;
        lim.heat_decoded = a->heat_dec;
        lim.heat_bin_size = qs_heat_bin_size(f.len);
        lim.heat_bins = qs_heat_bin_count(f.len);
        if (rc == QS_RC_OK) rc = qs_code_analyze(f, &a->pe, &t, &pd, use_asm, &lim, &code);
        free(dfi);
        if (rc == QS_RC_OK && lim.n_df_imports) {
            qs_json dj;
            qs_json_init(&dj, 0, 0);
            rc = qs_df_write(&dj, f, &a->pe, code.df, code.n_df, code.df_truncated);
            if (rc == QS_RC_OK) rc = qs_json_finish(&dj);
            if (rc == QS_RC_OK) {
                a->calls_json = (char *)malloc(dj.len + 1);
                if (a->calls_json) memcpy(a->calls_json, dj.buf, dj.len + 1), a->calls_len = dj.len;
                else rc = QS_RC_NO_MEMORY;
            }
            qs_json_free(&dj);
        }
        if (rc == QS_RC_OK && want_cg) { /* SPEC D24; written after the findings are final (exposure paths, D25) */
            rc = qs_callgraph_build(&code, &a->pe, &t, arm ? NULL : &pd, &cg);
            have_cg = rc == QS_RC_OK;
        }
        if (rc == QS_RC_OK) {
            have_code = 1;
            rc = keep_bignum(a, &code);
        }
        if (rc == QS_RC_OK) {
            a->heat_code = 1;
            char text[400];
            snprintf(text, sizeof text,
                     "%llu instructions (%llu from entry roots), %llu of %llu code bytes; roots: %u entry, %u %s, "
                     "%u switch-table targets (%u tables); %u paths stopped at undecodable bytes; %u indirect "
                     "jumps/calls (targets not resolved except switch tables); %u %s relocations%s",
                     (unsigned long long)code.insns, (unsigned long long)code.insns_reachable,
                     (unsigned long long)code.decoded_bytes, (unsigned long long)code.code_bytes, code.roots_entry,
                     code.roots_pdata, code.is32 ? "code pointers" : "pdata", code.jump_targets, code.jump_tables, code.stop_invalid, code.indirect,
                     code.relocs_dir64, code.is32 ? "HIGHLOW" : "DIR64",
                     code.relocs_stripped ? " (none: absolute operands inside a section taken as addresses, and code pointers in data guessed)" : "");
            int partial = code.budget_hit || code.reloc_status == QS_TBL_MALFORMED || code.reloc_status == QS_TBL_PARTIAL;
            rc = qs_model_add_coverage(m, QS_STAGE_INSTRUCTIONS, partial ? QS_COV_PARTIAL : QS_COV_ANALYZED,
                                       code.budget_hit || code.reloc_status == QS_TBL_PARTIAL ? QS_CR_BUDGET_EXHAUSTED
                                       : code.reloc_status == QS_TBL_MALFORMED              ? QS_CR_MALFORMED
                                                                                             : QS_CR_NONE,
                                       0, 0, text);
        }
    }
    qs_pe_clr clr;
    memset(&clr, 0, sizeof clr);
    if (rc == QS_RC_OK) rc = qs_pe_clr_parse(f, &a->pe, &clr);
    if (rc == QS_RC_OK) {
        char text[200];
        snprintf(text, sizeof text, "%u type references read", clr.rows);
        if (clr.info.status == QS_TBL_ANALYZED)
            rc = qs_model_add_coverage(m, QS_STAGE_CLR_METADATA, QS_COV_ANALYZED, QS_CR_NONE, 0, 0, text);
        else
            rc = cov_table(m, QS_STAGE_CLR_METADATA, &clr.info);
    }
    uint32_t *starts = NULL, n_starts = 0;
    if (rc == QS_RC_OK && have_code && clr.info.status != QS_TBL_ANALYZED) rc = function_starts(&a->pe, &pd, &code, &starts, &n_starts);
    if (rc == QS_RC_OK) rc = scan_and_classify(a, f, db, impl, &sec, pk, have_code ? &code : NULL, &clr, &t, starts, n_starts, NULL);
    free(starts);
    if (rc == QS_RC_OK && m->truncated)
        rc = qs_model_add_coverage(m, QS_STAGE_BYTE_SCAN, QS_COV_PARTIAL, QS_CR_BUDGET_EXHAUSTED, 0, 0, "model budget");
    free(pk);
    qs_pe_security_free(&sec);
    if (rc == QS_RC_OK) rc = qs_model_finalize(m);
    if (rc == QS_RC_OK && have_cg) rc = write_call_graph(a, &cg, &code, &t);
    qs_callgraph_free(&cg);
    qs_code_free(&code);
    qs_pe_tables_free(&t);
    qs_pe_pdata_free(&pd);
    if (rc != QS_RC_OK) return rc;
    a->result = QS_FILE_COMPLETE;
    for (uint32_t i = 0; i < m->n_cov; i++)
        if (m->cov[i].status != QS_COV_ANALYZED) a->result = QS_FILE_PARTIAL;
    return QS_RC_OK;
}

/* SPEC D38: unpacks a UPX file in memory. The packed file's own bytes (loader stub, anything added
 * later) are analysed too: if they hold a finding or could not be read fully, the note says so and
 * the result becomes PARTIAL, so nothing is lost by reporting the unpacked image. */
static qs_rc unpack_layer(const qs_input *in, const qs_sigdb *db, const qs_scan_impl *impl, qs_upx *u, pack_note *note) {
    qs_pe *pe = (qs_pe *)malloc(sizeof *pe);
    if (pe == NULL) return QS_RC_NO_MEMORY;
    qs_buf f = qs_input_buf(in);
    qs_rc rc = f.ptr ? qs_pe_parse(f, pe) : QS_RC_OK;
    if (rc == QS_RC_OK && f.ptr && !qs_pe_is_arm64(pe)) rc = qs_upx_unpack(f, pe, 0, u);
    if (rc == QS_RC_OK && u->status == QS_UPX_OK) {
        qs_buf ib = {u->image, u->image_len};
        rc = qs_pe_parse(ib, pe);
        if (rc == QS_RC_OK && pe->outcome != QS_PE_VALID) u->status = QS_UPX_BAD_LAYOUT;
    }
    free(pe);
    if (rc != QS_RC_OK || u->status == QS_UPX_NOT_UPX) return rc;
    if (u->status != QS_UPX_OK) {
        note->partial = 1;
        snprintf(note->text, sizeof note->text, "UPX pack header found, not unpacked (%s): only the packed bytes were analysed",
                 qs_upx_status_name(u->status));
        return QS_RC_OK;
    }
    qs_analysis *o = (qs_analysis *)calloc(1, sizeof *o);
    if (o == NULL) return QS_RC_NO_MEMORY;
    rc = analyze_inner(in, NULL, db, impl, NULL, NULL, NULL, o);
    if (rc == QS_RC_OK) {
        uint32_t stages = 0;
        for (uint32_t i = 0; i < o->m.n_cov; i++)
            stages += o->m.cov[i].status != QS_COV_ANALYZED && o->m.cov[i].stage != QS_STAGE_PACKING;
        note->partial = o->m.n_hyp || stages;
        int n = snprintf(note->text, sizeof note->text, "UPX file (%s) unpacked in memory without running it; locations are in the unpacked image",
                         qs_upx_method_name(u->method));
        if (note->partial)
            snprintf(note->text + n, sizeof note->text - (size_t)n,
                     "; the packed file's own bytes also hold %u finding(s) not listed here, and %u analysis stage(s) on them were incomplete",
                     o->m.n_hyp, stages);
    }
    qs_analysis_free(o);
    free(o);
    return rc;
}

/* SPEC D39: a, the finished analysis of a file with packing indicators, is replaced by the analysis of
 * the image that emulating its start-up code produced, if it produced one. */
static qs_rc emulate_layer(const qs_input *in, const qs_sigdb *db, const qs_scan_impl *impl, const qs_analyze_opts *opts, const pack_note *inside, qs_analysis *a) {
    qs_emu e;
    qs_rc rc = qs_emu_unpack(qs_input_buf(in), &a->pe, 0, &e);
    if (rc != QS_RC_OK || e.image == NULL) return rc;
    qs_analysis *b = (qs_analysis *)calloc(1, sizeof *b);
    pack_note note;
    memset(&note, 0, sizeof note);
    note.partial = 1;
    snprintf(note.text, sizeof note.text,
             "unpacked by interpreting the start-up code (%u layer(s), stopped: %s%s); it may be incomplete; locations are in the unpacked image; "
             "the packed file's own bytes hold %u finding(s) not listed here",
             e.layers, qs_emu_stop_name(e.stop), e.layers ? "" : " before the program started, so its entry point is not known", a->m.n_hyp);
    qs_input img;
    memset(&img, 0, sizeof img);
    img.data = e.image, img.len = e.image_len;
    rc = b ? qs_hash(QS_HASH_SHA256, img.data, img.len, img.sha256, sizeof img.sha256) : QS_RC_NO_MEMORY;
    if (rc == QS_RC_OK) rc = analyze_inner(&img, NULL, db, impl, opts, &note, inside, b);
    /* the program was never reached: do not trade findings in the file itself for an image that shows fewer */
    if (rc == QS_RC_OK && b->have_pe && b->pe.outcome == QS_PE_VALID && (e.layers || b->m.n_hyp >= a->m.n_hyp)) {
        qs_report_unpacked *u = &b->unpacked;
        u->present = u->emulated = 1;
        u->layers = e.layers, u->entry_rva = e.entry_rva, u->insns = e.insns, u->stop = qs_emu_stop_name(e.stop);
        memcpy(u->sha256, img.sha256, 32);
        u->size = img.len;
        b->input_size = in->len;
        memcpy(b->input_sha256, in->sha256, 32);
        qs_analysis_free(a);
        *a = *b;
    } else if (b) {
        qs_analysis_free(b);
    }
    free(b);
    qs_emu_free(&e);
    return rc;
}

qs_rc qs_analyze_ex(const qs_input *in, const char *load_failure_reason, const qs_sigdb *db, const qs_scan_impl *impl,
                    const qs_analyze_opts *opts, qs_analysis *a) {
    if (a == NULL || db == NULL || impl == NULL) return QS_RC_BAD_ARG;
    pack_note note, inside;
    memset(&note, 0, sizeof note), memset(&inside, 0, sizeof inside);
    qs_upx u;
    memset(&u, 0, sizeof u);
    qs_rc rc = QS_RC_OK;
    if (in) rc = carried(qs_input_buf(in), opts, &inside);
    if (in && rc == QS_RC_OK) rc = unpack_layer(in, db, impl, &u, &note);
    if (rc != QS_RC_OK) return rc;
    if (u.status == QS_UPX_OK) {
        qs_input img;
        memset(&img, 0, sizeof img);
        img.data = u.image, img.len = u.image_len;
        rc = qs_hash(QS_HASH_SHA256, img.data, img.len, img.sha256, sizeof img.sha256);
        if (rc == QS_RC_OK) rc = analyze_inner(&img, NULL, db, impl, opts, &note, &inside, a);
        if (rc == QS_RC_OK) {
            a->unpacked.present = 1;
            a->unpacked.format_version = u.version;
            snprintf(a->unpacked.method, sizeof a->unpacked.method, "%s", qs_upx_method_name(u.method));
            memcpy(a->unpacked.sha256, img.sha256, 32);
            a->unpacked.size = img.len;
            a->unpacked.signature_dropped = u.dropped_signature;
            a->input_size = in->len; /* the input is still the file the user named */
            memcpy(a->input_sha256, in->sha256, 32);
        }
    } else {
        rc = analyze_inner(in, load_failure_reason, db, impl, opts, note.partial ? &note : NULL, &inside, a);
        if (rc == QS_RC_OK && in && a->have_pe && !qs_pe_is_arm64(&a->pe) && (a->packing_indicated || note.partial)) rc = emulate_layer(in, db, impl, opts, &inside, a);
    }
    qs_upx_free(&u);
    if (rc != QS_RC_OK || !a->has_input) return rc;
    qs_json j; /* SPEC D27: the heatmap, for every input that was read */
    qs_json_init(&j, 0, 0);
    rc = qs_heatmap_write(&j, a->unpacked.present ? a->unpacked.size : a->input_size, a->have_pe ? &a->pe : NULL, a->heat_code ? a->heat_dec : NULL, &a->m);
    if (rc == QS_RC_OK) rc = qs_json_finish(&j);
    if (rc == QS_RC_OK) {
        a->heatmap_json = (char *)malloc(j.len + 1);
        if (a->heatmap_json) memcpy(a->heatmap_json, j.buf, j.len + 1), a->heatmap_len = j.len;
        else rc = QS_RC_NO_MEMORY;
    }
    qs_json_free(&j);
    return rc;
}

void qs_analysis_info(const qs_analysis *a, const qs_sigdb *db, qs_report_info *info) {
    memset(info, 0, sizeof *info);
    info->result = a->result;
    info->result_reason = a->reason;
    info->call_graph_json = a->call_graph_json;
    info->call_graph_len = a->call_graph_len;
    info->unpacked = a->unpacked;
    info->pq = a->have_pq ? &a->pq : NULL;
    info->calls_json = a->calls_json;
    info->calls_len = a->calls_len;
    info->il_json = a->il_json;
    info->il_len = a->il_len;
    info->bignum_json = a->bignum_json;
    info->bignum_len = a->bignum_len;
    info->heatmap_json = a->heatmap_json;
    info->heatmap_len = a->heatmap_len;
    info->has_input = a->has_input;
    info->input_size = a->input_size;
    memcpy(info->input_sha256, a->input_sha256, 32);
    info->format = a->format;
    info->elf_machine = a->elf_machine;
    info->java = a->java.classes ? &a->java : NULL;
    info->libs = a->libs.n ? &a->libs : NULL;
    info->prot = a->have_pq ? &a->prot : NULL;
    info->pe = a->have_pe ? &a->pe : NULL;
    if (db) {
        info->db.present = 1;
        info->db.version = db->db_version;
        memcpy(info->db.sha256, db->file_sha256, 32);
        snprintf(info->db.signer_id, sizeof info->db.signer_id, "%s", db->signer);
        info->db.expiry = db->expiry;
    }
    info->options.min_string_chars = 0; /* M1: strings come from DB whole-string patterns only */
    info->options.max_input_size = QS_MAX_INPUT_SIZE;
}
