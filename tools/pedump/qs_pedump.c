/* qs-pedump: developer tool. Prints what qs_pe_parse() saw, in a stable key=value
 * form that tools/xcheck_dumpbin.py compares against `dumpbin /headers`.
 * Reads the file as data only (qs_input_load_file); never maps or executes it.
 * Exit: 0 parsed (any outcome), 2 could not load, 64 usage. */
#include <stdio.h>
#include <wchar.h>

#include "qs/emu.h"
#include "qs/upx.h"
#include "qs/input.h"
#include "qs/pe.h"
#include "qs/pe_tables.h"
#include "qs/pe_pdata.h"
#include "qs/pe_clr.h"
#include "qs/pe_security.h"
#include "qs/pe_packing.h"
#include "qs/strings.h"
#include "qs/der.h"
#include "qs/code.h"

#include <stdlib.h>

/* Section names are hostile bytes: print printable ASCII, escape everything else. */
static void print_name(const char *n) {
    for (const unsigned char *p = (const unsigned char *)n; *p; p++) {
        if (*p > 0x20 && *p < 0x7F && *p != '\\') putchar(*p);
        else printf("\\x%02X", *p);
    }
}

static int dump_tables(const qs_input *in, const qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("tables=not-parsed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_tables t;
    qs_rc rc = qs_pe_tables_parse(qs_input_buf(in), pe, NULL, &t);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: tables error: %s\n", qs_rc_name(rc));
        return 2;
    }
    qs_pe_tables_dump(stdout, &t);
    qs_pe_tables_free(&t);
    return 0;
}

static int dump_pdata(const qs_input *in, const qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("pdata=not-parsed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_pdata p;
    qs_rc rc = qs_pe_pdata_parse(qs_input_buf(in), pe, NULL, &p);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: pdata error: %s\n", qs_rc_name(rc));
        return 2;
    }
    qs_pe_pdata_dump(stdout, &p);
    qs_pe_pdata_free(&p);
    return 0;
}

/* SPEC D33: one line per TypeRef row, "T<TAB>Namespace.Name" (tools/check_clr.py compares it) */
static int dump_clr(const qs_input *in, const qs_pe *pe) {
    qs_buf f = qs_input_buf(in);
    qs_pe_clr c;
    if (qs_pe_clr_parse(f, pe, &c) != QS_RC_OK) { printf("clr=not-parsed\n"); return 1; }
    printf("clr status=%s reason=%s rows=%u\n", qs_tbl_status_name((qs_tbl_status)c.info.status),
           qs_tbl_reason_name((qs_tbl_reason)c.info.reason), c.rows);
    for (uint32_t i = 0; i < c.rows; i++) {
        qs_clr_typeref r;
        qs_pe_clr_row(f, &c, i, &r);
        if (r.name_len == QS_CLR_BAD_NAME || r.ns_len == QS_CLR_BAD_NAME) { printf("BAD\n"); continue; }
        printf("T\t%.*s.%.*s\n", (int)r.ns_len, (const char *)f.ptr + r.ns, (int)r.name_len, (const char *)f.ptr + r.name);
    }
    return 0;
}

static int dump_security(const qs_input *in, const qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("security=not-parsed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_security s;
    qs_rc rc = qs_pe_security_parse(qs_input_buf(in), pe, 0, &s);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: security error: %s\n", qs_rc_name(rc));
        return 2;
    }
    qs_pe_security_dump(stdout, &s);
    qs_pe_security_free(&s);
    return 0;
}

static int dump_packing(const qs_input *in, const qs_pe *pe) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("packing=not-assessed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_tables t;
    if (qs_pe_tables_parse(qs_input_buf(in), pe, NULL, &t) != QS_RC_OK) return 2;
    uint32_t imports = t.num_entries;
    qs_pe_tables_free(&t);
    qs_pe_packing p;
    if (qs_pe_packing_assess(qs_input_buf(in), pe, imports, 0, &p) != QS_RC_OK) return 2;
    printf("packing outcome=%s indicators=%u imports=%u tls_callbacks=%u\n", qs_pack_outcome_name(p.outcome),
           p.n_indicators, imports, p.tls_callbacks);
    for (uint32_t i = 0; i < p.n_hits; i++)
        printf("hit %s section=%d value=0x%X\n", qs_pack_ind_name(p.hits[i].ind),
               p.hits[i].section == 0xFFFF ? -1 : (int)p.hits[i].section, p.hits[i].value);
    for (uint32_t i = 0; i < pe->num_sections; i++) {
        printf("entropy section=%u milli=%u name=", i, p.entropy_milli[i]);
        print_name(pe->sections[i].name);
        putchar('\n');
    }
    return 0;
}

/* Whole-file strings (no PE parse needed). Text is hostile: escape, cap at 96 chars. */
static int dump_strings(const qs_input *in) {
    qs_buf b = qs_input_buf(in);
    qs_strings s;
    qs_rc rc = qs_strings_extract(b, NULL, &s);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: strings error: %s\n", qs_rc_name(rc));
        return 2;
    }
    printf("strings n=%u partial=%d\n", s.n, s.partial);
    for (uint32_t i = 0; i < s.n; i++) {
        const qs_string_hit *h = &s.v[i];
        unsigned step = h->kind == QS_STRK_UTF16LE ? 2u : 1u;
        printf("str off=0x%llX kind=%s n=%u flags=%s%s%s text=\"", (unsigned long long)h->off,
               h->kind == QS_STRK_UTF16LE ? "U16" : "A", h->nchars, h->flags ? "" : "-",
               (h->flags & QS_STRF_STARTS_AFTER_NUL) ? "S" : "", (h->flags & QS_STRF_TERMINATED) ? "T" : "");
        uint32_t shown = h->nchars > 96 ? 96 : h->nchars;
        for (uint32_t k = 0; k < shown; k++) {
            unsigned char c = b.ptr[h->off + (uint64_t)k * step];
            if (c >= 0x20 && c < 0x7F && c != '"' && c != '\\') putchar(c);
            else printf("\\x%02X", c);
        }
        printf("\"%s\n", shown < h->nchars ? "..." : "");
    }
    qs_strings_free(&s);
    return 0;
}

/* --der: walk one DER element at a file offset (MASM header kernel). Prints structure only:
 * offsets, tags, lengths and flags. Value bytes are printed only for OBJECT IDENTIFIER
 * (an identifier, never key material). */
static int dump_der(const qs_input *in, uint64_t off) {
    enum { MAXN = 4096, MAXD = 64 };
    static qs_der_node n[MAXN];
    const uint8_t *p = qs_input_buf(in).ptr;
    uint64_t len = qs_input_buf(in).len;
    qs_der_walk_result r = qs_der_walk(p, len, off, n, MAXN, MAXD, QS_DER_IMPL_ASM);
    for (uint32_t i = 0; i < r.count; i++) {
        const char *name = qs_der_tag_name(n[i].tag);
        printf("%*s%llX: tag=%02X %s len=%llX%s%s", (int)(2 * n[i].depth), "",
               (unsigned long long)n[i].offset, n[i].tag, name ? name : "-",
               (unsigned long long)n[i].value_len, (n[i].flags & QS_DER_F_LONG_FORM) ? " LONG" : "",
               (n[i].flags & QS_DER_F_NONMINIMAL) ? " NONMINIMAL" : "");
        if (n[i].tag == 0x06 && n[i].value_len <= 64) {
            printf(" content=");
            for (uint64_t k = 0; k < n[i].value_len; k++) printf("%02X", p[n[i].value_off + k]);
        }
        putchar('\n');
    }
    static const char *const S[] = {"COMPLETE", "ERROR", "DEPTH_LIMIT", "NODE_LIMIT"};
    printf("der status=%s nodes=%u", S[r.status], r.count);
    if (r.status == QS_DER_WALK_ERROR) printf(" error=%s", qs_der_result_name(r.error));
    if (r.status != QS_DER_WALK_COMPLETE) printf(" at=%llX", (unsigned long long)r.error_offset);
    putchar('\n');
    return 0;
}

/* --code: M3 code analysis summary, then one line per switch table and per reference. */
/* bignum = 1/2 (--bignum, --bignum-all): big-number code regions / every loop with a multiply instead. */
static int dump_code(const qs_input *in, const qs_pe *pe, int bignum) {
    if (pe->outcome != QS_PE_VALID && pe->outcome != QS_PE_VALID_EMPTY) {
        printf("code=not-analyzed (outcome %s)\n", qs_pe_outcome_name(pe->outcome));
        return 0;
    }
    qs_pe_tables t;
    qs_pe_pdata pd;
    if (qs_pe_tables_parse(qs_input_buf(in), pe, NULL, &t) != QS_RC_OK) return 2;
    if (qs_pe_pdata_parse(qs_input_buf(in), pe, NULL, &pd) != QS_RC_OK) {
        qs_pe_tables_free(&t);
        return 2;
    }
    qs_code_result r;
    qs_code_limits lim = qs_code_limits_default();
    lim.find_bignum = bignum;
    qs_rc rc = qs_code_analyze(qs_input_buf(in), pe, &t, &pd, 1, &lim, &r);
    if (rc == QS_RC_OK && bignum) {
        for (uint32_t i = 0; i < r.bn.n; i++) {
            const qs_bn_region *b = &r.bn.v[i];
            printf("%s rva=%X len=%u mul=%u carry=%u imul=%u shr32=%u ifma=%u%s\n", qs_bn_kind_name(b->kind), b->rva, b->len,
                   b->n[0], b->n[1], b->n[2], b->n[3], b->n[4], b->reachable ? " reachable" : "");
        }
        static const char *const RP[] = {"-", "RSA_WRITE", "RSA_CHECK", "RSA_OID", "RSA_PSS"};
        for (uint32_t i = 0; i < r.rp.n_hits; i++) printf("%s rva=%X math=%u,%u\n", RP[r.rp.hits[i].kind], r.rp.hits[i].rva, r.bn.n, r.bn.word_loops);
        qs_code_free(&r);
    } else if (rc == QS_RC_OK) {
        printf("insns=%llu reachable=%llu decoded_bytes=%llu code_bytes=%llu roots_entry=%u roots_pdata=%u "
               "jump_tables=%u jump_targets=%u stop_invalid=%u indirect=%u relocs_dir64=%u reloc_status=%d "
               "budget_hit=%d refs=%u\n",
               (unsigned long long)r.insns, (unsigned long long)r.insns_reachable, (unsigned long long)r.decoded_bytes,
               (unsigned long long)r.code_bytes, r.roots_entry, r.roots_pdata, r.jump_tables, r.jump_targets,
               r.stop_invalid, r.indirect, r.relocs_dir64, r.reloc_status, r.budget_hit, r.n_refs);
        for (uint32_t i = 0; i < r.jump_tables; i++) printf("table %X\n", r.table_rva[i]);
        for (uint32_t i = 0; i < r.n_refs; i++)
            printf("ref %X <- %X %s%s\n", r.refs[i].target_rva, r.refs[i].from_rva,
                   r.refs[i].kind == QS_CREF_CODE_RIP ? "rip" : "ptr", r.refs[i].reachable ? " reachable" : "");
        qs_code_free(&r);
    } else {
        fprintf(stderr, "qs-pedump: code analysis error: %s\n", qs_rc_name(rc));
    }
    qs_pe_pdata_free(&pd);
    qs_pe_tables_free(&t);
    return rc == QS_RC_OK ? 0 : 2;
}

/* SPEC D38: writes the rebuilt image, for comparison with other unpackers. */
static int unpack_upx(const wchar_t *path, const wchar_t *out_path) {
    static qs_pe pe;
    qs_input in;
    qs_upx u;
    if (qs_input_load_file(path, 0, &in) != QS_RC_OK || qs_pe_parse(qs_input_buf(&in), &pe) != QS_RC_OK) return 2;
    qs_rc rc = qs_upx_unpack(qs_input_buf(&in), &pe, 0, &u);
    printf("rc=%s status=%s version=%u format=%u method=%s filter=%02X packed=%llu unpacked=%llu dropped_signature=%d\n",
           qs_rc_name(rc), qs_upx_status_name(u.status), u.version, u.format, qs_upx_method_name(u.method), u.filter,
           (unsigned long long)in.len, (unsigned long long)u.image_len, u.dropped_signature);
    int r = rc == QS_RC_OK && u.status == QS_UPX_OK ? 0 : 3;
    FILE *f = r == 0 ? _wfopen(out_path, L"wb") : NULL;
    if (r == 0 && (!f || fwrite(u.image, 1, (size_t)u.image_len, f) != u.image_len)) r = 2;
    if (f) fclose(f);
    qs_upx_free(&u);
    qs_input_free(&in);
    return r;
}

static int emulate(const wchar_t *path, const wchar_t *out_path) {
    static qs_pe pe;
    qs_input in;
    qs_emu e;
    if (qs_input_load_file(path, 0, &in) != QS_RC_OK || qs_pe_parse(qs_input_buf(&in), &pe) != QS_RC_OK) return 2;
    qs_rc rc = qs_emu_unpack(qs_input_buf(&in), &pe, 0, &e);
    printf("rc=%s stop=%s api=%s stop_rva=%X insns=%llu layers=%u entry=%X imports=%u unpacked=%llu\n", qs_rc_name(rc), qs_emu_stop_name(e.stop),
           e.stop_api, e.stop_rva, (unsigned long long)e.insns, e.layers, e.entry_rva, e.n_imports, (unsigned long long)e.image_len);
    int r = rc == QS_RC_OK && e.image ? 0 : 3;
    FILE *f = r == 0 ? _wfopen(out_path, L"wb") : NULL;
    if (r == 0 && (!f || fwrite(e.image, 1, (size_t)e.image_len, f) != e.image_len)) r = 2;
    if (f) fclose(f);
    qs_emu_free(&e);
    qs_input_free(&in);
    return r;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 4 && wcscmp(argv[1], L"--der") == 0) {
        wchar_t *e = NULL;
        unsigned long long off = wcstoull(argv[2], &e, 16);
        if (e == argv[2] || *e != 0) {
            fputs("qs-pedump: --der needs a hex file offset\n", stderr);
            return 64;
        }
        qs_input in;
        qs_rc lrc = qs_input_load_file(argv[3], 0, &in);
        if (lrc != QS_RC_OK) {
            fprintf(stderr, "qs-pedump: load failed: %s\n", qs_rc_name(lrc));
            return 2;
        }
        int r = dump_der(&in, off);
        qs_input_free(&in);
        return r;
    }
    if (argc == 4 && wcscmp(argv[1], L"--unpack-upx") == 0) return unpack_upx(argv[2], argv[3]);
    if (argc == 4 && wcscmp(argv[1], L"--emulate") == 0) return emulate(argv[2], argv[3]);
    int mode = 0; /* 0 headers, 1 tables, 2 pdata, 3 security, 4 strings, 5 packing, 6 code, 7 clr */
    if (argc == 3) {
        if (wcscmp(argv[1], L"--tables") == 0) mode = 1;
        else if (wcscmp(argv[1], L"--pdata") == 0) mode = 2;
        else if (wcscmp(argv[1], L"--security") == 0) mode = 3;
        else if (wcscmp(argv[1], L"--clr") == 0) mode = 7;
        else if (wcscmp(argv[1], L"--strings") == 0) mode = 4;
        else if (wcscmp(argv[1], L"--packing") == 0) mode = 5;
        else if (wcscmp(argv[1], L"--code") == 0) mode = 6;
        else if (wcscmp(argv[1], L"--bignum") == 0) mode = 8;
        else if (wcscmp(argv[1], L"--bignum-all") == 0) mode = 9;
    }
    if (argc != 2 && mode == 0) {
        fputs("usage: qs-pedump [--tables|--pdata|--security|--strings|--packing|--code|--bignum|--bignum-all|--clr] FILE\n"
              "       qs-pedump --der HEXOFFSET FILE\n"
              "       qs-pedump --unpack-upx FILE OUT   (rebuilds the original; FILE is never run)\n"
              "       qs-pedump --emulate FILE OUT      (interprets the start-up code in software; FILE is never run)\n", stderr);
        return 64;
    }
    int tables = mode == 1;
    qs_input in;
    qs_rc rc = qs_input_load_file(argv[argc - 1], 0, &in);
    if (rc != QS_RC_OK) {
        fprintf(stderr, "qs-pedump: load failed: %s (win32 error %lu)\n", qs_rc_name(rc), (unsigned long)in.win32_error);
        return 2;
    }
    if (mode == 4) {
        int r = dump_strings(&in);
        qs_input_free(&in);
        return r;
    }
    static qs_pe pe; /* large: keep it off the stack */
    rc = qs_pe_parse(qs_input_buf(&in), &pe);
    if (rc != QS_RC_OK) {
        qs_input_free(&in);
        fprintf(stderr, "qs-pedump: parse error: %s\n", qs_rc_name(rc));
        return 2;
    }
    if (mode >= 1) {
        int r = tables ? dump_tables(&in, &pe) : mode == 2 ? dump_pdata(&in, &pe) : mode == 7 ? dump_clr(&in, &pe) : mode == 3 ? dump_security(&in, &pe)
              : mode == 6 || mode >= 8 ? dump_code(&in, &pe, mode >= 8 ? mode - 7 : 0) : dump_packing(&in, &pe);
        qs_input_free(&in);
        return r;
    }
    qs_input_free(&in);
    printf("outcome=%s\nreason=%s\nanomalies=", qs_pe_outcome_name(pe.outcome), qs_pe_reason_name(pe.reason));
    if (!pe.anomalies) printf("-");
    for (uint32_t b = 0, first = 1; b < QS_PEA_COUNT_; b++)
        if (pe.anomalies & (1u << b)) { printf("%s%s", first ? "" : "|", qs_pe_anomaly_name(1u << b)); first = 0; }
    printf("\nfile_len=%llX\n", (unsigned long long)pe.file_len);
    if (pe.machine == 0) return 0; /* nothing past the DOS header was read */
    printf("machine=%X\nnum_sections=%X\nopt_size=%X\ncharacteristics=%X\n", pe.machine, pe.num_sections,
           pe.opt_size, pe.characteristics);
    if (pe.magic == 0) return 0;
    printf("magic=%X\nentry_rva=%X\nimage_base=%llX\nsection_alignment=%X\nfile_alignment=%X\n"
           "size_of_image=%X\nsize_of_headers=%X\nsubsystem=%X\ndll_characteristics=%X\nnum_rva_and_sizes=%X\n",
           pe.magic, pe.entry_rva, (unsigned long long)pe.image_base, pe.section_alignment, pe.file_alignment,
           pe.size_of_image, pe.size_of_headers, pe.subsystem, pe.dll_characteristics, pe.num_rva_and_sizes);
    for (uint32_t i = 0; i < pe.num_dirs; i++) printf("dir.%u=%X,%X\n", i, pe.dirs[i].va, pe.dirs[i].size);
    if (pe.outcome != QS_PE_VALID && pe.outcome != QS_PE_VALID_EMPTY) return 0;
    for (uint32_t i = 0; i < pe.num_sections; i++) {
        const qs_pe_section *s = &pe.sections[i];
        printf("section.%u=", i + 1);
        print_name(s->name);
        printf(",%X,%X,%X,%X,%X backed=%X file_lo=%llX\n", s->vsize, s->va, s->raw_size, s->raw_ptr,
               s->characteristics, s->backed, (unsigned long long)s->file_lo);
    }
    printf("header_backed=%X\noverlay=%llX,%llX\n", pe.header_backed, (unsigned long long)pe.overlay_offset,
           (unsigned long long)pe.overlay_size);
    return 0;
}
