/* T6: canonical JSON report writer. */
#include "qs/rsakey.h"
#include "qs/report.h"
#include "qs/java.h"
#include "qs/version.h"

#include <stdio.h>
#include <string.h>

const char *qs_file_result_name(uint32_t r) {
    static const char *const t[] = {"UNKNOWN", "COMPLETE", "PARTIAL", "UNSUPPORTED", "FAILED"};
    return r < sizeof t / sizeof t[0] ? t[r] : "UNKNOWN";
}

int qs_report_exit_class(const qs_model *m, qs_file_result result) {
    if (result == QS_FILE_FAILED || result == QS_FILE_UNSUPPORTED) return 3;
    if (result != QS_FILE_COMPLETE) return 2;
    if (m) {
        for (uint32_t i = 0; i < m->n_cov; i++)
            if (m->cov[i].status != QS_COV_ANALYZED) return 2;
        if (m->truncated) return 2;
        for (uint32_t i = 0; i < m->n_hyp; i++)
            if (m->hyp[i].outcome == QS_OUT_SUPPORTED) return 1;
    }
    return 0;
}

/* Analyses this tool version performs / does not perform: the scope statement that makes
 * every negative answer conditional (principle 5). */
static const char *const k_performed[] = {
    "PE_HEADERS", "IMPORTS", "DELAY_IMPORTS", "BOUND_IMPORTS", "EXPORTS", "PDATA", "SECURITY_DIRECTORY",
    "OVERLAY", "STRINGS_ASCII_UTF16LE", "BYTE_PATTERNS", "PACKING_INDICATORS", "X86_64_INSTRUCTION_DECODING",
    "DIRECT_CONTROL_FLOW_FROM_ENTRY_EXPORTS_TLS_PDATA", "MSVC_SWITCH_JUMP_TABLES", "RIP_RELATIVE_REFERENCES",
    "BASE_RELOCATION_POINTERS", "CONSTANT_ARGUMENTS_OF_WINDOWS_CRYPTO_CALLS", "RSA_KEY_AND_CERTIFICATE_SIZES", "STATIC_UPX_UNPACKING", "EMULATED_UNPACKING_OF_OTHER_PACKED_FILES",
    "DOTNET_TYPE_REFERENCES", "DOTNET_CALLS_TO_PUBLIC_KEY_TYPES"};
static const char *const k_not_performed[] = {
    "INDIRECT_CONTROL_FLOW_RESOLUTION_OTHER_THAN_SWITCH_TABLES", "DATA_FLOW_BEYOND_CRYPTO_CALL_ARGUMENTS", "KEYS_OF_OTHER_CURVES_AND_ENCRYPTED_KEYS", "DOTNET_DATA_FLOW", "DOTNET_CRYPTO_CODE_OF_ITS_OWN",
    "RUNTIME_OBSERVATION", "NON_ASCII_STRINGS", "SIGNATURE_VALIDITY"};

static const char *const k_performed_key[] = {"RSA_KEY_AND_CERTIFICATE_SIZES"};
static const char *const k_performed_elf[] = {"X86_64_INSTRUCTION_DECODING", "STRINGS_ASCII_UTF16LE", "BYTE_PATTERNS", "RSA_KEY_AND_CERTIFICATE_SIZES"};

/* YYYYMMDDhhmmss -> RFC 3339 */
static void utc(qs_json *j, const char *key, uint64_t v) {
    char t[32];
    snprintf(t, sizeof t, "%04u-%02u-%02uT%02u:%02u:%02uZ", (unsigned)(v / 10000000000u), (unsigned)(v / 100000000 % 100), (unsigned)(v / 1000000 % 100),
             (unsigned)(v / 10000 % 100), (unsigned)(v / 100 % 100), (unsigned)(v % 100));
    qs_json_kstr(j, key, t);
}

static void location(qs_json *j, const qs_location *l) {
    qs_json_key(j, "location");
    qs_json_obj_begin(j);
    if (l->validity & QS_LOC_HAS_FILE_OFFSET) qs_json_ku64(j, "file_offset", l->file_offset);
    if (l->validity & QS_LOC_HAS_RVA) qs_json_ku64(j, "rva", l->rva);
    if (l->validity & QS_LOC_IN_SECTION) qs_json_ku64(j, "section_index", l->section_id);
    static const struct { uint16_t bit; const char *name; } f[] = {
        {QS_LOC_IN_HEADER, "HEADER"}, {QS_LOC_IN_SECTION, "SECTION"}, {QS_LOC_IN_ZERO_FILL, "ZERO_FILL"},
        {QS_LOC_IN_OVERLAY, "OVERLAY"}, {QS_LOC_IN_GAP, "GAP"}, {QS_LOC_AMBIGUOUS, "AMBIGUOUS"}};
    qs_json_key(j, "region");
    qs_json_arr_begin(j);
    for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
        if (l->validity & f[i].bit) qs_json_str(j, f[i].name);
    qs_json_arr_end(j);
    qs_json_obj_end(j);
}

static void ev_flags(qs_json *j, uint32_t fl) {
    static const struct { uint32_t bit; const char *name; } f[] = {
        {QS_EVF_CODE_SIGNING_CONTEXT, "CODE_SIGNING_CONTEXT"}, {QS_EVF_WHOLE_STRING, "WHOLE_STRING"},
        {QS_EVF_IN_PACKED_REGION, "IN_PACKED_REGION"}, {QS_EVF_TOOL_DERIVED, "TOOL_DERIVED"},
        {QS_EVF_DECODED_FROM_ENTRY, "DECODED_FROM_ENTRY_ROOT"}};
    qs_json_key(j, "flags");
    qs_json_arr_begin(j);
    for (size_t i = 0; i < sizeof f / sizeof f[0]; i++)
        if (fl & f[i].bit) qs_json_str(j, f[i].name);
    qs_json_arr_end(j);
}

static void rule(qs_json *j, uint32_t id, uint16_t ver) {
    qs_json_key(j, "rule");
    qs_json_obj_begin(j);
    qs_json_ku64(j, "id", id);
    qs_json_ku64(j, "version", ver);
    qs_json_obj_end(j);
}

static void pe_block(qs_json *j, const qs_pe *pe) {
    qs_json_key(j, "pe");
    if (pe == NULL) { qs_json_null(j); return; }
    qs_json_obj_begin(j);
    qs_json_kstr(j, "outcome", qs_pe_outcome_name(pe->outcome));
    qs_json_kstr(j, "reason", qs_pe_reason_name(pe->reason));
    qs_json_key(j, "anomalies");
    qs_json_arr_begin(j);
    for (uint32_t b = 0; b < QS_PEA_COUNT_; b++)
        if (pe->anomalies & (1u << b)) qs_json_str(j, qs_pe_anomaly_name(1u << b));
    qs_json_arr_end(j);
    if (pe->machine) qs_json_ku64(j, "machine", pe->machine);
    if (pe->magic) {
        qs_json_ku64(j, "magic", pe->magic);
        qs_json_ku64(j, "entry_rva", pe->entry_rva);
        qs_json_ku64(j, "image_base", pe->image_base);
        qs_json_ku64(j, "subsystem", pe->subsystem);
        qs_json_ku64(j, "dll_characteristics", pe->dll_characteristics);
        qs_json_ku64(j, "characteristics", pe->characteristics);
    }
    if (pe->outcome == QS_PE_VALID || pe->outcome == QS_PE_VALID_EMPTY) {
        qs_json_key(j, "sections");
        qs_json_arr_begin(j);
        for (uint32_t i = 0; i < pe->num_sections; i++) {
            const qs_pe_section *s = &pe->sections[i];
            qs_json_obj_begin(j);
            qs_json_ku64(j, "index", i);
            qs_json_key(j, "name");
            qs_json_strn(j, s->name, strlen(s->name)); /* escaped: hostile bytes shown, not trusted */
            qs_json_ku64(j, "rva", s->va);
            qs_json_ku64(j, "virtual_size", s->vsize);
            qs_json_ku64(j, "raw_offset", s->raw_ptr);
            qs_json_ku64(j, "raw_size", s->raw_size);
            qs_json_ku64(j, "characteristics", s->characteristics);
            qs_json_obj_end(j);
        }
        qs_json_arr_end(j);
        qs_json_ku64(j, "overlay_offset", pe->overlay_offset);
        qs_json_ku64(j, "overlay_size", pe->overlay_size);
    }
    qs_json_obj_end(j);
}

static void canonical(qs_json *j, const qs_model *m, const qs_report_info *in) {
    qs_json_obj_begin(j);
    qs_json_key(j, "tool");
    qs_json_obj_begin(j);
    qs_json_kstr(j, "name", "QuantumScan");
    qs_json_kstr(j, "version", qs_version_string());
    qs_json_obj_end(j);

    qs_json_key(j, "options");
    qs_json_obj_begin(j);
    qs_json_ku64(j, "min_string_chars", in->options.min_string_chars);
    qs_json_ku64(j, "max_input_size", in->options.max_input_size);
    qs_json_obj_end(j);

    qs_json_key(j, "db");
    if (!in->db.present) qs_json_null(j);
    else {
        qs_json_obj_begin(j);
        qs_json_ku64(j, "version", in->db.version);
        qs_json_khex(j, "sha256", in->db.sha256, 32);
        qs_json_kstr(j, "signer_id", in->db.signer_id);
        qs_json_ku64(j, "expiry", in->db.expiry);
        qs_json_obj_end(j);
    }

    qs_json_key(j, "input");
    if (!in->has_input) qs_json_null(j);
    else {
        qs_json_obj_begin(j);
        qs_json_khex(j, "sha256", in->input_sha256, 32);
        qs_json_ku64(j, "size", in->input_size);
        qs_json_obj_end(j);
    }

    if (in->format) {
        qs_json_kstr(j, "file_format", in->format);
        if (in->elf_machine) qs_json_ku64(j, strcmp(in->format, "MACHO") == 0 ? "macho_cpu" : "elf_machine", in->elf_machine);
    }
    qs_json_kstr(j, "result", qs_file_result_name(in->result));
    qs_json_kstr(j, "result_reason", in->result_reason);

    qs_json_key(j, "scope");
    qs_json_obj_begin(j);
    qs_json_key(j, "performed");
    qs_json_arr_begin(j);
    if (in->format && (strcmp(in->format, "ELF") == 0 || strcmp(in->format, "MACHO") == 0)) {
        qs_json_str(j, *in->format == 'E' ? "ELF_SYMBOL_NAMES" : "MACHO_SYMBOL_NAMES");
        for (size_t i = 0; i < sizeof k_performed_elf / sizeof k_performed_elf[0]; i++) qs_json_str(j, k_performed_elf[i]);
    }
    else if (in->format) {
        qs_json_str(j, strcmp(in->format, "ARCHIVE") == 0 ? "ARCHIVE_MEMBER_LIST" : k_performed_key[0]);
        if (in->java) qs_json_str(j, "JAVA_CLASS_CRYPTO_CALLS");
    }
    else
        for (size_t i = 0; i < sizeof k_performed / sizeof k_performed[0]; i++) qs_json_str(j, k_performed[i]);
    qs_json_arr_end(j);
    qs_json_key(j, "not_performed");
    qs_json_arr_begin(j);
    for (size_t i = 0; i < sizeof k_not_performed / sizeof k_not_performed[0]; i++) qs_json_str(j, k_not_performed[i]);
    qs_json_arr_end(j);
    qs_json_kstr(j, "statement",
                 "Findings cover only the analyses performed. Absence of a finding is not evidence of absence of "
                 "cryptography. NO_REFERENCE_FOUND never means unreachable: indirect calls and jumps are not "
                 "resolved.");
    qs_json_obj_end(j);

    pe_block(j, in->pe);

    qs_json_key(j, "coverage");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; m && i < m->n_cov; i++) {
        const qs_coverage *c = &m->cov[i];
        qs_json_obj_begin(j);
        qs_json_ku64(j, "id", c->id);
        qs_json_kstr(j, "stage", qs_stage_name(c->stage));
        qs_json_kstr(j, "status", qs_cov_status_name(c->status));
        qs_json_kstr(j, "reason", qs_cov_reason_name(c->reason));
        qs_json_ku64(j, "file_offset", c->file_offset);
        qs_json_ku64(j, "length", c->length);
        if (c->text != QS_NO_TEXT) qs_json_kstr(j, "label", qs_model_text(m, c->text));
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    qs_json_key(j, "evidence");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; m && i < m->n_ev; i++) {
        const qs_evidence *e = &m->ev[i];
        qs_json_obj_begin(j);
        qs_json_ku64(j, "id", e->id);
        qs_json_kstr(j, "kind", qs_ev_kind_name(e->kind));
        qs_json_ku64(j, "subtype", e->subtype);
        qs_json_kstr(j, "strength", qs_strength_name(e->strength));
        ev_flags(j, e->flags);
        rule(j, e->rule_id, e->rule_version);
        location(j, &e->loc);
        qs_json_ku64(j, "length", e->length);
        /* principle 10: key material is never described by content, only by hash */
        if (e->kind != QS_EV_KEY_MATERIAL && e->text != QS_NO_TEXT) qs_json_kstr(j, "text", qs_model_text(m, e->text));
        if (e->kind == QS_EV_KEY_MATERIAL && (e->subtype & QS_KEY_FORM_MASK)) { /* SPEC D36, D48 */
            uint32_t form = e->subtype & QS_KEY_FORM_MASK;
            uint32_t pq = e->param >> QS_KEY_PQ_SHIFT, curve = e->param >> QS_KEY_CURVE_SHIFT & 0xFFu; /* SPEC D61 */
            const qs_pq_item *set = pq ? qs_pq_item_at(qs_pq_key_item(pq)) : NULL;
            if (set) qs_json_kstr(j, "key_algorithm", set->algorithm), qs_json_kstr(j, "key_parameter_set", set->set);
            else if (e->param || form == QS_KEY_PEM_ENCRYPTED) qs_json_kstr(j, "key_algorithm", qs_algorithm_name((e->subtype >> QS_KEY_ALG_SHIFT) + 1u));
            qs_json_kstr(j, "key_form", qs_key_form_name(form));
            qs_json_kstr(j, "key_encoding", form >= QS_KEY_SSH_PUBLIC ? (e->subtype & QS_KEY_PEM ? "TEXT" : "BLOB") : e->subtype & QS_KEY_PEM ? "PEM" : form >= QS_KEY_CAPI_PUBLIC && form <= QS_KEY_CNG_PRIVATE ? "BLOB" : "DER");
            if (e->param & 0xFFFFu) qs_json_ku64(j, "key_bits", e->param & 0xFFFFu);
            if (curve) qs_json_kstr(j, "key_curve", qs_key_curve_name(curve));
            if (e->cert_sig) qs_json_kstr(j, "cert_signature", qs_cert_sig_name(e->cert_sig));
            if (e->not_after) utc(j, "cert_not_before", e->not_before), utc(j, "cert_not_after", e->not_after);
        }
        if (e->has_sha256) qs_json_khex(j, "sha256", e->sha256, 32);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    qs_json_key(j, "relations");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; m && i < m->n_rel; i++) {
        qs_json_obj_begin(j);
        qs_json_ku64(j, "from", m->rel[i].from);
        qs_json_ku64(j, "to", m->rel[i].to);
        qs_json_kstr(j, "kind", qs_rel_kind_name(m->rel[i].kind));
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    uint32_t n_out[QS_OUT_COUNT_] = {0};
    qs_json_key(j, "findings");
    qs_json_arr_begin(j);
    for (uint32_t i = 0; m && i < m->n_hyp; i++) {
        const qs_hypothesis *h = &m->hyp[i];
        if (h->outcome < QS_OUT_COUNT_) n_out[h->outcome]++;
        qs_json_obj_begin(j);
        qs_json_ku64(j, "id", h->id);
        qs_json_kstr(j, "algorithm", qs_algorithm_name(h->algorithm));
        qs_json_kstr(j, "asset_class", qs_asset_class_name(h->asset_class));
        qs_json_ku64(j, "param", h->param);
        qs_json_kstr(j, "outcome", qs_outcome_name(h->outcome));
        qs_json_kstr(j, "strength", qs_strength_name(h->strength));
        qs_json_kstr(j, "reachability", qs_reach_name(h->reach));
        qs_json_kstr(j, "runtime", qs_runtime_name(h->runtime));
        rule(j, h->rule_id, h->rule_version);
        qs_json_key(j, "evidence");
        qs_json_arr_begin(j);
        for (uint32_t k = 0; k < h->n_ev; k++) qs_json_u64(j, m->hyp_ev[h->first_ev + k]);
        qs_json_arr_end(j);
        qs_json_obj_end(j);
    }
    qs_json_arr_end(j);

    if (in->unpacked.present) {
        qs_json_key(j, "unpacked");
        qs_json_obj_begin(j);
        qs_json_kstr(j, "packer", in->unpacked.emulated ? "UNKNOWN" : "UPX");
        if (in->unpacked.emulated) {
            qs_json_kstr(j, "method", "EMULATION");
            qs_json_ku64(j, "layers", in->unpacked.layers);
            qs_json_ku64(j, "instructions", in->unpacked.insns);
            qs_json_ku64(j, "entry_rva", in->unpacked.entry_rva);
            qs_json_kstr(j, "stop", in->unpacked.stop);
        } else {
            qs_json_ku64(j, "format_version", in->unpacked.format_version);
            qs_json_kstr(j, "method", in->unpacked.method);
        }
        qs_json_khex(j, "sha256", in->unpacked.sha256, 32);
        qs_json_ku64(j, "size", in->unpacked.size);
        if (!in->unpacked.emulated) qs_json_kbool(j, "signature_dropped", in->unpacked.signature_dropped);
        qs_json_obj_end(j);
    }
    if (in->bignum_json) {
        qs_json_key(j, "bignum_code");
        qs_json_raw(j, in->bignum_json, in->bignum_len);
    }
    if (in->calls_json) {
        qs_json_key(j, "crypto_calls");
        qs_json_raw(j, in->calls_json, in->calls_len);
    }
    if (in->il_json) {
        qs_json_key(j, "managed_code");
        qs_json_raw(j, in->il_json, in->il_len);
    }
    if (in->java) {
        qs_json_key(j, "java_code");
        qs_java_write(j, in->java);
    }
    if (in->libs) {
        qs_json_key(j, "crypto_libraries");
        qs_libver_write(j, in->libs);
    }
    if (in->prot) {
        qs_json_key(j, "protocols");
        qs_pr_write(j, in->prot);
    }
    if (in->pq) {
        qs_json_key(j, "post_quantum");
        qs_pq_write(j, in->pq, m->n_hyp != 0);
    }
    qs_json_key(j, "summary");
    qs_json_obj_begin(j);
    qs_json_ku64(j, "supported", n_out[QS_OUT_SUPPORTED]);
    qs_json_ku64(j, "unresolved", n_out[QS_OUT_UNRESOLVED]);
    qs_json_ku64(j, "conflicted", n_out[QS_OUT_CONFLICTED]);
    uint32_t not_analyzed = 0;
    for (uint32_t i = 0; m && i < m->n_cov; i++) not_analyzed += m->cov[i].status != QS_COV_ANALYZED;
    qs_json_ku64(j, "coverage_not_analyzed", not_analyzed);
    qs_json_kbool(j, "model_truncated", m ? m->truncated : 0);
    qs_json_ku64(j, "exit_class", (uint64_t)qs_report_exit_class(m, in->result));
    qs_json_obj_end(j);
    qs_json_obj_end(j);
}

void qs_report_write_run_metadata(qs_json *j, const qs_report_run *r) {
    qs_json_obj_begin(j);
    qs_json_key(j, "input_path"), qs_json_utf8(j, r->input_path_utf8);
    qs_json_kstr(j, "started_utc", r->started_utc);
    qs_json_kstr(j, "finished_utc", r->finished_utc);
    qs_json_key(j, "host"), qs_json_utf8(j, r->host);
    qs_json_kstr(j, "scanner_impl", r->scanner_impl);
    qs_json_ku64(j, "duration_ms", r->duration_ms);
    qs_json_kstr(j, "db_expiry_checked_utc", r->db_expiry_checked_utc);
    if (r->has_worker_exit_code) qs_json_ku64(j, "worker_exit_code", r->worker_exit_code);
    if (r->open_for_writing) qs_json_kbool(j, "open_for_writing", 1);
    qs_json_obj_end(j);
}

qs_rc qs_report_write(qs_json *j, const qs_model *m, const qs_report_info *in, int canonical_only) {
    if (j == NULL || in == NULL || (m && !m->finalized)) return QS_RC_BAD_ARG;
    qs_json_obj_begin(j);
    qs_json_kstr(j, "schema", QS_REPORT_SCHEMA);
    qs_json_key(j, "canonical");
    canonical(j, m, in);
    if (in->call_graph_json) {
        qs_json_key(j, "call_graph");
        qs_json_raw(j, in->call_graph_json, in->call_graph_len);
    }
    if (in->heatmap_json) {
        qs_json_key(j, "heatmap");
        qs_json_raw(j, in->heatmap_json, in->heatmap_len);
    }
    if (!canonical_only) {
        qs_json_key(j, "run_metadata");
        qs_report_write_run_metadata(j, &in->run);
    }
    qs_json_obj_end(j);
    return j->err;
}
