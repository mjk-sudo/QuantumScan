/* Fuzz harness for the DER walker (D9): MASM header kernel (der_header.asm) vs its C twin.
 *
 * ASan does not instrument MASM, so the input is copied flush against a NOACCESS guard page
 * (tests/guardpage.h): a read even one byte past the end faults, from asm or C.
 *
 * Invariants (abort() = libFuzzer crash):
 *   - for the first 256 start offsets, asm and C give the same result and, on OK, the same fields;
 *     on OK, value_off + value_len <= len;
 *   - qs_der_walk over asm == qs_der_walk over C (status, error, offset, count, every node);
 *   - every node lies inside the buffer and inside its parent's value; depth = parent depth + 1.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "guardpage.h"
#include "qs/der.h"

#define MAX_IN (1u << 16)
#define MAXN 2048u

static void die(const char *what) {
    fprintf(stderr, "fuzz_der invariant broken: %s\n", what);
    abort();
}

static qs_gp_region g_gp;
static qs_der_node g_a[MAXN], g_c[MAXN];

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc, (void)argv;
    if (qs_gp_alloc(MAX_IN, &g_gp) != 0) die("guard alloc");
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > MAX_IN) return -1; /* reject: not added to the corpus */
    uint8_t *p = qs_gp_trailing(&g_gp, size);
    memcpy(p, data, size);
    uint64_t len = size;

    for (uint64_t pos = 0; pos <= len && pos < 256; pos++) {
        qs_der_job a = {p, len, pos, 0, 0, 0, 0}, c = a;
        uint32_t ra = qs_der_header_asm(&a), rc = qs_der_header_c(&c);
        if (ra != rc) die("header result asm != c");
        if (ra == QS_DER_OK) {
            if (a.value_off != c.value_off || a.value_len != c.value_len || a.tag != c.tag ||
                a.flags != c.flags)
                die("header fields asm != c");
            if (a.value_off > len || a.value_len > len - a.value_off) die("value outside buffer");
        }
    }

    qs_der_walk_result wa = qs_der_walk(p, len, 0, g_a, MAXN, 64, QS_DER_IMPL_ASM);
    qs_der_walk_result wc = qs_der_walk(p, len, 0, g_c, MAXN, 64, QS_DER_IMPL_C);
    if (wa.status != wc.status || wa.error != wc.error || wa.error_offset != wc.error_offset ||
        wa.count != wc.count)
        die("walk result asm != c");
    if (wa.count > MAXN) die("count > max_nodes");
    if (memcmp(g_a, g_c, sizeof(qs_der_node) * wa.count) != 0) die("walk nodes asm != c");
    for (uint32_t i = 0; i < wa.count; i++) {
        const qs_der_node *n = &g_a[i];
        if (n->value_off > len || n->value_len > len - n->value_off) die("node outside buffer");
        if (n->parent == UINT32_MAX) {
            if (n->depth != 0 || i != 0) die("top node");
            continue;
        }
        if (n->parent >= i) die("parent after child");
        const qs_der_node *pa = &g_a[n->parent];
        if (n->depth != pa->depth + 1) die("depth");
        if (n->offset < pa->value_off || n->value_off + n->value_len > pa->value_off + pa->value_len)
            die("child outside parent");
    }
    return 0;
}
