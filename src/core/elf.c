/* ELF symbol tables (SPEC D56); contract and source: include/qs/elf.h. */
#include "qs/elf.h"
#include "qs/macho.h"
#include <string.h>

enum { SHT_SYMTAB = 2, SHT_DYNSYM = 11, STT_NOTYPE = 0, STT_FUNC = 2, STT_GNU_IFUNC = 10 };

static uint64_t rd(const uint8_t *p, int n) {
    uint64_t v = 0;
    while (n--) v = v << 8 | p[n];
    return v;
}
static int inside(uint64_t len, uint64_t off, uint64_t n) { return off <= len && n <= len - off; }

qs_elf_status qs_elf_parse(qs_buf f, qs_elf *e) {
    memset(e, 0, sizeof *e);
    if (!f.ptr || f.len < 4 || memcmp(f.ptr, "\x7f" "ELF", 4) != 0) return QS_ELF_NO;
    if (f.len < 52 || (f.ptr[4] != 1 && f.ptr[4] != 2) || f.ptr[5] != 1) return QS_ELF_UNSUPPORTED;
    int w = f.ptr[4] == 2;
    if (w && f.len < 64) return QS_ELF_UNSUPPORTED;
    e->is64 = w;
    e->machine = (uint16_t)rd(f.ptr + 18, 2);
    uint64_t shoff = w ? rd(f.ptr + 40, 8) : rd(f.ptr + 32, 4);
    uint32_t entsize = (uint32_t)rd(f.ptr + (w ? 58 : 46), 2), n = (uint32_t)rd(f.ptr + (w ? 60 : 48), 2);
    const uint32_t need = w ? 64 : 40, sz = w ? 24 : 16;
    if (!shoff || !n || entsize != need || !inside(f.len, shoff, (uint64_t)n * need)) return QS_ELF_OK;
    e->sections = 1;
    const uint8_t *sh = f.ptr + shoff;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *s = sh + (size_t)i * need;
        uint32_t type = (uint32_t)rd(s + 4, 4);
        qs_elf_table *t = type == SHT_DYNSYM ? &e->dyn : type == SHT_SYMTAB ? &e->sym : NULL;
        if (!t || t->present) continue;
        t->present = 1, t->partial = 1;
        uint64_t off = w ? rd(s + 24, 8) : rd(s + 16, 4), size = w ? rd(s + 32, 8) : rd(s + 20, 4);
        uint32_t link = (uint32_t)rd(s + (w ? 40 : 24), 4);
        uint64_t es = w ? rd(s + 56, 8) : rd(s + 36, 4);
        if (es != sz || link >= n || !inside(f.len, off, size)) continue;
        const uint8_t *q = sh + (size_t)link * need;
        uint64_t so = w ? rd(q + 24, 8) : rd(q + 16, 4), sl = w ? rd(q + 32, 8) : rd(q + 20, 4);
        if (!inside(f.len, so, sl)) continue;
        uint64_t c = size / sz;
        t->off = off, t->str_off = so, t->str_len = sl;
        t->n = c > QS_ELF_MAX_SYMBOLS ? QS_ELF_MAX_SYMBOLS : (uint32_t)c;
        t->partial = c > QS_ELF_MAX_SYMBOLS;
    }
    return QS_ELF_OK;
}

int qs_elf_symbol(qs_buf f, const qs_elf *e, const qs_elf_table *t, uint32_t i, const uint8_t **name, uint32_t *len, uint64_t *off) {
    if (i >= t->n) return 0;
    if (e->mac) {
        uint64_t addr;
        int global, k = qs_macho_symbol(f, e->mac, i, name, len, off, &addr, &global);
        return k && (k == 2 || global) == (t == &e->dyn) ? k : 0;
    }
    *off = t->off + (uint64_t)i * (e->is64 ? 24u : 16u);
    const uint8_t *s = f.ptr + *off;
    uint8_t type = s[e->is64 ? 4 : 12] & 15;
    uint32_t shndx = (uint32_t)rd(s + (e->is64 ? 6 : 14), 2), nm = (uint32_t)rd(s, 4);
    int func = type == STT_FUNC || type == STT_GNU_IFUNC;
    if (shndx ? !func : !func && type != STT_NOTYPE) return 0; /* linkers leave undefined functions without a type */
    if (!nm || nm >= t->str_len) return 0;
    const uint8_t *p = f.ptr + t->str_off + nm;
    uint64_t room = t->str_len - nm;
    const uint8_t *z = (const uint8_t *)memchr(p, 0, (size_t)(room > QS_ELF_MAX_NAME + 1 ? QS_ELF_MAX_NAME + 1 : room));
    if (!z || z == p) return 0;
    *name = p, *len = (uint32_t)(z - p);
    return shndx ? 1 : 2;
}
