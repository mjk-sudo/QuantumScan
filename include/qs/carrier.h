/* SPEC D75: files that a program carries, listed and read like the members of a ZIP file (qs/zip.h):
 *   installers      Inno Setup 5.5 to 7.1, NSIS 2 and 3 (stored, DEFLATE, bzip2, LZMA; solid or not)
 *   single files    .NET bundles, PyInstaller
 *   .NET programs   assemblies among the managed resources, as they are or packed by Costura
 *   anything else   cabinets, 7z, ZIP, installer databases and programs among the resources or behind the last section
 *                   (WiX Burn, IExpress, 7-Zip and ZIP self-extractors, droppers); any archive right behind the program
 *   shell scripts   with an archive or program behind the text (makeself, .run and .sh installers, Python zipapps)
 * Sources: docs/sources.md S91-S94. Nothing is run; every offset, size and distance comes from the file and is checked.
 * Inno Setup stores a SHA-1 or SHA-256 of every file: a file that does not match is refused. */
#ifndef QS_CARRIER_H
#define QS_CARRIER_H
#include "qs/zip.h"
#ifdef __cplusplus
extern "C" {
#endif
/* The first got bytes of a file of size bytes: a program with so much behind its last section (certificates aside) or among its
 * resources that it may carry files. When the headers are longer than got, the answer is 1; given the whole file it is final, and
 * qs_carrier_open() looks at nothing else. */
#define QS_CARRIER_HEAD 2048
int qs_carrier_may(const uint8_t *b, uint64_t got, uint64_t size);
/* z->n == 0: nothing known is in it. z->what: what the program is, z->opaque: bytes behind the last section that look compressed
 * or encrypted and belong to nothing known. full as in qs_cab_open. */
qs_rc qs_carrier_open(qs_buf f, int full, qs_zip *z);
/* a script (#!) with an archive or program behind it: where that begins; 0: none */
uint64_t qs_script_payload(qs_buf f);
qs_rc qs_script_open(qs_buf f, qs_zip *z);
qs_rc qs_carrier_extract(qs_buf f, qs_zip *z, uint32_t i, uint8_t **out, uint64_t *len);
/* bytes that must be unpacked to reach member i, itself included; 0: only itself */
uint64_t qs_carrier_block(const qs_zip *z, uint32_t i);
#ifdef __cplusplus
}
#endif
#endif
