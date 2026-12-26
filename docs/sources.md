# Primary sources and verified facts (T0)

Verified 2026-12-07. Each fact lists **source** and **method**. Status values:
- **VERIFIED**: stated in a primary source and, where marked, also confirmed by compiler or real binaries.
- **PARTIAL**: part of the fact is verified; the rest is listed.
- **TODO-VERIFY**: not yet verified; code must not rely on it.
- **CONFLICTED**: two primary sources disagree.

Methods:
- **[doc]** Microsoft Learn / RFC / NIST text, read through the web-fetch tool. Page dates are given where the page showed them.
- **[sdk]** Windows SDK 10.0.26100.0 headers (`um\winnt.h`, `shared\bcrypt.h`, `um\wintrust.h`).
- **[cc]** Offsets computed by the MSVC 19.44 compiler from those headers (`tools/t0/offsets.c`).
- **[bin]** Read as bytes from real binaries, never loaded (`tools/t0/pecheck.py`), and cross-checked with `dumpbin` 14.44.

Sources:
- **S1** Microsoft, "PE Format", learn.microsoft.com/en-us/windows/win32/debug/pe-format, updated 2026-09-10. The Archive, Import Library and Appendix A sections were not read.
- **S2** Microsoft, "x64 exception handling", learn.microsoft.com/en-us/cpp/build/exception-handling-x64, updated 2026-05-21.
- **S3** Microsoft, "Arm64X PE files", "Overview of ARM64EC ABI conventions", "Arm64EC", "Build Arm64X binaries" (learn.microsoft.com/en-us/windows/arm/…). "Arm64EC" updated 2026-03-25.
- **S4** Windows SDK 10.0.26100.0 headers, installed locally.
- **S5** RFC 8017 (PKCS #1 v2.2).
- **S6** RFC 5480 (ECC SubjectPublicKeyInfo).
- **S7** RFC 5758 (ECDSA with SHA-2 OIDs).
- **S8** RFC 3279 (dhpublicnumber).
- **S9** RFC 8410 (X25519/X448/Ed25519/Ed448).
- **S10** NIST CSRC "Example Values": SHA256.pdf and SHA384.pdf. Text extracted with stdlib zlib (`tools/t0/pdftext.py`).
- **S12** Microsoft, "Windows API sets", learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets (ms.date 2026-09-03, updated 2026-09-10).
- **S13** Microsoft Learn, Certificate Enrollment API DER overview pages (learn.microsoft.com/en-us/windows/win32/seccertenroll/…): "About Encoded Tag Bytes", "About Encoded Length and Value Bytes", "About DER Transfer Syntax", "About SEQUENCE" (each updated 2025-03-12), "About OBJECT IDENTIFIER" (updated 2025-07-24). Read 2026-12-16.
- **S11** Microsoft Learn: BCRYPT_ECCKEY_BLOB (updated 2024-02-22), BCryptVerifySignature and BCryptSignHash (updated 2025-07-22), CNG Algorithm Identifiers (updated 2026-05-30).
- **S14** CycloneDX specification, git tag `1.6.2` (github.com/CycloneDX/specification): `schema/bom-1.6.schema.json` (git blob b6c096a9…, SHA-256 18f57f74…b37d), `schema/spdx.schema.json` (blob 3406c45c…), `schema/jsf-0.82.schema.json` (blob f46bfb1e…), `LICENSE` Apache-2.0 (blob 0808751c…). Each file's git blob hash matched the hash GitHub lists for the tag. Copied unmodified to `schemas/cyclonedx-1.6.2/`. Fetched 2026-12-17.
- **S15** NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", final, October 2026 (doi 10.6028/NIST.IR.8547; supersedes the November 2024 draft). PDF SHA-256 3049cdfd…c280; text via pdftotext. Fetched 2026-12-17.
- **S17** RFC 7748 "Elliptic Curves for Security" (SHA-256 279ca0ec…6ad3) and RFC 8032 "Edwards-Curve Digital Signature Algorithm (EdDSA)" (SHA-256 ed63657f…93c4c3), rfc-editor.org text. Fetched 2026-12-17.
- **S18** libsodium 1.0.22 source (the T12 corpus download, SHA-256 adbdd8f1…3349, minisign-verified): `crypto_core/ed25519/ref10/fe_25_5/constants.h` and `fe_51/constants.h`.
- **S19** Zydis 4.1.1 (github.com/zyantific/zydis, tag v4.1.1, commit a2278f1d254e492f6a6b39f6cb5d1f5d515659dc, MIT): release archive SHA-256 45c6d4d4…1514; and its pinned Zycore submodule, commit 0b2432ced0884fd152b471d97ecf0258ff4d859f (archive SHA-256 698e4623…7467). Both archive commits matched the GitHub API for the tag and the submodule pin. Used only as a build-time oracle: `tools/x86gen` probes it to generate `src/decode/x86_tables.c`, `tools/x86xcheck` compares the decoders with it. Not linked into the product. Built with `ZYDIS_FEATURE_KNC=OFF`; Knights Corner encodings that 4.1.1 still decodes (VEX mask branches) are excluded by ISA in both tools. Fetched 2026-12-17.
- **S16** RFC 9562, "Universally Unique IDentifiers (UUIDs)", rfc-editor.org text, SHA-256 04187010…8042. Fetched 2026-12-17.
- **S21** OpenSSL exported-symbol lists `util/libcrypto.num` (tag openssl-3.0.0, SHA-256 4968ed9a…7326) and `util/libeay.num` (tag OpenSSL_1_0_2u, SHA-256 c6acf609…4ec4), raw.githubusercontent.com/openssl/openssl. Fetched 2026-12-23. Used by `tools/symbol_names.py` with the mbedTLS, wolfSSL and libsodium headers of the corpus downloads.
- **S22** ECMA-335, "Common Language Infrastructure (CLI)", 6th edition, June 2012, ecma-international.org PDF, SHA-256 8c1decf6…b1d6; text via pdftotext. Fetched 2026-12-23.
- **S23** .NET type names: public types of mscorlib.dll and System.Core.dll (.NET Framework v4.0.30319) read with System.Reflection.Metadata, and the .NET 9.0.11 reference pack `System.Security.Cryptography.xml` (SHA-256 6dd27d7e452b3edf…), both installed on this PC. Read 2026-12-23.
- **S20** NIST SP 800-57 Part 1 Rev. 5, "Recommendation for Key Management: Part 1 - General" (May 2020), nvlpubs.nist.gov PDF, SHA-256 cc323910…b7ad; text via pdftotext. Fetched 2026-12-21.
- **S24** RFC 5280 (X.509 profile, §4.1), rfc-editor.org text, SHA-256 a2f2628c0a83b873fc4786abd921f9b2c02395954b655d190bf16b831633345d; RFC 5958 (PKCS#8, §2), SHA-256 82778b9ce7b34f02b5ae9777bfb9e42579744aebd2e1479f476513864525af67. Fetched 2026-12-23.
- **S25** RFC 7468 (PEM labels), SHA-256 0b2c3c2087cc0b099789c90e61c0208e87b25793f0ce40090979e8c734b3d989; RFC 8017 (PKCS#1, App. A.1), SHA-256 1e72dc473d18df3fc5598cdc12795a9f18f36f1aef15abc23a55eb0d58151d11. Fetched 2026-12-23.
- **S26** Windows SDK 10.0.26100.0 headers on this PC: bcrypt.h 467, 468, 470, 492 (RSA blob magics and header), wincrypt.h 302, 307, 474, 475, 895, 952, 959, 1649 (CryptoAPI blobs), wintrust.h 1203 (SPC_INDIRECT_DATA).
- **S27** NETFXSDK 4.8 StrongName.h 31-36 (PublicKeyBlob).

---

## 1. PE headers and sections

| Fact | Status | Source / method |
|---|---|---|
| PE signature offset is at file offset 0x3C; the signature is `PE\0\0` | VERIFIED | S1 [doc], S4 [cc] (`e_lfanew` off=60), [bin] |
| COFF header is 20 bytes: Machine 0/2, NumberOfSections 2/2, TimeDateStamp 4/4, PointerToSymbolTable 8/4, NumberOfSymbols 12/4, SizeOfOptionalHeader 16/2, Characteristics 18/2 | VERIFIED | S1 [doc], [cc] sizeof=20 |
| The Windows loader limits sections to 96 | VERIFIED (doc statement; parser limit is ours to choose) | S1 [doc] |
| Machine AMD64=0x8664, I386=0x14C, ARM64=0xAA64, ARM64EC=0xA641, ARM64X=0xA64E | PARTIAL — see §6 | S1 [doc]; S4 lacks ARM64EC/ARM64X |
| Optional header magic: PE32=0x10B, PE32+=0x20B (ROM 0x107) | VERIFIED | S1 [doc], [bin] 0x20B |
| PE32+ optional header is 240 bytes; NumberOfRvaAndSizes at 108; DataDirectory at 112 (16 × 8 bytes) | VERIFIED | S1 [doc], [cc] |
| NumberOfRvaAndSizes must bound every data-directory probe | VERIFIED | S1 [doc] |
| Data directory index: 0 Export, 1 Import, 2 Resource, 3 Exception, 4 Certificate, 5 BaseReloc, 6 Debug, 7 Architecture, 8 GlobalPtr, 9 TLS, 10 LoadConfig, 11 BoundImport, 12 IAT, 13 DelayImport, 14 CLR, 15 Reserved | VERIFIED | S1 [doc] (PE32+ offsets 112…232), S4 `IMAGE_DIRECTORY_ENTRY_SECURITY`=4 |
| A table's RVA need not point to a section start, and section names mean nothing | VERIFIED | S1 [doc] |
| Section header is 40 bytes: Name 0/8, VirtualSize 8/4, VirtualAddress 12/4, SizeOfRawData 16/4, PointerToRawData 20/4, PointerToRelocations 24/4, PointerToLinenumbers 28/4, NumberOfRelocations 32/2, NumberOfLinenumbers 34/2, Characteristics 36/4 | VERIFIED | S1 [doc], [cc] |
| VirtualSize > SizeOfRawData means the rest is zero-filled; SizeOfRawData > VirtualSize is legal | VERIFIED | S1 [doc] |
| Section flags: CNT_CODE 0x20, CNT_INITIALIZED_DATA 0x40, CNT_UNINITIALIZED_DATA 0x80, LNK_NRELOC_OVFL 0x01000000, MEM_DISCARDABLE 0x02000000, MEM_EXECUTE 0x20000000, MEM_READ 0x40000000, MEM_WRITE 0x80000000 | VERIFIED | S1 [doc] |
| Section raw data is aligned to FileAlignment | VERIFIED (doc rule; hostile files may break it, so this is a validation check, not an assumption) | S1 [doc] |

## 2. Imports, delay imports, bound imports, exports

| Fact | Status | Source / method |
|---|---|---|
| Import directory entry is 20 bytes: ILT RVA, TimeDateStamp, ForwarderChain, Name RVA, IAT RVA; the table ends with an all-zero entry | VERIFIED | S1 [doc], [cc] sizeof=20 |
| PE32+ ILT entries are 64-bit. Bit 63 set means import by ordinal. Otherwise bits 30–0 are the hint/name RVA (bits 62–31 must be 0) | VERIFIED | S1 [doc], S4 `IMAGE_ORDINAL_FLAG64`=0x8000000000000000 |
| Ordinal width: S1's table gives the ordinal as bits 15–0 but says "bits 62-15 must be 0", which overlaps bit 15. S4 `IMAGE_ORDINAL64(x) = x & 0xffff`. **We follow S4**: ordinal = bits 15–0; bits 62–16 set is recorded as an anomaly (`ORDINAL_RESERVED`), not an error | CONFLICTED in S1, resolved by S4 (T4, 2026-12-08). S1 text was read as a tool summary, not verbatim | S1 [doc], S4 [sdk] winnt.h:20662 |
| The ILT ends with a zero entry | VERIFIED | S1 [doc, read as a tool summary 2026-12-08]; [bin] T4: our walk agrees with dumpbin on 20 System32 binaries (7,332 imports) |
| Delay Import Name Table has the same structure as the standard INT. Attributes: "Bit 0 is RvaBased … All other bits are reserved and must be zero" | VERIFIED | S1 [doc, verbatim 2026-12-08] |
| How the delay-load directory table ends | **NOT STATED** in S1. POLICY (ours): stop at an all-zero 32-byte descriptor. [bin]: agrees with dumpbin on 20 System32 binaries (3,063 delay imports) | S1 [doc] |
| A bound IAT holds addresses, not thunks ("if bound this IAT has actual addresses"; TimeDateStamp 0 if not bound). So a descriptor with no ILT and TimeDateStamp ≠ 0 cannot be decoded from its IAT ⇒ module UNSUPPORTED(`BOUND_IAT_NO_ILT`) | VERIFIED (SDK comment) | S4 [sdk] winnt.h:20739–20746 |
| EAT value 0 (unused slot) | NOT STATED. POLICY: an unnamed 0 slot is not emitted; a named one is emitted with kind `ZERO` | — |
| API-set contract names: "The name begins either with the string api- or ext-"; "The name is case insensitive"; "The loader assigns no significance to the prefix". We only flag the prefix; we never resolve a contract to a host DLL | VERIFIED | S12 [doc, verbatim] |
| Hint/name entry: Hint u16, NUL-terminated case-sensitive ASCII name, padded to an even boundary | VERIFIED | S1 [doc] |
| Delay-load descriptor is 32 bytes: Attributes, Name, ModuleHandle, DelayIAT, DelayINT, BoundDelayIT, UnloadDelayIT, TimeStamp. Attributes bit 0 = RvaBased; when clear the fields are VAs (old form) | VERIFIED | S1 [doc], [cc] sizeof=32 |
| Bound import: IMAGE_BOUND_IMPORT_DESCRIPTOR is 8 bytes (TimeDateStamp u32, OffsetModuleName u16 at 4, NumberOfModuleForwarderRefs u16 at 6), followed by that many 8-byte IMAGE_BOUND_FORWARDER_REF. OffsetModuleName is relative to the start of the bound-import table | PARTIAL. Layout comes from S4 [cc]; S1 does not describe the format. The "relative to table start" meaning is TODO-VERIFY. M1 records bound imports only and never relies on them | S4 [cc] |
| Export directory is 40 bytes: Flags, TimeDateStamp, Major/Minor version, Name RVA, OrdinalBase, AddressTableEntries, NumberOfNamePointers, EAT RVA, NamePointer RVA, OrdinalTable RVA | VERIFIED | S1 [doc], [cc] sizeof=40 |
| An EAT entry whose RVA falls inside the export directory range is a forwarder RVA (e.g. `MYDLL.expfunc`, `MYDLL.#27`) | VERIFIED | S1 [doc] |
| The ordinal table holds unbiased u16 EAT indices; biased ordinal = index + OrdinalBase; the name pointer table is sorted lexically | VERIFIED (sorting is a doc rule; hostile files may break it) | S1 [doc] |

## 3. Exception data (.pdata / UNWIND_INFO)

| Fact | Status | Source / method |
|---|---|---|
| RUNTIME_FUNCTION is 12 bytes {BeginAddress, EndAddress, UnwindData}, all image-relative, DWORD-aligned, sorted by function address | VERIFIED | S1, S2 [doc], [cc] sizeof=12 |
| UNWIND_INFO byte 0 holds Version (3 bits) and Flags (5 bits), then SizeOfProlog u8, CountOfCodes u8, then FrameRegister (4) / FrameOffset (4), then the UNWIND_CODE array. DWORD-aligned | VERIFIED | S2 [doc]. [bin]: reading Flags as `byte0 >> 3` gave exactly dumpbin's CHAININFO count (kernel32: 43 = 43) |
| Version is "currently 1" | VERIFIED (doc). S2 links an "Unwind V3" preview spec for Intel APX, so an unknown version means that entry is UNSUPPORTED, not MALFORMED | S2 [doc] |
| UNW_FLAG_NHANDLER 0x0, EHANDLER 0x1, UHANDLER 0x2, CHAININFO 0x4 | VERIFIED | S2 [doc] (NHANDLER missing from the page), S4 [sdk] winnt.h has all four |
| The code array is padded to an even count. The tail (handler RVA or chained RUNTIME_FUNCTION) starts at `UnwindCode[(CountOfCodes + 1) & ~1]` | VERIFIED | S2 [doc] (prose plus the page's own macro) |
| With CHAININFO set, the tail is a full RUNTIME_FUNCTION (three 32-bit fields) of the parent, and EHANDLER/UHANDLER must be clear | VERIFIED. The S2 prose says "three UWORDs" while its table and struct say ULONG; we follow the struct (12 bytes) | S2 [doc] |
| Chains may be multi-level; following them must end at an entry with CHAININFO clear (the primary) | VERIFIED. Our parser adds a depth limit and cycle detection | S2 [doc] |
| Chained entries are common in real binaries | VERIFIED | [bin]: ntdll 1673 of 5668 entries, kernel32 43 of 1529 |
| UWOP codes and slot counts: PUSH_NONVOL 0/1, ALLOC_LARGE 1/2 (OpInfo 0) or 3 (OpInfo 1), ALLOC_SMALL 2/1, SET_FPREG 3/1, SAVE_NONVOL 4/2, SAVE_NONVOL_FAR 5/3, SAVE_XMM128 8/2, SAVE_XMM128_FAR 9/3, PUSH_MACHFRAME 10/1. Values 6 and 7 are undefined | VERIFIED. Undefined ops make that entry's codes UNSUPPORTED (we never guess their length) | S2 [doc] |
| UNWIND_INFO **Version 2** occurs in shipping Windows binaries | OBSERVED; its layout is **NOT DOCUMENTED** in S2 (which documents version 1 only; the linked V3 preview page mentions V2 only in passing and gives no layout). [bin] (T5, dumpbin agrees on every entry's version): bcryptprimitives 943 of 1,509 entries, ntdll 105 of 5,668, shell32 8 of 23,540, bcrypt 5 of 345, ncryptsslp 2 of 530; 1,063 in the 20-file set. dumpbin 14.44 decodes v2 (prints `EPILOG` codes): that is tool behaviour, not documentation | [bin], S2 [doc] |
| Version 2 layout, **TOOL-DERIVED** (owner decision SPEC D8): header as in v1; op 6 = EPILOG, 1 slot. The first EPILOG slot carries flags (OpInfo) and epilog size (CodeOffset); later ones carry offset-from-end = CodeOffset \| OpInfo << 8; other ops keep their v1 slot counts; the tail is at the same rounded slot as v1. Entries using it are flagged `V2_TOOL_DERIVED`. Versions other than 1 and 2 are UNSUPPORTED(UNWIND_VERSION) | OBSERVED, not documented. [bin] `tools/survey_unwind_v2.py` predicts dumpbin's printed code lines and Chained/Handler lines from raw bytes: 1,063/1,063 v2 entries match in codes and tails (1,546 EPILOG slots, 22 with non-zero OpInfo high bits) on the 20 System32 copies | [bin] dumpbin 14.44 |
| [bin] cross-check (T5, `tools/xcheck_unwind_dumpbin.py`): 20/20 System32 copies agree with `dumpbin /unwindinfo` (72,719 entries, every tail compared: 8,658 chained, 17,826 with handler); 6/6 embedded-signed toolchain binaries agree (44,075 entries, all v1). Totals printed by the script. For v2, agreement is consistency with the tool the layout came from, not independent proof | VERIFIED for those files | [bin] |

## 4. Security directory (Authenticode)

| Fact | Status | Source / method |
|---|---|---|
| Certificate Table entry (directory 4) holds a **file offset**, not an RVA; certificates are not loaded into memory | VERIFIED | S1 [doc]. [bin]: signtool.exe at fileoff 0x82000 = last section's raw end, dumpbin reports the same 0x82000/0x2958 |
| WIN_CERTIFICATE: dwLength u32, wRevision u16, wCertificateType u16, then bCertificate. Entries are 8-byte aligned, and the table Size includes the padding | VERIFIED | S1 [doc], S4 [cc] (wintrust.h, sizeof=12 counts the struct's 4-byte placeholder for bCertificate; header = 8 bytes) |
| wRevision 0x0100 (legacy) / 0x0200 (current); wCertificateType 0x0002 = PKCS_SIGNED_DATA (0x0001 X509 and 0x0004 TS_STACK_SIGNED "not supported") | VERIFIED | S1 [doc], S4 [cc], [bin] 0x200/0x2 on three files |
| Certificates and debug info come at the end of the file, after the sections | VERIFIED as a doc rule (S1). Overlay = bytes past the end of all section raw data. That is our definition, not a term S1 uses | S1 [doc] |
| [bin] cross-check (T5, `tools/xcheck_security.py`): our table offset/size equal `dumpbin /headers` "Certificates Directory" on 20/20 System32 copies (16 have a table, 1 entry each) and 6/6 embedded-signed toolchain binaries; entries tile the table with 8-byte alignment. Windows (`Get-AuthenticodeSignature`) reports all 20 System32 copies as **Catalog**-signed, so "embedded signature ⇒ a type-2 entry" was exercised only on the 6 files it reports as Authenticode (each has one type-2 entry). Signature validity is never checked or claimed | VERIFIED for those files | [bin] |

## 5. TLS and load config

| Fact | Status | Source / method |
|---|---|---|
| TLS directory (PE32+) is 40 bytes; AddressOfCallBacks at 24/8 is a **VA** to a NUL-terminated array | VERIFIED | S1 [doc], [cc] sizeof=40 |
| Load config is versioned by its leading Size field ("really only a version check"). Read a field only if Size covers it | VERIFIED | S1 [doc] |
| PE32+ load config offsets up to GuardLongJumpTargetCount (184/8) | VERIFIED | S1 [doc] = [cc] |
| DynamicValueRelocTable (VA) at 192/8; **CHPEMetadataPointer (VA) at 200/8**; DynamicValueRelocTableOffset at 224/4; DynamicValueRelocTableSection at 228/2; full struct in SDK 26100 is 328 bytes | VERIFIED (layout). Comes from S4 only; S1's table stops at offset 184 | S4 [cc]. [bin]: kernel32, ntdll and signtool have Size=328 and CHPEMetadataPointer=0. dumpbin shows the DVRT VA as 0 while the offset/section fields are set |

## 6. ARM64EC / ARM64X detection

| Fact | Status |
|---|---|
| Final ARM64X images show up as `8664 machine (x64) (ARM64X)` or `AA64 (ARM64) (ARM64X)` in `link /dump /headers` | VERIFIED (S3 [doc]) |
| 0xA641 is an MSVC object-file machine value, "not a valid final PE machine type" and not in winnt.h | **CONFLICTED** with S1, which lists IMAGE_FILE_MACHINE_ARM64EC = 0xA641 as a machine type. S4 winnt.h does not define it, which matches S3 |
| The raw field behind the "(ARM64X)" annotation | **TODO-VERIFY**. S3 does not say. Most likely it is CHPEMetadataPointer, but that is not verified |
| Static marker for a pure ARM64EC final image | **TODO-VERIFY**. Not documented in S1 or S3 |

**M1 refusal rule (conservative, documented as such):** the image is refused as `UNSUPPORTED(ARCH)` / `UNSUPPORTED(HYBRID)` if any of these holds:
1. Machine is not 0x8664 (this covers 0xAA64, 0xA641, 0xA64E and anything unknown).
2. Machine is 0x8664, load config Size ≥ 208, and CHPEMetadataPointer ≠ 0.

Rule 2 is stated as "hybrid metadata present". It does not claim the image is ARM64X. Plain x64 binaries on this machine have CHPEMetadataPointer = 0 ([bin]). No real hybrid image has been tested yet: the MSVC ARM64/ARM64EC build tools are **not installed** (`bin\Hostx64\arm64\cl.exe` and `lib\arm64ec` are absent). Getting a hybrid test image needs your approval either to install that VS component or to obtain a hybrid binary.

## 7. Cryptographic identifiers (for the M1 DB)

Dotted forms marked "derived" are computed from the arcs quoted in the RFC's own ASN.1. RFC 8410 writes its arcs numerically.

| Name | Dotted OID | Status | Source |
|---|---|---|---|
| rsaEncryption | 1.2.840.113549.1.1.1 | VERIFIED (derived; the RFC's DER prefix `06 08 2A 86 48 86 F7 0D 01 01` for pkcs-1 matches) | S5 App. A.1, App. C |
| id-RSAES-OAEP | 1.2.840.113549.1.1.7 | VERIFIED (derived) | S5 App. A.2.1, C |
| id-RSASSA-PSS | 1.2.840.113549.1.1.10 | VERIFIED (derived) | S5 App. A.2.3, C |
| sha256WithRSAEncryption | 1.2.840.113549.1.1.11 | VERIFIED (derived) | S5 App. C. Note: S5 App. A.2.4 has a typo in the sha224 row; App. C is correct |
| RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } | VERIFIED | S5 App. A.1.1 |
| id-ecPublicKey | 1.2.840.10045.2.1 | VERIFIED (derived) | S6 §2.1.1 |
| id-ecDH / id-ecMQV | 1.3.132.1.12 / 1.3.132.1.13 | VERIFIED (derived) | S6 §2.1.2 |
| secp256r1 / secp384r1 / secp521r1 | 1.2.840.10045.3.1.7 / 1.3.132.0.34 / 1.3.132.0.35 | VERIFIED (derived) | S6 §2.1.1.1 |
| ECParameters is a CHOICE; only namedCurve is allowed in PKIX. (RFC 3279's SEQUENCE form is superseded by RFC 5480) | VERIFIED | S6 §2.1.1 |
| ecdsa-with-SHA256/384/512 | 1.2.840.10045.4.3.2 / .3 / .4 | VERIFIED (derived) | S7 §3.2 |
| dhpublicnumber | 1.2.840.10046.2.1 | VERIFIED (derived) | S8 §2.3.3, §3 |
| id-X25519 / id-X448 / id-Ed25519 / id-Ed448 | 1.3.101.110 / .111 / .112 / .113 | VERIFIED (written numerically); parameters MUST be absent | S9 §3 |
| CNG algorithm id strings (UTF-16): "RSA", "DH", "DSA", "ECDSA", "ECDH", "ECDSA_P256", "ECDSA_P384", "ECDSA_P521", "ECDH_P256", "ECDH_P384", "ECDH_P521" | VERIFIED | S4 bcrypt.h [sdk] = S11 [doc] |
| "ML-DSA", "ML-KEM" CNG identifiers (Windows 11 24H2+) | **CONFLICTED**: S11 lists them, but SDK 10.0.26100 bcrypt.h has no MLDSA/MLKEM define. Not used in M1 | S11 vs S4 |

Note: in the DB, short strings such as `L"RSA"` and `L"DH"` are allowed only as NUL-terminated whole-string matches at WEAK strength (SPEC §5.2).

## 7a. DER encoding (for the DER walker, D9)

| Fact | Status | Source |
|---|---|---|
| DER is Tag, Length, Value; a constructed type's Value is itself made of triplets | VERIFIED | S13 DER Transfer Syntax |
| Tag byte: bits 7-6 class (four classes), bit 5 primitive/constructed, bits 4-0 tag number | VERIFIED | S13 Encoded Tag Bytes |
| Multi-byte tags exist ("multiple bytes are permitted") but their encoding is not described | PARTIAL: the walker refuses tag-number bits 11111 (policy, §9) | S13 Encoded Tag Bytes |
| Numeric values of the class bits (which pattern is UNIVERSAL, CONTEXT, …) | **TODO-VERIFY**: S13 does not give them. The walker reports raw tag bytes and never names a class | — |
| Universal tag bytes: BOOLEAN 01, INTEGER 02, BIT STRING 03, OCTET STRING 04, NULL 05, OBJECT IDENTIFIER 06, UTF8String 0C, PrintableString 13, TeletexString 14, IA5String 16, BMPString 1E, SEQUENCE / SEQUENCE OF 30, SET / SET OF 31 | VERIFIED | S13 Encoded Tag Bytes (table) |
| Length: Value < 128 bytes => one length byte (short form). Otherwise bit 7 of the first length byte is 1 and bits 6-0 give the number of length bytes that follow (long form), e.g. `30 81 9F` | VERIFIED | S13 Encoded Length and Value Bytes, About SEQUENCE |
| Maximum number of long-form length bytes; whether 0x80 (indefinite) is allowed in DER; whether the minimal length encoding is required | **TODO-VERIFY** (ITU-T X.690, not read: a PDF download, not approved). The walker's behaviour here is policy (§9), not fact | — |
| OID content: first byte 40·X + Y; nodes ≤ 127 one byte, larger nodes on several bytes with bit 7 set | PARTIAL: S13's wording for multi-byte nodes is ambiguous. The walker does not decode OIDs; tools print the content bytes in hex | S13 About OBJECT IDENTIFIER |
| Real Authenticode blobs (bCertificate of 4 System32 copies) walk COMPLETE: 1260-1261 elements, depth 0-33, every child inside its parent | Observed (D9b, qs-pedump --der) | [bin] |

## 8. CNG (DB signature) and hashing

| Fact | Status | Source |
|---|---|---|
| BCRYPT_ECCKEY_BLOB {dwMagic u32, cbKey u32}, followed by X[cbKey] and Y[cbKey] big-endian (public), then d[cbKey] (private) | VERIFIED | S11 [doc], S4 [cc] sizeof=8 |
| BCRYPT_ECDSA_PUBLIC_P384_MAGIC = 0x33534345 ("ECS3"), PRIVATE = 0x34534345 ("ECS4") | VERIFIED | S4 [sdk], S11 lists the names |
| Algorithm ids `ECDSA_P384`, `SHA256`, `SHA384`; public-blob type `ECCPUBLICBLOB` | VERIFIED | S4, S11 |
| BCryptVerifySignature returns STATUS_INVALID_SIGNATURE when the signature doesn't verify; with dwFlags 0, pPaddingInfo must be NULL | VERIFIED (doc wording). The numeric value of the status comes from ntstatus.h at build time, not from memory | S11 [doc] |
| CNG's ECDSA P-384 signature encoding is raw r‖s, 96 bytes (2×cbKey) | **VERIFIED by experiment** (T9, tests/unit/test_sigdb.c): BCryptSignHash returned 96 bytes; that signature verifies; the same (r, s) DER-encoded (102 bytes) is rejected; all 768 single-bit flips rejected. Not stated in S11 |
| SHA-256("abc") = BA7816BF 8F01CFEA 414140DE 5DAE2223 B00361A3 96177A9C B410FF61 F20015AD | VERIFIED | S10 SHA256.pdf |
| SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") = 248D6A61 D20638B8 E5C02693 0C3E6039 A33CE459 64FF2167 F6ECEDD4 19DB06C1 | VERIFIED | S10 |
| SHA-384("abc") = CB00753F 45A35E8B B5A03D69 9AC65007 272C32AB 0EDED163 1A8B605A 43FF5BED 8086072B A1E7CC23 58BAECA1 34C825A7 | VERIFIED | S10 SHA384.pdf |
| SHA-384("abcdefghbcdefghi…nopqrstu", 896-bit) = 09330C33 F71147E8 3D192FC7 82CD1B47 53111B17 3B3B05D2 2FA08086 E3B0F712 FCC7C71A 557E2DB9 66C3E9FA 91746039 | VERIFIED | S10 |

## 9. Policies (ours; stated, not sourced)

These are design choices, not facts. Each is tested by hand cases in `tools/make_test_pe.py` or `tests/unit/test_strings.c`.

| Area | Policy |
|---|---|
| Unwind chains | Followed to the primary with a depth limit (default 32, cap 255) and cycle detection: CHAIN_TOO_DEEP / CHAIN_CYCLE / CHAIN_UNMAPPED are MALFORMED for that entry only. A chain stopping at a parent of unknown version (not 1 or 2) is UNSUPPORTED(UNWIND_VERSION), so `unsupported_version` counts entries whose own header **or** chain hit one. A chain through a v2 parent is decoded and flagged `V2_TOOL_DERIVED` |
| .pdata order | Unsorted or overlapping tables are flagged (UNSORTED / OVERLAP). Address lookup then refuses (-1) rather than guess; parent-in-table is not checked |
| .pdata ranges | Begin >= End is MALFORMED(RANGE_INVERTED) for the entry; Begin outside an executable section is flagged NOT_EXEC (not rejected) |
| Certificate table | Unknown wRevision / wCertificateType are flagged, not rejected. A table outside the overlay (NOT_IN_OVERLAY), unaligned, or past EOF is flagged. Last-entry padding beyond Size is flagged PAD_PAST_SIZE. SHA-256 is taken over bCertificate only. Context is always CODE_SIGNING: certificate contents never count as product crypto |
| Overlay composition | Overlay bytes are split into certificate-table bytes and up to two other ranges (before / after the table). "Other" bytes are data we have not classified, never "nothing there" |
| Packing indicators | Structural heuristics, not facts: HIGH_ENTROPY_EXEC (executable section with >= 512 raw bytes and Shannon entropy >= 7200 milli-bits/byte), WX_SECTION, EP_NOT_FIRST_EXEC, EP_IN_WRITABLE, EP_OUTSIDE_SECTIONS, FEW_IMPORTS (<= 4 imported functions), TLS_CALLBACKS (any; walk capped at 64), EXEC_NO_RAW, EXEC_GROWS (section 22). All thresholds are TODO-VERIFY (to be tuned on the T12 corpus with n and Wilson intervals). Outcome: PACKER_SIGNATURE (DB-supplied, cited) => CONFIRMED; else an executable section with no backed bytes => OPAQUE; else >= 2 distinct indicator kinds => SUSPECTED; else NOT_INDICATED. No packer names are built in, so CONFIRMED is impossible until the DB carries cited signatures. NOT_INDICATED is not "not packed" |
| Classification (T11) | R1001 API_DEPENDENCY: whole-string (NUL on both sides) CNG algorithm identifiers outside the Authenticode certificate table, grouped per algorithm; SUPPORTED if any evidence is MODERATE or stronger, else UNRESOLVED. The claim is only "the file contains this identifier as a whole string". R1002 IMPLEMENTATION: DER OIDs outside the certificate table, grouped per algorithm; always UNRESOLVED in M1 (no DER walk, no code references). Matches inside the certificate table are CODE_SIGNING_CONTEXT evidence and never form a hypothesis. Reachability is always NO_REFERENCE_FOUND (never "unreachable") and runtime NOT_TESTED. Match budget 200000 per file (beyond: BYTE_SCAN PARTIAL) |
| Signature DB | Load order per SPEC §7. Multi-signature: ALL signatures must verify; an unknown sig_alg or signer refuses the DB (owner-confirmed, SPEC D12). Records: ids strictly increasing; identical pattern bytes under any kind = DUPLICATE; every record needs a non-empty source citation. Entry strength: 2-3 char CNG names WEAK + whole-string; other CNG names MODERATE + whole-string; DER OIDs MODERATE, 5-byte OIDs WEAK; bare OID values (SPEC D16) WEAK, >= 5 bytes, derived from the same dotted OIDs. A DB match is evidence of a reference, never of use |
| DER walker (D9b) | Tag-number bits 11111 => refused (HIGH_TAG), never guessed. First length byte 0x80 => refused (NO_LEN_BYTES). More than 4 length bytes => refused (LEN_TOO_LONG; inputs are < 4 GiB). A long form that was not needed (value < 128) or starts with 0x00 => accepted and flagged NONMINIMAL, not refused, because the DER minimal-length rule is not yet verified. Children are decoded with the parent's end as their limit, so a child can never reach past its parent. Depth capped at 64, node count capped by the caller |
| Strings | ANSI: bytes 0x09, 0x20-0x7E. UTF-16LE: units 0x0009, 0x0020-0x007E at both byte parities. Maximal runs of >= min_chars (default 4). TERMINATED = next char position is 0; STARTS_AFTER_NUL = preceded by a 0 byte / whole 0 unit, or at offset 0 (odd-parity offset 1 does not count). Whole-string matches need both. Non-ASCII text is not extracted in M1 (coverage limit) |

## 11. CBOM output (CycloneDX 1.6)

| Fact | Status | Source |
|---|---|---|
| Top level: `bomFormat` enum `CycloneDX`, `specVersion` string (example `1.6`), required both; `serialNumber` pattern `^urn:uuid:[0-9a-f]{8}-…-[0-9a-f]{12}$`; `version` integer >= 1 | VERIFIED | S14 bom-1.6.schema.json |
| Component `type` enum includes `file` and `cryptographic-asset`; `cryptoProperties.assetType` enum algorithm / certificate / protocol / related-crypto-material; `additionalProperties: false` | VERIFIED | S14 |
| `algorithmProperties.primitive` enum includes `signature`, `pke`, `key-agree`, `unknown`; `implementationPlatform` enum includes `x86_64`; `nistQuantumSecurityLevel` integer 0-6, "A value of 0 indicates that none of the categories are met" | VERIFIED | S14 |
| `evidence.occurrences[]`: `location` (required), `offset`, `symbol`, `additionalContext`; `compositions[].aggregate` enum includes `unknown` ("may be complete or incomplete") | VERIFIED | S14 |
| `hashes[]`: `alg` enum includes `SHA-256`; `content` 32/40/64/96/128 hex digits | VERIFIED | S14 |
| Quantum-vulnerable families: Table 2 (signatures) lists ECDSA, EdDSA, RSA; Table 4 (key establishment) lists Finite Field DH and MQV, Elliptic Curve DH and MQV, RSA; deprecated after 2030, disallowed after 2035 (112-bit strength rows) | VERIFIED | S15 §4.1.1-4.1.2 |
| DSA, X25519 and Ed25519 are not named in S15, so the CBOM asserts no level for them | POLICY | §9 rule: claim no more than the source |
| UUID v4: octet 6 high nibble = 0100; octet 8 top two bits = 10 (variant of RFC 9562) | VERIFIED | S16 §5.4, §4.1 Table 1 |

## 12. Curve25519 field constants (SPEC D18)

| Fact | Status | Source |
|---|---|---|
| p = 2^255 - 19; edwards25519 d = -121665/121666 mod p = 370957…283555 | VERIFIED (recomputed) | S17 RFC 8032 Table 1, RFC 7748 §4.1 |
| sqrt(-1) mod p = 2^((p-1)/4) | VERIFIED (recomputed, squared = p-1) | S17 RFC 8032 §5.1.3 |
| libsodium stores d, 2d, sqrt(-1) as fe_25_5 (int32[10], limbs at bits 0,26,51,77,102,128,153,179,204,230) or fe_51 (uint64[5], 51-bit limbs) | VERIFIED: every limb array encodes the RFC value mod p | S18 constants.h lines 2/9/13 and 2/9/14 |
| Which layout an MSVC build uses: fe_25_5 (fe_51 needs HAVE_TI_MODE) | VERIFIED | S18 ed25519_ref10.c:45-50; corpus binaries contain fe_25_5 only |
| The constants do not say X25519 vs Ed25519: the X25519-only driver links ge25519_scalarmult_base | VERIFIED | corpus manifest sodium_kx (linker MAP) |

## 13. Post-quantum assessment (SPEC D30)

| Fact | Status | Source |
|---|---|---|
| FIPS 186 signature algorithms and SP 800-56A/B key-establishment schemes are vulnerable to Shor's algorithm on a cryptanalytically relevant quantum computer | VERIFIED | S15 §2.1.1, §2.1.2 |
| Table 2 (signatures: ECDSA, EdDSA, RSA) and Table 4 (key establishment: Finite Field DH and MQV, Elliptic Curve DH and MQV, RSA): deprecated after 2030, disallowed after 2035 | VERIFIED | S15 §4.1.1, §4.1.2 |
| Replacements: ML-KEM (FIPS 203), "ML-KEM-768 as the default parameter set"; ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS and XMSS (SP 800-208) | VERIFIED | S15 Tables 3, 5; §4.1.2 |
| "Harvest now, decrypt later" applies to key establishment; authentication may transition at a different time | VERIFIED | S15 §3.1.3 |
| OMB M-26-15: PQC for key establishment by 2030-12-31 and for signatures by 2031-12-31 in the Government's most sensitive systems | VERIFIED (as quoted in S15) | S15 §1 |
| Ed25519 is EdDSA (RFC 8032) on edwards25519, so Table 2's EdDSA row applies; DSA and X25519 are not named | VERIFIED | S15 §2.1.1, S17 RFC 8032 Abstract |
| ECC strength: f = 256-383 -> 128 bits, 384-511 -> 192, 512+ -> 256 (P-256, P-384, P-521) | VERIFIED | S20 Table 2 |
| curve25519 "~128-bit security level"; Ed25519 "around the 128-bit security level" | VERIFIED | S17 RFC 7748 §4.1, RFC 8032 §1 |
| Which DB rule names a role (RSA_SIGN, ECDSA_P*, ecdsa-with-SHA*, id-RSASSA-PSS, sha256WithRSAEncryption: signature; ECDH_P*, id-ecDH, dhpublicnumber, id-RSAES-OAEP, id-X25519, the X25519 ladder constant: key establishment) and which a curve | POLICY (from each rule's own source in §7, §12) | `src/core/pqc.c` role_of / param_of |
| RSA/DH/DSA key sizes are not claimed: a name or OID does not carry a key | POLICY | §9 rule: claim no more than the source |

## 10. Still open (not needed until later tasks)

| Item | Needed by | Plan |
|---|---|---|
| Packer names / signatures other than UPX (UPX: closed, SPEC D38, UPX source below) | T9 DB | T7 ships no built-in names; structural indicators are stated policy (§9). Name signatures enter only via the signed DB, each with a citation |
| ITU-T X.690 DER rules (indefinite length, minimal length, multi-byte tags, class bit values) | Before the walker drives any classification (M2) | Ask before downloading the X.690 PDF |
| CPUID / XGETBV bit positions (Intel SDM Vol. 2A, Vol. 1 ch. 13) | M2 | Verify at M2 start |
| CycloneDX target version and schema | M2 | Closed: 1.6 (tag 1.6.2), schema vendored, §11 |
| Hybrid-image field semantics plus a real ARM64X/ARM64EC test image | T3 | Needs your approval (VS ARM64EC build tools, or a sourced binary) |
| CNG ECDSA signature encoding | T9 | Closed: raw r‖s, verified by experiment (§8) |
| Multi-signature policy (all vs any) | T9 | Closed: all-must-verify, owner-confirmed 2026-12-09 (SPEC D12) |

## 14. .NET metadata (SPEC D33)

| Fact | Status | Source |
|---|---|---|
| CLI header (data directory 14): MetaData RVA and size at 8, Flags at 16 | VERIFIED | S22 II.25.3.3 |
| Metadata root: signature 0x424A5342, version length at 12, stream count after it; stream header offset, size, NUL-terminated name padded to 4 | VERIFIED | S22 II.24.2.1, II.24.2.2 |
| `#~`: HeapSizes at 6 (bits 0-2), Valid at 8, row counts from 24 in table order | VERIFIED | S22 II.24.2.6 |
| Module row = u16 + String + 3 GUID; TypeRef row = ResolutionScope (2 tag bits over Module, ModuleRef, AssemblyRef, TypeRef) + Name + Namespace | VERIFIED | S22 II.22.30, II.22.38, II.24.2.6 |
| The reader agrees with Microsoft's on every TypeRef row | VERIFIED | `tools/check_clr.py`: 1,525 assemblies, 185,227 rows, 0 differences |

## 12. UPX file format (SPEC D38)

Source: UPX 5.3.1, official release `upx-5.3.1-src.tar.xz` (github.com/upx/upx, tag v5.3.1), SHA-256 ece4a0cbbe9b6584de2e39d0d887b3ecdfd1648d5ad8e20266485a76de09c28a, matching the digest GitHub lists. UPX is GPL: the format was read from the source and implemented anew; no UPX code is in this repository. The release binary (win64.zip, SHA-256 9ff51d1646153b33e8c595b02a4f042fe76be6e7f0abcb752918373ac1f9af04) only packs test files and serves as the oracle (`upx -d`). Fetched 2026-12-23.

| Fact | Where in the UPX source |
|---|---|
| 32-byte pack header, its checksum (bytes 4 to 30, mod 251), search window | src/packhead.cpp, src/pefile.cpp canUnpack0 |
| Format ids 9 (PE x86) and 36 (PE x64), method ids, versions 12 to 14 | src/conf.h, src/pefile.h |
| Order of the stored original header, sections, imports, relocations | src/pefile.cpp unpack0 and the rebuild functions |
| Relocation list coding | src/packer_r.cpp |
| Branch filters 0x11 to 0x16, 0x24 to 0x26, 0x36, 0x46, 0x49 | src/filter/ |
| NRV2B/2D/2E bit streams | vendor/ucl/src/n2b_d.c, n2d_d.c, n2e_d.c |
| LZMA stream and UPX's two property bytes | vendor/lzma-sdk (public domain), src/compress/compress_lzma.cpp |

## 13. Emulation (SPEC D39)

| Fact | Status | Source |
|---|---|---|
| Results and defined flags of the interpreted instructions | VERIFIED | this PC's CPU: `tools/emucheck`, random instructions, 64-bit and 32-bit, 0 differences. Flags the CPU manual leaves undefined are not compared |
| Instruction lengths and immediates | VERIFIED | the decoder tables generated from Zydis (D20) |
| Parameter counts of the 24 imitated Windows functions (x86 stdcall stack cleanup) | VERIFIED | Windows SDK 10.0.26100.0 headers (libloaderapi.h, memoryapi.h, heapapi.h, winbase.h, ...), compared by script |
| Unicorn license | VERIFIED | GitHub API, repository unicorn-engine/unicorn: GPL-2.0 |

## 15. SARIF (SPEC D40)

| Fact | Status | Source |
|---|---|---|
| SARIF 2.1.0 schema | VERIFIED | OASIS, docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json, SHA-256 ad6db49878699b091f3eeb765b6e29e92a34bad4da88664d000c923b549c3a25; copy in `schemas/sarif-2.1.0` |
| `kind` other than `fail` requires `level` `none`; `open` = not enough information to decide; `baselineState` values | VERIFIED | SARIF 2.1.0 OASIS Standard, 3.27.9, 3.27.10, 3.27.24 |
| GitHub code scanning requires `region.startLine` | VERIFIED | docs.github.com, "SARIF support for code scanning", physicalLocation table (read 2026-12-23) |

## 16. Windows key functions (SPEC D42), source S33

| Fact | Status | Source |
|---|---|---|
| Parameter order of the eight functions | VERIFIED | Windows SDK 10.0.26100.0: shared/bcrypt.h:1101, 1177, 1217, 1295; um/ncrypt.h:789, 1219, 1330; um/wincrypt.h:1133 |
| Algorithm names, blob names, pseudo-handles | VERIFIED | shared/bcrypt.h:828-869, 462-490, 595-626, 926-964 |
| ALG_ID values (computed from the class, type and id macros) | VERIFIED | um/wincrypt.h:156-350 |
| Key size in the upper 16 bits of CryptGenKey's dwFlags | VERIFIED | um/wincrypt.h KEY_LENGTH_MASK 0xFFFF0000, RSA1024BIT_KEY 0x04000000 |
| Key length properties "Length" (NCrypt), "KeyLength" (BCrypt) | VERIFIED | um/ncrypt.h:804, shared/bcrypt.h:296 |

Added for SPEC D45, same header: ECC blob names bcrypt.h:503-509, legacy DH 597-598, legacy DSA 627-630.

## 17. Keys other than RSA (SPEC D43), source S34

| Fact | Status | Source |
|---|---|---|
| id-ecPublicKey, named curves P-256/384/521 | VERIFIED | RFC 5480 Sec. 2.1.1 |
| ECPrivateKey, PEM label EC PRIVATE KEY | VERIFIED | RFC 5915 Sec. 3, 4 |
| id-X25519, id-Ed25519, CurvePrivateKey | VERIFIED | RFC 8410 Sec. 3, 7 |
| id-dsa with p, q, g; dhpublicnumber with p, g, q | VERIFIED | RFC 3279 Sec. 2.3.2, 2.3.3 |
| dhKeyAgreement 1.2.840.113549.1.3.1 with p, g | CHECKED | PKCS #3; confirmed with keys written by OpenSSL 3.5.4 |
| p and b of the curves | VERIFIED | NIST SP 800-186 Sec. 3.2.1.3-5 (values compared with the PDF text) |
| ECC, DH, DSA key blobs and magics | VERIFIED | Windows SDK 10.0.26100.0 shared/bcrypt.h:513-541, 600-607, 632-672 |

## 18. Post-quantum algorithms (SPEC D44), source S35

| Fact | Status | Source |
|---|---|---|
| zeta = 17, q = 3329, table of 17^BitRev7(i) | VERIFIED | FIPS 203 Sec. 4.3, App. A (sha256 fe1f12f3...) |
| zeta = 1753, q = 8380417, table of 1753^BitRev8(i) | VERIFIED | FIPS 204 App. B (sha256 57239b9f...) |
| ML-KEM OIDs 2.16.840.1.101.3.4.4.1-3 | VERIFIED | RFC 9935 |
| ML-DSA OIDs 2.16.840.1.101.3.4.3.17-19 | VERIFIED | RFC 9881 |
| SLH-DSA OIDs 2.16.840.1.101.3.4.3.20-31 | VERIFIED | RFC 9909 |
| Security categories of ML-KEM | VERIFIED | FIPS 203 Sec. 8 |
| Security categories of ML-DSA (44: 2, 65: 3, 87: 5) and SLH-DSA (128: 1, 192: 3, 256: 5) | VERIFIED | FIPS 204 Table 1, FIPS 205 Table 2 |
| Names of hybrid groups | OBSERVED | libssl-3-x64.dll (OpenSSL 3.5.4), ncryptsslp.dll, ssh.exe |

## 19. .NET method bodies (SPEC D46), source S36

- **S36** Microsoft .NET 9.0.11 reference pack documentation, `System.Security.Cryptography.xml` (installed with the SDK): member names, which `Int32` parameters are key sizes in bits, and the names accepted by `AsymmetricAlgorithm.Create(String)`.

| Fact | Status | Source |
|---|---|---|
| Table layouts TypeDef, Field, MethodDef, Param, InterfaceImpl, MemberRef; coded indexes; #US and #Blob lengths; tiny and fat method headers | VERIFIED | S22 II.22, II.24.2.4, II.24.2.6, II.25.4 |
| Opcodes | VERIFIED: names and values of Table III.1 equal `System.Reflection.Emit.OpCodes`; operand sizes from the latter; `no.` (FE 19, one byte) only in the standard | S22 III.1.2.1, III.2.2 |
| FieldPtr, MethodPtr, ParamPtr tables (03, 05, 07) | not in the standard: such a file's bodies are not read | S22 |

## 20. BouncyCastle for .NET (SPEC D47), source S37

- **S37** BouncyCastle.Cryptography 2.7.0 (nuget.org; SHA-512 equal to the catalogue's packageHash, SHA-256 f091ffccab4d03993e660bace277659a79dee0972f54d7f1f4bd46d680966241) and its source at tag release-2.7.0: GeneratorUtilities.cs, SignerUtilities.cs, AgreementUtilities.cs, CipherUtilities.cs, KeyGenerationParameters.cs, RsaKeyGenerationParameters.cs.

| Fact | Status | Source |
|---|---|---|
| Type names in the DB are public types of all three builds of the package | VERIFIED with System.Reflection.Metadata | S37 |
| Names accepted by the `*Utilities` methods, without regard to case | VERIFIED; all 367 names of the signer map are in `corpus/dotnet/bc1.cs`, `bc2.cs` | S37 |
| `KeyGenerationParameters(SecureRandom, int strength)`: size of the keys in bits; `RsaKeyGenerationParameters(..., int strength, int certainty)` | VERIFIED | S37 |

## 21. More curves and encrypted keys (SPEC D48), sources S38-S42

- **S38** SEC 2 version 2.0 (secg.org/sec2-v2.pdf, SHA-256 87b8f3703364ed5b21ba8582e411cc0cbf477bcaa3f4f45e0d6580d1c00d9952)
- **S39** RFC 5639 (SHA-256 d19949766009ac82b69e46b09f3a08d712908381300a340d3fa3b1478f4b215e)
- **S40** RFC 8018 (SHA-256 cf96b02e68216f618ea33b20b49d476edba9d70f2333597ec516629d22971cda); RFC 5958 as in section 13
- **S41** RFC 7292 (SHA-256 168ce6749ac36f9a03c105e29b968ebe6f0d77cefce0200857f1d82d7de6cbad)
- **S42** RFC 1421 (SHA-256 a31bb54b9850e3d1c474f66bf1d47b6074496afceb9ff2df43fe55e240098643)

| Fact | Status | Source |
|---|---|---|
| secp256k1 p, a, b and OID 1.3.132.0.10 | VERIFIED: the base point lies on the curve; OpenSSL 3.5.4 reads and makes the same keys | S38 2.4.1, A.2.1 |
| Brainpool P256, P320, P384, P512 r1/t1: p, A, B and OIDs 1.3.36.3.3.2.8.1.1.7 to .14 | VERIFIED the same way | S39 3.4-3.7, 4.1 |
| EncryptedPrivateKeyInfo; password-based scheme OIDs pkcs-5 1, 3, 4, 6, 10, 11, 13 and pkcs-12PbeIds 1-6 | VERIFIED | RFC 5958 Sec. 3; S40 App. A, C; S41 App. C |
| PFX: version 3, data or signedData, optional MacData | VERIFIED | S41 Sec. 4 |
| `Proc-Type: 4,ENCRYPTED`, `DEK-Info: cipher,IV` | VERIFIED; the cipher names OpenSSL writes differ from the RFC's list, so any name is accepted | S42 4.6.1.1, 4.6.1.3 |

## 22. Packers other than UPX (SPEC D49), sources S43-S44

- **S43** Measured on this PC (Windows 11 Pro 10.0.26300), own programs only: `tools/winprobe/winprobe.c` prints what Windows shows a program at start and in an exception handler; section mapping was measured with SEC_IMAGE mappings of made files. Other Windows versions were not measured.
- **S44** github.com/packing-box/dataset-packed-pe, commit 45bf915f1b5c8b8d46c6becf2a0da79a948fb75b: 325 files fetched (packed programs and their originals), git blob hashes checked. The repository states no licence, so nothing from it is in this repository. Files are only read, never run.

| Fact | Status | Source |
|---|---|---|
| The section raw pointer is rounded down to 512 when SectionAlignment >= 4096 | MEASURED | S43 |
| Exception codes, addresses, stack and context layout, loader lists, registers at entry, TLS callbacks before the entry point | MEASURED, one Windows version | S43 |
| EXEC_GROWS: packed files of ASPack, MPRESS, NSPack, PECompact, PEtite, Packman, WinUpack, Yoda-Crypter and others have it; 0 of 7,612 System32, SysWOW64 and Git files and 0 of 33 originals | MEASURED | S44, this PC |
| EXEC_GROWS limit 4096 bytes; 4096 written bytes for an image without a known entry point | POLICY | |

## 23. P-224 and OpenSSH keys (SPEC D51), sources S45-S47

- **S45** OpenSSH `PROTOCOL.key` (github.com/openssh/openssh-portable, last changed in commit 2d2c068de8d696fe3246f390b146197f51ea1e83), SHA-256 8479c767aeb256e4b2465d23f96dd98998d4210f12c0c9b41bd0a6f1f2e6f17c
- **S46** RFC 4253 (SHA-256 b471173305154f6c66facffcf7a4a25fc5c32765cb30542120be6c20a88f1ed3), RFC 5656 (0cc84636afaf4860f97271b5b411be0393f71544d3c219f25df2d78201a4949a)
- **S47** RFC 8709 (SHA-256 ea4aa3a8feec6bd5b1cc7847a6d08cd0afae49d12220cac1e2c39bc72c29fd3d)

| Fact | Status | Source |
|---|---|---|
| P-224 p, b | VERIFIED: the base point lies on the curve; OpenSSL makes the same keys | SP 800-186 Sec. 3.2.1.2, `tools/ec_curves.py` |
| P-224 OID 1.3.132.0.33 | VERIFIED | RFC 5480 Sec. 2.1.1.1, RFC 5656 |
| Container, check numbers, padding 1, 2, 3, ... | VERIFIED with ssh-keygen output | S45 |
| Public key blobs | VERIFIED with ssh-keygen output, except ssh-dss (this ssh-keygen was not asked to make one) | S46 Sec. 6.6 / 3.1, S47 Sec. 4 |
| Order of the private fields (RSA: n, e, then four more; ed25519: 64 bytes) | OBSERVED in ssh-keygen output; ssh-dss assumed p, q, g, y, x | |
| Up to 16 bytes after the private part (authentication tag) | OBSERVED for aes256-gcm and chacha20-poly1305 | |

## 24. Go programs (SPEC D54), sources S48-S49

- **S48** go1.27.5.src.tar.gz from go.dev/dl, SHA-256 72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779 as published there (read 2026-12-24). Used: `src/debug/gosym/pclntab.go`, `src/internal/abi/symtab.go`, `src/runtime/symtab.go` (moduledata), `src/runtime/runtime2.go` (_func) for the layout; `src/crypto/{rsa,ecdsa,ecdh,ed25519,dsa}` for the names. BSD-style licence; nothing is copied into the program except function names.
- **S49** golang.org/x/crypto v0.62.0 from proxy.golang.org, h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=, equal to sum.golang.org (read 2026-12-24). Used: `ssh/kex.go`, `curve25519/curve25519.go`.

## 25. Protocol names (SPEC D55), sources S50-S51

- **S50** RFC 4253, 5246, 5656, 8332, 8422, 8709, 8731 from rfc-editor.org (read 2026-12-24); the line of each name is in `db/m1_db.tsv`. SHA-256 of the new ones: 5246 2ebe1b8e..., 8332 b194d8da..., 8422 cac45754..., 8731 26dcf1e8...
- **S51** OpenSSL 1.0.2u ssl/tls1.h from github.com/openssl/openssl (tag OpenSSL_1_0_2u), SHA-256 0f950bcbde92dcde6eddefe9d31b3f338e8c5e4991c6eacf0aa9b56361fc928c. Names only.

## 26. ELF files, certificates, library versions (SPEC D56, D57), sources S52-S54

- **S52** ELF header, section and symbol layouts and constants: `src/debug/elf/elf.go` of S48. Signature algorithm identifiers: RFC 8017 App. A.2.4, RFC 5480 App. A, RFC 8410 Sec. 3, RFC 9881 Sec. 2; certificate dates: RFC 5280 Sec. 4.1.2.5.
- **S53** OpenSSL 3.5.0 NEWS.md from github.com/openssl/openssl (tag openssl-3.5.0), SHA-256 3a0061fc1492f9569a14a1a2aee638b8d83923a929ab099b445e15ec3a42d4a8: "Support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)".
- **S54** Go: `api/go1.24.txt` (crypto/mlkem is new in 1.24) and `src/debug/buildinfo/buildinfo.go` of S48. Mbed TLS text: `include/mbedtls/build_info.h` of 3.6.8. LibreSSL's text form is assumed to be like OpenSSL's: TODO-VERIFY.
- **S55** PKWARE APPNOTE.TXT (ZIP), https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT, SHA-256 1a61ac9c3efe22a15866d8be4f15cdc62aa39369b08ff0ec1b242394cc72e1ae: Sec. 4.3.7, 4.3.12, 4.3.14-4.3.16, 4.4.4, 4.4.5, 4.5.3. Checked against Python's zipfile.
- **S56** RFC 1951 (DEFLATE), SHA-256 5ebf4b5b7fe1c3a0c0ab9aa3ac8c0f3853a7dc484905e76e03b0b0f301350009: Sec. 3.2.2-3.2.7.

- **S57** Java Virtual Machine Specification, Java SE 25: chapter 4 (class file, SHA-256 9e37aa58ad108153a9364f4589caa1e058aee77db8858fcb926b91e35b5bf211) and chapter 6 (instructions, SHA-256 3fb9fc44ed33b874c336a4f8ff0ad391ffb489f7b7dc954f4e2c006f30ccd931), docs.oracle.com. The length table in `java.c` equals the one derived from chapter 6.
- **S58** Java Security Standard Algorithm Names, JDK 25, docs.oracle.com, SHA-256 68379df964e82c4d96a812371eb499a80edbb70ddb875a39e77f246661444430.
- **S59** BouncyCastle class names: bcprov-jdk18on 1.80 from Maven Central, SHA-256 e8ad209f8c58d291a37ca9750e9e9fac60596956c983e49dd8282381dd8b3249. Test archives from the same place (SHA-1 as published): jsch 0.2.21, nimbus-jose-jwt 10.0.1, java-jwt 4.4.0, netty-handler 4.1.115, sshd-common 2.14.0.
- **S60** [MS-CFB] Compound File Binary File Format, learn.microsoft.com, SHA-256 dc5c9924fb9b1eaf074e319511fb99121c22124e868461f1de95849fdd3d6919.
- **S61** [MS-CAB] Cabinet File Format, v20110304, download.microsoft.com, SHA-256 09f796a493547697ed7d4bc36222ac132bf3ca1bd6b1da76fbdc3b38b5307709 (records, checksum).
- **S62** Microsoft Cabinet Format (MSZIP and LZX descriptions), learn.microsoft.com bb417343, SHA-256 935cf23324957ef70ac5a41d482a095d2169fd4312290feac223a1593f48f32b.
- **S63** [MS-PATCH] LZX DELTA Compression and Decompression, v20250819, SHA-256 ea17466b97c9a9d4e2c815538387bf442fb2393ed29632c6f58b2c47ef1f29fe (order of the trees, slot table, E8 translation).
- **S64** Installer database tables (packed stream names, string pool, column order): no Microsoft document. Derived from real installers and checked against Windows' own installer API: a prototype on 123 installers with a File table, the program on 33 of them (6,868 names), all equal. The LZX window size in typeCompress (bits 8 to 12) was checked on real cabinets against 7-Zip.
- **S65** RFC 9881 (ML-DSA in X.509), SHA-256 20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2. Its ASN.1 module prints 2602 bytes for the ML-DSA-87 public key; its own example key, FIPS 204 and OpenSSL 3.5.4 have 2592, which is used.
- **S66** RFC 9909 (SLH-DSA in X.509), SHA-256 2c77519a6eeff691a2931a86643b0c9346ce7018303316d864cad1e585a5a50b.
- **S67** RFC 9935 (ML-KEM in X.509), SHA-256 9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f.
- **S68** SEC 2 v2, Sec. 2.4.1 (secp256k1); RFC 5639 Sec. 3 (brainpool); NIST SP 800-186 Sec. 3.2.1 (P-224, P-256, P-384, P-521); RFC 8032 Sec. 5.1; RFC 8017 Sec. 9.2 note 1; RFC 7748 Sec. 5: numbers of rules 2000-2120 (SPEC D62), extracted by `tools/curve_numbers.py`.
- **S69** RFC 3526, SHA-256 6c95b231eb1c2d9ffa480efbe3ae53477231271f3438570a3af370b2aa4a968b; RFC 7919, SHA-256 e7ffd3d8109670aa48d218964ceccf82cc6d2fd36132403c89589434bf8a4d72: DH groups.
- **S70** Libraries of `corpus/nameless` (built, never run; not in the repository), by commit: libtomcrypt 1.18.2 7e7eb695d581782f04b24dc444cbfde86af59853; libtommath 1.3.0 95d80fd8229d05dd6cb4ec88bc8d4f5377ff00ef; micro-ecc 13d27b5c093ff99246b87bad0b4e496afcd5fa41; tiny-AES-c 23856752fbd139da0b8ca6e471a13d5bcc99a08d; zlib 1.3.1 51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf; libsecp256k1 0.8.0 6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d; Monocypher 4.0.3 ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f; Crypto++ 8.9.0 843d74c7c97f9e19a615b8ff3c0ca06599ca501b; orlp/ed25519 b1f19fab4aebe607805620d25a5e42566ce46a0e; curve25519-donna f7837adf95a2c2dcc36233cb02a1fb34081c0c4a; p256-m 01dc850f1dacecfcf2ee462600f2a414857b35ac; lz4 1.10.0 ebb370ca83af193212df4dcbadcc5d87bc0de2f0; BLAKE2 ed1974ea83433eba7b2d95c5dcd9ac33cb847913; cJSON 1.7.19 c859b25da02955fef659d658b8f324b5cde87be3; BearSSL 0.6 8ef7680081c61b486622f2d983c0d3d21e83caad; TweetNaCl 20140427, SHA-256 of tweetnacl.c 02e65bc3013ff2168983365e55906bc783c4c7e0a60d8100f17bb303a17175c4.
- **S71** Libraries of the second unseen set (`corpus/nameless/build2.py`; built, never run; not in the repository), by commit: axTLS (igrr/axtls-8266) 9ebc3ee6ec659a09f08f6e3d8b4d6c19db5ce498; hostap 2.11 d945ddd368085f255e68328f2d3b020ceea359af; vboot 0fe62e79b8dd1f0154c743e3dc8c8cc137043524; PuTTY 14b419648cb3110e4f63b666afdf34edc531ef67; Android libavb 0008bdd99e5fb385dfdc1d94c84e065eed271fc9. CycloneCRYPTO was fetched but not built: its header asks the builder to accept its licence in a define.
- **S72** POSIX.1-2024 `pax` utility (tar formats), SHA-256 398b008eab3110cd482eee2e62797adaf915405e488b1f36bc73fc2a29591efb.
- **S73** RFC 1952 (gzip), SHA-256 164ef0897b4cbec63abf1b57f069f3599bd0fb7c72c2a4dee21bd7e03ec9af67.
- **S74** GNU tar manual, extensions, SHA-256 cfa3df1b3f2f1e6a442971f8cc706f7a2b77079ccef22f3fd61b0d3c17e3d594; long names and base-256 numbers also from the comments of Python 3.14 `tarfile.py`.
- **S75** OpenJDK 8 `src.zip` of the local JDK: `JavaKeyStore.java`, `JceKeyStore.java`, `KeyProtector.java` (store layout, object identifiers of the key protection).
- **S76** Debian 13 packages (read, never run; not in the repository). Each package matches the SHA-256 in `Packages`, whose own hash is in `InRelease`; the signature of `InRelease` was not checked. Class declarations: headers of Botan 3.7.1.
- **S77** OMB memorandum M-26-15 (2026-06-24), "Execution of the Migration to Post-Quantum Cryptography", SHA-256 515af70472d3a4a2107c61a1bc5f8014523d99feab9b2cf92a95e4bcc790da2c; Appendix A Sec. 2 with footnote 13: the list of quantum-vulnerable algorithms.
- **S78** Executive Order 14412 (2026-06-22), govinfo DCPD-202600417, SHA-256 4579becaf26f089f69aa3a89fe7d55b34579271146c1861ddf58cb936783157e.
- **S79** Linux Standard Base 5.0, Core generic: .eh_frame_hdr (SHA-256 2cd538811974f2db4019e97062aa70967c84067e85e2996edfeb03bc6ec45c66) and DWARF pointer encodings (SHA-256 7dfe44371c4ea9ad4ccd8bda2afce4a5947704ceb4723cd8a3bf63d0c25a63f0). Program headers and symbol types: S52.
- **S80** Public container image docker.io/library/nginx:stable-alpine, amd64, manifest sha256:e34b30a4e3653605a212b827a52133b54fb40b187547e5899ecd5f0cbe5f9e90; layers checked against their digests; test data only, never run.
- **S81** OpenPGP: RFC 9580 (rfc-editor.org), SHA-256 36540e57b63d24c0b17be0748b704bdeed3d643ce99a4fb1abb6469c1eb1ff18; post-quantum algorithms: draft-ietf-openpgp-pqc-17, SHA-256 cf3630df8e1f3a1a66b834cb6920d2faf0646b014c3bbc6c9b94d32ba87eb35f (a draft: numbers may change). GnuPG 2.4 doc/DETAILS 170758ed9af201d21fff401a13fe29690f8247d86bfd37939a96fef1da0e779e, kbx/keybox-blob.c b17ee4b98eddcf12cd220b7c7ad3abf4fb367fdacd975f2312d0ae6c25a16231, agent/keyformat.txt 644efd61c99ed2dbaff28b8335bb29c0b9b4adbcd19d2dfa8f5f910764e5e6a4.
- **S82** SSH: RFC 4252 Sec. 7, RFC 4716, RFC 8709, RFC 8731; OpenSSH PROTOCOL.certkeys d3184cfc1cf787bb5eca3bb063ba28005db815163836f934b069804fd863f18b, PROTOCOL.u2f 9c55d6fd5659fdde5ba2684f1c7aaa46e64995003a19c84b2030c54c4f567ee0. PuTTY key files: PuTTY source (doc/pubkeyfmt.but, test/cryptsuite.py).
- **S83** JSON web keys: RFC 7517, 7518, 7638 (thumbprint), 8037 (OKP), 8812 (secp256k1); ML-DSA: draft-ietf-cose-dilithium-11, SHA-256 5feba7120b3ed94a9fdb7e82add7aa74de790e0a31ed2d52080c1d1fcc0a505b (a draft). WireGuard: wg(8), SHA-256 8bb4e8714cdf7cb8ce1beaac6f7ea3e5a7f27f68962efce92e95bf438b9ac2a8.
- **S84** PKCS#7/CMS and requests: RFC 2315, RFC 5652, RFC 2986; revocation lists: RFC 5280 Sec. 5.1; written-out curves: RFC 3279 Sec. 2.3.5; DSA signatures: RFC 3279 Sec. 2.2.2, RFC 5758 Sec. 3.1.
- **S85** SM2: RFC 8998 Sec. 3.2.1 (curve), SHA-256 de2b7d694de1981464dacb6c3e5aaf45583a26e702fe523f25be4fd28eb85d78; object identifiers: OpenSSL 3.5.4 crypto/objects/objects.txt, SHA-256 f7cdf6af7b783f0adf8b6820cb5b008ad650021da81f4bbb2bce3d08242c8260. P-192: SEC 2 v2 Sec. 2.2.2. DSA keys before PKCS #8: OpenSSL 3.5.4 crypto/dsa/dsa_asn1.c, SHA-256 873aec1fd118e17057c17241a6262a931f379f0d0828d9331ea26b06bfcec15f.
- **S86** Compressed streams: RFC 1951, RFC 1952 (gzip); RFC 8878 (Zstandard), SHA-256 8ee6be03534113f5689cda75b9539a02e0704a2506d420814223e506420aeea4; xxHash specification 0.8.3, 61c47af338b2feefcc7621700ef6b941bcf9b1dd33899c503f68cb797e7ef333; the .xz file format 1.2.1, acc324b995261e6d9d5793c6a504639a6dfe97f2ccaf3cf8667f20a2486fc85b, and the .lzma file format, 7ca841284a3912ae2fc2edef4919a1398fc846e4b62ea6d2259de481a1d9caa2 (from the xz project's repository); bzip2 1.0.8 (source as the format's definition), ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269.
- **S87** 7z: 7-Zip 26.04 DOC/7zFormat.txt c5aba210bcc35e0506fa06bed771cf1807cbd0098dad8916b3b65ae819f5b077, DOC/Methods.txt d86eabea38c824768265e4e1d9fe9287abe752dd458b644952a9d460f9f87d46, C/Lzma2Dec.c 3d691d30e4a1f4b661d56fc483db702167ff6a91781d143a017c793c1860476f, C/Bcj2.c 52f5c6bbaf512f867fe46a378d79888825a5b4e31abbd4c94f007058a890174e, C/Bcj2.h e45c841e5d805deeb2ae3f212c8860ce312252efdc55f713f52f837cf8c4452f, C/Bra86.c 0925d655955bdd2b7b25a01bbb3d2d395e5bac6d572f2cfd273141d1896af0ec (public domain; read for the format, not copied).
- **S88** Branch filters: liblzma 5.8.1 src/liblzma/simple (0BSD; read for the bit fields): x86.c 33e0c088ed9d07a2dd2f96712e7cfb9bfd091a9a287abded369d61eb469bb157, arm.c b05ba494a286f774fb687567d35a74616cea7c58ee2825d31aa3ef730b0b5d91, armthumb.c a40d52404e38408d2c6cb7ababffc157c1faed09d9d1d09ece69792a607fce88, arm64.c e4efa467ffb64ba04394deaa6e61b251e833e6b0634cc41dfdc6550150a01154, powerpc.c 479e46da75322ecb571670fb8643c8e259584f754dbef299262752a11d8f008f, sparc.c 764f624155ade662979c83826dae2e72b1d994519dfff0eb163a848d98309e79.
- **S89** Packages: deb(5) 91207edf93f924a11fd4d07dcf3afc76f6ba0daae8bfb059179691d8fcbd2ceb, cpio(5) 7f064277a314435f636b16db454047ca0a1868c5065beb10f68c26b5448c5385, RPM format version 4 62c67b30b3f814719f681564bfbc06b11ad52127cfef75d47b549c0b897114a5. CRX3 (browser extensions): the header is skipped, the ZIP directory is found from the end.
- **S90** Test data, never run: nine x86_64 packages of AlmaLinux 9 BaseOS (repo.almalinux.org), each checked against the SHA-256 in the repository's primary.xml: openssl-libs 3.5.9-1, gnutls 3.8.10-9, libgcrypt 1.10.0-13, openssh 9.9p1-17, libssh 0.10.4-19, krb5-libs 1.21.1-10, kmod 28-11, glibc-common 2.34-290, coreutils-common 8.32-43.
- **S91** NSIS (github.com/kichik/nsis, master, zlib/libpng licence; read for the layout): fileform.h 750f008fabd57be46b6df362b06d69b8c75190bc75efddfb0b154e53f0157370, fileform.c c08ddbd23c09bdd6e68e83b878d6514679133da21b4f013f049a6e579e09da96, config.h dc34cf9787db36b89fc7d91894c54db8f70d8ee8c21ed9c1aac0ed4852827198, api.h 7320b14365a8e4805dd03378d96c4298af4df12cb7ad4e94fbf133b93a1fe1dc, decompress.c b686fffc632e5731bb70da8cf1f3892094577c0dae0ebd0ee4d06aef192f2f46, infblock.c 20c5aaf4ab7cfb302f409b0b11af9152e27befbf430e1fa10a93eb9136ec3346, bzlib.h fe21325fae13a400fa155b2243051ce51a5b9401a40cc1e8c53e61214a419546. What older versions do differently (stored blocks, bzip2 without marks, strings of NSIS 2): 7-Zip 26 (LGPL; read, not copied) NsisIn.cpp 9a4ad5cf62b4c8f73ac1f34c74cd90ad2abbae6ab757938bf8cafde5b2e72dfe, NsisIn.h 66d575b5cdea1a07e5f129077923226203125d134f13e33e5f406bb6e7b3e240, NsisDecode.cpp 85627d9d1d29f4b21ca80099341ceac55d0af08dde6eaad2ad2e3914bff1e9d5, DeflateDecoder.cpp 286bb6e21316419b564d3f65c18fe16427c4c10d08d64755385f41e07ea855a4.
- **S92** Inno Setup (github.com/jrsoftware/issrc, tags is-5_5_9 to is-7_1_1; read for the layout), Struct.pas: 5.5.9 f6e493ddd9dad4b0f70b2ae886a1cb82e6b077f91a50f34b834ed9dacf5941c5, 5.6.1 f42d9668d85155f9259d9d08cef55e55ff264edab95f61e66fd54660b92cd8d3, 6.0.5 8233351076e4e9d84baa4c80cf73d4686fcf7f58c43c7c46d37069be1739aebd, 6.1.2 a034e0358806dbc93ff59aaa768cddae59814a42308096b57088289d6be3f8ed, 6.2.2 ac3cc4e32abdcf7ba33b71f8f10fea6b9665c26290113bf2636d6763ec5706c9, 6.3.3 264c9acd8851d8a455e6e40ab39f724c632ee6f249471ae325839f47edaa53c4, 6.4.0 d5c93efb1a098373db3fca977a23cb3faeb7fb406cfc9c5981e1a452b10a13b8, 6.4.1 57e9b7ba205797607caf9a2d7e36a9bc95ae32cb3255d56c086f55083b224ee8, 6.4.2 7fa8ece2025452bd54cff3e1a397600ae09142312af3fac589d5356dbe2d23a6, 6.4.3 e8295953da41c0610b275c7f11cff1c4facf308a41ead0db2d36c43085a8c98b, 6.5.0 b84fb2332330fac6c527b14aeaf124a189abd26aa8dbfc2660cde80169b0fe1f, 6.5.4 6b79a43df65883008cf0ec3d689d904a9f48c7bd8383bceb79ce38c155e6cdb5, 6.6.0 17c2128ec3969e34e9c3b2481de315b66aec3fa9ff96adf55f3b76a31d11e62c, 6.6.1 5668281c74ccb38b6c97c66f57a82d984e8034297108924433af32b058e13e0e, 6.7.0 47eb43f302f23512523f120b58724af3be27f0abac7dbf6bcd1c781aced2fecd, 6.7.1 a05c3a0c35b67f3ed9eb640d68a3797fe4d6222ca7bef44b70bc852a0bd7465a, 7.0.2 1cf20a9e34f48c414e8ffd51d3e3eeef8333a39ce22ad1bfb3ba4af9d1133cc4, 7.1.1 01d9fa3bffd14e1fd86d3e2b955dd09f6ceb93aeb12d110476b5797cc0148e58; Compress.pas 5.5.9 8eddcb378cfc72588efb8232ed690de23d6c3e25248f6e863f70533de6e5944b, 6.4.0 8bdfd298428cbf8fb05990a9e5783b0c2e587ddaa9126d72efb0ff444f5bdd85; 7.1.1: Compression.Base.pas efaf4fdd4fc512ac2f23950477c1fcdb95694189f581d3a0578524354a6e8333, Compression.LZMADecompressor.pas e1d8e9bc4cb6d21f42739ac9df63becfcdc6878ee5976e2ceed5574b0d915d40, Setup.FileExtractor.pas 238a2fe29536479b76d5d704408b75d143313866424382f88cc67fd1709a9143, Shared.EncryptionFunc.pas a2a9036b5364ce1800d9feb3a6bfe550f24735a60003b77589507ab6e19d3352.
- **S93** Single-file applications. .NET bundles (github.com/dotnet/runtime, MIT): Manifest.cs 1a2cce0a9fea305dc0a42fe725fe26450bdcbfb794a9f844bd381e23077de089, FileEntry.cs f1504e9b125d83884b3d1bb6e7beed08a7edbf795027cdf70a17dc18c422ed9a, bundler.md 7b97b0ebe6933e41836b32e6271d899215b9d6d753e932dc0d2d14546ed1fc81, bundle_marker.cpp 2c406aede29cdfe2c0834a5f1997827da55a97de71f453dfb72aed166d63d4ce, extractor.cpp 522bd906c3f259893a61fd4dff54b1825a763af34bd653ce9b92eb5bab3cfa54. PyInstaller (github.com/pyinstaller/pyinstaller): pyi_archive.h 594771325e46f990bb728b52a6bfe270cdab8f3af2aee6882f05599ad49fa1fa, writers.py ef422bc35c25a85a6d361615a63488f8d885dec1f11e9f03f8fdc76393eb8af4. Managed resources of .NET programs: ECMA-335 II.22.24, II.24.2.4, II.25.3.3 (S22).
- **S94** WiX Burn, where the containers of a bundle lie (github.com/wixtoolset/wix): section.cpp af830f12e72c4b325fd56db46d9c8cd0baef4a24cc2601469fb6361044bbc1c2. Not needed to read them: cabinets are found by their own headers.
- **S95** Names of TLS cipher suites and SSH key exchange methods: IANA registries tls-parameters-4.csv 949ed87e901bb77314a96ad5a7b78c0b4b38ec56d16425efa2057a2efbd1570f, ssh-parameters-16.csv a78fac925d1197b0175b7965a83951551b4dc6daf93eef5a28d359e7a14e051f; OpenSSL's own names for the suites: openssl-3.0.0.tls1.h 2b993bb35fed2b892f4128c63acb707ebe8b689b9327dd2d87eb7ed59e834b02, ssl3.h 6934487804f24a34fedc461a222d85198fd5dfc3280130cfd48db1404aab9366. Read by `tools/protocol_tables.py`.
- **S96** Texts that a protocol needs for its keys: TLS 1.2 RFC 5246; TLS 1.3 RFC 8446 47871bc8820a2c3b6ea89f061055577058862cf543686b82d10131239702b3bd; DTLS-SRTP RFC 5764 52a16add6006166ac3bff7898d46289b5e0b132843a19d09bd10edc59b1bab1c; IKEv2 RFC 7296 Sec. 2.15 b6c1bf3921e85dd3674f427ffcaded0209e1f9718e8d601e2f918371f46329a1; QUIC RFC 9001 Sec. 5 3bbaecdf5afd278052a2c48348ce118c4ff8d0cf6b9915549858171b3f98a591; SSH RFC 4252, 4253; WireGuard: Linux v6.10 noise.c 8cad5cb792d0afe34308e83945db5e88686d5ca138db9fa4897e2bbfb0b62740.
- **S97** Names of library functions: Windows SDK 10.0.26100.0 (schannel.h, sspi.h, winhttp.h, wininet.h, urlmon.h, wintrust.h, wincrypt.h); libssl.num 75a94781f9a1918d168ac46b1d4f0cb6e156b9e19091d140f3aeaea5b3decc7b, ssl.h.in 9568f75e76e8710e7f4c656f1ac616f1b55fb6d5f4e11639918e1d67f389c148, curl-easy.h 3826b9c8dd8d4ab4088a49ddf100ef2848f311ba0f3fa67d0594d26c71843ef5, libssh2.h 767d54ff5ae2cd0dab48895ccbcb8ee045a17f826f77a24c06461634fef62778, libssh.h 387962cc5fd5c0f0fc5f671daaae45f83e42fe90b1e70eba1b27400e0f3c5be7, gnutls.h.in ef9a5a92e0c44f41e132b519787476b50d10f7d8c2d080cada538c6c08fe1d89, msquic.h 3f68514c3938f359fd6d664bd95c173a80aea31ba431578cc5a9c33713c0fafb. NSS: the exports of libssl3.so (S76). Mbed TLS 3.6.8 and wolfSSL 5.9.4: their ssl.h. .NET: the metadata of .NET Framework 4 and of the installed .NET runtimes. Java: the class lists of OpenJDK 8 and, for java.net.http, OpenJDK 25.
- **S98** Test data, never run: yt-dlp 2026.12.12 (PyInstaller; matches its SHA2-256SUMS): yt-dlp 64dc23fcd1838b1c085d20b4e60c63add7d8847f93348f58f28dc91ddf9a07cf, yt-dlp.exe 4ecf269cf8d492df9a1e5c8b52658a2b531bb18cb7739045229707fa3d8c76b6, yt-dlp_linux 57fb976d662123be366065e364f0f4a8924007c2988c7b1ca3b309201333cc7a; makeself-2.7.1.run 42f51a114ff671623e689ac4b74c444e9fc5bf8906dd88c82dc9e04e0b3938d1.
- **S99** Mach-O (macOS programs): Apple xnu EXTERNAL_HEADERS/mach-o (main, fetched 2026-12-25): loader.h 8780a1e622375833b563f488bc820422c2fb5b8727bb8df8ceaa73ab6f0f88e3, nlist.h 9e1a328c1a9632fae48d4d95b09d377f5007374ddb8addad97e0841052304c96, fat.h c113bfb188e1309a138a90e4dd711339d84612742ded1dc52d9e137c8e942db5. Test files: Go 1.27.5 debug/macho/testdata (S52), pynacl-1.6.1-cp38-abi3-macosx_10_10_universal2.whl a6f9fd6d6639b1e81115c7f8ff16b8dedba1e8098d2756275d63d208b0e32021 (PyPI's digest).
- **S100** A64 instruction encodings: golang.org/x/arch/arm64/arm64asm of Go 1.27.5 (S52), inst.json 5103d3adc73b4b662ea19c936d73b6cc84992e9f13ecb3506e8d53a174a9f694 and tables.go 4c68121364cb5312adcc2f94d6a26581e4cecb764f26f3dcc901a93936e20405 ("Generated by ARM internal tool"). Oracles: Microsoft dumpbin's ARM64 disassembly; x64 builds of the same programs (Windows Kits 10.0.26100.0 and 10.0.22621.0). Test files: cryptography-46.0.3-cp38-abi3-macosx_10_9_universal2.whl cb3d760a6117f621261d662bccc8ef5bc32ca673e037c83fbe565324f5c46936 (PyPI's digest).
- **S101** Apple Security framework headers (github.com/apple-oss-distributions/Security, tree db15acbe6a7f257a859ad9a3bb86097bfe0679d9): SecItem.h fa0c0131ffdd3a4bed0882df9f945e87efd1371d5fe3772dd4224ac2bdb391aa, SecKey.h 2cba3b0d904c00560c1f7d4d7efb163d75a1aa941bb40b7ef851723806f6d3a0, SecTrust.h 09e9c256ae33fcece584b976fe629ed5ae5ea05c59d0617c0c88047f99f2a677, SecureTransport.h 66dddef1036cf3c6eaa691c54c77587ec39f8d495575d4ed7df40c607ecb1835.
- **S102** OpenSSL headers (github.com/openssl/openssl, tag openssl-3.0.0, include/openssl): rsa.h 55aa4b44d21ebb0d7cbc54273f0cf6032c449f5055cfae6793c5b68a682d6692, ec.h 574d08b61b8f1de2491027afcd1b0fd2ab5486ec6457d66e320c0c4935e25fb3, dh.h eeb45b27c842b115a92e908637e267471e811631b3e710f178cfa3455c3e7c80, dsa.h 28e92a797490e0fd3ba888803fec0104c242149bf922b1b447325efbde0c12d8, evp.h a6f738dabf4780a3fe392c4b244ef679d2a56b3ad198a3a47a01b8a47f41796d, obj_mac.h c1d31f32a3dbc9dea1db10f322b4b46a24c3d4411fe54630df59fa46fc2b583a; tag openssl-3.5.0, providers/implementations/include/prov/names.h b0730de3319febbd38cd6fe2301a232f6d82537ab2bebb0f9a7754eaab1a677c.
- **S103** S-expressions: RFC 9804 (rfc-editor.org), SHA-256 0db36cc4bb9d0e08c4999ab775c955daec0f62e849bbfe688e223998d5a44434, Sec. 4.2 (quoted strings). Line folding of GnuPG key files: common/name-value.c (github.com/gpg/gnupg, master, fetched 2026-12-26), SHA-256 1f82215aef78f50e4a816c47d4cd9325031f2889e3cd7421de2af4a4d77b12e6.
- **S104** Libraries of the third and fourth unseen sets (`corpus/nameless/build3.py`, `build4.py`; built, never run; not in the repository), by commit: wolfSSL 0829c74d3cfbe0b2e12072a1fe1b57a6374d3a89; Mongoose 96cb3f81d145c30883f141fd2fc7b0963b01a422; Nettle 6dfab69f72516836303851962b12aeb56ed72c88; SymCrypt 4862cabd16a90f1bea8cd98dcfb0399b3196debd; libecc 6fa982ec6b505c46a42336cf8c11f260661d0714; Dropbear 30af07774f6addd195f87db13e1a009e9973d3a6
