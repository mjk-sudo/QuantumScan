#ifndef QS_PE_LAYOUT_H
#define QS_PE_LAYOUT_H

/* PE32+ field offsets and sizes. Sources: docs/sources.md §1 (S1 PE Format + SDK
 * compiler check) and §5/§6 (load config, SDK winnt.h). Each value is checked
 * against winnt.h at compile time in tests/unit/test_pe_constants.c. */

#define QS_DOS_SIGNATURE 0x5A4Du   /* "MZ" (IMAGE_DOS_SIGNATURE) */
#define QS_DOS_HEADER_SIZE 64u
#define QS_DOS_E_LFANEW 0x3Cu
#define QS_NT_SIGNATURE 0x00004550u /* "PE\0\0" (IMAGE_NT_SIGNATURE) */

#define QS_COFF_HEADER_SIZE 20u
#define QS_COFF_MACHINE 0u
#define QS_COFF_NUMBER_OF_SECTIONS 2u
#define QS_COFF_SIZE_OF_OPTIONAL_HEADER 16u
#define QS_COFF_CHARACTERISTICS 18u

#define QS_OPT64_MAGIC 0u
#define QS_OPT64_ADDRESS_OF_ENTRY_POINT 16u
#define QS_OPT64_IMAGE_BASE 24u
#define QS_OPT64_SECTION_ALIGNMENT 32u
#define QS_OPT64_FILE_ALIGNMENT 36u
#define QS_OPT64_SIZE_OF_IMAGE 56u
#define QS_OPT64_SIZE_OF_HEADERS 60u
#define QS_OPT64_SUBSYSTEM 68u
#define QS_OPT64_DLL_CHARACTERISTICS 70u
#define QS_OPT64_NUMBER_OF_RVA_AND_SIZES 108u
#define QS_OPT64_DATA_DIRECTORY 112u

#define QS_SECTION_HEADER_SIZE 40u
#define QS_SEC_NAME 0u
#define QS_SEC_VIRTUAL_SIZE 8u
#define QS_SEC_VIRTUAL_ADDRESS 12u
#define QS_SEC_SIZE_OF_RAW_DATA 16u
#define QS_SEC_POINTER_TO_RAW_DATA 20u
#define QS_SEC_CHARACTERISTICS 36u

#define QS_LC64_SIZE 0u
#define QS_LC64_CHPE_METADATA_POINTER 200u

#endif /* QS_PE_LAYOUT_H */
