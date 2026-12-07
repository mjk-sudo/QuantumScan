/* T0 check: let the compiler compute offsets/sizes from the SDK's winnt.h/bcrypt.h. */
#include <windows.h>
#include <bcrypt.h>
#include <wintrust.h>
#include <stddef.h>
#include <stdio.h>
#define O(t, f) printf("%-40s %-40s off=%3zu size=%zu\n", #t, #f, offsetof(t, f), sizeof(((t *)0)->f))
#define S(t) printf("%-40s sizeof=%zu\n", #t, sizeof(t))
int main(void) {
    S(IMAGE_DOS_HEADER); O(IMAGE_DOS_HEADER, e_lfanew);
    S(IMAGE_FILE_HEADER); S(IMAGE_OPTIONAL_HEADER64);
    O(IMAGE_OPTIONAL_HEADER64, NumberOfRvaAndSizes); O(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    S(IMAGE_SECTION_HEADER); S(IMAGE_IMPORT_DESCRIPTOR); S(IMAGE_EXPORT_DIRECTORY);
    S(IMAGE_DELAYLOAD_DESCRIPTOR); S(IMAGE_TLS_DIRECTORY64); S(IMAGE_RUNTIME_FUNCTION_ENTRY);
    S(IMAGE_BOUND_IMPORT_DESCRIPTOR); S(IMAGE_BOUND_FORWARDER_REF);
    O(IMAGE_BOUND_IMPORT_DESCRIPTOR, OffsetModuleName); O(IMAGE_BOUND_IMPORT_DESCRIPTOR, NumberOfModuleForwarderRefs);
    S(WIN_CERTIFICATE);
    S(IMAGE_LOAD_CONFIG_DIRECTORY64);
    O(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardLongJumpTargetCount);
    O(IMAGE_LOAD_CONFIG_DIRECTORY64, DynamicValueRelocTable);
    O(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer);
    O(IMAGE_LOAD_CONFIG_DIRECTORY64, DynamicValueRelocTableOffset);
    O(IMAGE_LOAD_CONFIG_DIRECTORY64, DynamicValueRelocTableSection);
    S(BCRYPT_ECCKEY_BLOB); O(BCRYPT_ECCKEY_BLOB, dwMagic); O(BCRYPT_ECCKEY_BLOB, cbKey);
    printf("IMAGE_ORDINAL_FLAG64 = 0x%llX\n", (unsigned long long)IMAGE_ORDINAL_FLAG64);
    printf("IMAGE_NUMBEROF_DIRECTORY_ENTRIES = %d\n", IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    printf("WIN_CERT_REVISION_2_0 = 0x%X  WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x%X\n", WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
    printf("UNW_FLAG_CHAININFO = 0x%X\n", UNW_FLAG_CHAININFO);
    return 0;
}
