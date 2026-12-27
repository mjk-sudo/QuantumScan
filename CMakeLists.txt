cmake_minimum_required(VERSION 3.28)
project(QuantumScan VERSION 0.9.0 LANGUAGES C ASM_MASM RC)

if(NOT MSVC OR CMAKE_C_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "QuantumScan M1 requires MSVC cl.exe (use scripts\\build.cmd)")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "QuantumScan builds only for x64")
endif()

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(QS_ASAN "Build with AddressSanitizer" OFF)
option(QS_FUZZ "Build libFuzzer harnesses (T10)" OFF)
option(QS_SELFTEST_FAIL "Add a deliberately failing test (harness check only)" OFF)

# ASan builds are several times slower, above all on the small machines of CI.
if(QS_ASAN)
  set(QS_T600 1800)
  set(QS_T900 2700)
else()
  set(QS_T600 600)
  set(QS_T900 900)
endif()
if(QS_ASAN OR QS_FUZZ)
  # ASan is incompatible with /RTC runtime checks.
  set(CMAKE_MSVC_RUNTIME_CHECKS "")
  string(REPLACE "/RTC1" "" CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG}")
endif()

# ---- common flags for every QuantumScan target -------------------------------
add_library(qs_flags INTERFACE)
# cl.exe options apply to C only; ml64.exe (MASM) gets its own warning level below.
target_compile_options(qs_flags INTERFACE
  $<$<COMPILE_LANGUAGE:C>:/W4>                 # all warnings ...
  $<$<COMPILE_LANGUAGE:C>:/WX>                 # ... are errors
  $<$<COMPILE_LANGUAGE:C>:/sdl>                # extra security checks
  $<$<COMPILE_LANGUAGE:C>:/utf-8>
  $<$<COMPILE_LANGUAGE:C>:/Zc:preprocessor>
  $<$<COMPILE_LANGUAGE:C>:/Brepro>             # reproducible object files
  $<$<COMPILE_LANGUAGE:ASM_MASM>:/W3>
  $<$<COMPILE_LANGUAGE:ASM_MASM>:/WX>)
target_compile_definitions(qs_flags INTERFACE
  WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 UNICODE _UNICODE)
target_link_options(qs_flags INTERFACE
  /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /INCREMENTAL:NO /Brepro)
if(QS_ASAN OR QS_FUZZ)
  target_compile_options(qs_flags INTERFACE $<$<COMPILE_LANGUAGE:C>:/fsanitize=address> $<$<COMPILE_LANGUAGE:C>:/Zi>)
  target_link_options(qs_flags INTERFACE /DEBUG)
else()
  target_compile_options(qs_flags INTERFACE $<$<COMPILE_LANGUAGE:C>:/guard:cf>)
  target_link_options(qs_flags INTERFACE /GUARD:CF)
endif()
if(QS_FUZZ)
  target_compile_options(qs_flags INTERFACE $<$<COMPILE_LANGUAGE:C>:/fsanitize=fuzzer>)
endif()

# ---- core library -----------------------------------------------------------
add_library(qs_core STATIC
  src/core/version.c
  src/core/status.c
  src/core/bytes.c
  src/core/hash.c
  src/core/input.c
  src/core/strings.c
  src/core/kernels.c
  src/core/ecdsa.c
  src/core/sigdb.c
  src/core/analyze.c
  src/core/jsonv.c
  src/core/report_check.c
  src/core/histogram.asm     # MASM x64: byte histogram (entropy)
  src/core/textrun.asm       # MASM x64: text-run search (strings)
  src/core/der.c
  src/core/elf_code.c        # machine code of ELF files (SPEC D69)
  src/core/elf.c
  src/core/macho.c           # macOS programs (SPEC D77)
  src/core/java.c            # crypto calls of Java classes (SPEC D59)
  src/core/cab.c             # cabinets, MSZIP, LZX (SPEC D60)
  src/core/cfb.c             # compound files, installer tables (SPEC D60)
  src/core/tar.c             # tar and gzip (SPEC D64)
  src/core/keystore.c        # key stores (SPEC D64)
  src/core/zip.c             # members of ZIP archives (SPEC D58)
  src/core/streams.c         # gzip, xz, zstd, bzip2, LZMA streams (SPEC D73)
  src/core/sevenzip.c        # 7z archives (SPEC D73)
  src/core/carrier.c         # files that programs carry: installers, single-file applications (SPEC D75)
  src/core/libver.c
  src/core/rsakey.c
  src/core/keytext.c
  src/core/dataflow.c        # constant arguments of Windows crypto calls (SPEC D42)
  src/core/numscan.c         # numbers of standard curves and groups in every layout (SPEC D62)
  src/core/protocol.c        # TLS, SSH, ... that a program uses or contains (SPEC D76)
  src/core/pqscan.c          # evidence of ML-KEM, ML-DSA, SLH-DSA (SPEC D44)
  src/core/bignum.c          # RSA keys and certificates in the file (SPEC D36)
  src/core/rsapad.c          # RSA block padding in code (SPEC D86)
  src/core/der_header.asm    # MASM x64: DER TLV header decoder (DER walker)
  src/core/model.c
  src/core/json.c
  src/core/report.c
  src/core/cbom.c            # CycloneDX 1.6 CBOM from a report
  src/pe/pe.c
  src/pe/pe_tables.c
  src/pe/pe_pdata.c
  src/pe/pe_clr.c
  src/pe/pe_il.c
  src/pe/pe_security.c
  src/pe/pe_packing.c
  src/pe/upx.c
  src/emu/cpu.c
  src/emu/unpack.c
  src/emu/strdec.c
  src/pe/gotab.c
  src/pe/pe_dump.c
  src/scan/scan.c
  src/scan/scan_seg.asm     # MASM x64 kernel (product path); scan.c holds its C twin
  src/decode/x86_tables.c   # opcode tables generated from Zydis 4.1.1 (tools/x86gen)
  src/decode/x86_tables32.c # the same for 32-bit mode
  src/decode/x86_decode32.c # 32-bit x86 (C; checked against Zydis)
  src/decode/x86_decode.c   # C twin of the decoder (test oracle)
  src/core/code.c           # recursive descent + reference index (reachability, M3)
  src/core/callgraph.c      # interprocedural call graph (SPEC D24)
  src/core/depmap.c         # cross-module dependency map (SPEC D26)
  src/core/heatmap.c        # evidence coverage heatmap (SPEC D27)
  src/core/impact.c
  src/core/gate.c            # policy, baseline, SARIF (SPEC D40)
  src/core/inventory.c       # merged reports of several computers (SPEC D41)
  src/core/pqc.c         # change impact analysis (SPEC D28)
  src/decode/x86_decode.asm) # MASM x64: x86-64 instruction length decoder (M3)
target_include_directories(qs_core PUBLIC include PRIVATE src)
target_link_libraries(qs_core PUBLIC qs_flags bcrypt)

# ---- T10: fuzz build (preset msvc-fuzz) builds the libFuzzer harnesses and nothing else ----
if(QS_FUZZ)
  target_compile_definitions(qs_flags INTERFACE QS_FUZZING)
  foreach(_h fuzz_pe fuzz_db fuzz_worker_proto fuzz_der fuzz_cbom fuzz_x86 fuzz_upx fuzz_emu fuzz_gate fuzz_inventory fuzz_zip)
    add_executable(${_h} fuzz/${_h}.c)
    target_link_libraries(${_h} PRIVATE qs_core)
    target_include_directories(${_h} PRIVATE src src/app)
  endforeach()
  # fuzz_db compiles its own copy of the loader with the signature bypass (see sigdb.c)
  target_sources(fuzz_db PRIVATE src/core/sigdb.c)
  target_compile_definitions(fuzz_db PRIVATE QS_SIGDB_FUZZ_NOVERIFY)
  target_include_directories(fuzz_der PRIVATE tests) # guardpage.h
  target_include_directories(fuzz_cbom PRIVATE tests)
  target_include_directories(fuzz_gate PRIVATE tests)
  target_include_directories(fuzz_inventory PRIVATE tests)
  target_include_directories(fuzz_x86 PRIVATE tests)
  return()
endif()
# ---- tests ------------------------------------------------------------------
enable_testing()

function(qs_add_unit_test name)
  add_executable(${name} ${ARGN})
  target_include_directories(${name} PRIVATE tests src)
  target_link_libraries(${name} PRIVATE qs_core)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

qs_add_unit_test(test_harness tests/unit/test_harness.c)
qs_add_unit_test(test_version tests/unit/test_version.c)
qs_add_unit_test(test_bytes tests/unit/test_bytes.c)
qs_add_unit_test(test_hash tests/unit/test_hash.c)
qs_add_unit_test(test_input tests/unit/test_input.c)
qs_add_unit_test(test_guardpage tests/unit/test_guardpage.c)
qs_add_unit_test(test_pe_constants tests/unit/test_pe_constants.c)

# Hand-crafted PE corpus (tools/make_test_pe.py, stdlib only, run isolated with -I).
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(QS_PE_TESTDATA_DIR "${CMAKE_BINARY_DIR}/testdata/pe")
add_custom_command(
  OUTPUT "${QS_PE_TESTDATA_DIR}/manifest.txt"
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/make_test_pe.py" "${QS_PE_TESTDATA_DIR}"
  DEPENDS "${CMAKE_SOURCE_DIR}/tools/make_test_pe.py"
  COMMENT "Generating PE test corpus")
add_custom_target(qs_testdata_pe ALL DEPENDS "${QS_PE_TESTDATA_DIR}/manifest.txt")
qs_add_unit_test(test_pe tests/unit/test_pe.c)
add_dependencies(test_pe qs_testdata_pe)
target_compile_definitions(test_pe PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")
qs_add_unit_test(test_pe_tables tests/unit/test_pe_tables.c)
add_dependencies(test_pe_tables qs_testdata_pe)
target_compile_definitions(test_pe_tables PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")
qs_add_unit_test(test_pe_pdata tests/unit/test_pe_pdata.c)
add_dependencies(test_pe_pdata qs_testdata_pe)
target_compile_definitions(test_pe_pdata PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")
qs_add_unit_test(test_pe_clr tests/unit/test_pe_clr.c)
qs_add_unit_test(test_pe_il tests/unit/test_pe_il.c)
add_dependencies(test_pe_clr qs_testdata_pe)
target_compile_definitions(test_pe_clr PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")
qs_add_unit_test(test_strings tests/unit/test_strings.c)
qs_add_unit_test(test_scan tests/unit/test_scan.c)
qs_add_unit_test(test_kernels tests/unit/test_kernels.c)
qs_add_unit_test(test_der tests/unit/test_der.c)
qs_add_unit_test(test_rsakey tests/unit/test_rsakey.c)
qs_add_unit_test(test_keytext tests/unit/test_keytext.c)
qs_add_unit_test(test_other_files tests/unit/test_other_files.c)
qs_add_unit_test(test_zip tests/unit/test_zip.c)
qs_add_unit_test(test_tar tests/unit/test_tar.c)
qs_add_unit_test(test_archives tests/unit/test_archives.c)
qs_add_unit_test(test_carrier tests/unit/test_carrier.c)
qs_add_unit_test(test_protocol tests/unit/test_protocol.c)
qs_add_unit_test(test_elf_code tests/unit/test_elf_code.c)
qs_add_unit_test(test_macho tests/unit/test_macho.c)
qs_add_unit_test(test_arm64 tests/unit/test_arm64.c)
qs_add_unit_test(test_cab tests/unit/test_cab.c)
qs_add_unit_test(test_java tests/unit/test_java.c)
qs_add_unit_test(test_bignum tests/unit/test_bignum.c)
qs_add_unit_test(test_rsapad tests/unit/test_rsapad.c)
qs_add_unit_test(test_dataflow tests/unit/test_dataflow.c)
qs_add_unit_test(test_pqscan tests/unit/test_pqscan.c)
qs_add_unit_test(test_numscan tests/unit/test_numscan.c)
qs_add_unit_test(test_upx tests/unit/test_upx.c)
qs_add_unit_test(test_emu tests/unit/test_emu.c)
qs_add_unit_test(test_strdec tests/unit/test_strdec.c)
qs_add_unit_test(test_gotab tests/unit/test_gotab.c)
# the emulator's arithmetic against this PC's CPU (x64 here; scripts/emucheck.cmd also builds x86)
add_executable(emucheck tools/emucheck/emucheck.c)
target_include_directories(emucheck PRIVATE src)
target_link_libraries(emucheck PRIVATE qs_core)
add_test(NAME emucheck COMMAND emucheck 7 60000)

# SPEC D73: our decompressors against Python's
add_executable(streamcheck tools/streamcheck/streamcheck.c)
target_link_libraries(streamcheck PRIVATE qs_core)
# SPEC D75: the files that installers carry, against 7-Zip and their stored hashes
add_executable(carriercheck tools/carriercheck/carriercheck.c)
target_link_libraries(carriercheck PRIVATE qs_core)
qs_add_unit_test(test_x86 tests/unit/test_x86.c)
target_compile_definitions(test_x86 PRIVATE "QS_X86_VECTORS=\"${CMAKE_SOURCE_DIR}/tests/data/x86_vectors.txt\""
  "QS_X86_VECTORS32=\"${CMAKE_SOURCE_DIR}/tests/data/x86_vectors32.txt\"")
qs_add_unit_test(test_code tests/unit/test_code.c)
qs_add_unit_test(test_callgraph tests/unit/test_callgraph.c)
qs_add_unit_test(test_depmap tests/unit/test_depmap.c)
qs_add_unit_test(test_heatmap tests/unit/test_heatmap.c)
qs_add_unit_test(test_impact tests/unit/test_impact.c)
qs_add_unit_test(test_sigdb tests/unit/test_sigdb.c)
qs_add_unit_test(test_jsonv tests/unit/test_jsonv.c)
qs_add_unit_test(test_analyze tests/unit/test_analyze.c)
add_dependencies(test_analyze qs_testdata_pe)
target_compile_definitions(test_analyze PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")
qs_add_unit_test(test_pe_packing tests/unit/test_pe_packing.c)
add_dependencies(test_pe_packing qs_testdata_pe)
target_compile_definitions(test_pe_packing PRIVATE "QS_PE_TESTDATA_DIR=\"${QS_PE_TESTDATA_DIR}\"")

# T6: model + report; sample reports are validated against the JSON schema by Python jsonschema.
set(QS_TEST_OUT_DIR "${CMAKE_BINARY_DIR}/test_out")
file(MAKE_DIRECTORY "${QS_TEST_OUT_DIR}")
qs_add_unit_test(test_model tests/unit/test_model.c)
target_compile_definitions(test_other_files PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
target_compile_definitions(test_elf_code PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
target_compile_definitions(test_zip PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
target_compile_definitions(test_cab PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
set_tests_properties(test_cab PROPERTIES FIXTURES_SETUP qs_installer) # writes the installer that test_cli reads
target_compile_definitions(test_upx PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
target_compile_definitions(test_emu PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
target_compile_definitions(test_model PRIVATE "QS_TEST_OUT_DIR=\"${QS_TEST_OUT_DIR}\"")
set_tests_properties(test_model PROPERTIES FIXTURES_SETUP qs_reports)
add_test(NAME test_report_schema
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/validate_reports.py"
          "${CMAKE_SOURCE_DIR}/schemas/report.schema.json" "${QS_TEST_OUT_DIR}")
set_tests_properties(test_report_schema PROPERTIES FIXTURES_REQUIRED qs_reports)
# CycloneDX 1.6 CBOM builder; its output is validated against the official 1.6.2 schema.
qs_add_unit_test(test_cbom tests/unit/test_cbom.c)
qs_add_unit_test(test_pqc tests/unit/test_pqc.c)
target_compile_definitions(test_cbom PRIVATE "QS_TEST_OUT_DIR=\"${CMAKE_BINARY_DIR}/test_out_cbom\"")
set_tests_properties(test_cbom PROPERTIES FIXTURES_SETUP qs_cboms)
add_test(NAME test_cbom_schema
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/validate_cbom.py"
          "${CMAKE_SOURCE_DIR}/schemas/cyclonedx-1.6.2" "${CMAKE_BINARY_DIR}/test_out_cbom/cbom")
set_tests_properties(test_cbom_schema PROPERTIES FIXTURES_REQUIRED qs_cboms)
# CI gate (SPEC D40); its SARIF is validated against the official OASIS 2.1.0 schema.
qs_add_unit_test(test_inventory tests/unit/test_inventory.c)
qs_add_unit_test(test_gate tests/unit/test_gate.c)
target_compile_definitions(test_gate PRIVATE "QS_TEST_OUT_DIR=\"${CMAKE_BINARY_DIR}/test_out_sarif\"")
set_tests_properties(test_gate PROPERTIES FIXTURES_SETUP qs_sarif)
add_test(NAME test_sarif_schema
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/validate_sarif.py"
          "${CMAKE_SOURCE_DIR}/schemas/sarif-2.1.0/sarif-schema-2.1.0.json" "${CMAKE_BINARY_DIR}/test_out_sarif")
set_tests_properties(test_sarif_schema PROPERTIES FIXTURES_REQUIRED qs_sarif)
# The DB's Curve25519 constants must equal what RFC 8032 + the libsodium layouts give (SPEC D18).
add_test(NAME test_c25519_db
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/c25519_constants.py" --check "${CMAKE_SOURCE_DIR}/db/m1_db.tsv")
# The DB's curve numbers must fit together: G on the curve, n * G = infinity (SPEC D62).
add_test(NAME test_curve_numbers
  COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/curve_numbers.py" --check "${CMAKE_SOURCE_DIR}/db/m1_db.tsv")

# Developer tool: what the PE parser saw (cross-checked against dumpbin by tools/xcheck_dumpbin.py).
# T9: signature DB tool (keygen / build / sign / verify / inspect / pubkey-header).
add_executable(qsdb-tool tools/qsdb/qsdb_tool.c)
target_link_libraries(qsdb-tool PRIVATE qs_core shell32 ole32)

# ---- T11: controller + sandboxed worker --------------------------------------------------
add_executable(qs-worker src/app/worker.c)
target_link_libraries(qs-worker PRIVATE qs_core)
# Test-only twin with fault injection (--fault NAME); the product worker has no fault code.
add_executable(qs-worker-faulty src/app/worker.c)
target_compile_definitions(qs-worker-faulty PRIVATE QS_WORKER_FAULTS)
target_link_libraries(qs-worker-faulty PRIVATE qs_core)
# The offline report viewer is embedded as a resource, so --html needs neither Python nor extra files.
file(TO_CMAKE_PATH "${CMAKE_SOURCE_DIR}/tools/viewer/report-viewer.html" QS_VIEWER_HTML)
configure_file(src/app/quantumscan.rc.in "${CMAKE_BINARY_DIR}/generated/quantumscan.rc" @ONLY)
set_property(SOURCE "${CMAKE_BINARY_DIR}/generated/quantumscan.rc" PROPERTY OBJECT_DEPENDS "${QS_VIEWER_HTML}")
add_executable(quantumscan src/app/controller.c src/app/files.c src/app/session.c "${CMAKE_BINARY_DIR}/generated/quantumscan.rc")
target_link_libraries(quantumscan PRIVATE qs_core shell32 ole32 advapi32 bcrypt)

# Release builds (docs/RELEASE.md): the owner's PUBLIC key; the private key is never needed to build.
set(QS_RELEASE_PUB "" CACHE FILEPATH "Release DB public key (qsdb-tool keygen NAME --out DIR)")
set(QS_RELEASE_SIGNER "" CACHE STRING "Signer id of the release DB")
if(QS_RELEASE_PUB)
  if(NOT EXISTS "${QS_RELEASE_PUB}" OR NOT QS_RELEASE_SIGNER)
    message(FATAL_ERROR "QS_RELEASE_PUB needs an existing .pub file and QS_RELEASE_SIGNER")
  endif()
  if(QS_EMBED_DEV_KEY)
    message(FATAL_ERROR "a build trusts either the release key or the DEV-ONLY key, never both")
  endif()
  set(QS_GEN_DIR "${CMAKE_BINARY_DIR}/generated")
  add_custom_command(
    OUTPUT "${QS_GEN_DIR}/qs_db_pubkey.h"
    COMMAND qsdb-tool pubkey-header "${QS_RELEASE_PUB}" ${QS_RELEASE_SIGNER} "${QS_GEN_DIR}/qs_db_pubkey.h"
    DEPENDS qsdb-tool "${QS_RELEASE_PUB}"
    COMMENT "Embedding the release DB public key")
  add_custom_target(qs_db_pubkey DEPENDS "${QS_GEN_DIR}/qs_db_pubkey.h")
  foreach(_t quantumscan qs-worker qs-worker-faulty)
    add_dependencies(${_t} qs_db_pubkey)
    target_include_directories(${_t} PRIVATE "${QS_GEN_DIR}")
    target_compile_definitions(${_t} PRIVATE QS_HAVE_DB_PUBKEY)
  endforeach()
endif()

# Trusted DB key: the DEV-ONLY public key from `qsdb-tool keygen`, embedded only in Debug
# builds (SPEC §7). Builds without it trust no key and refuse every DB (exit 65).
if(CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT QS_RELEASE_PUB)
  set(_qs_embed_default ON)
else()
  set(_qs_embed_default OFF)
endif()
option(QS_EMBED_DEV_KEY "Embed the DEV-ONLY DB public key" ${_qs_embed_default})
file(TO_CMAKE_PATH "$ENV{LOCALAPPDATA}/QuantumScan/keys" QS_DEV_KEY_DIR)
set(QS_DEV_PUB "${QS_DEV_KEY_DIR}/qsdb-signing-DEV-ONLY.pub")
set(QS_DEV_KEY "${QS_DEV_KEY_DIR}/qsdb-signing-DEV-ONLY.key")
set(QS_DEV_SIGNER "qs-dev-DEV-ONLY")
set(QS_HAVE_DEV_DB OFF)
if(QS_EMBED_DEV_KEY AND EXISTS "${QS_DEV_PUB}")
  set(QS_GEN_DIR "${CMAKE_BINARY_DIR}/generated")
  add_custom_command(
    OUTPUT "${QS_GEN_DIR}/qs_db_pubkey.h"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${QS_GEN_DIR}"
    COMMAND qsdb-tool pubkey-header "${QS_DEV_PUB}" ${QS_DEV_SIGNER} "${QS_GEN_DIR}/qs_db_pubkey.h"
    DEPENDS qsdb-tool "${QS_DEV_PUB}"
    COMMENT "Embedding the DEV-ONLY DB public key")
  add_custom_target(qs_db_pubkey DEPENDS "${QS_GEN_DIR}/qs_db_pubkey.h")
  foreach(_t quantumscan qs-worker qs-worker-faulty)
    add_dependencies(${_t} qs_db_pubkey)
    target_include_directories(${_t} PRIVATE "${QS_GEN_DIR}")
    target_compile_definitions(${_t} PRIVATE QS_HAVE_DB_PUBKEY)
  endforeach()
  if(EXISTS "${QS_DEV_KEY}")
    # The M1 DB, built from the cited manifest and signed with the dev key at build time.
    add_custom_command(
      OUTPUT "${CMAKE_BINARY_DIR}/m1.qsdb"
      COMMAND qsdb-tool build "${CMAKE_SOURCE_DIR}/db/m1_db.tsv" "${CMAKE_BINARY_DIR}/m1.unsigned" --version 2 --days 90
      COMMAND qsdb-tool sign "${CMAKE_BINARY_DIR}/m1.unsigned" "${CMAKE_BINARY_DIR}/m1.qsdb" "${QS_DEV_KEY}" ${QS_DEV_SIGNER}
      DEPENDS qsdb-tool "${CMAKE_SOURCE_DIR}/db/m1_db.tsv"
      COMMENT "Building and signing the M1 signature DB (DEV-ONLY key)")
    add_custom_target(qs_db_dev ALL DEPENDS "${CMAKE_BINARY_DIR}/m1.qsdb")
    set(QS_HAVE_DEV_DB ON)
    # End-to-end controller/worker tests (faults, sandbox probes, exit codes, DB refusals).
    add_test(NAME test_cli
      COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/test_cli.py" "${CMAKE_BINARY_DIR}"
              "${QS_PE_TESTDATA_DIR}" "${CMAKE_SOURCE_DIR}/schemas/report.schema.json"
              "${CMAKE_SOURCE_DIR}/tools/validate_reports.py")
    set_tests_properties(test_cli PROPERTIES TIMEOUT ${QS_T600} FIXTURES_REQUIRED qs_installer)
    # SPEC D43: keys of every kind and form, made by OpenSSL while the test runs (skipped without openssl).
    find_program(QS_OPENSSL openssl)
    if(QS_OPENSSL)
      add_test(NAME test_key_forms COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_key_forms.py"
               "$<TARGET_FILE:quantumscan>" "${CMAKE_BINARY_DIR}/m1.qsdb")
      set_tests_properties(test_key_forms PROPERTIES TIMEOUT ${QS_T900})
      # SPEC D71: whole key files as openssl, ssh-keygen and gpg write them
      find_program(QS_SSH_KEYGEN ssh-keygen)
      find_program(QS_GPG gpg)
      if(QS_SSH_KEYGEN AND QS_GPG)
        add_test(NAME test_key_files COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_key_files.py"
                 "$<TARGET_FILE:quantumscan>" "${CMAKE_BINARY_DIR}/m1.qsdb")
        set_tests_properties(test_key_files PROPERTIES TIMEOUT 600)
      endif()
    endif()
    # SPEC D73: the decompressors against Python's own, intact, cut off and damaged; archives of every kind against 7-Zip
    add_test(NAME test_streams COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_streams.py" "$<TARGET_FILE:streamcheck>"
             "$ENV{SystemRoot}/System32/bcrypt.dll")
    set_tests_properties(test_streams PROPERTIES TIMEOUT 900)
    find_program(QS_7Z 7z)
    if(QS_7Z)
      add_test(NAME test_archive_tools COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_archives.py"
               "$<TARGET_FILE:quantumscan>" "${CMAKE_BINARY_DIR}/m1.qsdb" "${QS_7Z}")
      set_tests_properties(test_archive_tools PROPERTIES TIMEOUT 600)
    endif()
    # SPEC D50: patterns appended to a program can neither hide its findings nor break the report
    add_test(NAME test_flood COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_flood.py"
             "$<TARGET_FILE:quantumscan>" "${CMAKE_BINARY_DIR}/m1.qsdb")
    set_tests_properties(test_flood PROPERTIES TIMEOUT 300 SKIP_RETURN_CODE 77)
    # M3: every CODE_REFERENCE in the reports of these System32 files (read as data, never loaded)
    # re-derived from raw bytes without the decoder, and reachability consistent with the references.
    set(_sys "$ENV{SystemRoot}/System32")
    add_test(NAME test_refs
      COMMAND Python3::Interpreter -I "${CMAKE_SOURCE_DIR}/tools/check_refs.py" --scan
              "$<TARGET_FILE:quantumscan>" "${CMAKE_BINARY_DIR}/m1.qsdb" "${CMAKE_BINARY_DIR}/test_out_refs"
              "${_sys}/bcrypt.dll" "${_sys}/ncrypt.dll" "${_sys}/crypt32.dll" "${_sys}/cryptsp.dll"
              "${_sys}/kernel32.dll" "${_sys}/bcryptprimitives.dll")
    set_tests_properties(test_refs PROPERTIES TIMEOUT 600)
  endif()
endif()
add_executable(qs-pedump tools/pedump/qs_pedump.c)
target_link_libraries(qs-pedump PRIVATE qs_core)
add_executable(qs-bench-scan tools/bench/qs_bench_scan.c) # developer benchmark (not shipped)
target_link_libraries(qs-bench-scan PRIVATE qs_core)

if(QS_SELFTEST_FAIL)
  qs_add_unit_test(test_must_fail tests/unit/test_must_fail.c)
endif()

# ---- Zydis-based developer tools (M3 decoder tables and cross-check; never shipped) ----------
# Zydis 4.1.1 + its pinned Zycore are downloaded outside the repo (docs/sources.md S19) and passed
# in by scripts/x86tables.cmd / scripts/x86xcheck.cmd. Product targets never link Zydis.
set(QS_ZYDIS_SRC "" CACHE PATH "Zydis 4.1.1 source tree (developer tools only)")
set(QS_ZYCORE_SRC "" CACHE PATH "Zycore source tree pinned by that Zydis release")
if(QS_ZYDIS_SRC)
  set(ZYAN_ZYCORE_PATH "${QS_ZYCORE_SRC}" CACHE PATH "" FORCE)
  set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
  set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
  set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
  set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
  # Knights Corner (Xeon Phi coprocessor: MVEX, VEX-encoded mask branches) is not an x86-64 CPU ISA:
  # without this, the tables and the cross-check would treat KNC-only encodings as valid code.
  set(ZYDIS_FEATURE_KNC OFF CACHE BOOL "" FORCE)
  add_subdirectory("${QS_ZYDIS_SRC}" "${CMAKE_BINARY_DIR}/zydis" EXCLUDE_FROM_ALL)
  add_executable(qs-x86gen EXCLUDE_FROM_ALL tools/x86gen/x86gen.c)
  target_link_libraries(qs-x86gen PRIVATE Zydis)
  add_executable(qs-x86xcheck EXCLUDE_FROM_ALL tools/x86xcheck/x86xcheck.c)
  target_link_libraries(qs-x86xcheck PRIVATE Zydis qs_core)
endif()
