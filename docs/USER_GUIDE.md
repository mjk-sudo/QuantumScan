# QuantumScan user guide

## Start

Unzip the folder and drag a file or folder onto `QuantumScan-Report.cmd`. The report opens in your browser.
From a command prompt:

    quantumscan.exe C:\path\to\file.dll
    quantumscan.exe --recurse --report-dir C:\out "C:\Program Files\SomeApp"

`C:\out\report.html` is the report; `json\` and `cbom\` hold the same results for other tools.

Key and certificate files (.pem .crt .cer .der .key .pfx .p12 .p7b, SSH private keys) are scanned too. The overview page of the
report lists certificates by how long they outlive the NIST dates, and the versions of crypto libraries.

Java key stores (.jks, .jceks, .keystore) are read for their certificates; private keys in them are counted, no password is needed.

Archives (.zip, .jar, .whl, .nupkg, .msix, .7z, .tar, .gz, .xz, .zst, .bz2, .deb, .rpm and others) are opened in memory and each program or key file inside gets its own
report, named `archive.zip!\folder\file.dll`. The Java classes
of an archive are read together, in the archive's own report: calls such as `KeyPairGenerator.getInstance("RSA")`,
with the key size or curve when the code states it. Android code (.dex) is not read; an archive that holds it is PARTIAL.
Installers (.msi, .msp, .msm) and cabinets (.cab) are read the same way, without installing anything. Large installers can take
minutes. Programs that carry files are opened too, never run: setup.exe of Inno Setup, NSIS and WiX, self-extracting archives, .NET single files
and PyInstaller programs. A macOS program for several processors gives one report for each. An installer whose files lie beside it is PARTIAL: scan that folder or .cab file too.
`--no-archives` leaves archives, installers and the parts of such macOS programs out.

## Read a finding

The first line answers the question; the details follow:

    FOUND, a quantum computer could break it: ECDH
      SUPPORTED  ECDH      calls the operating system or another library for it
                 code uses it, but no path to that code was found; 4 piece(s) of evidence, MODERATE

The HTML page starts with **In short**: what was found, how sure that is, and what to do. The JSON report uses these codes:

| On the page | In the JSON report | Meaning |
|---|---|---|
| Clear evidence | SUPPORTED | the file uses this algorithm, holds a key of it, or contains code that calculates with it |
| Possible | UNRESOLVED | something points to it, but not enough to be sure. A library linked into a program usually looks like this |
| calls the operating system or another library | API_DEPENDENCY | the program names the algorithm for a Windows or library function |
| contains an implementation | IMPLEMENTATION | code or constants of the algorithm are inside the file |
| holds a name, but no call was shown | API_DEPENDENCY | the name of the algorithm is in the file, for example in a list of methods; "possible" only |
| holds an identifier, but no code was shown | IMPLEMENTATION | the file knows the number that standards give the algorithm. Programs that only read certificates have it too |
| contains a key, a certificate | KEY_MATERIAL, CERTIFICATE | a key or certificate is stored in the file |
| can be reached from the start | POTENTIALLY_REACHABLE | code reached from the start of the program or its exported functions uses it |
| code uses it, no path found | REFERENCED | code that was read refers to the evidence |
| no code found | NO_REFERENCE_FOUND | no such code was found. This is not proof that it is unused |

The name of an algorithm alone is not clear evidence. The program must also hold a function that can use such keys, and its code
must refer to the name. Identifiers inside a stored certificate or a digital signature do not count as cryptography of the program.

No finding says that the algorithm really runs: QuantumScan never runs a file.

**Protocols.** The report also names TLS, SSH, QUIC, IKE and WireGuard, and checks of signatures, with what has to be updated: the
operating system, a runtime such as .NET, a library, or the program itself. Which algorithms such a connection uses is agreed when the
program runs, so these lines are no findings and do not change the exit code.

**Calls to key functions.** For Windows programs the report shows the algorithm, key size or curve passed to the key functions of Windows
and of an OpenSSL DLL, when the code sets it to a constant.

## What to do first

1. **Private keys stored in a file.** Anyone who has the file has the key. Replace such keys now; this has nothing to do with quantum computers.
2. **"already disallowed"** (for example RSA-1024): too weak today.
3. **Key exchange** (RSA, DH, ECDH, X25519) that protects data which must stay secret for years: recorded traffic can be decrypted later.
4. **Signatures.** Plan the change along the NIST dates shown with each finding.

If the code belongs to a supplier, send them the finding and the CycloneDX file.

## Exit codes

0 complete, no SUPPORTED finding (this is **not** "no cryptography"); 1 at least one SUPPORTED finding; 2 partly analysed;
3 failed or unsupported; 4 policy not met; 64 wrong usage; 65 signature database refused.

## More

Build check: `docs/CI.md`. Several computers: `docs/INVENTORY.md`. All options: `quantumscan.exe --help`.

## Limits

- Not opened: Themida, VMProtect, TELock, Yoda-Protector, Molebox, Alienyze and other strong protectors. They are usually marked PARTIAL, not always.
- Encrypted names: the scanner interprets each function for a moment and finds names that it decodes by itself
  (`BUILT_STRING`). Names decoded with a key from outside, and encrypted constants, still hide an algorithm
  (in ARM64 programs hidden names are not decoded).
- Crypto code without any names is found by the fixed numbers of its curve or group. RSA and DSA code has none, and DH with its own
  parameters neither: often only the note about big-number code appears, sometimes nothing.
- Values that come from variables or other functions are often not determined; the report says so.
- Linux programs and libraries (ELF) are searched for function names, constants and keys, and on x86-64 their machine code is read
  too, as on ARM64; there is no call graph for them, and on other processors the result is PARTIAL.
- macOS programs are read in the same way. Not read: .dmg and .pkg files, the names of Swift code, CryptoKit.
- Not opened: .rar and .iso files, encrypted archives, Java and Python source, scripts. Unpack archives first.
- Go programs changed by an obfuscator such as garble: their function names are gone.
- Post-quantum keys and certificates (ML-KEM, ML-DSA, SLH-DSA) are listed but are no findings: a file that holds only these gives exit 0.
  A certificate with such a key that was signed with RSA, ECDSA or Ed25519 is a finding: a quantum computer could forge that signature.
- Not read: the content of encrypted keys and of encrypted parts of key stores (they are counted), composite (hybrid) certificates,
  Bouncy Castle key stores (BKS), one-line OpenSSH public keys, keys on other curves than those listed in `docs/SPEC.md` (D43, D48, D51).

## Problems

| Message | What to do |
|---|---|
| signature DB refused (65) | the database is expired or damaged: get a new `m1.qsdb`, check the clock |
| NOT_PE, ARCH | the file is not a supported program, key or certificate file |
| ACCESS_DENIED | run from an account that may read the file |
| SHARING_VIOLATION | another program has the file open for writing: close it and scan again |
| TOO_LARGE | files above 2 GB are not read |
| Windows SmartScreen warns | compare the hashes with `SHA256SUMS.txt` |
