# Changelog

## 0.9.0 (not released yet)

First version meant for use outside the project.

**Decodes** names that a program hides with simple encryption, by interpreting its functions in software.

**Reads** 64-bit, 32-bit and .NET Windows programs; UPX and many other packed files, without running them; key and
certificate files; Linux ELF programs and libraries by function names, constants and keys, and by their machine code on x86-64.

Programs and keys inside ZIP archives (.zip, .jar, .whl, .nupkg, .msix and others), Windows installers (.msi, .msp, .msm) and cabinets (.cab) are read too, in memory. In Java classes, calls to the Java crypto API and to BouncyCastle are found, with key sizes and curves.

Java key stores, tar, gzip, xz, zstd, bzip2, 7z, .deb and .rpm archives and saved container images are read as well, and so are
the files inside setup.exe installers (Inno Setup, NSIS, WiX), self-extracting archives, .NET single files and PyInstaller programs.

macOS programs, also those for several processors, and the machine code of ARM64 programs for Windows, Linux and macOS are read.

**Protocols:** TLS, SSH, QUIC, IKE, WireGuard and checks of signatures, with what has to be updated: Windows or macOS, a runtime, a library
or the program itself. In the inventory of several computers too.

**Finds** RSA, DH, DSA, ECDH, ECDSA, X25519 and Ed25519 by Windows API names, function names, object
identifiers, curve constants (also in programs without any names: the numbers of the NIST, secp256k1 and Brainpool
curves and of the standard DH groups in every layout libraries use; for RSA by hash prefixes and by the code that builds or checks its padding), .NET and BouncyCastle calls; the algorithm, key size or curve passed to key functions
of Windows and of OpenSSL DLLs; stored keys and certificates with their size (PEM, DER, Windows blobs, OpenSSH); encrypted keys and
PKCS#12 stores as notes; the crypto functions of Go programs, also stripped ones; names of SSH methods and TLS
cipher suites (as weak evidence); ML-KEM, ML-DSA and SLH-DSA where they are present, with their keys and
certificates, and whether a certificate with such a key was still signed with RSA or ECDSA.

**Shows how accurate it is:** `docs/ACCURACY.md` has the measurements, the false findings that were found and the known weak places.

**Avoids false alarms:** a name alone is not clear evidence without a function that can use such keys, and the contents of stored
certificates and of digital signatures are not taken for cryptography of the program.
The identifier of an algorithm alone is not reported as code of it, in .NET programs too.

**Shows** how long each certificate stays valid compared with the NIST dates, and the versions of crypto libraries.

**Reports** in the terminal, HTML, JSON, CycloneDX 1.6 and SARIF 2.1.0: call graph, paths from the entry point,
dependency map, comparison of two versions, build check with policy and baseline, inventory of several computers.

**Easier to read:** the terminal and the HTML page first say what was found, how sure that is and what to do.

**Fixed late in this version**
- The algorithm or key size passed to Windows key functions is now also found when it comes from another function or from
  the key handle. Browsers and other very large programs are read in full.
- The HTML page called Linux, macOS and key files "could not be analysed" when they simply had no finding.
- Appending many copies of a pattern to a file could hide its other findings (the report failed, exit 3).
- Export tables with a false entry count, and packed files that run into zero bytes, no longer take seconds.
- Paths of 260 characters and more are scanned. `--recurse` also takes `.pyd`, `.node`, `.ocx` and other program files.
- `--json-dir` and `--cbom-dir` make the folder, or refuse before the scan; before, the reports were lost at its end.
- Numbers such as `--timeout-ms 5x` are refused. Hidden direction marks in file names are not printed.
- `--help` printed an error; `--help` and `--version` now work.

**Known limits:** see the user guide.
