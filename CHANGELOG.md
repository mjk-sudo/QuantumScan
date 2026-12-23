# Changelog

## 0.9.0 (not released yet)

First version meant for use outside the project.

**Decodes** names that a program hides with simple encryption, by interpreting its functions in software.

**Reads** 64-bit, 32-bit and .NET Windows programs; UPX and many other packed files, without running them.

**Finds** RSA, DH, DSA, ECDH, ECDSA, X25519 and Ed25519 by Windows API names, function names, object
identifiers, curve constants, .NET and BouncyCastle calls; the algorithm and key size passed to Windows key
functions; stored keys and certificates with their size (PEM, DER, Windows blobs, OpenSSH); encrypted keys and
PKCS#12 stores as notes; ML-KEM, ML-DSA and SLH-DSA where they are present.

**Reports** in the terminal, HTML, JSON, CycloneDX 1.6 and SARIF 2.1.0: call graph, paths from the entry point,
dependency map, comparison of two versions, build check with policy and baseline, inventory of several computers.

**Fixed late in this version**
- Appending many copies of a pattern to a file could hide its other findings (the report failed, exit 3).
- Export tables with a false entry count, and packed files that run into zero bytes, no longer take seconds.
- `--help` printed an error; `--help` and `--version` now work.

**Known limits:** see the user guide.
