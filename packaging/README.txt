QuantumScan @VERSION@@FLAVOUR@

Finds quantum-vulnerable public-key cryptography (RSA, DH, DSA, ECDH, ECDSA, X25519, Ed25519) in
64-bit, 32-bit and .NET Windows programs (.exe, .dll, .sys, .pyd, .node, .ocx and others). Files are only read, never run. No network access.
Needs 64-bit Windows 10 or 11. Nothing to install: unzip and run.

Easiest: drag files or a folder onto QuantumScan-Report.cmd. The report opens in your browser.

Command line
  quantumscan.exe C:\path\to\file.dll
  quantumscan.exe --recurse --report-dir C:\out "C:\Program Files\SomeApp"
  quantumscan.exe --compare old.json new.json

A container image (first: docker save -o image.tar NAME):
  quantumscan.exe --report-dir C:\out image.tar

As a build check (exit 4 = a finding that is neither allowed nor in the baseline)
  quantumscan.exe --recurse out\bin --write-baseline baseline.json
  quantumscan.exe --recurse out\bin --policy policy.json --baseline baseline.json --sarif out.sarif
  Start from policy-example.json. "on_partial": "pass" accepts files that were only partly analysed; "outcome": "ANY" also counts UNRESOLVED findings.

  C:\out then holds report.html (open it), json\ (one report per file), cbom\ (CycloneDX 1.6)
  and dependency-map.json.

All options: quantumscan.exe --help. How to read a report: docs\USER_GUIDE.md.

Exit codes
  0   complete, no SUPPORTED finding. This does NOT mean "no cryptography".
  1   at least one SUPPORTED finding
  2   partial: something could not be analysed (for example a packed file)
  3   failed or unsupported (unknown file type, ARM64EC/ARM64X, missing)
  64  wrong usage
  65  signature database refused (changed, expired or signed by someone else)

Limits
  Static evidence only. Many packed files are opened without running them, not all. Packed or encrypted code and encrypted strings can hide cryptography.
  .NET files: calls to public-key types are read; values from variables and crypto written in .NET itself
  (except BouncyCastle) are not followed. Key sizes are reported only for keys and certificates stored
  in the file; such a finding does not show that the key is used. Encrypted keys are only noted.

Check the download: compare the files with SHA256SUMS.txt
  certutil -hashfile quantumscan.exe SHA256
The signature database expires on @EXPIRES@; after that the scanner refuses it until you
get a new m1.qsdb.
