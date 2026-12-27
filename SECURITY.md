# Security

QuantumScan reads hostile files, so a crash or a way out of its worker process is a security problem.

**Report a problem:** on GitHub, open the **Security** tab of this repository and choose
**Report a vulnerability** (only the maintainer sees it). Please send the
QuantumScan version (`quantumscan.exe --version`), the command, and the SHA-256 of the file. Do not send
private keys or confidential programs.

## What protects you

- Scanned files are only read, never run. Code of packed files runs on an emulated CPU inside the worker.
- The worker process is sandboxed and opens no files; it gets one read-only handle and has time and memory limits.
- The main program treats the worker's answer as untrusted and checks it before it writes a report.
- The signature database must carry a valid signature of a trusted key and must not be expired or older than one already used.
- No network access. Reports never contain key bytes, only positions, sizes and hashes.

## What it does not protect against

- Somebody who can write to the folder of the program or of the saved reports. Reports are not signed: limit
  who can write to a shared report folder.
- Hidden cryptography. Exit code 0 is not proof that a file has none.

## Tested with

Eight fuzzers, address sanitizer builds, planted-bug tests. Results: `docs/m3_log.md`.
