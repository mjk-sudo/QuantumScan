# Releasing QuantumScan

A release is one zip: `quantumscan.exe`, `qs-worker.exe`, the signed DB `m1.qsdb`, a drag-and-drop
launcher, README and checksums. It needs only 64-bit Windows 10 or 11, with no Visual C++ runtime and no Python.

## 1. Once: make the release key

Only the project owner does this, on a machine they trust, onto removable storage:

    build\msvc-debug\qsdb-tool.exe keygen quantumscan-release --out F:\qs-keys

- `quantumscan-release.key` is the private key. It is **not encrypted**: keep it offline, with one
  backup in a second place. Never commit it, mail it or put it in a cloud folder.
- `quantumscan-release.pub` is public and may be committed.
- Whoever has the private key can sign a DB that every released program accepts. If it is lost or
  leaks, make a new key and a new program release: old programs cannot be told to stop trusting it.

## 2. Every DB release: build and sign the DB

Raise `--version` each time (programs refuse a lower version than they have seen).

    qsdb-tool build db\m1_db.tsv m1.unsigned --version 3 --days 365
    qsdb-tool sign m1.unsigned m1.qsdb F:\qs-keys\quantumscan-release.key quantumscan-release

An expired DB is refused (exit 65), so publish a new one before the old one ends. The scanner warns
during the last 30 days. A new DB does not need a new program: users replace `m1.qsdb`.

## 3. Build the zip

    powershell -ExecutionPolicy Bypass -File scripts\package.ps1 -Pub F:\qs-keys\quantumscan-release.pub -Signer quantumscan-release -Db m1.qsdb

The zip and its SHA-256 are in `build\dist`. For testing without a release key, use `-DevPreview`;
that zip is named DEV-PREVIEW and must not be published.

## 4. Before publishing

- `scripts\ci.cmd` passes, and the parsers had their 30-minute fuzz runs on this code.
- The two `.exe` files are signed with a code-signing certificate (`signtool`), then the zip is
  rebuilt so that SHA256SUMS matches. Unsigned programs can trigger a SmartScreen warning.
- The zip was tried on a Windows PC that never had Visual Studio.
- The owner chose a licence and saved it as `LICENSE.txt` in the repository root (without it, `package.ps1` refuses a release).
- `SECURITY.md` names a contact, and `CHANGELOG.md` has the release date.
