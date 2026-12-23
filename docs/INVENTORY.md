# Inventory of several computers

One picture of which computer holds which quantum-vulnerable cryptography. No service is
installed and QuantumScan contacts no server: each computer writes its reports to a folder you choose, for
example a network share.

1. On each computer, scan and save the reports. Give every computer its own folder, and use full paths.
   Create the folder first; for a repeated scan use an empty one, or reports of deleted files stay in the picture.

       quantumscan.exe --recurse "C:\Program Files" --json-dir \\server\scans\%COMPUTERNAME%

   (`%COMPUTERNAME%` works in cmd and batch files; in PowerShell write `$env:COMPUTERNAME`.)

2. On one computer, merge them:

       quantumscan.exe --inventory \\server\scans --out inventory.json --csv inventory.csv --html inventory.html

| Exit code | Meaning with `--inventory` |
|---|---|
| 0 | every report was used. This does NOT mean "no cryptography" |
| 2 | some reports or folders could not be used; they are listed, and the picture is incomplete |
| 3 | no usable report, or an output file could not be written |
| 64 | wrong usage |

## What is counted

- **Computer**: the name of the computer that ran the scan. Files scanned over the network count for the
  computer that scanned them. Two computers with the same name are merged into one.
- **File**: one path on one computer. If it was scanned several times, only the newest report counts.
- **Program**: files with the same SHA-256, wherever they are. `scans_differ` is true if their reports do not
  agree, for example because the signature DBs differ; the newest scan is shown.
- **Private keys**: RSA keys found in files, by the SHA-256 of the key's bytes. The key itself is never written.
- `files_not_established`: only weaker evidence (UNRESOLVED or CONFLICTED).

The CSV has one line per finding and computer. Files without findings are only counted, in the JSON file.

## Limits

- Reports are checked for structure, not for origin: whoever can write to the folder can forge one. Restrict write access.
- The inventory knows only what was scanned. A computer without reports is missing, not clean.
