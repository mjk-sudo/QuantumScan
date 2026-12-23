# Using QuantumScan as a build check

The build fails when a program gains quantum-vulnerable cryptography that nobody accepted.

1. Accept what is there today (once, and again after each reviewed change). Commit the file.

       quantumscan.exe --recurse out\bin --write-baseline crypto-baseline.json

2. In every build:

       quantumscan.exe --recurse out\bin --policy policy.json --baseline crypto-baseline.json --sarif crypto.sarif

| Exit code | Meaning with `--policy` |
|---|---|
| 0 | the policy is met. This does NOT mean "no cryptography" |
| 4 | the policy is not met; the lines starting with `POLICY` say why |
| 3 | an output file could not be written |
| 64, 65 | wrong usage or a damaged policy/baseline; signature DB refused |

## Policy file

Start from `packaging/policy-example.json`. Every member except `allow` is required, and a misspelt
member is an error.

| Member | Values |
|---|---|
| `fail_on` | algorithm names as in the report (`RSA`, `FFDH`, `ECDH`, `ECDSA`, `EC_UNSPECIFIED`, `X25519`, `ED25519`, `DSA`, `CURVE25519_UNSPECIFIED`), or `["*"]` |
| `outcome` | `SUPPORTED`: only findings the evidence supports. `ANY`: UNRESOLVED ones too (crypto libraries compiled into a program are usually UNRESOLVED) |
| `on_partial` | `fail` or `pass` for files that were only partly analysed. |
| `on_failed` | `fail` or `pass` for files that failed or are unsupported (ARM64, not a program) |
| `allow` | exceptions: `file` (path below the scanned folder with `/`, or `*`), `algorithm` (or `*`), `reason` |

## Baseline

A finding is known if the baseline has the same file path, algorithm, kind and key size with an outcome at
least as strong, and lists every key (by SHA-256) that the finding has now. A new key of the same size, or
UNRESOLVED becoming SUPPORTED, is therefore new. A renamed or moved file is new too. New *evidence* for a
finding already in the baseline is not reported; `--compare` shows that.

## SARIF

`--sarif FILE` writes SARIF 2.1.0 (checked against the official schema) with one result per finding, policy
or not: `error` = breaks the policy, `warning` = SUPPORTED, kind `open` = UNRESOLVED. Paths are relative; the
computer name and folder are not written. Places are byte offsets, because programs have no lines. GitHub
code scanning requires `region.startLine`, so do not expect it to accept the file; keep it as a build
artifact there and let the exit code fail the job. No SARIF viewer has been tried.

## GitHub Actions (example, not tried on GitHub)

This is for checking your own program. The workflow that builds and tests QuantumScan itself is
`.github/workflows/ci.yml`; its steps passed on a fresh clone for Debug and Release, on GitHub it has not run.

    - name: Quantum-vulnerable cryptography
      shell: pwsh
      run: |
        .\tools\quantumscan\quantumscan.exe --recurse out\bin --policy policy.json --baseline crypto-baseline.json --sarif crypto.sarif
        exit $LASTEXITCODE
