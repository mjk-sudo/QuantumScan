# QuantumScan viva demo: every step runs the real tools on real files. Nothing is executed
# except our own binaries; scanned files are only read (by the sandboxed worker).
#
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\demo.ps1 [-Pause]
#
# Needs a Debug build (scripts\build.cmd msvc-debug): only Debug trusts the DEV DB key.
# The corpus steps are skipped if E:\QuantumScan-downloads\corpus\samples is missing.
param([switch]$Pause)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'build\msvc-debug'
$qs = Join-Path $bin 'quantumscan.exe'
$db = Join-Path $bin 'm1.qsdb'
$samples = 'E:\QuantumScan-downloads\corpus\samples'
$out = Join-Path $env:TEMP 'quantumscan-demo'
if (-not (Test-Path $qs)) { Write-Host "Build first: scripts\build.cmd msvc-debug"; exit 1 }
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force "$out\json", "$out\cbom", "$out\c", "$out\masm" | Out-Null

function Step([string]$title) {
    if ($Pause) { Read-Host "`n[Enter] for next step" | Out-Null }
    Write-Host "`n=== $title ===" -ForegroundColor Cyan
}
function Scan([string[]]$scanArgs) {
    & $qs --db $db @scanArgs
    Write-Host "exit code: $LASTEXITCODE" -ForegroundColor Yellow
}

Step '1. A Windows crypto DLL: CNG algorithm names found (exit 1 = SUPPORTED finding)'
Scan @('C:\Windows\System32\bcrypt.dll')

Step '2. kernel32.dll: RSA appears only inside its code signature, so no finding (exit 0)'
Scan @('C:\Windows\System32\kernel32.dll')
Write-Host 'Exit 0 means "no SUPPORTED finding", never "no crypto".'

if (Test-Path $samples) {
    Step '3. Crypto compiled into programs: mbedTLS (OIDs) and libsodium (Curve25519 constants)'
    Scan @("$samples\mbedtls-3.6.8-mbedtls_ecc-O2.exe", "$samples\libsodium-1.0.22-sodium_sign-O2.exe",
           "$samples\neg-neg_sort-O2.exe")
    Write-Host 'The last file is a negative control with no crypto: no findings.'
}

Step '4. MASM kernel vs its C twin: same findings (only the kernel differs)'
$target = 'C:\Windows\System32\bcryptprimitives.dll'
& $qs --db $db --impl masm --json-dir "$out\masm" $target | Out-Null
& $qs --db $db --impl c --json-dir "$out\c" $target | Out-Null
$a = (Get-ChildItem "$out\masm\*.json" | Select-Object -First 1).FullName
$b = (Get-ChildItem "$out\c\*.json" | Select-Object -First 1).FullName
python -I -c "import json,sys; c=[json.load(open(f))['canonical'] for f in sys.argv[1:]]; print('findings', len(c[0]['findings']), 'evidence', len(c[0]['evidence'])); print('canonical reports identical:', c[0]==c[1])" $a $b

Step '5. Reports and a CycloneDX 1.6 CBOM, checked against the official schema'
& $qs --db $db --json-dir "$out\json" --cbom-dir "$out\cbom" C:\Windows\System32\bcrypt.dll | Out-Null
python -I (Join-Path $root 'tools\validate_reports.py') (Join-Path $root 'schemas\report.schema.json') "$out\json"
python -I (Join-Path $root 'tools\validate_cbom.py') (Join-Path $root 'schemas\cyclonedx-1.6.2') "$out\cbom"
Write-Host "Open the reports: start $root\tools\viewer\report-viewer.html  (pick files in $out\json)"

Step '6. DER walker (MASM header decoder): the code-signing certificate of bcrypt.dll'
$sec = & (Join-Path $bin 'qs-pedump.exe') --security C:\Windows\System32\bcrypt.dll | Select-String '^cert off=0x([0-9A-F]+)'
if ($sec) {
    $off = [Convert]::ToInt64($sec.Matches[0].Groups[1].Value, 16) + 8   # skip WIN_CERTIFICATE header
    & (Join-Path $bin 'qs-pedump.exe') --der ('{0:X}' -f $off) C:\Windows\System32\bcrypt.dll | Select-Object -First 12
}

if (Test-Path $samples) {
    Step '7. MASM x86 decoder: X25519 vs Ed25519, and which program USES the Curve25519 constants?'
    New-Item -ItemType Directory -Force "$out\reach" | Out-Null
    $kx = "$samples\libsodium-1.0.22-sodium_kx-O2.exe"; $sign = "$samples\libsodium-1.0.22-sodium_sign-O2.exe"
    & $qs --db $db --json-dir "$out\reach" $kx $sign | Out-Null
    python -I -c "import json,glob,sys
for f in sorted(glob.glob(sys.argv[1]+'/*.json')):
    c=json.load(open(f))['canonical']; print(f.split('_',1)[1][:-5])
    print('   ', [l['label'] for l in c['coverage'] if l['stage']=='INSTRUCTIONS'][0][:96])
    for d in c['findings']: print('    finding', d['algorithm'], d['outcome'], '-> reachability', d['reachability'])
    imm=[e for e in c['evidence'] if e['kind']=='CODE_IMMEDIATE']
    if imm: print('      X25519 ladder:', len(imm), 'instructions, first at RVA', hex(imm[0]['location']['rva']), '-', imm[0]['text'])
    for e in c['evidence']:
        if e['kind']=='CODE_REFERENCE': print('      instruction at RVA', hex(e['location']['rva']), e['text'])" "$out\reach"
    Write-Host 'Both programs link the X25519 ladder (immediate 121666, RFC 7748); only the sign program holds'
    Write-Host 'the Ed25519 dom2 prefix (RFC 8032) and code that references the Ed25519 constants.'
    Write-Host '(the linker MAP agrees: the X25519 program links no function that uses them).'
    python -I (Join-Path $root 'tools\check_refs.py') "$out\reach" $kx $sign
}

Step '8. Call graph and exposure path: which exported function reaches the RSA code? (crypt32.dll)'
New-Item -ItemType Directory -Force "$out\cg" | Out-Null
& $qs --db $db --call-graph --json-dir "$out\cg" C:\Windows\System32\crypt32.dll | Select-String 'call graph|result'
python -I -c "import json,glob,sys
r=json.load(open(glob.glob(sys.argv[1]+'/*.json')[0])); x=r['call_graph']['exposure_paths'][0]
print('finding', x['algorithm'], ':', x['sinks_total'], 'code uses,', x['reachable_sinks'], 'reachable from', x['reached_from_total'], 'exported functions')
p=[s for s in x['sinks'] if s['path']][0]['path']; print('  shortest path:', ' -> '.join((st['name'] or hex(st['rva'])) for st in p))" "$out\cg"

Step '9. Cross-module map: certutil.exe -> crypt32 / ncrypt / bcrypt, and the chains to crypto'
$dm = Join-Path $out 'deps.json'
$lines = @(& $qs --db $db --dep-map $dm C:\Windows\System32\certutil.exe C:\Windows\System32\crypt32.dll C:\Windows\System32\ncrypt.dll C:\Windows\System32\bcrypt.dll)
$k = [array]::FindIndex($lines, [Predicate[string]]{ param($l) $l -like 'dependency map:*' })
$c = [array]::FindIndex($lines, [Predicate[string]]{ param($l) $l -like 'dependency chains*' })
$lines[$k..($k + 6)]; Write-Host '  ...'; $lines[$c..($c + 8)]
Write-Host "Full lists in $dm"

Step '10. Evidence coverage heatmap of bcrypt.dll (also in every JSON report and the HTML page)'
& $qs --db $db --heatmap C:\Windows\System32\bcrypt.dll | Select-String -Pattern 'heatmap:|    (file|evidence|not read) '
python -I (Join-Path $root 'tools\check_heatmap.py') "$out\cg"

if (Test-Path $samples) {
    Step '11. Change impact: what changed between two builds? (mbedTLS RSA program vs ECC program)'
    New-Item -ItemType Directory -Force "$out\v1", "$out\v2" | Out-Null
    & $qs --db $db --call-graph --json-dir "$out\v1" "$samples\mbedtls-3.6.8-mbedtls_rsa-O2.exe" | Out-Null
    & $qs --db $db --call-graph --json-dir "$out\v2" "$samples\mbedtls-3.6.8-mbedtls_ecc-O2.exe" | Out-Null
    & $qs --compare (Get-ChildItem "$out\v1\*.json")[0].FullName (Get-ChildItem "$out\v2\*.json")[0].FullName --out "$out\impact.json"
    Write-Host "exit code: $LASTEXITCODE (1 = a finding was added, removed or changed)" -ForegroundColor Yellow
}

Step '12. Hostile input never crashes the controller: a file that is not a PE'
$junk = Join-Path $out 'not_a_pe.bin'
[IO.File]::WriteAllBytes($junk, [byte[]](1..64))
Scan @($junk)
Write-Host 'Exit 3: reported as UNSUPPORTED (NOT_PE), never treated as clean.'
Step '13. Everything in one folder and one HTML page (scripts\report.ps1)'
& (Join-Path $PSScriptRoot 'report.ps1') -Out "$out\html" C:\Windows\System32\certutil.exe C:\Windows\System32\crypt32.dll C:\Windows\System32\ncrypt.dll C:\Windows\System32\bcrypt.dll |
    Select-Object -Last 2
Write-Host "Opened $out\html\report.html (files, findings, heatmap, dependency map and chains)"
Write-Host "`nDemo done. Output in $out"
