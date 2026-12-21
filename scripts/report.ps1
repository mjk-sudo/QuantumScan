# Scan files and write every output into one folder, plus one HTML report to open.
#
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\report.ps1 FILE... [-Out DIR] [-NoOpen]
#
# Output (DIR defaults to E:\QuantumScan-reports\<date-time>):
#   report.html          everything below in one offline page (opens when done)
#   console.txt          the terminal output, with the heatmap and dependency chains
#   json\*.json          one report per file (findings, evidence, call graph, heatmap)
#   cbom\*.cdx.json      one CycloneDX 1.6 CBOM per file
#   dependency-map.json  imports between the files and the chains that reach crypto
# Needs the Debug build (scripts\build.cmd msvc-debug) and Python 3.
param([Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)][string[]]$Files, [string]$Out, [switch]$NoOpen)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'build\msvc-debug'
$qs = Join-Path $bin 'quantumscan.exe'
if (-not (Test-Path $qs)) { Write-Host "Build first: scripts\build.cmd msvc-debug"; exit 1 }
if (-not $Out) { $Out = Join-Path 'E:\QuantumScan-reports' (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force "$Out\json", "$Out\cbom" | Out-Null
$paths = @($Files | ForEach-Object { (Resolve-Path -LiteralPath $_).Path })
& $qs --db (Join-Path $bin 'm1.qsdb') --call-graph --heatmap --json-dir "$Out\json" --cbom-dir "$Out\cbom" `
    --dep-map "$Out\dependency-map.json" @paths | Tee-Object -FilePath "$Out\console.txt"
$code = $LASTEXITCODE
python -I (Join-Path $root 'tools\make_html_report.py') "$Out\report.html" "$Out\json" "$Out\dependency-map.json"
Write-Host "`nexit code $code. Reports in $Out" -ForegroundColor Yellow
if (-not $NoOpen) { Start-Process "$Out\report.html" }
exit $code
