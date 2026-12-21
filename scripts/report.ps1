# Scan files and write every output into one folder, plus one HTML report to open.
#
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\report.ps1 FILE-OR-FOLDER... [-Recurse] [-Out DIR] [-NoOpen]
#
# A folder stands for the .exe, .dll and .sys files in it (with -Recurse, also in its subfolders).
# Files are only read, never run.
#
# Output (DIR defaults to E:\QuantumScan-reports\<date-time>):
#   report.html          everything below in one offline page (opens when done)
#   console.txt          the terminal output, with the heatmap and dependency chains
#   json\*.json          one report per file (findings, evidence, call graph, heatmap)
#   cbom\*.cdx.json      one CycloneDX 1.6 CBOM per file
#   dependency-map.json  imports between the files and the chains that reach crypto
# Needs the Debug build (scripts\build.cmd msvc-debug) and Python 3.
param([Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)][string[]]$Files, [string]$Out, [switch]$NoOpen, [switch]$Recurse)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'build\msvc-debug'
$qs = Join-Path $bin 'quantumscan.exe'
if (-not (Test-Path $qs)) { Write-Host "Build first: scripts\build.cmd msvc-debug"; exit 1 }
if (-not $Out) { $Out = Join-Path 'E:\QuantumScan-reports' (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force "$Out\json", "$Out\cbom" | Out-Null
$paths = @(foreach ($f in $Files) {
    $item = Get-Item -LiteralPath $f
    if ($item.PSIsContainer) {
        Get-ChildItem -LiteralPath $item.FullName -File -Recurse:$Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.exe', '.dll', '.sys' } | ForEach-Object { $_.FullName }
    } else { $item.FullName }
})
if (-not $paths.Count) { Write-Host "No .exe, .dll or .sys files found."; exit 64 }
Write-Host "$($paths.Count) file(s) to scan"
# Windows limits a command line to 32767 characters: scan in batches that fit. The dependency map
# links only files scanned in the same run, so it is written only when everything fits in one batch.
$batches = @(); $cur = @(); $len = 0
foreach ($p in $paths) {
    if ($cur.Count -and $len + $p.Length + 3 -gt 30000) { $batches += , $cur; $cur = @(); $len = 0 }
    $cur += $p; $len += $p.Length + 3
}
$batches += , $cur
$code = 0
for ($k = 0; $k -lt $batches.Count; $k++) {
    $dep = if ($batches.Count -eq 1) { @('--dep-map', "$Out\dependency-map.json") } else { @() }
    New-Item -ItemType Directory -Force "$Out\json\$k" | Out-Null
    # Write-Host shows each line as it comes; Out-File keeps console.txt UTF-8 (Tee-Object writes UTF-16 in PowerShell 5.1)
    & $qs --db (Join-Path $bin 'm1.qsdb') --call-graph --heatmap --json-dir "$Out\json\$k" --cbom-dir "$Out\cbom" `
        @dep @($batches[$k]) | ForEach-Object { Write-Host $_; $_ } | Out-File -FilePath "$Out\console.txt" -Append -Encoding utf8
    $code = [Math]::Max($code, $LASTEXITCODE)
}
if ($batches.Count -gt 1) { Write-Host "$($batches.Count) batches: no dependency map (it needs one run). Scan fewer files together for it." }
$docs = @(Get-ChildItem "$Out\json" -Directory | ForEach-Object { $_.FullName }) # folders, not files: keeps the command line short
if (Test-Path "$Out\dependency-map.json") { $docs += "$Out\dependency-map.json" }
python -I (Join-Path $root 'tools\make_html_report.py') "$Out\report.html" @docs
Write-Host "`nexit code $code. Reports in $Out" -ForegroundColor Yellow
if (-not $NoOpen) { Start-Process "$Out\report.html" }
exit $code
