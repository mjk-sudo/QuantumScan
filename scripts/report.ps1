# Scan files or folders with the Debug build, write every output into one folder, open the HTML page.
#
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\report.ps1 FILE-OR-FOLDER... [-Recurse] [-Out DIR] [-NoOpen]
#
# A folder stands for the .exe, .dll and .sys files in it (with -Recurse, also in its subfolders).
# Files are only read, never run. The work is done by quantumscan --report-dir; this adds console.txt.
#
# Output (DIR defaults to E:\QuantumScan-reports\<date-time>):
#   report.html          everything below in one offline page (opens when done)
#   console.txt          the terminal output, with the heatmap and dependency chains
#   json\*.json          one report per file (findings, evidence, call graph, heatmap)
#   cbom\*.cdx.json      one CycloneDX 1.6 CBOM per file
#   dependency-map.json  imports between the files and the chains that reach crypto
param([Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)][string[]]$Files, [string]$Out, [switch]$NoOpen, [switch]$Recurse)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'build\msvc-debug'
$qs = Join-Path $bin 'quantumscan.exe'
if (-not (Test-Path $qs)) { Write-Host "Build first: scripts\build.cmd msvc-debug"; exit 1 }
if (-not $Out) { $Out = Join-Path 'E:\QuantumScan-reports' (Get-Date -Format 'yyyyMMdd-HHmmss') }
New-Item -ItemType Directory -Force $Out | Out-Null
$paths = @(foreach ($f in $Files) {
    $item = Get-Item -LiteralPath $f
    if ($item.PSIsContainer -and -not $Recurse) {
        Get-ChildItem -LiteralPath $item.FullName -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.exe', '.dll', '.sys' } | ForEach-Object { $_.FullName }
    } else { $item.FullName }
})
if (-not $paths.Count) { Write-Host "No .exe, .dll or .sys files found."; exit 64 }
if (($paths | Measure-Object Length -Sum).Sum + 3 * $paths.Count -gt 30000) {
    Write-Host "Too many files for one command line: use -Recurse with the folder."; exit 64
}
$rec = if ($Recurse) { @('--recurse') } else { @() }
# Write-Host shows each line as it comes; Out-File keeps console.txt UTF-8 (Tee-Object writes UTF-16 in PowerShell 5.1)
& $qs --db (Join-Path $bin 'm1.qsdb') --heatmap @rec --report-dir $Out @paths |
    ForEach-Object { Write-Host $_; $_ } | Out-File -FilePath "$Out\console.txt" -Encoding utf8
$code = $LASTEXITCODE
Write-Host "`nexit code $code. Reports in $Out" -ForegroundColor Yellow
if (-not $NoOpen -and (Test-Path "$Out\report.html")) { Start-Process "$Out\report.html" }
exit $code
