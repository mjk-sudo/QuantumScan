# One-click demo: scans Windows crypto programs and DLLs, then opens the HTML report in Microsoft Edge.
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\scan_all.ps1            (default set)
#   powershell -ExecutionPolicy Bypass -File E:\QuantumScan\scripts\scan_all.ps1 C:\SomeFolder   (your own files/folders)
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Files)
$root = Split-Path -Parent $PSScriptRoot
if (-not $Files) {
    $s = "$env:SystemRoot\System32"
    $Files = 'certutil.exe', 'crypt32.dll', 'ncrypt.dll', 'bcrypt.dll', 'rsaenh.dll', 'dssenh.dll',
             'schannel.dll', 'cryptsp.dll', 'ncryptsslp.dll', 'kernel32.dll', 'notepad.exe' |
             ForEach-Object { Join-Path $s $_ } | Where-Object { Test-Path $_ }
}
$out = Join-Path 'E:\QuantumScan-reports' (Get-Date -Format 'yyyyMMdd-HHmmss')
& (Join-Path $PSScriptRoot 'report.ps1') @Files -Out $out -NoOpen
$html = Join-Path $out 'report.html'
if (Test-Path $html) {
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    if (Test-Path $edge) { Start-Process $edge "`"$html`"" } else { Start-Process $html }
    Write-Host "`nReport: $html"
}
