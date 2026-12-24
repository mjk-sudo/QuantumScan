# T10 fuzz campaign runner (build first: scripts\build.cmd msvc-fuzz).
#   powershell -File scripts\fuzz.ps1 [-Seconds 1800] [-Harness fuzz_pe,fuzz_db,fuzz_worker_proto,fuzz_der,fuzz_cbom,fuzz_x86,fuzz_upx,fuzz_emu,fuzz_gate,fuzz_inventory,fuzz_zip]
# Runs the harnesses in parallel, each with its own growing corpus (build\msvc-fuzz\WORK\corpus\H),
# seed corpus (build\msvc-fuzz\seeds\*) and crash folder (build\msvc-fuzz\WORK\artifacts\H\).
# Logs go to build\msvc-fuzz\WORK\logs\H.log. Exit 0 only if every harness finished with no crash.
param([int]$Seconds = 1800, [string[]]$Harness = @('fuzz_pe', 'fuzz_db', 'fuzz_worker_proto', 'fuzz_der', 'fuzz_cbom', 'fuzz_x86', 'fuzz_upx', 'fuzz_emu', 'fuzz_gate', 'fuzz_inventory', 'fuzz_zip'),
      [string]$Work = 'campaign') # subfolder for corpus / artifacts / logs (CI uses 'smoke')
$ErrorActionPreference = 'Stop'
# with powershell -File, '-Harness a,b' arrives as ONE string: split it here
$Harness = @($Harness | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$root = Split-Path -Parent $PSScriptRoot
$b = Join-Path $root 'build\msvc-fuzz'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -property installationPath
$ver = (Get-Content "$vs\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt").Trim()
$env:PATH = "$vs\VC\Tools\MSVC\$ver\bin\Hostx64\x64;$env:PATH" # ASan / libFuzzer runtime DLLs
$seed = @{ fuzz_pe = 'pe'; fuzz_db = 'db'; fuzz_worker_proto = 'proto'; fuzz_der = 'der'; fuzz_cbom = 'cbom'; fuzz_x86 = 'x86'; fuzz_upx = 'upx'; fuzz_emu = 'emu'; fuzz_gate = 'gate'; fuzz_inventory = 'inventory'; fuzz_zip = 'zip' }
$maxlen = @{ fuzz_pe = 65536; fuzz_db = 16384; fuzz_worker_proto = 65536; fuzz_der = 65536; fuzz_cbom = 65536; fuzz_x86 = 4096; fuzz_upx = 65536; fuzz_emu = 16384; fuzz_gate = 65536; fuzz_inventory = 65536; fuzz_zip = 16384 }
$w = Join-Path $b $Work
New-Item -ItemType Directory -Force "$w\logs" | Out-Null
$procs = @()
foreach ($h in $Harness) {
    $corpus = "$w\corpus\$h"; $art = "$w\artifacts\$h\"
    New-Item -ItemType Directory -Force $corpus, $art | Out-Null
    $fargs = @("-max_total_time=$Seconds", "-max_len=$($maxlen[$h])", '-timeout=20', '-rss_limit_mb=4096',
        '-print_final_stats=1', "-artifact_prefix=$art", $corpus, "$b\seeds\$($seed[$h])")
    $procs += Start-Process -FilePath "$b\$h.exe" -ArgumentList $fargs -NoNewWindow -PassThru `
        -RedirectStandardError "$w\logs\$h.log" -RedirectStandardOutput "$w\logs\$h.out"
}
$procs | Wait-Process
$bad = 0
foreach ($i in 0..($procs.Count - 1)) {
    $h = $Harness[$i]; $p = $procs[$i]
    $crashes = @(Get-ChildItem "$w\artifacts\$h" -File -ErrorAction SilentlyContinue)
    $last = Select-String -Path "$w\logs\$h.log" -Pattern '^#\d+\s+(DONE|pulse|NEW|REDUCE)' | Select-Object -Last 1
    $stats = Select-String -Path "$w\logs\$h.log" -Pattern '^stat::' | ForEach-Object { $_.Line.Trim() }
    Write-Output "$h exit=$($p.ExitCode) crashes=$($crashes.Count) last: $($last.Line)"
    $stats | ForEach-Object { Write-Output "    $_" }
    if ($p.ExitCode -ne 0 -or $crashes.Count -gt 0) { $bad++ }
}
exit $bad
