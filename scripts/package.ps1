# Build the portable zip (docs/RELEASE.md). The private key is never needed here.
#   Release:  scripts\package.ps1 -Pub D:\keys\quantumscan.pub -Signer NAME -Db D:\signed\m1.qsdb
#   Preview:  scripts\package.ps1 -DevPreview      (DEV-ONLY key; for testing, never publish)
param([string]$Pub, [string]$Signer, [string]$Db, [switch]$DevPreview)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($DevPreview -eq [bool]($Pub -or $Signer -or $Db)) { throw 'give either -DevPreview, or all of -Pub, -Signer and -Db' }
if (-not $DevPreview -and -not ($Pub -and $Signer -and $Db)) { throw '-Pub, -Signer and -Db are all needed' }
$b = Join-Path $root 'build\msvc-dist'
$defs = if ($DevPreview) { @('-DQS_EMBED_DEV_KEY=ON', '-DQS_RELEASE_PUB=', '-DQS_RELEASE_SIGNER=') }
        else { @('-DQS_EMBED_DEV_KEY=OFF', "-DQS_RELEASE_PUB=$((Resolve-Path $Pub).Path -replace '\\','/')", "-DQS_RELEASE_SIGNER=$Signer") }
$quoted = ($defs | ForEach-Object { "`"$_`"" }) -join ' '
if (-not $env:CMAKE_BUILD_PARALLEL_LEVEL) { $env:CMAKE_BUILD_PARALLEL_LEVEL = 2 }
cmd /c "`"$PSScriptRoot\build.cmd`" msvc-dist test $quoted"
if ($LASTEXITCODE -ne 0) { throw "msvc-dist build or tests failed ($LASTEXITCODE)" }
if ($DevPreview) { $Db = Join-Path $b 'm1.qsdb' }

# every DLL the programs import must be part of Windows itself (no Visual C++ runtime)
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -property installationPath
$dumpbin = (Get-ChildItem "$vs\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" | Select-Object -Last 1).FullName
$allowed = 'KERNEL32.dll', 'ADVAPI32.dll', 'SHELL32.dll', 'ole32.dll', 'bcrypt.dll'
foreach ($e in 'quantumscan.exe', 'qs-worker.exe') {
    $deps = @(& $dumpbin /nologo /dependents "$b\$e" | Where-Object { $_ -match '^\s+(\S+\.dll)\s*$' } | ForEach-Object { $_.Trim() })
    $extra = @($deps | Where-Object { $_ -notin $allowed })
    if (-not $deps.Count -or $extra.Count) { throw "$e imports unexpected DLLs: $($extra -join ', ')" }
    Write-Host "$e imports only: $($deps -join ', ')"
}

$ver = [regex]::Match([IO.File]::ReadAllText("$root\include\qs\version.h"), 'QS_VERSION_STRING "([^"]+)"').Groups[1].Value
$flavour = if ($DevPreview) { '-DEV-PREVIEW' } else { '' }
$name = "QuantumScan-$ver$flavour-win-x64"
$dist = Join-Path $root 'build\dist'
$stage = Join-Path $dist $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage } # our own staging folder, rebuilt every time
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item "$b\quantumscan.exe", "$b\qs-worker.exe", "$root\packaging\QuantumScan-Report.cmd", "$root\packaging\policy-example.json", "$root\CHANGELOG.md", "$root\SECURITY.md", "$root\THIRD_PARTY_NOTICES.txt" $stage
New-Item -ItemType Directory -Force "$stage\docs" | Out-Null
Copy-Item "$root\docs\USER_GUIDE.md", "$root\docs\CI.md", "$root\docs\INVENTORY.md", "$root\docs\ACCURACY.md" "$stage\docs"
if (Test-Path "$root\LICENSE.txt") { Copy-Item "$root\LICENSE.txt" $stage } elseif (-not $DevPreview) { throw 'LICENSE.txt is missing: the owner chooses a licence before a release' }
Copy-Item $Db "$stage\m1.qsdb"

# the packaged program itself must accept the packaged DB, from outside the build tree and without
# developer tools on PATH; bcrypt.dll is read as data
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("qs_pkg_" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
$old = $env:PATH
try {
    Copy-Item $stage "$tmp\app folder" -Recurse
    $env:PATH = "$env:SystemRoot\System32"
    $out = & "$tmp\app folder\quantumscan.exe" --state-dir $tmp --report-dir "$tmp\out" "$env:SystemRoot\System32\bcrypt.dll"
    $rc = $LASTEXITCODE
    if ($rc -ne 1 -or -not (Test-Path "$tmp\out\report.html")) { throw "packaged program check failed: exit $rc`n$($out -join "`n")" }
    $exp = [regex]::Match(($out -join "`n"), 'valid until (\d{4}-\d\d-\d\d)').Groups[1].Value
    if (-not $exp) { throw 'packaged program did not state the DB expiry' }
} finally { $env:PATH = $old; Remove-Item -Recurse -Force $tmp }

$readme = [IO.File]::ReadAllText("$root\packaging\README.txt").Replace('@VERSION@', $ver).Replace('@FLAVOUR@', $flavour).Replace('@EXPIRES@', $exp)
[IO.File]::WriteAllText("$stage\README.txt", $readme)
$sums = Get-ChildItem $stage -File -Recurse | Sort-Object FullName | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.FullName.Substring($stage.Length + 1))" }
[IO.File]::WriteAllText("$stage\SHA256SUMS.txt", ($sums -join "`r`n") + "`r`n")
$zip = "$dist\$name.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "`n$zip"
Write-Host "SHA-256 $((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower())   DB valid until $exp"
