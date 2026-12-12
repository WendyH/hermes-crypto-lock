# Offline smoke test for install-hcl.ps1: extraction, destination, -SkipJoin.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File deploy/tests/install-hcl.test.ps1
#
# No network, no approval, no Hermes. Build hcl first (cargo build --release -p hcl).
[CmdletBinding()]
param([string]$Repo)

$ErrorActionPreference = "Stop"
if (-not $Repo) {
    $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path }
    $Repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $scriptPath))
}
$repo = (Resolve-Path -LiteralPath $Repo).Path
$exe = Join-Path $repo "target\release\hcl.exe"
if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $repo "target\debug\hcl.exe" }
if (-not (Test-Path -LiteralPath $exe)) { throw "hcl.exe is missing; run cargo build -p hcl first" }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("hcl-inst-" + [Guid]::NewGuid().ToString("N"))
try {
    $pkg = Join-Path $tmp "pkg\bin"
    New-Item -ItemType Directory -Path $pkg -Force | Out-Null
    Copy-Item -LiteralPath $exe -Destination (Join-Path $pkg "hcl.exe")
    $zip = Join-Path $tmp "hermes-crypto-lock-test-x86_64-pc-windows-msvc.zip"
    Compress-Archive -Path (Join-Path $tmp "pkg\*") -DestinationPath $zip

    $dest = Join-Path $tmp "dest"
    $cfg = Join-Path $tmp "cfg"
    $out = & (Join-Path $repo "deploy\install-hcl.ps1") `
        -SourceZip $zip -Dest $dest -ConfigDir $cfg -SkipJoin -NoBroker -NoPath -SkipHermes 2>&1
    $text = $out -join "`n"
    Write-Host $text

    if ($LASTEXITCODE -ne 0) { throw "install-hcl.ps1 exited with $LASTEXITCODE" }
    if (-not (Test-Path -LiteralPath (Join-Path $dest "hcl.exe"))) { throw "hcl.exe was not installed" }
    if ($text -notmatch 'hcl \d+\.\d+\.\d+') { throw "the installer did not print the hcl version" }
    if (Test-Path -LiteralPath (Join-Path $cfg "client.toml")) { throw "-SkipJoin created a client config" }

    Write-Host "install-hcl.ps1 smoke test: ok"
}
finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -Recurse -Force -LiteralPath $tmp }
}
