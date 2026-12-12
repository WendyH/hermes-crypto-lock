# Hermes Crypto Lock 2.0 - install the single `hcl` binary and onboard a client.
#
#   .\install-hcl.ps1 -JoinUri "hcl://enroll/..."
#   .\install-hcl.ps1 -ServerUrl https://host:9443 -Pin ... -ClientId ...
#
# The script is per-user: it writes under %LOCALAPPDATA%\HCL and installs a
# per-user scheduled task for the broker. No administrator rights are needed.
# Secrets never go through the command line except the join URI / pin, which the
# caller already has; the token is written to client.toml by `hcl` itself.
[CmdletBinding()]
param(
    [string]$Version = $env:HCL_VERSION,
    [string]$Dest = (Join-Path $env:LOCALAPPDATA "HCL\bin"),
    [string]$ConfigDir = (Join-Path $env:LOCALAPPDATA "HCL"),
    [string]$SourceZip = $env:HCL_SOURCE_ZIP,
    [string]$JoinUri = $env:HCL_JOIN_URI,
    [string]$ServerUrl = $env:HCL_SERVER_URL,
    [string]$Pin = $env:HCL_PIN,
    [string]$ClientId = $env:HCL_CLIENT_ID,
    [string]$CaFile = $env:HCL_CA_FILE,
    [string]$HermesHome = $(if ($env:HERMES_HOME) { $env:HERMES_HOME } else { Join-Path $env:LOCALAPPDATA "hermes" }),
    [switch]$SkipJoin,
    [switch]$SkipHermes,
    [switch]$NoBroker,
    [switch]$NoPath,
    [switch]$Force,
    # Seconds to wait for the Telegram approval before the provider block is
    # written; 0 keeps the former "write it later by hand" behaviour.
    [int]$WaitSeconds = 300
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:HCL_REPO) { $env:HCL_REPO } else { "WendyH/hermes-crypto-lock" }
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = "2.0.0" }
$ConfigPath = Join-Path $ConfigDir "client.toml"
$HclExe = Join-Path $Dest "hcl.exe"

function Write-Step([string]$Text) { Write-Host "==> $Text" }
function Fail([string]$Text) { throw $Text }

function Test-Pin([string]$Value) {
    return ($Value -match '^[A-Za-z0-9_-]{43}=?$')
}
function Test-ClientId([string]$Value) {
    return ($Value -match '^[a-z0-9][a-z0-9._-]{2,63}$')
}

function Install-Binary {
    if ($SourceZip) {
        if (-not (Test-Path -LiteralPath $SourceZip)) { Fail "SourceZip not found: $SourceZip" }
        $zipPath = (Resolve-Path -LiteralPath $SourceZip).Path
    } else {
        $asset = "hermes-crypto-lock-$Version-x86_64-pc-windows-msvc.zip"
        $work = Join-Path ([IO.Path]::GetTempPath()) ("hcl-install-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $zipPath = Join-Path $work $asset
        $sumsPath = Join-Path $work "SHA256SUMS"
        $base = "https://github.com/$Repo/releases/download/v$Version"
        Write-Step "downloading $asset"
        Invoke-WebRequest -Uri "$base/$asset" -OutFile $zipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sumsPath) {
            $parts = $line -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[1].Trim().TrimStart('*') -eq $asset) {
                $expected = $parts[0].ToLowerInvariant()
            }
        }
        if (-not $expected) { Fail "SHA256SUMS has no entry for $asset" }
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { Fail "checksum mismatch for $asset" }
    }

    $expanded = Join-Path ([IO.Path]::GetTempPath()) ("hcl-expand-" + [Guid]::NewGuid().ToString("N"))
    Expand-Archive -LiteralPath $zipPath -DestinationPath $expanded -Force
    $found = Get-ChildItem -LiteralPath $expanded -Recurse -Filter "hcl.exe" | Select-Object -First 1
    if (-not $found) { Fail "the archive does not contain hcl.exe" }
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    Copy-Item -LiteralPath $found.FullName -Destination $HclExe -Force
    Write-Step "installed $HclExe"
}

function Add-ToUserPath {
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($current) { $parts = $current -split ';' | Where-Object { $_ } }
    if ($parts -notcontains $Dest) {
        $parts += $Dest
        [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
        Write-Step "added $Dest to the user PATH (open a new terminal to use it)"
    }
    if (($env:Path -split ';') -notcontains $Dest) { $env:Path = "$Dest;$env:Path" }
}

function Invoke-Hcl {
    param([string[]]$Arguments)
    & $HclExe @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "hcl exited with $LASTEXITCODE" }
}

Install-Binary
if (-not $NoPath) { Add-ToUserPath }
& $HclExe --version

# All onboarding steps live in `hcl install` (join, broker autostart, Hermes
# providers). Keeping them in this script is what let the two drift apart: the
# script kept calling `--token --route` long after the CLI renamed it.
#
# The binary itself is copied by the CLI too (`--install-self`, honouring
# `HCL_INSTALL_BIN`), so there is exactly one implementation of "put hcl where
# the autostart and key_cmd expect it" instead of two that disagree.
$env:HCL_INSTALL_BIN = $HclExe
$installArgs = @("install", "--install-self")
if ($NoPath) { $installArgs += "--no-path" }
if (-not $SkipJoin) {
    if ($JoinUri) {
        $installArgs += @("--join", $JoinUri)
    } elseif ($ServerUrl) {
        if (-not (Test-Pin $Pin)) { Fail "-Pin is required (43 base64url characters)" }
        if (-not (Test-ClientId $ClientId)) { Fail "-ClientId is required, e.g. hcl-win-prod-02" }
        if (-not $CaFile) { Fail "-CaFile is required for the self-signed server" }
        if (-not (Test-Path -LiteralPath $CaFile)) { Fail "CaFile not found: $CaFile" }
        $installArgs += @("--server", $ServerUrl, "--pin", $Pin, "--client-id", $ClientId, "--ca", $CaFile)
    } else {
        Fail "pass -JoinUri, or -ServerUrl with -Pin, -ClientId and -CaFile"
    }
}
if ($Force) { $installArgs += "--force" }
if ($SkipJoin) { $installArgs += "--skip-join" }
if ($NoBroker) { $installArgs += "--no-broker" }
if ($SkipHermes) { $installArgs += "--skip-hermes" }
if ($HermesHome) { $installArgs += @("--hermes-home", $HermesHome) }
$installArgs += @("--wait", "$WaitSeconds")

# -SkipJoin installs only the binary: with no client.toml there is nothing to
# keep, and `hcl install --skip-join` rightly refuses. The documented meaning of
# the flag is "only install the binary", so stop here when the config is absent.
if ($SkipJoin -and -not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Step "no config at $ConfigPath; -SkipJoin installs only the binary"
    & $HclExe --version
    exit 0
}

Write-Step "running: hcl install"
& $HclExe --config $ConfigPath @installArgs
if ($LASTEXITCODE -ne 0) {
    Fail "hcl install exited with $LASTEXITCODE"
}

Write-Host ""
Write-Host "Done. Next:"
Write-Host "  hcl status"
Write-Host "  hcl token"
if ($SkipHermes -or $NoBroker) {
    Write-Host "  hcl write-hermes-config   # add the HCL models to Hermes"
}
