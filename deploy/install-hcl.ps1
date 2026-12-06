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
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:HCL_REPO) { $env:HCL_REPO } else { "WendyH/hermes-crypto-lock" }
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = "2.0.0-alpha.1" }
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

if (-not $SkipJoin) {
    $hasConfig = Test-Path -LiteralPath $ConfigPath
    if ($hasConfig -and -not $Force) {
        Write-Step "$ConfigPath already exists; keeping it (pass -Force to replace)"
    } elseif ($JoinUri) {
        Write-Step "joining with the enrollment code"
        if ($Force) {
            Invoke-Hcl @("--config", $ConfigPath, "join", $JoinUri, "--force")
        } else {
            Invoke-Hcl @("--config", $ConfigPath, "join", $JoinUri)
        }
    } elseif ($ServerUrl) {
        if (-not (Test-Pin $Pin)) { Fail "-Pin is required (43 base64url characters)" }
        if (-not (Test-ClientId $ClientId)) { Fail "-ClientId is required, e.g. hcl-win-prod-02" }
        if (-not $CaFile) { Fail "-CaFile is required for the self-signed server" }
        if (-not (Test-Path -LiteralPath $CaFile)) { Fail "CaFile not found: $CaFile" }
        Write-Step "asking Telegram to approve $ClientId"
        Invoke-Hcl @("--config", $ConfigPath, "login", $ServerUrl,
            "--pin", $Pin, "--client", $ClientId, "--ca", $CaFile)
    } else {
        Fail "pass -JoinUri, or -ServerUrl with -Pin, -ClientId and -CaFile"
    }
}

if (-not $NoBroker) {
    Write-Step "installing the per-user broker task"
    Invoke-Hcl @("--config", $ConfigPath, "broker", "--install")
}

# The Hermes provider block is what makes the agent usable at all: without
# `providers.hcl-<route>` Hermes never talks to the proxy. `hcl` writes it from
# the server catalog, including the quoted `key_cmd` and `ssl_ca_cert` derived
# from the client's ca.pem — do not hand-write that block here, the quoting is
# load-bearing.
#
# This runs outside the broker block on purpose: it is safe to re-run once the
# lease is approved, and its failure must never fail the install.
if (-not $SkipHermes -and (Test-Path -LiteralPath $ConfigPath)) {
    $hermesConfig = Join-Path $HermesHome "config.yaml"
    if (-not (Test-Path -LiteralPath $hermesConfig)) {
        Write-Step "no Hermes config at $hermesConfig; skipping the provider block (pass -HermesHome to point at it)"
    } else {
        Write-Step "writing the HCL providers into $hermesConfig"
        # A broker that is still waiting for approval has no catalog yet. That
        # is normal right after install: report a warning and let the human
        # approve in Telegram, then re-run `hcl write-hermes-config`.
        $hclOut = try {
            & $HclExe --config $ConfigPath write-hermes-config --hermes-config $hermesConfig 2>&1
        } catch {
            "hcl write-hermes-config failed: $($_.Exception.Message)"
        }
        $hclOut | ForEach-Object { Write-Host "    $_" }
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "hcl write-hermes-config exited with $LASTEXITCODE; approve the broker in Telegram and run: `"$HclExe`" --config `"$ConfigPath`" write-hermes-config"
        }
    }
} elseif ($SkipHermes) {
    Write-Step "skipping the Hermes provider block (-SkipHermes)"
}

if (Test-Path -LiteralPath $ConfigPath) {
    Write-Step "running diagnostics"
    Invoke-Hcl @("--config", $ConfigPath, "doctor", "--json")
} else {
    Write-Step "no client config yet; skipping diagnostics"
}
Write-Host ""
Write-Host "Done. Next:"
Write-Host "  hcl status"
Write-Host "  hcl token"
if ($SkipHermes -or $NoBroker) {
    Write-Host "  hcl write-hermes-config   # add the HCL models to Hermes"
}
