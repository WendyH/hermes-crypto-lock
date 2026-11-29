# Hermes Crypto Lock — install vault-client on Windows.
#
#   .\install-client.ps1 -Version 1.0.1
#   .\install-client.ps1 -Version 1.0.1 -RegisterBroker
#   .\install-client.ps1 -SourceZip .\hermes-crypto-lock-1.0.1-x86_64-pc-windows-msvc.zip
#
# Run elevated for the default paths. The script is idempotent and never
# overwrites an existing vault.yaml.
[CmdletBinding()]
param(
    [string]$Version = $env:HCL_VERSION,
    [string]$Dest = (Join-Path $env:ProgramFiles "HermesCryptoLock"),
    [string]$ConfigDir = "C:\ProgramData\hermes",
    [string]$SourceZip = "",
    [switch]$NoPath,
    [switch]$RegisterBroker,
    [string]$TaskName = "HCL-LeaseBroker",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:HCL_REPO) { $env:HCL_REPO } else { "WendyH/hermes-crypto-lock" }
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = "1.0.1" }

function Write-Step([string]$Text) { Write-Host "==> $Text" }
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
$isAdmin = Test-Admin
if (-not $isAdmin -and (-not $NoPath -or $RegisterBroker -or $Dest -like "$env:ProgramFiles*")) {
    throw "Run this script from an elevated PowerShell prompt, or pass -Dest and -ConfigDir under your profile plus -NoPath."
}

$asset = "hermes-crypto-lock-$Version-x86_64-pc-windows-msvc.zip"
$work = Join-Path ([IO.Path]::GetTempPath()) ("hcl-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
    $zip = if ($SourceZip) { (Resolve-Path -LiteralPath $SourceZip).Path } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $token = if ($env:HCL_GITHUB_TOKEN) { $env:HCL_GITHUB_TOKEN } elseif ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } else { $env:GH_TOKEN }
        $base = "https://github.com/$Repo/releases/download/v$Version"
        $zipPath = Join-Path $work $asset
        $sumsPath = Join-Path $work "SHA256SUMS"
        Write-Step "downloading $asset"
        if ($token) {
            # Private repository: resolve asset ids through the API.
            $api = "https://api.github.com/repos/$Repo/releases/tags/v$Version"
            $release = Invoke-RestMethod -Uri $api -Headers @{ Authorization = "Bearer $token" }
            $download = {
                param($name, $target)
                $info = $release.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
                if (-not $info) { throw "release v$Version has no asset $name" }
                Invoke-WebRequest -UseBasicParsing `
                    -Uri "https://api.github.com/repos/$Repo/releases/assets/$($info.id)" `
                    -Headers @{ Authorization = "Bearer $token"; Accept = "application/octet-stream" } `
                    -OutFile $target
            }
            & $download $asset $zipPath
            & $download "SHA256SUMS" $sumsPath
        } else {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $zipPath
            Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sumsPath
        }

        $line = Select-String -LiteralPath $sumsPath -Pattern (" " + [regex]::Escape($asset) + "$") |
            Select-Object -First 1
        if (-not $line) { throw "SHA256SUMS has no entry for $asset" }
        $expected = ($line.Line -split "\s+")[0]
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
        if ($actual.ToLower() -ne $expected.ToLower()) { throw "checksum mismatch for $asset" }
        $zipPath
    }

    Write-Step "extracting"
    $expanded = Join-Path $work "expanded"
    Expand-Archive -LiteralPath $zip -DestinationPath $expanded -Force
    $client = Get-ChildItem -LiteralPath $expanded -Recurse -Filter "vault-client.exe" |
        Select-Object -First 1
    if (-not $client) { throw "vault-client.exe not found in the archive" }

    Write-Step "installing into $Dest"
    New-Item -ItemType Directory -Path $Dest -Force | Out-Null
    Copy-Item -LiteralPath $client.FullName -Destination (Join-Path $Dest "vault-client.exe") -Force

    New-Item -ItemType Directory -Path $ConfigDir -Force | Out-Null
    $configPath = Join-Path $ConfigDir "vault.yaml"
    if (-not (Test-Path -LiteralPath $configPath)) {
        $example = Get-ChildItem -LiteralPath $expanded -Recurse -Filter "vault.example.yaml" |
            Select-Object -First 1
        if ($example) {
            Copy-Item -LiteralPath $example.FullName -Destination $configPath
            Write-Step "wrote $configPath from the example - fill in server_url, auth_token and the pin"
        } else {
            Write-Warning "vault.example.yaml not found; create $configPath manually"
        }
    } else {
        Write-Step "keeping existing $configPath"
    }

    if ($isAdmin) {
        # Only the service account, Administrators and SYSTEM may read secrets.
        & icacls.exe $ConfigDir /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" `
            "$($env:USERNAME):(OI)(CI)R" | Out-Null
        & icacls.exe (Join-Path $Dest "vault-client.exe") /inheritance:r /grant:r `
            "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "$($env:USERNAME):(OI)(CI)RX" | Out-Null
    }

    if (-not $NoPath) {
        $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($machinePath -notlike "*$Dest*") {
            [Environment]::SetEnvironmentVariable("Path", "$machinePath;$Dest", "Machine")
            Write-Step "added $Dest to the machine PATH (open a new shell to pick it up)"
        }
    }

    if ($RegisterBroker) {
        if (-not $isAdmin) { throw "-RegisterBroker requires elevation" }
        Write-Step "registering scheduled task $TaskName"
        $action = New-ScheduledTaskAction -Execute (Join-Path $Dest "vault-client.exe") `
            -Argument "--broker --config `"$configPath`""
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME `
            -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero)
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings `
            -Description "Hermes Crypto Lock lease broker (vault-client --broker)" -Force | Out-Null
    }

    Write-Host ""
    Write-Host "Installed Hermes Crypto Lock client $Version."
    Write-Host "Next steps:"
    Write-Host "  1. Edit $configPath (server_url, client_id, auth_token, tls.pin_sha256)."
    Write-Host "  2. Check the one-shot flow: & '$Dest\vault-client.exe' --config '$configPath'"
    if ($RegisterBroker) {
        Write-Host "  3. Start the broker: Start-ScheduledTask -TaskName '$TaskName'"
    } else {
        Write-Host "  3. Install the broker task: .\install-client.ps1 -RegisterBroker"
    }
    Write-Host "Full guide: https://github.com/$Repo/blob/main/deploy/INSTALL.md"
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
