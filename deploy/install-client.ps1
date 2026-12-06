# Hermes Crypto Lock - install vault-client, broker and Hermes secret source on Windows.
#
#   .\install-client.ps1 -Version 1.2.1
#   .\install-client.ps1 -Version 1.2.1 -RegisterBroker
#   .\install-client.ps1 -SourceZip .\hermes-crypto-lock-1.2.1-x86_64-pc-windows-msvc.zip
#
# Run elevated for the default paths. The script is idempotent, never overwrites
# an existing vault.yaml and installs the Hermes plugin unless -SkipHermesPlugin
# is passed. Use -HermesHome to target a different Hermes profile.
[CmdletBinding()]
param(
    [string]$Version = $env:HCL_VERSION,
    [string]$Dest = (Join-Path $env:ProgramFiles "HermesCryptoLock"),
    [string]$ConfigDir = "C:\ProgramData\hermes",
    [string]$SourceZip = "",
    [switch]$NoPath,
    [switch]$RegisterBroker,
    [string]$TaskName = "HCL-LeaseBroker",
    [switch]$Force,
    [switch]$SkipHermesPlugin,
    [switch]$SkipHermesConfig,
    [string]$HermesHome = (Join-Path $env:LOCALAPPDATA "Hermes"),
    [string]$ClientId = $env:HCL_CLIENT_ID,
    [string]$ServerUrl = $env:HCL_SERVER_URL,
    [string]$AuthToken = $env:HCL_AUTH_TOKEN,
    [string]$Pin = $env:HCL_PIN,
    [string]$BrokerSocket = $env:HCL_BROKER_SOCKET,
    [string]$CaFile = $env:HCL_CA_FILE,
    # With a fresh config and no parameters the installer asks three questions
    # instead of leaving placeholders for the user to edit by hand.
    [switch]$NoPrompt
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:HCL_REPO) { $env:HCL_REPO } else { "WendyH/hermes-crypto-lock" }
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = "1.2.1" }

function Write-Step([string]$Text) { Write-Host "==> $Text" }
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Write-NoBom([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}
function Get-CurrentUser {
    # $env:USERNAME can be wrong under Scheduled Tasks/SYSTEM; whoami is authoritative.
    return (whoami).Trim()
}

$helpers = Join-Path $PSScriptRoot "install-helpers.ps1"
if (-not (Test-Path -LiteralPath $helpers)) {
    throw "install-helpers.ps1 is missing next to install-client.ps1. Download both files from the same GitHub release."
}
. $helpers

function Read-Secret([string]$Prompt) {
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    return [System.Net.NetworkCredential]::new('', $secure).Password
}
function Test-ServerUrl([string]$Value) {
    return ($Value -match '^https://[^\s/]+(:\d+)?/?$')
}
function Test-ClientId([string]$Value) {
    return ($Value -match '^[a-z0-9][a-z0-9_-]{2,63}$')
}
function Test-ApiToken([string]$Value) {
    return ($Value -match '^hcl_v1_[A-Za-z0-9_-]{20,}$')
}
function Test-Pin([string]$Value) {
    return ($Value -match '^[A-Za-z0-9_-]{43}=?$')
}

$isAdmin = Test-Admin
if (-not $isAdmin -and (-not $NoPath -or $RegisterBroker -or $Dest -like "$env:ProgramFiles*")) {
    throw "Run this script from an elevated PowerShell prompt, or pass -NoPath plus a -Dest under your profile and omit -RegisterBroker."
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

    # First-run wizard. Nothing is prompted when vault.yaml already exists or
    # when every value came from parameters/environment (unattended install).
    if (-not (Test-Path -LiteralPath $configPath) -and -not $NoPrompt) {
        Write-Host ""
        Write-Host "Hermes Crypto Lock - first-time client setup"
        Write-Host "Ask your server admin for these values (see docs/admin/install.md)."
        Write-Host ""

        while (-not (Test-ServerUrl $ServerUrl)) {
            $ServerUrl = (Read-Host 'HTTPS server URL (https://vault.example.com:8443)').Trim()
            if (-not (Test-ServerUrl $ServerUrl)) { Write-Warning 'Expected an HTTPS URL like https://host:port' }
        }
        while (-not (Test-ClientId $ClientId)) {
            $ClientId = (Read-Host 'Client id (client_id, lowercase)').Trim()
            if (-not (Test-ClientId $ClientId)) { Write-Warning 'Use 3..64 chars: a-z, 0-9, -, _; start with a letter or digit' }
        }
        while (-not (Test-ApiToken $AuthToken)) {
            $AuthToken = Read-Secret 'Client token (hcl_v1_..., input hidden)'
            if (-not (Test-ApiToken $AuthToken)) { Write-Warning 'The token must start with hcl_v1_' }
        }
        while (-not (Test-Pin $Pin)) {
            $Pin = (Read-Host 'SPKI SHA-256 pin (43 base64url chars)').Trim()
            if (-not (Test-Pin $Pin)) { Write-Warning 'Expected 43 base64url characters' }
        }
        if ([string]::IsNullOrWhiteSpace($CaFile)) {
            $answer = (Read-Host 'Private CA certificate? [y/N]').Trim()
            if ($answer -match '^(y|yes)$') { $CaFile = (Read-Host 'Path to the CA file').Trim() }
        }
        if ($isAdmin -and -not $RegisterBroker) {
            $answer = (Read-Host 'Register the broker as a Windows task? [Y/n]').Trim()
            if ($answer -notmatch '^(n|no)$') { $RegisterBroker = $true }
        }
        Write-Host ""
    }

    # The Hermes plugin must use the very same pipe the broker binds. An
    # existing vault.yaml wins over the built-in default; an explicit
    # -BrokerSocket wins over both.
    $socket = $BrokerSocket
    if ([string]::IsNullOrWhiteSpace($socket)) { $socket = Get-VaultBrokerSocket -Path $configPath }
    if ([string]::IsNullOrWhiteSpace($socket) -and -not [string]::IsNullOrWhiteSpace($ClientId)) {
        $socket = "\\.\pipe\hcl-$ClientId"
    }
    if ([string]::IsNullOrWhiteSpace($socket)) { $socket = '\\.\pipe\hcl-hermes' }

    if (-not (Test-Path -LiteralPath $configPath)) {
        $example = Get-ChildItem -LiteralPath $expanded -Recurse -Filter "vault.example.yaml" |
            Select-Object -First 1
        if (-not $example) { throw "vault.example.yaml not found in the archive" }
        $text = [System.IO.File]::ReadAllText($example.FullName)
        if ($ServerUrl) { $text = $text.Replace('https://vault.example.com:8443', $ServerUrl) }
        if ($ClientId) { $text = $text.Replace('hermes-win-prod-01', $ClientId) }
        if ($AuthToken) { $text = $text.Replace('hcl_v1_REPLACE_WITH_43_CHARS', $AuthToken) }
        if ($Pin) { $text = $text.Replace('REPLACE_WITH_BASE64URL_SHA256_OF_SPKI', $Pin) }
        if ($CaFile) {
            $escapedCa = $CaFile.Replace("'", "''")
            $text = [regex]::Replace($text, '(?m)^(\s*)#\s*ca_file:\s*.*$',
                { param($m) $m.Groups[1].Value + "ca_file: '" + $escapedCa + "'" })
            $text = $text -replace 'verify_platform_roots:\s*true', 'verify_platform_roots: false'
        }
        $socketYaml = "'" + $socket.Replace("'", "''") + "'"
        $text = [regex]::Replace(
            $text,
            "(?m)^(\s*socket:\s*).*$",
            ('${1}' + $socketYaml.Replace('$', '$$'))
        )
        Write-NoBom $configPath $text
        Write-Step "wrote $configPath from the example - fill in any remaining placeholders"
    } else {
        Write-Step "keeping existing $configPath"
    }

    $account = Get-CurrentUser
    if ($isAdmin) {
        # Only the broker account, Administrators and SYSTEM may read secrets.
        & icacls.exe $ConfigDir /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" `
            "${account}:(OI)(CI)R" | Out-Null
        & icacls.exe (Join-Path $Dest "vault-client.exe") /inheritance:r /grant:r `
            "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "${account}:(OI)(CI)RX" | Out-Null
    }

    if (-not $NoPath) {
        $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
        if ($machinePath -notlike "*$Dest*") {
            [Environment]::SetEnvironmentVariable("Path", "$machinePath;$Dest", "Machine")
            Write-Step "added $Dest to the machine PATH (open a new shell to pick it up)"
        }
    }

    if ($RegisterBroker) {
        Write-Step "registering scheduled task $TaskName for $account"
        $action = New-ScheduledTaskAction -Execute (Join-Path $Dest "vault-client.exe") `
            -Argument "--broker --config `"$configPath`""
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
            -ExecutionTimeLimit ([TimeSpan]::Zero)
        if ($Force -and (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
        try {
            $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType S4U -RunLevel Limited
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
                -Principal $principal -Settings $settings `
                -Description "Hermes Crypto Lock lease broker (vault-client --broker)" -Force | Out-Null
        } catch {
            Write-Warning "S4U logon failed ($($_.Exception.Message)); falling back to Interactive."
            $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
            Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
                -Principal $principal -Settings $settings `
                -Description "Hermes Crypto Lock lease broker (vault-client --broker)" -Force | Out-Null
        }
    }

    # Hermes secret-source plugin: copy `hcl/` into <HERMES_HOME>/plugins/hcl.
    if (-not $SkipHermesPlugin) {
        $pluginSource = Get-ChildItem -LiteralPath $expanded -Recurse -Directory -Filter "hcl" |
            Where-Object { $_.FullName -match 'integrations[\\/]hermes[\\/]hcl$' } |
            Select-Object -First 1
        if ($pluginSource) {
            $pluginDest = Join-Path $HermesHome "plugins\hcl"
            New-Item -ItemType Directory -Path $pluginDest -Force | Out-Null
            # -LiteralPath does not expand wildcards: enumerate the directory so
            # an existing plugin folder is updated instead of staying empty.
            Get-ChildItem -LiteralPath $pluginSource.FullName -Force |
                Copy-Item -Destination $pluginDest -Recurse -Force
            Write-Step "installed Hermes secret-source plugin into $pluginDest"

            if (-not $SkipHermesConfig) {
                $hermesConfig = Join-Path $HermesHome "config.yaml"
                if (Test-Path -LiteralPath $hermesConfig) {
                    Copy-Item -LiteralPath $hermesConfig -Destination "$hermesConfig.bak-hcl-$(Get-Date -Format yyyyMMddHHmmss)" -Force
                    $yaml = [System.IO.File]::ReadAllText($hermesConfig)
                    if ($yaml -notmatch '(?m)^\s*hcl\s*$') {
                        if ($yaml -match '(?m)^plugins:\r?\n\s*enabled:\r?\n((?:\s+-\s+.*\r?\n)*)') {
                            $list = $Matches[1]
                            if ($list -notmatch '(?m)^\s+-\s+hcl\s*$') {
                                $itemIndent = ([regex]::Match($list, '(?m)^(\s+)-')).Groups[1].Value
                                if (-not $itemIndent) { $itemIndent = '    ' }
                                $yaml = [regex]::Replace(
                                    $yaml,
                                    '(?m)^plugins:\r?\n\s*enabled:\r?\n((?:\s+-\s+.*\r?\n)*)',
                                    { param($m) $m.Value + $itemIndent + '- hcl' + "`n" }
                                )
                            }
                        } else {
                            $yaml += "`nplugins:`n  enabled:`n    - hcl`n"
                        }
                    }
                    if ($yaml -notmatch '(?m)^secrets:\s*$') {
                        $yaml += "`nsecrets:`n  hcl:`n    enabled: true`n    socket: '$socket'`n"
                    } elseif ($yaml -notmatch '(?m)^\s{2}hcl:\s*$') {
                        $yaml = [regex]::Replace(
                            $yaml,
                            '(?m)^secrets:\s*$',
                            { param($m) $m.Value + "`n  hcl:`n    enabled: true`n    socket: '$socket'" }
                        )
                    }
                    # Keep an already-enabled block pointing at the real broker,
                    # not at the built-in default pipe.
                    $yaml = Set-HermesHclSocket -Yaml $yaml -Socket $socket
                    Write-NoBom $hermesConfig $yaml
                    Write-Step "enabled secrets.hcl and synced broker socket in $hermesConfig (backup saved)"
                } else {
                    Write-Warning "$hermesConfig not found; enable plugins.hcl and secrets.hcl manually."
                }
            }
        } else {
            Write-Warning "Hermes plugin source not found in the archive; install integrations/hermes/hcl manually."
        }
    }

    Write-Host ""
    Write-Host "Installed Hermes Crypto Lock client $Version."
    Write-Host "Next steps:"
    Write-Host "  1. Edit $configPath (server_url, client_id, auth_token, tls.pin_sha256) if placeholders remain."
    Write-Host "  2. Check the one-shot flow: & '$Dest\vault-client.exe' --config '$configPath'"
    if ($RegisterBroker) {
        Write-Host "  3. Start the broker: Start-ScheduledTask -TaskName '$TaskName'"
    } else {
        Write-Host "  3. Install the broker task: .\install-client.ps1 -RegisterBroker"
    }
    Write-Host "Full guide: https://github.com/$Repo/blob/main/docs/admin/install.md"
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
