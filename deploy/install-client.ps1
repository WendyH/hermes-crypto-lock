# Hermes Crypto Lock - install vault-client, broker and Hermes secret source on Windows.
#
# One-line bootstrap from an elevated PowerShell window (no files to pre-download):
#   powershell -ExecutionPolicy Bypass -Command "iwr -UseBasicParsing https://raw.githubusercontent.com/WendyH/hermes-crypto-lock/main/deploy/install-client.ps1 -OutFile $env:TEMP\hcl-install.ps1; & $env:TEMP\hcl-install.ps1"
#
# Or run the file directly:
#   .\install-client.ps1 -Version 1.2.2 -RegisterBroker
#   .\install-client.ps1 -SourceZip .\hermes-crypto-lock-1.2.2-x86_64-pc-windows-msvc.zip
#
# Run elevated for the default paths. The script is idempotent, never overwrites
# an existing vault.yaml and installs the Hermes plugin unless -SkipHermesPlugin
# is passed. Use -HermesHome to target a different Hermes profile.
#
# With a fresh config the wizard asks for server_url, client_id and the token,
# then AUTO-FETCHES the root CA and SPKI pin from the release assets (shown to
# you for confirmation) - no certificate files to copy by hand. After installing
# it starts the broker, waits for the Telegram approval and writes the Hermes
# model providers unless -SkipFirstRun is passed.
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
    [switch]$SkipFirstRun,
    [string]$HermesHome = (Join-Path $env:LOCALAPPDATA "Hermes"),
    [string]$ClientId = $env:HCL_CLIENT_ID,
    [string]$ServerUrl = $env:HCL_SERVER_URL,
    [string]$AuthToken = $env:HCL_AUTH_TOKEN,
    [string]$Pin = $env:HCL_PIN,
    [string]$BrokerSocket = $env:HCL_BROKER_SOCKET,
    [string]$CaFile = $env:HCL_CA_FILE,
    # With a fresh config and no parameters the installer asks questions
    # instead of leaving placeholders for the user to edit by hand.
    [switch]$NoPrompt
)

$ErrorActionPreference = "Stop"
$Repo = if ($env:HCL_REPO) { $env:HCL_REPO } else { "WendyH/hermes-crypto-lock" }
if ([string]::IsNullOrWhiteSpace($Version)) { $Version = "1.2.2" }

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

# --- helpers formerly in install-helpers.ps1 (self-contained now) -----------
function Get-VaultBrokerSocket {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $text = [System.IO.File]::ReadAllText($Path)

    # Only look inside the top-level `broker:` block, so a `socket:` key in
    # another section cannot be mistaken for the IPC endpoint.
    $broker = [regex]::Match(
        $text,
        '(?ms)^broker:\s*\r?\n((?:[ \t]+[^\r\n]*\r?\n|[ \t]*\r?\n)*)'
    )
    if (-not $broker.Success) { return $null }

    $socket = [regex]::Match(
        $broker.Groups[1].Value,
        '(?m)^\s*socket:\s*[''"]?([^''"\r\n]+)[''"]?'
    )
    if (-not $socket.Success) { return $null }

    $value = $socket.Groups[1].Value.Trim()
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    return $value
}

function Set-HermesHclSocket {
    param(
        [Parameter(Mandatory)][string]$Yaml,
        [Parameter(Mandatory)][string]$Socket
    )

    $newline = if ($Yaml.Contains("`r`n")) { "`r`n" } else { "`n" }
    $quoted = "'" + $Socket.Replace("'", "''") + "'"
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($line in ($Yaml -split '\r?\n')) { $lines.Add($line) }

    $inSecrets = $false
    $inHcl = $false
    $replaced = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\S') {
            $inSecrets = $line -match '^secrets:\s*$'
            $inHcl = $false
            continue
        }
        if ($inSecrets -and $line -match '^\s{2}hcl:\s*$') {
            $inHcl = $true
            continue
        }
        if ($inHcl -and $line -match '^\s{2}\S') { $inHcl = $false }
        if ($inHcl -and $line -match '^(\s{4}socket:\s*).*$') {
            $lines[$i] = $Matches[1] + $quoted
            $replaced = $true
        }
    }

    if (-not $replaced) {
        $insertAt = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^\s{2}hcl:\s*$') { $insertAt = $i + 1; break }
        }
        if ($insertAt -lt 0) { throw 'secrets.hcl block is missing' }
        $lines.Insert($insertAt, "    socket: $quoted")
    }

    return ($lines -join $newline)
}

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

# --- GitHub release metadata -------------------------------------------------
$script:GhToken = if ($env:HCL_GITHUB_TOKEN) { $env:HCL_GITHUB_TOKEN } `
                  elseif ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } `
                  else { $env:GH_TOKEN }
$Api = "https://api.github.com/repos/$Repo"
$script:ReleaseInfo = $null

function Get-ReleaseInfo {
    # $false means "API unavailable"; downloads then fall back to public URLs.
    if ($null -eq $script:ReleaseInfo) {
        try {
            $hdr = @{ Accept = 'application/vnd.github+json' }
            if ($script:GhToken) { $hdr['Authorization'] = "Bearer $script:GhToken" }
            $script:ReleaseInfo = Invoke-RestMethod -Uri "$Api/releases/tags/v$Version" -Headers $hdr
        } catch {
            Write-Verbose "release API unavailable: $($_.Exception.Message)"
            $script:ReleaseInfo = $false
        }
    }
    return $script:ReleaseInfo
}

function Find-ReleaseAsset([string]$Name) {
    $info = Get-ReleaseInfo
    if (-not $info) { return $null }
    return ($info.assets | Where-Object { $_.name -eq $Name } | Select-Object -First 1)
}

function Save-ReleaseAsset([string]$Name, [string]$Target) {
    $info = Get-ReleaseInfo
    if ($script:GhToken -and $info) {
        # Private repository (or rate limits): resolve the asset id through the API.
        $asset = Find-ReleaseAsset $Name
        if (-not $asset) { throw "release v$Version has no asset $Name" }
        Invoke-WebRequest -UseBasicParsing `
            -Uri "$Api/releases/assets/$($asset.id)" `
            -Headers @{ Authorization = "Bearer $script:GhToken"; Accept = "application/octet-stream" } `
            -OutFile $Target
    } else {
        Invoke-WebRequest -UseBasicParsing `
            -Uri "https://github.com/$Repo/releases/download/v$Version/$Name" -OutFile $Target
    }
}

function Show-CertFingerprint([string]$Path) {
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    Write-Host "    sha-256 : $hash"
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $Path
        Write-Host "    subject : $($cert.Subject)"
        Write-Host "    issuer  : $($cert.Issuer)"
        Write-Host "    valid to: $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    } catch {
        Write-Verbose "certificate details unavailable: $($_.Exception.Message)"
    }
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
        $zipPath = Join-Path $work $asset
        $sumsPath = Join-Path $work "SHA256SUMS"
        Write-Step "downloading $asset"
        Save-ReleaseAsset $asset $zipPath
        Save-ReleaseAsset "SHA256SUMS" $sumsPath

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

        # Root CA: prefer the certificate the server's admin published as a
        # release asset (exactly one *-root-ca.pem). Fingerprint shown once so
        # it can be compared out-of-band; -CaFile overrides this entirely.
        if ([string]::IsNullOrWhiteSpace($CaFile)) {
            $info = Get-ReleaseInfo
            $caAssets = @()
            if ($info) { $caAssets = @($info.assets | Where-Object { $_.name -match 'root-ca.*\.pem$' }) }
            $pick = $null
            if ($caAssets.Count -eq 1) { $pick = $caAssets[0] }
            elseif ($caAssets.Count -gt 1) {
                Write-Host "The release publishes several root CAs:"
                for ($i = 0; $i -lt $caAssets.Count; $i++) {
                    Write-Host "  [$($i + 1)] $($caAssets[$i].name)"
                }
                $idx = (Read-Host 'Which CA belongs to this server? (number, Enter = skip)').Trim()
                if ($idx -match '^\d+$' -and [int]$idx -ge 1 -and [int]$idx -le $caAssets.Count) {
                    $pick = $caAssets[[int]$idx - 1]
                }
            }
            if ($pick) {
                $caTmp = Join-Path $work $pick.name
                try {
                    Write-Step "the release publishes a root CA: $($pick.name) ($($pick.size) bytes)"
                    Save-ReleaseAsset $pick.name $caTmp
                    Show-CertFingerprint $caTmp
                    $trust = $true
                    if (-not $NoPrompt) {
                        $ans = (Read-Host 'Trust this CA for the vault server? [Y/n]').Trim()
                        if ($ans -match '^(n|no)$') { $trust = $false }
                    }
                    if ($trust) {
                        $caDir = Join-Path $ConfigDir "tls"
                        New-Item -ItemType Directory -Path $caDir -Force | Out-Null
                        $CaFile = Join-Path $caDir $pick.name
                        Copy-Item -LiteralPath $caTmp -Destination $CaFile -Force
                        Write-Step "root CA installed at $CaFile"
                        # A sibling <asset>.pin carries the server's SPKI pin.
                        if (-not (Test-Pin $Pin)) {
                            $pinAsset = Find-ReleaseAsset ($pick.name + ".pin")
                            if ($pinAsset) {
                                $pinTmp = Join-Path $work ($pick.name + ".pin")
                                Save-ReleaseAsset ($pick.name + ".pin") $pinTmp
                                $cand = ([System.IO.File]::ReadAllText($pinTmp)).Trim()
                                if (Test-Pin $cand) {
                                    if ($NoPrompt) { $Pin = $cand }
                                    else {
                                        $ans = (Read-Host "Use SPKI pin $cand? [Y/n]").Trim()
                                        if ($ans -notmatch '^(n|no)$') { $Pin = $cand }
                                    }
                                }
                            }
                        }
                    } else {
                        Remove-Item -LiteralPath $caTmp -Force -ErrorAction SilentlyContinue
                    }
                } catch {
                    Write-Warning "could not use the published CA ($($_.Exception.Message)); asking manually."
                }
            }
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
        if ($ServerUrl -and $ClientId -and $AuthToken -and $Pin) {
            Write-Step "wrote $configPath"
        } else {
            Write-Step "wrote $configPath from the example - fill in any remaining placeholders"
        }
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

    # Automatic activation: start the broker, wait for the Telegram approval
    # and project the server model catalog into the Hermes config. Safe to run
    # repeatedly: a live lease answers the probe immediately.
    $brokerReady = [bool]$RegisterBroker
    if (-not $brokerReady -and $isAdmin) {
        try {
            if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { $brokerReady = $true }
        } catch { }
    }
    if (-not $SkipFirstRun) {
        $exe = Join-Path $Dest "vault-client.exe"
        if ($brokerReady) {
            Write-Step "starting the lease broker ($TaskName)"
            try {
                Start-ScheduledTask -TaskName $TaskName
            } catch {
                Write-Warning "could not start $TaskName ($($_.Exception.Message)); start it manually: Start-ScheduledTask -TaskName '$TaskName'"
            }
            Write-Host "Approve the request in the vault bot's Telegram chat when it asks."
            Write-Host "Waiting up to 5 minutes for the lease..."
            $leaseOk = $false
            $deadline = (Get-Date).AddSeconds(300)
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Seconds 5
                $cat = $null
                try { $cat = & $exe --catalog --config $configPath 2>$null } catch { }
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($cat -join ""))) { $leaseOk = $true; break }
            }
            if ($leaseOk) {
                try {
                    $json = ($cat -join "`n") | ConvertFrom-Json
                    $count = @($json.models).Count
                    Write-Step "lease active: catalog provides $count models (default: $($json.default_model))"
                } catch {
                    Write-Step "lease active: the catalog endpoint answers"
                }
                if (-not $SkipHermesConfig -and (Test-Path -LiteralPath (Join-Path $HermesHome "config.yaml"))) {
                    Write-Step "writing HCL model providers into Hermes config"
                    try {
                        & $exe --write-hermes-config --config $configPath
                    } catch {
                        Write-Warning "--write-hermes-config failed ($($_.Exception.Message)); run it manually once the lease is active."
                    }
                }
            } else {
                Write-Warning "no lease after 5 minutes. Approve in Telegram, then run: vault-client --catalog"
            }
        } else {
            Write-Step "one-shot approval test (approve in Telegram when asked)"
            try {
                & $exe --config $configPath
            } catch {
                Write-Warning "the one-shot approval failed; see the steps below."
            }
        }
    }

    Write-Host ""
    Write-Host "Installed Hermes Crypto Lock client $Version."
    Write-Host "Next steps:"
    Write-Host "  1. Check $configPath (server_url, client_id, auth_token, tls) if placeholders remain."
    if ($brokerReady) {
        Write-Host "  2. The broker task '$TaskName' starts at boot; restart it any time with: Start-ScheduledTask -TaskName '$TaskName'"
    } else {
        Write-Host "  2. Install the broker task: .\install-client.ps1 -RegisterBroker"
    }
    Write-Host "  3. Hermes picks up HCL models after --write-hermes-config (auto unless -SkipFirstRun)."
    Write-Host "Full guide: https://github.com/$Repo/blob/main/docs/admin/install.md"
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}