# Smoke check for the ThinkRail/pi -> HCL integration.
#
# Prints only booleans, exit codes, HTTP status codes, counts and paths.
# Lease tokens and upstream keys are never printed.
#
#   powershell -File scripts/thinkrail_smoke.ps1 -ServerUrl https://vault.example.com:8443
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [string]$ClientExe = (Join-Path $env:LOCALAPPDATA 'HermesCryptoLock\vault-client.exe'),
    [string]$VaultConfig = (Join-Path $env:LOCALAPPDATA 'hermes\vault.yaml'),
    [string]$CertPath = (Join-Path $env:LOCALAPPDATA 'hermes\hcl-e2e-ca.pem'),
    [string]$Route = 'opencode',
    [string]$PiModels = (Join-Path $env:USERPROFILE '.pi\agent\models.json'),
    [string]$PiAuth = (Join-Path $env:USERPROFILE '.pi\agent\auth.json'),
    [string]$ThinkRailConfig = (Join-Path $env:USERPROFILE '.thinkrail\config.json'),
    [string]$BunExe = (Join-Path $env:LOCALAPPDATA 'ai.thinkrail.app\stable\app\bin\bun.exe'),
    [string]$ProviderId = 'hcl-opencode',
    [string]$ModelId = 'hy4-flash',
    [string]$ModelName = 'hy4-flash-free',
    [switch]$SkipModelRun,
    [switch]$TestAllModels
)

$ErrorActionPreference = 'Stop'
$failures = 0
$tempFiles = New-Object System.Collections.Generic.List[string]

function Report {
    param([string]$Name, [string]$Value, [bool]$Failed = $false)
    Write-Host "${Name}=$Value"
    if ($Failed) { $script:failures++ }
}

function New-TempFile {
    $path = [IO.Path]::GetTempFileName()
    $script:tempFiles.Add($path)
    return $path
}

function Invoke-Native {
    param([string]$FilePath, [string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $lines = & $FilePath @Arguments 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ Output = @($lines); ExitCode = $code }
}

try {
    foreach ($pair in @(
        @('vault_client', $ClientExe),
        @('vault_config', $VaultConfig),
        @('ca_file', $CertPath),
        @('pi_models', $PiModels),
        @('pi_auth', $PiAuth),
        @('thinkrail_config', $ThinkRailConfig),
        @('bun_exe', $BunExe)
    )) {
        $exists = Test-Path -LiteralPath $pair[1]
        Report ($pair[0] + '_exists') $exists (-not $exists)
    }
    if ($failures -gt 0) { throw 'required file is missing' }

    # 1. Bun CA env.
    $userCa = [Environment]::GetEnvironmentVariable('NODE_EXTRA_CA_CERTS', 'User')
    Report 'ca_env_user_ok' ($userCa -eq $CertPath) ($userCa -ne $CertPath)
    $env:NODE_EXTRA_CA_CERTS = $CertPath

    # 2. Lease token from the broker.
    $leaseResult = Invoke-Native $ClientExe @('--token', '--route', $Route, '--config', $VaultConfig)
    Report 'lease_command_exit' $leaseResult.ExitCode ($leaseResult.ExitCode -ne 0)
    $lease = $null
    if ($leaseResult.ExitCode -eq 0) {
        $lease = [string](@($leaseResult.Output | Select-Object -First 1) -join '')
        $token = ''
        try { $token = [string]($lease | ConvertFrom-Json).access_token } catch { }
        $shapeOk = $token.StartsWith('hcl_lease_') -and $token.Length -eq 53
        $lineCountOk = @($leaseResult.Output).Count -eq 1
        Report 'lease_command_shape_ok' $shapeOk (-not $shapeOk)
        Report 'lease_command_single_line' $lineCountOk (-not $lineCountOk)
    }

    # 3. models.json structure.
    $models = Get-Content -LiteralPath $PiModels -Raw | ConvertFrom-Json
    $providerProp = $models.providers.PSObject.Properties[$ProviderId]
    $provider = if ($providerProp) { $providerProp.Value } else { $null }
    Report 'provider_present' ([bool]$provider) (-not [bool]$provider)
    if ($provider) {
        $apiKey = [string]$provider.apiKey
        Report 'apiKey_is_command' ($apiKey.StartsWith('!')) (-not $apiKey.StartsWith('!'))
        Report 'authHeader_true' ([bool]$provider.authHeader) (-not [bool]$provider.authHeader)
        $session = [string]$provider.headers.'x-opencode-session'
        Report 'session_header_present' ($session.Length -ge 8) ($session.Length -lt 8)
        $model = @($provider.models | Where-Object { $_.id -eq $ModelId })[0]
        Report 'model_id_present' ([bool]$model) (-not [bool]$model)
        if ($model) {
            Report 'model_name_ok' ([string]$model.name -eq $ModelName) ([string]$model.name -ne $ModelName)
        }
    }
    # 3b. All HCL chat models must be selectable in ThinkRail.
    $hclChatIds = @()
    if ($null -ne $lease -and $provider) {
        $session = [string]$provider.headers.'x-opencode-session'
        $hclModelsFile = New-TempFile
        $hclModelsCode = (& curl.exe -sS --cacert $CertPath -o $hclModelsFile -w '%{http_code}' `
            -H "Authorization: Bearer $lease" `
            -H "x-opencode-session: $session" `
            "$ServerUrl/proxy/$Route/v1/models" 2>$null).Trim()
        try {
            $hclJson = Get-Content -LiteralPath $hclModelsFile -Raw | ConvertFrom-Json
            $hclChatIds = @($hclJson.data | Where-Object { $_.type -eq 'chat' } | ForEach-Object { [string]$_.id })
        } catch {}
        $thinkrailIds = @($provider.models | ForEach-Object { [string]$_.id })
        $missing = @($hclChatIds | Where-Object { $thinkrailIds -notcontains $_ })
        $extra = @($thinkrailIds | Where-Object { $hclChatIds -notcontains $_ })
        Report 'hcl_models_http' $hclModelsCode ($hclModelsCode -ne '200')
        Report 'hcl_chat_model_count' $hclChatIds.Count ($hclChatIds.Count -le 0)
        Report 'thinkrail_model_count' $thinkrailIds.Count ($thinkrailIds.Count -ne $hclChatIds.Count)
        Report 'missing_chat_models' $missing.Count ($missing.Count -gt 0)
        Report 'extra_chat_models' $extra.Count ($extra.Count -gt 0)
    }

    $literalProviders = @()
    foreach ($p in $models.providers.PSObject.Properties) {
        $value = $p.Value.apiKey
        if ($value -is [string] -and $value.Length -gt 0 -and -not $value.StartsWith('!') -and -not $value.StartsWith('$')) {
            $literalProviders += $p.Name
        }
    }
    Report 'literal_api_keys' ($literalProviders.Count) ($literalProviders.Count -gt 0)
    $customWithKey = @($models.providers.PSObject.Properties | Where-Object {
        $_.Name -like 'custom-commandcode-*' -and $null -ne $_.Value.apiKey
    }).Count
    Report 'custom_commandcode_plaintext_keys' $customWithKey ($customWithKey -gt 0)

    # 4. auth.json has no opencode-go / plaintext key entries.
    $auth = Get-Content -LiteralPath $PiAuth -Raw | ConvertFrom-Json
    $authNames = @($auth.PSObject.Properties.Name)
    $authKeys = @($auth.PSObject.Properties | Where-Object { $_.Value -is [pscustomobject] -and $_.Value.PSObject.Properties['key'] }).Count
    Report 'auth_opencode_go_present' ($authNames -contains 'opencode-go') ($authNames -contains 'opencode-go')
    Report 'auth_plaintext_key_entries' $authKeys ($authKeys -gt 0)

    # 5. ThinkRail selected/favorite model.
    $tr = Get-Content -LiteralPath $ThinkRailConfig -Raw | ConvertFrom-Json
    $defaultId = [string]$tr.defaultModel.id
    $defaultEntry = @($provider.models | Where-Object { [string]$_.id -eq $defaultId })[0]
    Report 'default_provider_ok' ([string]$tr.defaultModel.provider -eq $ProviderId) ([string]$tr.defaultModel.provider -ne $ProviderId)
    Report 'default_model_id_ok' ([bool]$defaultEntry) (-not [bool]$defaultEntry)
    Report 'default_model_name_ok' ([string]$tr.defaultModel.name -eq [string]$defaultEntry.name) ([string]$tr.defaultModel.name -ne [string]$defaultEntry.name)
    $badFavorites = @($tr.favoriteModels | Where-Object {
        $_.provider -eq 'opencode-go' -or ([string]$_.provider).StartsWith('custom-')
    }).Count
    Report 'old_favorites_present' $badFavorites ($badFavorites -gt 0)
    $favoriteProviders = @($tr.favoriteModels | ForEach-Object { [string]$_.provider })
    Report 'favorite_provider_ok' ($favoriteProviders -contains $ProviderId) (-not ($favoriteProviders -contains $ProviderId))
    $favoriteCount = @($tr.favoriteModels).Count
    Report 'favorite_models_count' $favoriteCount ($favoriteCount -le 0)
    $unknownFavorites = @($tr.favoriteModels | Where-Object {
        [string]$_.provider -eq $ProviderId -and $hclChatIds -notcontains [string]$_.id
    }).Count
    Report 'unknown_favorites' $unknownFavorites ($unknownFavorites -gt 0)

    # 6. Bun trusts the private CA.
    $bunHealth = Invoke-Native $BunExe @(
        '-e', "fetch('$ServerUrl/api/v1/health').then(r=>console.log('status='+r.status)).catch(e=>console.log('error='+(e&&e.code?e.code:e.name)))")
    $bunHealthText = (@($bunHealth.Output) -join '')
    Report 'bun_ca_http' $bunHealthText ($bunHealthText -ne 'status=200')

    # 7. Direct HCL chat request with the exact pi headers.
    if (-not $SkipModelRun -and $null -ne $lease) {
        $session = [string]$provider.headers.'x-opencode-session'
        $requestFile = New-TempFile
        $bodyFile = New-TempFile
        $payload = @{
            model = $ModelId
            messages = @(@{ role = 'user'; content = 'Say OK' })
            max_tokens = 4
            stream = $false
        } | ConvertTo-Json -Depth 6 -Compress
        Set-Content -LiteralPath $requestFile -Value $payload -NoNewline -Encoding utf8
        $code = (& curl.exe -sS --cacert $CertPath -o $bodyFile -w '%{http_code}' `
            -H "Authorization: Bearer $lease" `
            -H "x-opencode-session: $session" `
            -H 'content-type: application/json' `
            -X POST --data-binary "@$requestFile" `
            "$ServerUrl/proxy/$Route/v1/chat/completions" 2>$null).Trim()
        $choices = -1
        try {
            $json = Get-Content -LiteralPath $bodyFile -Raw | ConvertFrom-Json
            if ($json.choices) { $choices = @($json.choices).Count }
        } catch {}
        Report 'direct_chat_http' $code ($code -ne '200')
        Report 'direct_chat_choices' $choices ($choices -le 0)

        # 8. pi-compatible Bun path: execute the apiKey command and use static headers.
        $bunScript = @'
const fs = require("fs");
const cp = require("child_process");
const path = require("path");
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.USERPROFILE, ".pi", "agent", "models.json"), "utf8"));
const p = cfg.providers["hcl-opencode"];
const lease = cp.execSync(p.apiKey.slice(1), { encoding: "utf8" }).trim();
if (!lease.startsWith("hcl_lease_") || lease.length !== 53) { console.log("lease_shape=false"); process.exit(2); }
const res = await fetch(p.baseUrl + "/chat/completions", {
  method: "POST",
  headers: { "content-type": "application/json", "authorization": "Bearer " + lease, ...(p.headers || {}) },
  body: JSON.stringify({ model: (p.models.find((m) => m.id === "hy4-flash") || p.models[0]).id, messages: [{ role: "user", content: "Say OK" }], max_tokens: 4, stream: false }),
});
console.log("http=" + res.status);
const j = await res.json();
console.log("choices=" + (j.choices ? j.choices.length : 0));
'@
        $bunModelFile = New-TempFile
        Set-Content -LiteralPath $bunModelFile -Value $bunScript -NoNewline -Encoding utf8
        $bunModel = Invoke-Native $BunExe @($bunModelFile)
        $bunModelText = (@($bunModel.Output) -join ' ')
        $bunHttpOk = $bunModelText -match 'http=200'
        $bunChoicesOk = $bunModelText -match 'choices=([1-9][0-9]*)'
        Report 'pi_compat_http' $(if ($bunHttpOk) { '200' } else { 'not-200' }) (-not $bunHttpOk)
        Report 'pi_compat_choices_ok' $bunChoicesOk (-not $bunChoicesOk)

        # 9. Optional: probe every chat model with a tiny request.
        if ($TestAllModels) {
            $probeRequest = New-TempFile
            $probeBody = New-TempFile
            $failedModels = @()
            foreach ($model in @($provider.models)) {
                $probePayload = @{
                    model = [string]$model.id
                    messages = @(@{ role = 'user'; content = 'Reply with exactly: OK' })
                    max_tokens = 16
                    stream = $false
                } | ConvertTo-Json -Depth 6 -Compress
                Set-Content -LiteralPath $probeRequest -Value $probePayload -NoNewline -Encoding utf8
                $probeCode = (& curl.exe -sS --cacert $CertPath -o $probeBody -w '%{http_code}' `
                    -H "Authorization: Bearer $lease" `
                    -H "x-opencode-session: $session" `
                    -H 'content-type: application/json' `
                    -X POST --data-binary "@$probeRequest" `
                    "$ServerUrl/proxy/$Route/v1/chat/completions" 2>$null).Trim()
                $probeChoices = 0
                try {
                    $probeJson = Get-Content -LiteralPath $probeBody -Raw | ConvertFrom-Json
                    if ($probeJson.choices) { $probeChoices = @($probeJson.choices).Count }
                } catch {}
                if ($probeCode -ne '200' -or $probeChoices -le 0) {
                    $failedModels += [string]$model.id
                }
            }
            Report 'all_models_probed' (@($provider.models).Count) (@($provider.models).Count -le 0)
            Report 'all_models_failed' $failedModels.Count ($failedModels.Count -gt 0)
            if ($failedModels.Count -gt 0) {
                Report 'failed_model_ids' ($failedModels -join ',') $true
            }
        }
    } elseif ($SkipModelRun) {
        Report 'model_run_skipped' 'true'
    }
} finally {
    foreach ($path in $tempFiles) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

if ($failures -gt 0) { throw "thinkrail smoke failed: $failures check(s)" }
Write-Host 'thinkrail smoke: ok'
