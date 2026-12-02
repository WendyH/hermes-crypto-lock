# Smoke check for the OpenCode -> HCL integration.
#
# Prints only booleans, exit codes, HTTP status codes and model counts.
# Lease tokens and upstream keys are never written to stdout, logs or disk.
#
#   powershell -File scripts/opencode_smoke.ps1 -ServerUrl https://vault.example.com:8443
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [string]$ClientExe = (Join-Path $env:LOCALAPPDATA 'HermesCryptoLock\vault-client.exe'),
    [string]$ConfigPath = (Join-Path $env:LOCALAPPDATA 'hermes\vault.yaml'),
    [string]$CertPath = (Join-Path $env:LOCALAPPDATA 'hermes\hcl-e2e-ca.pem'),
    [string]$Route = 'opencode',
    [string]$OpenCodeCli = (Join-Path $env:LOCALAPPDATA 'Programs\@opencode-aidesktop\resources\opencode-cli.exe'),
    [string]$Model = 'hcl/hy4-flash-free',
    [string]$RelayUrl = 'http://127.0.0.1:38999',
    [switch]$SkipModelRun
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\deploy\install-helpers.ps1')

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

function Get-BrokerHealth {
    param([string]$Name)
    $client = [System.IO.Pipes.NamedPipeClientStream]::new(
        '.', $Name, [System.IO.Pipes.PipeDirection]::InOut)
    $client.Connect(5000)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes("GET /health?v=1`n")
        $client.Write($bytes, 0, $bytes.Length)
        $client.Flush()
        $reader = [IO.StreamReader]::new($client, [Text.Encoding]::UTF8)
        $line = $reader.ReadLine()
        if ([string]::IsNullOrWhiteSpace($line)) { return $null }
        return ($line | ConvertFrom-Json)
    } finally {
        $client.Dispose()
    }
}

try {
    Report 'vault_client_exists' (Test-Path -LiteralPath $ClientExe) (-not (Test-Path -LiteralPath $ClientExe))
    Report 'vault_config_exists' (Test-Path -LiteralPath $ConfigPath) (-not (Test-Path -LiteralPath $ConfigPath))
    Report 'ca_file_exists' (Test-Path -LiteralPath $CertPath) (-not (Test-Path -LiteralPath $CertPath))
    Report 'opencode_cli_exists' (Test-Path -LiteralPath $OpenCodeCli) (-not (Test-Path -LiteralPath $OpenCodeCli))
    if ($failures -gt 0) { throw 'required file is missing' }

    # 1. Broker health over IPC.
    $socket = Get-VaultBrokerSocket -Path $ConfigPath
    if ($socket -match '^\\\\\.\\pipe\\(.+)$') {
        $pipeName = $Matches[1]
        $health = Get-BrokerHealth -Name $pipeName
        if ($null -ne $health) {
            Report 'broker_health_ok' ([bool]$health.ok) (-not $health.ok)
            Report 'broker_revoked' ([bool]$health.revoked) ([bool]$health.revoked)
            Report 'broker_route_present' (@($health.routes) -contains $Route) (@($health.routes) -notcontains $Route)
        } else {
            Report 'broker_health_ok' 'false' $true
        }
    } else {
        Report 'broker_socket' 'missing' $true
    }

    # 2. Token shape only. The value is never printed.
    $lease = $null
    $tokenResult = Invoke-Native $ClientExe @('--token', '--route', $Route, '--config', $ConfigPath)
    Report 'lease_token_exit' $tokenResult.ExitCode ($tokenResult.ExitCode -ne 0)
    if ($tokenResult.ExitCode -eq 0) {
        try {
            $lease = [string](($tokenResult.Output | ConvertFrom-Json).access_token)
            $shapeOk = $lease.StartsWith('hcl_lease_') -and $lease.Length -eq 53
            Report 'lease_token_shape_ok' $shapeOk (-not $shapeOk)
        } catch {
            Report 'lease_token_shape_ok' 'false' $true
        }
    }

    # 3. CLI version.
    $versionResult = Invoke-Native $OpenCodeCli @('--version')
    $version = @($versionResult.Output | Select-Object -First 1)
    Report 'opencode_version' ([string]($version -join '')).Trim() ($versionResult.ExitCode -ne 0)

    # 4. Provider/model visibility.
    $modelsResult = Invoke-Native $OpenCodeCli @('--standalone', 'models')
    $modelVisible = @($modelsResult.Output | Where-Object { $_.Trim() -eq $Model }).Count -gt 0
    Report 'opencode_models_exit' $modelsResult.ExitCode ($modelsResult.ExitCode -ne 0)
    Report 'hcl_model_visible' $modelVisible (-not $modelVisible)

    # 5. One minimal model request through OpenCode.
    if (-not $SkipModelRun) {
        $runResult = Invoke-Native $OpenCodeCli @('--standalone', 'run', '--model', $Model, 'Reply with exactly: OK')
        $runText = (@($runResult.Output) -join "`n").Trim()
        Report 'model_run_exit' $runResult.ExitCode ($runResult.ExitCode -ne 0)
        Report 'model_run_has_output' ($runText.Length -gt 0) ($runText.Length -eq 0)
    } else {
        Report 'model_run_skipped' 'true'
    }

    # 6. Direct HCL control request with both headers.
    if ($null -ne $lease) {
        $bodyFile = New-TempFile
        $curlArgs = @(
            '-sS', '--cacert', $CertPath, '-o', $bodyFile,
            '-w', '%{http_code}',
            '-H', "x-hcl-lease-token: $lease",
            '-H', 'x-opencode-session: hcl-smoke',
            "$ServerUrl/proxy/$Route/v1/models"
        )
        $code = (& curl.exe @curlArgs 2>$null).Trim()
        $count = -1
        try {
            $json = Get-Content -LiteralPath $bodyFile -Raw | ConvertFrom-Json
            $count = @($json.data).Count
        } catch {}
        Report 'proxy_models_http' $code ($code -ne '200')
        Report 'proxy_models_count' $count ($count -le 0)
    }

    # 7. Loopback relay health + placeholder-key stripping.
    $relayHealthFile = New-TempFile
    $relayHealthCode = (& curl.exe -sS -o $relayHealthFile -w '%{http_code}' "$RelayUrl/__hcl/relay" 2>$null).Trim()
    $relayHealthText = Get-Content -LiteralPath $relayHealthFile -Raw
    $relayOk = $relayHealthCode -eq '200' -and ([string]$relayHealthText).Contains('hcl-lease-relay')
    Report 'relay_health_http' $relayHealthCode (-not $relayOk)

    $relayModelsFile = New-TempFile
    $relayModelsCode = (& curl.exe -sS -o $relayModelsFile -w '%{http_code}' `
        -H 'authorization: Bearer hcl' "$RelayUrl/v1/models" 2>$null).Trim()
    $relayCount = -1
    try {
        $relayJson = Get-Content -LiteralPath $relayModelsFile -Raw | ConvertFrom-Json
        $relayCount = @($relayJson.data).Count
    } catch {}
    Report 'relay_models_http' $relayModelsCode ($relayModelsCode -ne '200')
    Report 'relay_models_count' $relayCount ($relayCount -le 0)
} finally {
    foreach ($path in $tempFiles) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

if ($failures -gt 0) { throw "opencode smoke failed: $failures check(s)" }
Write-Host 'opencode smoke: ok'
