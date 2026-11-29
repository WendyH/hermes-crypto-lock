# Automated Phase A smoke check for a running lease + proxy.
#
# Prints only booleans, HTTP codes and field names. Tokens, secret values and
# proxy URLs are never written to stdout, logs or disk.
#
#   powershell -File scripts/e2e_smoke.ps1
#   powershell -File scripts/e2e_smoke.ps1 -SshUser wendyh -SshHost lostcut.net -SshPort 3766
[CmdletBinding()]
param(
    [string]$ServerUrl = 'https://147.45.216.66:9443',
    [string]$CertPath = (Join-Path $env:LOCALAPPDATA 'Hermes\hcl-e2e-ca.pem'),
    [string]$ClientExe = (Join-Path $env:LOCALAPPDATA 'HermesCryptoLock\vault-client.exe'),
    [string]$ConfigPath = (Join-Path $env:LOCALAPPDATA 'Hermes\vault.yaml'),
    [string]$Route = 'e2e',
    [string]$ExpectedHeaderValue = 'Bearer proxy-e2e-value',
    [string]$PipeName = '',
    [string]$SshUser = '',
    [string]$SshHost = '',
    [int]$SshPort = 22
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\deploy\install-helpers.ps1')

$failures = 0
function Report {
    param([string]$Name, [string]$Value, [bool]$Failed = $false)
    Write-Host "${Name}=$Value"
    if ($Failed) { $script:failures++ }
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

function Invoke-HclHttp {
    param(
        [string]$Path,
        [string]$Method = 'GET',
        [switch]$WithToken,
        [switch]$PathAsIs
    )
    $bodyFile = [IO.Path]::GetTempFileName()
    try {
        $curlArgs = @('-sS', '--cacert', $CertPath, '-o', $bodyFile,
                      '-w', '%{http_code}', '-X', $Method)
        if ($WithToken) { $curlArgs += @('-H', "x-hcl-lease-token: $Lease") }
        if ($PathAsIs) { $curlArgs += '--path-as-is' }
        $curlArgs += "$ServerUrl$Path"
        $code = (& curl.exe @curlArgs).Trim()
        $json = $null
        try { $json = (Get-Content -LiteralPath $bodyFile -Raw | ConvertFrom-Json) } catch {}
        return [pscustomobject]@{ Code = $code; Json = $json }
    } finally {
        Remove-Item -LiteralPath $bodyFile -Force -ErrorAction SilentlyContinue
    }
}

# 1. The key_cmd contract is a JSON object; only `access_token` is a lease.
$raw = & $ClientExe --token --route $Route --config $ConfigPath
if ($LASTEXITCODE -ne 0) { throw 'vault-client --token failed (no live lease?)' }
$Lease = [string](($raw | ConvertFrom-Json).access_token)
$shapeOk = $Lease.StartsWith('hcl_lease_') -and $Lease.Length -eq 53
Report 'token_shape_ok' $shapeOk (-not $shapeOk)

# 2. Optional broker IPC health (pipe is read from vault.yaml when not given).
if ([string]::IsNullOrWhiteSpace($PipeName)) {
    $socket = Get-VaultBrokerSocket -Path $ConfigPath
    if ($socket -match '^\\\\\.\\pipe\\(.+)$') { $PipeName = $Matches[1] }
}
if (-not [string]::IsNullOrWhiteSpace($PipeName)) {
    $health = Get-BrokerHealth -Name $PipeName
    if ($null -ne $health) {
        Report 'broker_health_ok' ([bool]$health.ok) (-not $health.ok)
        Report 'broker_revoked' ([bool]$health.revoked) ([bool]$health.revoked)
        Report 'broker_routes_contain_route' (@($health.routes) -contains $Route) `
            (@($health.routes) -notcontains $Route)
    } else {
        Report 'broker_health_ok' 'false' $true
    }
} else {
    Report 'broker_health_checked' 'false' $false
}

# 3. Server-side lease status.
$status = Invoke-HclHttp -Path '/api/v1/lease/status' -WithToken
$expiresFuture = $false
try {
    $expiresFuture = ([datetimeoffset]::Parse($status.Json.expires_at)) -gt [datetimeoffset]::UtcNow
} catch {}
Report 'lease_status_http' $status.Code ($status.Code -ne '200')
Report 'lease_state_active' ([string]$status.Json.state -eq 'active') ($status.Json.state -ne 'active')
Report 'lease_expires_future' $expiresFuture (-not $expiresFuture)

# 4. Proxy injection and lease-header stripping.
$proxy = Invoke-HclHttp -Path "/proxy/$Route/headers" -WithToken
$headers = $proxy.Json.headers
$names = @()
if ($null -ne $headers) { $names = @($headers.PSObject.Properties.Name) }
$headerPresent = @($names | Where-Object { $_ -ieq 'X-E2e-Hcl' }).Count -gt 0
$headerMatch = $headerPresent -and ([string]$headers.'X-E2e-Hcl' -eq $ExpectedHeaderValue)
$leaseHeaderAbsent = @($names | Where-Object { $_ -ieq 'x-hcl-lease-token' }).Count -eq 0
Report 'proxy_http' $proxy.Code ($proxy.Code -ne '200')
Report 'proxy_header_present' $headerPresent (-not $headerPresent)
Report 'proxy_header_match' $headerMatch (-not $headerMatch)
Report 'proxy_lease_header_absent' $leaseHeaderAbsent (-not $leaseHeaderAbsent)

# 5. Negatives.
$noToken = Invoke-HclHttp -Path "/proxy/$Route/headers"
Report 'neg_no_token_http' $noToken.Code ($noToken.Code -ne '401')

$unknown = Invoke-HclHttp -Path '/proxy/unknown/headers' -WithToken
$unknownCode = [string]$unknown.Json.error.code
Report 'neg_unknown_route_http' "$($unknown.Code) $unknownCode" `
    ($unknown.Code -ne '403' -or $unknownCode -ne 'route_not_allowed')

$dotdot = Invoke-HclHttp -Path "/proxy/$Route/v1/../secret" -WithToken -PathAsIs
Report 'neg_dotdot_http' $dotdot.Code ($dotdot.Code -ne '403')

$post = Invoke-HclHttp -Path "/proxy/$Route/headers" -Method POST -WithToken
Report 'neg_post_http' $post.Code ($post.Code -ne '403')

# 6. Optional journal scan: counts only, never prints matching lines.
if (-not [string]::IsNullOrWhiteSpace($SshHost)) {
    $target = if ([string]::IsNullOrWhiteSpace($SshUser)) { $SshHost } else { "$SshUser@$SshHost" }
    $remote = "sudo -n journalctl -u hcl-server --since '-40 min' --no-pager -q | grep -E -c 'hcl_lease_|proxy-e2e-value|wrong address|TimedOut' || true"
    $matches = (& ssh -p $SshPort $target $remote 2>$null | Select-Object -Last 1).Trim()
    Report 'journal_secret_matches' $matches ([int]$matches -gt 0)
}

if ($failures -gt 0) { throw "smoke check failed: $failures check(s)" }
Write-Host 'e2e smoke: ok'
