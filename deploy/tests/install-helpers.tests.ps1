# Plain-PowerShell tests for the YAML helpers used by install-client.ps1.
# Run on Windows with: pwsh -File deploy/tests/install-helpers.tests.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\install-helpers.ps1')

function Assert-Equal {
    param([string]$Name, [string]$Expected, [string]$Actual)
    if ($Actual -cne $Expected) { throw "${Name}: expected [$Expected], got [$Actual]" }
    Write-Host "ok - $Name"
}

$temp = [System.IO.Path]::GetTempFileName()
try {
    $vault = @'
server_url: https://vault.example.invalid:9443
client_id: hcl-win-prod-01
broker:
  socket: '\\.\pipe\hcl-e2e-win01'
  require_approval: true
tls:
  pin_sha256: REPLACE_WITH_BASE64URL_SHA256_OF_SPKI
'@
    [System.IO.File]::WriteAllText($temp, $vault)
    Assert-Equal 'vault socket is read from the broker block' `
        '\\.\pipe\hcl-e2e-win01' (Get-VaultBrokerSocket -Path $temp)

    [System.IO.File]::WriteAllText($temp, "server_url: https://x`nbroker:`n  require_approval: true`n")
    Assert-Equal 'vault without a socket returns null' `
        '' ([string](Get-VaultBrokerSocket -Path $temp))

    [System.IO.File]::WriteAllText($temp, "other:`n  socket: 'wrong'`n")
    Assert-Equal 'socket outside the broker block is ignored' `
        '' ([string](Get-VaultBrokerSocket -Path $temp))
} finally {
    Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
}

$config = @'
plugins:
  enabled:
    - hcl
secrets:
  hcl:
    enabled: true
    socket: '\\.\pipe\hcl-hermes'
    extra_key: keep-me
'@
$updated = Set-HermesHclSocket -Yaml $config -Socket '\\.\pipe\hcl-e2e-win01'
Assert-Equal 'existing plugin socket is synced' `
    "    socket: '\\.\pipe\hcl-e2e-win01'" (@($updated -split '\r?\n') | Where-Object { $_ -match 'socket:' })
Assert-Equal 'enabled flag is preserved' `
    '    enabled: true' (@($updated -split '\r?\n') | Where-Object { $_ -match 'enabled: true' })
Assert-Equal 'unrelated hcl keys are preserved' `
    '    extra_key: keep-me' (@($updated -split '\r?\n') | Where-Object { $_ -match 'extra_key' })

$noSocket = @'
secrets:
  hcl:
    enabled: true
other:
  socket: 'untouched'
'@
$inserted = Set-HermesHclSocket -Yaml $noSocket -Socket '\\.\pipe\hcl-e2e-win01'
Assert-Equal 'missing plugin socket is inserted' `
    "    socket: '\\.\pipe\hcl-e2e-win01'" (@($inserted -split '\r?\n') | Where-Object { $_ -match 'socket:' } | Select-Object -First 1)
Assert-Equal 'sibling section socket is untouched' `
    "  socket: 'untouched'" (@($inserted -split '\r?\n') | Where-Object { $_ -match 'socket:' } | Select-Object -Last 1)

Write-Host 'installer helper tests: ok'
