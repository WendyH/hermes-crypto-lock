# Offline smoke test for install-client.ps1 parameter/unattended mode.
# No network, no admin rights, no real secrets in output.
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('hcl-params-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $tmp 'src\integrations\hermes\hcl') -Force | Out-Null

function Check([string]$Name, [bool]$Ok) {
    if (-not $Ok) { throw "FAIL - $Name" }
    Write-Host "ok - $Name"
}

try {
    'fake-binary' | Set-Content -LiteralPath (Join-Path $tmp 'src\vault-client.exe') -NoNewline
    Copy-Item -LiteralPath (Join-Path $repo 'deploy\vault.example.yaml') (Join-Path $tmp 'src\vault.example.yaml')
    Copy-Item -Path (Join-Path $repo 'integrations\hermes\hcl\*') `
        -Destination (Join-Path $tmp 'src\integrations\hermes\hcl') -Recurse -Force
    Compress-Archive -Path (Join-Path $tmp 'src\*') -DestinationPath (Join-Path $tmp 'bundle.zip') -Force

    $fakeToken = 'hcl_v1_' + ('a' * 43)
    $fakePin = 'p' * 43
    $ca = Join-Path $tmp 'private-ca.pem'
    Set-Content -LiteralPath $ca -Value 'fake-ca' -NoNewline
    $cfgDir = Join-Path $tmp 'config'
    $hermes = Join-Path $tmp 'hermes'
    New-Item -ItemType Directory -Path $cfgDir, $hermes -Force | Out-Null
    @'
plugins:
  enabled:
    - hcl
'@ | Set-Content -LiteralPath (Join-Path $hermes 'config.yaml') -NoNewline

    $args = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
              '-File', (Join-Path $repo 'deploy\install-client.ps1'),
              '-NoPrompt', '-NoPath', '-Dest', (Join-Path $tmp 'dest'),
              '-ConfigDir', $cfgDir, '-HermesHome', $hermes,
              '-SourceZip', (Join-Path $tmp 'bundle.zip'),
              '-ServerUrl', 'https://vault.example.invalid:9443',
              '-ClientId', 'hcl-test-01', '-AuthToken', $fakeToken,
              '-Pin', $fakePin, '-CaFile', $ca,
              '-BrokerSocket', '\\.\pipe\hcl-test-01')
    $log = & powershell @args 2>&1 | Out-String
    Check 'installer exit code' ($LASTEXITCODE -eq 0)

    $cfg = Join-Path $cfgDir 'vault.yaml'
    $text = Get-Content -LiteralPath $cfg -Raw
    Check 'server_url' ($text -match '(?m)^server_url: "https://vault\.example\.invalid:9443"')
    Check 'client_id' ($text -match '(?m)^client_id: "hcl-test-01"')
    Check 'auth_token' ($text -match '(?m)^auth_token: "hcl_v1_a{43}"')
    Check 'pin' ($text -match '(?m)^\s+- "p{43}"')
    Check 'ca_file' ($text -match '(?m)^  ca_file: ''')
    Check 'verify_platform_roots disabled' ($text -match '(?m)^  verify_platform_roots: false')
    Check 'broker socket' ($text -match '(?m)^  socket: ''\\\\\.\\pipe\\hcl-test-01''')

    $hermesConfig = Join-Path $hermes 'config.yaml'
    $hermesText = Get-Content -LiteralPath $hermesConfig -Raw
    Check 'hermes plugin socket synced' ($hermesText -match '\\\\\.\\pipe\\hcl-test-01')
    Check 'token absent from installer output' (-not $log.Contains($fakeToken))

    $before = (Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash
    $null = & powershell @args 2>&1
    Check 'second install exit code' ($LASTEXITCODE -eq 0)
    $after = (Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash
    Check 'idempotent config' ($before -eq $after)

    # A per-user install must not require elevation (regression: the default
    # layout used to be Program Files, so a plain PowerShell aborted early).
    $plain = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
               '-File', (Join-Path $repo 'deploy\install-client.ps1'),
               '-NoPrompt', '-NoPath', '-Dest', (Join-Path $tmp 'userdest'),
               '-ConfigDir', (Join-Path $tmp 'userconfig'),
               '-SourceZip', (Join-Path $tmp 'bundle.zip'),
               '-ServerUrl', 'https://vault.example.invalid:9443',
               '-ClientId', 'hcl-user-01', '-AuthToken', $fakeToken,
               '-Pin', $fakePin, '-CaFile', $ca, '-SkipFirstRun', '-SkipHermesPlugin')
    $userLog = & powershell @plain 2>&1 | Out-String
    Check 'per-user install needs no elevation' ($LASTEXITCODE -eq 0)
    Check 'per-user config written' (Test-Path -LiteralPath (Join-Path $tmp 'userconfig\vault.yaml'))
    Check 'no elevation complaint' (-not $userLog.Contains('needs an elevated PowerShell'))
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host 'install-client.ps1 parameter tests: ok'

