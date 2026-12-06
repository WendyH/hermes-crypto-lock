# Offline smoke test for uninstall-client.ps1: no network, no admin rights,
# no scheduled task of our made-up name on CI runners.
# Run on Windows with: pwsh -File deploy/tests/uninstall-client.tests.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$script = Join-Path $repo 'deploy/uninstall-client.ps1'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('hcl-uninst-' + [Guid]::NewGuid().ToString('N'))

function Check([string]$Name, [bool]$Ok) {
    if (-not $Ok) { throw "FAIL - $Name" }
    Write-Host "ok - $Name"
}

function New-Fixture {
    param([string]$Root)
    $dest = Join-Path $Root 'dest'
    $conf = Join-Path $Root 'conf'
    $hh = Join-Path $Root 'hermes'
    New-Item -ItemType Directory -Force -Path $dest, (Join-Path $conf 'tls'),
        (Join-Path (Join-Path $hh 'plugins') 'hcl') | Out-Null
    Set-Content -LiteralPath (Join-Path $dest 'vault-client.exe') -Value 'fake'
    Set-Content -LiteralPath (Join-Path $conf 'vault.yaml') -Value "server_url: 'https://vault.example.invalid:9443'"
    Set-Content -LiteralPath (Join-Path $conf 'tls\ca.pem') -Value 'FAKECA'
    Set-Content -LiteralPath (Join-Path (Join-Path (Join-Path $hh 'plugins') 'hcl') '__init__.py') -Value 'fake'
    $cfg = @'
model:
  provider: hcl-commandcode
  default: deepseek/deepseek-v4.1-flash
plugins:
  enabled:
    - hsem
    - hcl
secrets:
  hcl:
    enabled: true
    socket: '\\.\pipe\hcl-x'
providers:
  hcl-commandcode:
    base_url: https://vault.example.invalid:9443/proxy/commandcode/v1
    key_cmd: vault-client --token --route commandcode
    x-hcl-catalog: model-catalog
    models:
      - id: deepseek/deepseek-v4.1-flash
  hcl-opencode-go:
    base_url: https://vault.example.invalid:9443/proxy/opencode-go/v1
    x-hcl-catalog: model-catalog
  local-ollama:
    base_url: http://127.0.0.1:11434/v1
    api_mode: chat_completions
agent:
  reasoning_effort: medium
custom_top:
  keep: me
'@
    [System.IO.File]::WriteAllText((Join-Path $hh 'config.yaml'), $cfg,
        (New-Object System.Text.UTF8Encoding($false)))
    return @{ dest = $dest; conf = $conf; hh = $hh }
}

try {
    # ---- full removal -------------------------------------------------------
    $r = New-Fixture -Root (Join-Path $tmp 'full')
    & $script -Dest $r.dest -ConfigDir $r.conf -HermesHome $r.hh `
        -TaskName 'HCL-Test-No-Such-Task' -NoPrompt

    Check 'install dir removed' (-not (Test-Path -LiteralPath $r.dest))
    Check 'config dir removed' (-not (Test-Path -LiteralPath $r.conf))
    Check 'plugin dir removed' (-not (Test-Path -LiteralPath (Join-Path (Join-Path $r.hh 'plugins') 'hcl')))

    $after = [System.IO.File]::ReadAllText((Join-Path $r.hh 'config.yaml'))
    Check 'generated providers removed' (-not ($after -match '(?m)^  hcl-'))
    Check 'dangling model.provider removed' (-not ($after -match '(?m)^  provider: hcl-'))
    Check 'model block kept' ($after -match 'model:')
    Check 'model.default kept' ($after -match 'default: deepseek/deepseek-v4.1-flash')
    Check 'foreign provider kept' ($after -match 'local-ollama')
    Check 'foreign provider body kept' ($after -match 'api_mode: chat_completions')
    Check 'secrets block removed' (-not ($after -match 'secrets:'))
    Check 'plugin hcl removed' (-not ($after -match "(?m)^\s*-\s+['`"]?hcl['`"]?\s*$"))
    Check 'plugin hsem kept' ($after -match '- hsem')
    Check 'agent block kept' ($after -match 'reasoning_effort: medium')
    Check 'unrelated keys kept' ($after -match 'custom_top')
    Check 'backup written' ((@(Get-ChildItem $r.hh -Filter 'config.yaml.bak-hcl-*')).Count -eq 1)

    # ---- idempotent re-run --------------------------------------------------
    & $script -Dest $r.dest -ConfigDir $r.conf -HermesHome $r.hh `
        -TaskName 'HCL-Test-No-Such-Task' -NoPrompt | Out-Null
    $after2 = [System.IO.File]::ReadAllText((Join-Path $r.hh 'config.yaml'))
    Check 'second run leaves config alone' ($after2 -ceq $after)
    Check 'second run wrote no backup' ((@(Get-ChildItem $r.hh -Filter 'config.yaml.bak-hcl-*')).Count -eq 1)

    # ---- -KeepData / -NoBackup ----------------------------------------------
    $r2 = New-Fixture -Root (Join-Path $tmp 'keep')
    & $script -Dest $r2.dest -ConfigDir $r2.conf -HermesHome $r2.hh `
        -TaskName 'HCL-Test-No-Such-Task' -NoPrompt -KeepData -NoBackup
    Check 'KeepData keeps vault.yaml' (Test-Path -LiteralPath (Join-Path $r2.conf 'vault.yaml'))
    Check 'program dir still removed' (-not (Test-Path -LiteralPath $r2.dest))
    Check 'NoBackup skips backup' ((@(Get-ChildItem $r2.hh -Filter 'config.yaml.bak-hcl-*')).Count -eq 0)

    Write-Host 'uninstall-client.ps1 tests: ok'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
