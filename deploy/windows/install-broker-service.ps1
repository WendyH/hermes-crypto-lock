# Registers vault-client --broker as a startup task for the current account.
#
# The task must run under the SAME Windows account as Hermes Agent: the named
# pipe uses the default DACL of the creating process, so another account cannot
# open it. That account must not be LocalSystem unless Hermes also runs there.
#
# Run this script from an elevated PowerShell prompt.
#
#   .\install-broker-service.ps1 -ClientPath "C:\Program Files\HermesCryptoLock\vault-client.exe" `
#                                -ConfigPath C:\ProgramData\hermes\vault.yaml
#
# Remove with:
#   Unregister-ScheduledTask -TaskName "HCL-LeaseBroker" -Confirm:$false

[CmdletBinding()]
param(
    [string]$ClientPath = "C:\Program Files\HermesCryptoLock\vault-client.exe",
    [string]$ConfigPath = "C:\ProgramData\hermes\vault.yaml",
    [string]$TaskName = "HCL-LeaseBroker"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ClientPath)) {
    throw "vault-client.exe not found at $ClientPath"
}
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "vault.yaml not found at $ConfigPath"
}

$action = New-ScheduledTaskAction -Execute $ClientPath `
    -Argument "--broker --config `"$ConfigPath`""

$trigger = New-ScheduledTaskTrigger -AtStartup

$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME `
    -LogonType ServiceAccount -RunLevel Highest

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName `
    -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Hermes Crypto Lock lease broker (vault-client --broker)" -Force

Write-Host "Registered scheduled task '$TaskName' for account '$env:USERNAME'."
Write-Host "Start it now with: Start-ScheduledTask -TaskName '$TaskName'"
Write-Host "Logs: %LOCALAPPDATA%\hermes-crypto-lock\logs (or the path in vault.yaml)."
