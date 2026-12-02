# Small parsing helpers shared by install-client.ps1 and its tests.
# They only handle paths/YAML structure; no secret values are ever printed.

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
