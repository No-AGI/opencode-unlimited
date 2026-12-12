# Add more WARP egress channels (each one = one Cloudflare account = one own
# egress IP, so each one has its own daily allowance on opencode.ai).
#
#   .\add-channels.ps1                  -> add 2 channels on the free ports 1085,1086
#   .\add-channels.ps1 -Count 1         -> add 1 channel
#   .\add-channels.ps1 -Ports 1085,1086 -> exact ports
#
# Cloudflare rate-limits the registration (~1 account per 90 s), so the script
# waits between the registrations. The new warp-<port>.conf files are picked up
# by start.ps1 and by the healer on the next run.
param(
    [int]$Count = 2,
    [int[]]$Ports = @(),
    [int]$WaitBetweenSeconds = 95
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$overfluxRoot = Split-Path -Parent $root

function Test-Port([int]$Port, [int]$TimeoutMs = 800) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

function Get-FreePort {
    $p = 1085
    while ($p -lt 1120) {
        $conf = Join-Path $root ("warp-{0}.conf" -f $p)
        if (-not (Test-Path $conf) -and -not (Test-Port $p)) { return $p }
        $p++
    }
    throw 'no free WARP port between 1085 and 1119'
}

$useFreePorts = ($Ports.Count -eq 0)
$total = if ($useFreePorts) { $Count } else { $Ports.Count }

$i = 0
while ($i -lt $total) {
    $i++
    # a free port must be looked up right before the registration: two ports
    # looked up in advance returned the same number twice (nothing was written
    # to disk between the two lookups yet).
    $port = if ($useFreePorts) { Get-FreePort } else { $Ports[$i - 1] }
    Write-Host ("[*] channel {0}/{1} -> port {2}" -f $i, $total, $port)
    & (Join-Path $root 'new-account.ps1') -Port $port -WaitBetweenSeconds 0 | ForEach-Object { Write-Host $_ }
    & (Join-Path $root 'start-warp.ps1') -Ports ([string]$port) | ForEach-Object { Write-Host $_ }
    if (-not (Test-Port $port)) { Write-Warning ("channel {0} did not open its port" -f $port) }
    if ($i -lt $total -and $WaitBetweenSeconds -gt 0) {
        Write-Host ("[*] waiting {0} s before the next registration" -f $WaitBetweenSeconds)
        Start-Sleep -Seconds $WaitBetweenSeconds
    }
}

$confs = (Get-ChildItem $root -Filter 'warp-*.conf' | ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique)
Write-Host ("[+] WARP channels configured: {0}" -f ($confs -join ', '))
