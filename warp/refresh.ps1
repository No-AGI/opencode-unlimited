# Refresh the WARP channels: restart wireproxy so Cloudflare hands out a NEW
# IPv6 address. The free-model allowance of opencode.ai is bound to the egress
# IP, so a fresh address means a fresh allowance (measured 2026-12-06: after a
# VPN switch every channel got a new /64 and the 429 stopped).
#   .\refresh.ps1                 -> refresh all channels
#   .\refresh.ps1 -Ports 1080,1081
param(
    [string]$Ports = '',
    [int]$WaitSec = 12
)
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot

if (-not $Ports) {
    $Ports = (Get-ChildItem $root -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
        ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique) -join ','
}
if (-not $Ports) { Write-Host '[=] no WARP channels configured'; exit 0 }

foreach ($p in ($Ports -split ',')) {
    $port = $p.Trim()
    if (-not $port) { continue }
    $pidFile = Join-Path $root ("wireproxy-{0}.pid" -f $port)
    $before = ''
    try {
        $before = (curl.exe -s --max-time 12 --socks5-hostname "127.0.0.1:$port" https://api64.ipify.org 2>$null | Out-String).Trim()
    } catch {}
    if (Test-Path $pidFile) {
        $procId = (Get-Content $pidFile -Raw).Trim()
        if ($procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2
    & (Join-Path $root 'start-warp.ps1') -Ports $port | Out-Null
    Start-Sleep -Seconds $WaitSec
    $after = ''
    try {
        $after = (curl.exe -s --max-time 15 --socks5-hostname "127.0.0.1:$port" https://api64.ipify.org 2>$null | Out-String).Trim()
    } catch {}
    if ($after -and $after -ne $before) {
        Write-Host ("[+] channel {0}: {1} -> {2} (new address)" -f $port, $before, $after)
    } elseif ($after) {
        Write-Host ("[=] channel {0}: address unchanged ({1})" -f $port, $after)
    } else {
        Write-Warning ("[!] channel {0}: no IPv6 answer after the refresh" -f $port)
    }
}
