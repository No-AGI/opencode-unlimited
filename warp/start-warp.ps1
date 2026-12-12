# Start the WARP egress channels (userspace wireguard, no admin needed).
#   .\start-warp.ps1                 -> start every warp-<port>.conf found here
#   .\start-warp.ps1 -Ports 1080,1081
param(
    [string]$Ports = '',
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$wireproxy = Join-Path $root 'wireproxy.exe'

if (-not (Test-Path $wireproxy)) { Write-Host "[!] wireproxy.exe not found in $root"; exit 1 }

function Test-Port([int]$Port, [int]$TimeoutMs = 800) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

if (-not $Ports) {
    $Ports = (Get-ChildItem $root -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
        ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique) -join ','
}
if (-not $Ports) { Write-Host '[=] no WARP channels configured'; exit 0 }

foreach ($p in ($Ports -split ',')) {
    $port = [int]$p.Trim()
    $conf = Join-Path $root ("warp-{0}.conf" -f $port)
    if (-not (Test-Path $conf)) { Write-Host "[!] no config for port $port ($conf) - skipped"; continue }
    if (Test-Port $port) { Write-Host ("[=] WARP channel {0} already listening" -f $port); continue }
    $proc = Start-Process -FilePath $wireproxy -ArgumentList @('-c', $conf) -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $root ("wireproxy-{0}.out.log" -f $port)) `
        -RedirectStandardError  (Join-Path $root ("wireproxy-{0}.err.log" -f $port))
    Set-Content -Path (Join-Path $root ("wireproxy-{0}.pid" -f $port)) -Value $proc.Id -Encoding ascii
    Start-Sleep -Seconds 3
    if (Test-Port $port) { Write-Host ("[+] WARP channel {0} started (pid {1})" -f $port, $proc.Id) }
    else { Write-Warning ("[!] WARP channel {0} did not open the port" -f $port) }
}
