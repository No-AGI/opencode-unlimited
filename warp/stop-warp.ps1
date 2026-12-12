# Stop the WARP egress channels (wireproxy instances started by start-warp.ps1).
param(
    [string]$Ports = ''
)
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
if (-not $Ports) {
    $Ports = (Get-ChildItem $root -Filter 'wireproxy-*.pid' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.BaseName -replace '^wireproxy-', '' } | Sort-Object -Unique) -join ','
}
foreach ($p in ($Ports -split ',')) {
    $port = $p.Trim()
    if (-not $port) { continue }
    $pidFile = Join-Path $root ("wireproxy-{0}.pid" -f $port)
    if (Test-Path $pidFile) {
        $procId = (Get-Content $pidFile -Raw).Trim()
        if ($procId -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
            Write-Host ("[+] WARP channel {0} stopped (pid {1})" -f $port, $procId)
        }
    }
}
