<#
  Stop the proxy + Tor + WARP channels started by start.ps1.

  Processes are identified by the OWNER OF THE PORT (not by the pid file —
  the pid file can go stale, e.g. when tor re-execs itself), and only processes
  that belong to THIS installation are terminated.
#>
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$runDir = Join-Path $root 'run'

function Get-Owner([int]$Port) {
    $c = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $c) { return $null }
    $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    $path = ''
    $cmd = ''
    try { $path = $p.Path } catch {}
    try { $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue).CommandLine } catch {}
    return [pscustomobject]@{ Id = $p.Id; Name = $p.ProcessName; Path = $path; Cmd = $cmd }
}

function Stop-Owner([int]$Port, [string]$Label, [string]$MustMatch) {
    $o = Get-Owner $Port
    if (-not $o) { Write-Host "[=] nothing listening on $Port ($Label)"; return }
    # the process must belong to THIS install folder — otherwise a second
    # installation (or an unrelated process on the same port) would be killed
    $isOurs = $false
    if ($o.Path -and $o.Path -like "*$root*") { $isOurs = $true }
    elseif ($o.Cmd -and $o.Cmd -like "*$root*") { $isOurs = $true }
    if ($isOurs -and $MustMatch) {
        if (-not (($o.Cmd -like "*$MustMatch*") -or ($o.Path -like "*$MustMatch*"))) { $isOurs = $false }
    }
    if (-not $isOurs) {
        Write-Warning "[!] port $Port belongs to '$($o.Path)' (pid $($o.Id)) — not ours, left untouched"
        return
    }
    try {
        Stop-Process -Id $o.Id -Force
        Write-Host "[-] $Label stopped (pid $($o.Id), $Port)"
    } catch {
        Write-Warning "[!] could not stop $Label (pid $($o.Id)): $($_.Exception.Message)"
    }
}

# proxy first, then tor (the proxy would otherwise reconnect to a dying tor)
Stop-Owner 9999 'proxy' 'overflux\main.js'
Stop-Owner 9050 'Tor'            "$root\tor\tor.exe"

# WARP channels
$warpDir = Join-Path $root 'warp'
if (Test-Path $warpDir) {
    $warpStop = Join-Path $warpDir 'stop-warp.ps1'
    if (Test-Path $warpStop) { & $warpStop | ForEach-Object { Write-Host "[warp] $_" } }
}

# clean up stale pid files
foreach ($n in 'overflux', 'tor') {
    $pf = Join-Path $runDir "$n.pid"
    if (Test-Path $pf) { Set-Content -Path $pf -Value '' -Encoding ascii }
}
Write-Host "[*] stop finished"
