<#
  Watchdog: keeps the WARP channels, Tor and the local proxy alive.

  It runs as a scheduled task every 2 minutes and does three things:
    1. asks the proxy for its own state (GET /health?probe=1) - the probe part
       really walks every WARP channel, because an open port proves nothing:
       wireproxy keeps the SOCKS5 port open even when the WireGuard handshake
       never completes;
    2. calls warp\heal-channels.ps1, which repairs dead WARP channels;
    3. restarts the proxy only if the proxy itself is really down.

  PATCH #9 (2026-12-09): every external call is BOUNDED.
    Before, the healer and the restart were called with an unbounded
    `& pwsh ... | Out-String`. One hung wgcf/wireproxy call kept that pipeline
    open forever, so the watchdog never returned, never released the heal
    mutex and the auto-repair of dead channels was dead for 27 hours
    (08.12 15:26 -> 09.12 18:5x). The scheduler could not clean it up either,
    because the task action is wscript.exe (detached), which the scheduler
    does not track - so its ExecutionTimeLimit no longer applies.
    Now: every child process gets a hard timeout and is killed if it exceeds
    it, and the whole watchdog has its own deadline.

  Registered as a scheduled task that runs every 2 minutes:
      pwsh -File install-autostart.ps1 -Watchdog
  Remove:
      pwsh -File install-autostart.ps1 -Uninstall
#>
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$runDir = Join-Path $root 'run'
$logFile = Join-Path $root 'logs\watchdog.log'
if (-not (Test-Path $runDir)) { New-Item -ItemType Directory -Force -Path $runDir | Out-Null }

# the whole watchdog must finish well inside the task's execution limit
$deadline = (Get-Date).AddSeconds(240)
$pwshExe = (Get-Command pwsh -ErrorAction SilentlyContinue).Source
if (-not $pwshExe) { $pwshExe = (Get-Command powershell -ErrorAction SilentlyContinue).Source }

function Write-Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    try { Add-Content -Path $logFile -Value $line -Encoding utf8 } catch { }
}

function Test-Port([int]$Port, [int]$TimeoutMs = 900) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

# PATCH #9: run a child process with a HARD timeout. A child that hangs is
# killed, so the pipeline always closes and the mutex is always released.
function Invoke-Bounded([string]$Exe, [string[]]$ChildArgs, [int]$TimeoutMs, [string]$Tag) {
    $outFile = Join-Path $runDir ("{0}.out" -f $Tag)
    $errFile = Join-Path $runDir ("{0}.err" -f $Tag)
    $text = ''
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList $ChildArgs -NoNewWindow -PassThru `
                -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        if (-not $p.WaitForExit($TimeoutMs)) {
            try { $p.Kill() } catch { }
            try { $p.WaitForExit(5000) } catch { }
            $text = (Get-Content $outFile -Raw -ErrorAction SilentlyContinue)
            return @{ TimedOut = $true; Output = $text }
        }
        $text = (Get-Content $outFile -Raw -ErrorAction SilentlyContinue)
        return @{ TimedOut = $false; Output = $text }
    } catch {
        return @{ TimedOut = $false; Output = ''; Error = $_.Exception.Message }
    }
}

$proxyUp = Test-Port 9999
$torUp   = Test-Port 9050

# --- состояние прокси --------------------------------------------------------
# PATCH #8: an open port does not prove that the proxy works - it can listen
# while it has no usable egress at all. So the watchdog asks the proxy for its
# own state (/health) and restarts it when the state is bad.
# PATCH #9: ?probe=1 really probes every WARP channel (real request through
# the channel), so "warp_healthy=7" stops being a statement of faith.
function Get-Health {
    if (-not $proxyUp) { return $null }
    try {
        $raw = & curl.exe -s --max-time 25 'http://127.0.0.1:9999/health?probe=1' 2>$null
        if (-not $raw) { return $null }
        $txt = ($raw | Out-String).Trim()
        if (-not $txt) { return $null }
        return ($txt | ConvertFrom-Json)
    } catch { return $null }
}

$health = Get-Health
if ($health) {
    $believed = @($health.warp.healthy).Count
    $probedAlive = $null
    $probedDead = $null
    if ($health.warp.probed) {
        $probedAlive = @($health.warp.probed.alive).Count
        $probedDead = @($health.warp.probed.dead).Count
    }
    $strikes = 0
    if ($health.warp.strikes) { $strikes = @($health.warp.strikes.PSObject.Properties).Count }
    $burnedCount = 0
    if ($health.warp.burned) { $burnedCount = @($health.warp.burned.PSObject.Properties).Count }
    if ($probedAlive -ne $null) {
        Write-Log ("health: status={0} tor={1} warp_believed={2} warp_alive={3} warp_dead={4} warp_burned={5} strikes={6} burned_exits={7} paused_models={8}" -f
            $health.status, $health.tor.port, $believed, $probedAlive, $probedDead, $burnedCount, $strikes, $health.burnedExits, (@($health.quotaPausedModels).Count))
    } else {
        Write-Log ("health: status={0} tor={1} warp_healthy={2} warp_burned={3} burned_exits={4} paused_models={5}" -f
            $health.status, $health.tor.port, $believed, $strikes, $health.burnedExits, (@($health.quotaPausedModels).Count))
    }
} elseif ($proxyUp) {
    Write-Log 'health: no answer from /health (old proxy build?) - ports are the only check'
}

# --- лечилка WARP-каналов ---------------------------------------------------
# mutex: лечилка не должна накладываться на себя (задача ходит каждые 2 минуты)
$healMutex = New-Object System.Threading.Mutex($false, 'Local\OpencodeUnlimitedHealMutex')
$healLock = $false
try {
    try { $healLock = $healMutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $healLock = $true }
    if ($healLock) {
        $heal = Join-Path $root 'warp\heal-channels.ps1'
        $healLog = Join-Path $root 'logs\heal.log'
        # The healer's own log is UTF-8 and structured; its stdout goes to the
        # console code page, so reading stdout would give unreadable text.
        $linesBefore = 0
        if (Test-Path $healLog) { try { $linesBefore = @(Get-Content $healLog -Encoding utf8 -ErrorAction SilentlyContinue).Count } catch { $linesBefore = 0 } }
        if (Test-Path $heal) {
            $left = [int]([math]::Max(30, ($deadline - (Get-Date)).TotalSeconds))
            $budget = [math]::Min(150000, $left * 1000)
            $r = Invoke-Bounded $pwshExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $heal) $budget 'heal'
            if ($r.TimedOut) {
                Write-Log ("  heal: TIMEOUT after {0} s - the healer was killed, the mutex is released" -f [math]::Round($budget / 1000))
            }
            if (Test-Path $healLog) {
                $after = @(Get-Content $healLog -Encoding utf8 -ErrorAction SilentlyContinue)
                if ($after.Count -gt $linesBefore) {
                    $new = $after[$linesBefore..($after.Count - 1)]
                    foreach ($l in $new) {
                        if ($l -match 'мёртв|ожил|не удалось|жив|регистрац|итог') { Write-Log ("  heal: " + $l.Trim()) }
                    }
                }
            }
        }
    }
} catch {
    Write-Log ("heal error: " + $_.Exception.Message)
} finally {
    if ($healLock) { try { $healMutex.ReleaseMutex() } catch { } }
    $healMutex.Dispose()
}

# --- перезапуск прокси -------------------------------------------------------
# healthy = the proxy answers /health with status ok AND it has an egress
# (tor or at least one WARP channel). A listening port alone is not enough.
# PATCH #9: the restart is bounded too - start.ps1 waits for Tor and can hang.
if ($health -and $health.status -eq 'ok' -and ($torUp -or (@($health.warp.healthy).Count -gt 0))) { exit 0 }
if ($proxyUp -and -not $health -and ($torUp -or (Test-Port 1080))) { exit 0 }

Write-Log "unhealthy (tor=$torUp proxy=$proxyUp) — restarting"
try {
    $left = [int]([math]::Max(30, ($deadline - (Get-Date)).TotalSeconds))
    $r = Invoke-Bounded $pwshExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $root 'start.ps1'), '-SkipCheck') ([math]::Min(180000, $left * 1000)) 'start'
    if ($r.TimedOut) {
        Write-Log 'restart: TIMEOUT - start.ps1 was killed'
    }
    $ok = (Test-Port 9999)
    Write-Log ("restart {0}" -f $(if ($ok) { 'OK' } else { 'FAILED' }))
    if (-not $ok) {
        ($r.Output -split "`n" | Select-Object -Last 8) | ForEach-Object { Write-Log ("  $_") }
    }
} catch {
    Write-Log ("restart error: " + $_.Exception.Message)
}
