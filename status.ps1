<#
  Status of the opencode-unlimited stack + the state of the opencode.ai free quota.

  status.ps1              -> everything below
  status.ps1 -SkipProbe   -> without the live probe (no request to the API)
  status.ps1 -WindowMin 60-> stats over the last hour
#>
param(
    [switch]$SkipProbe,
    [int]$WindowMin = 30,
    [string]$Model = ''
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfgPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
$logPath = Join-Path $root 'logs\overflux.log'

function Test-Port([int]$Port, [int]$TimeoutMs = 900) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

Write-Host "== opencode-unlimited status ==" -ForegroundColor Cyan
Write-Host ("root: {0}" -f $root)

$torUp = Test-Port 9050
$pxUp  = Test-Port 9999
Write-Host ("Tor SOCKS 9050 : {0}" -f $(if ($torUp) { 'UP' } else { 'DOWN' }))
Write-Host ("Proxy    9999  : {0}" -f $(if ($pxUp) { 'UP' } else { 'DOWN' }))

# WARP channels
$warpDir = Join-Path $root 'warp'
if (Test-Path $warpDir) {
    $confs = Get-ChildItem $warpDir -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
        ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique
    foreach ($p in $confs) {
        $up = Test-Port ([int]$p)
        Write-Host ("WARP    {0,-5} : {1}" -f $p, $(if ($up) { 'UP' } else { 'DOWN' }))
    }
}

# PATCH #8: the real state of the proxy. An open port proves nothing (the
# wireproxy port stays open even when the tunnel is dead), so the proxy is
# asked for its own state, and ?probe=1 really walks every WARP channel.
if ($pxUp) {
    try {
        $raw = & curl.exe -s --max-time 30 'http://127.0.0.1:9999/health?probe=1' 2>$null
        if ($raw) {
            $h = ($raw | Out-String).Trim() | ConvertFrom-Json
            Write-Host ("health : status={0} pid={1} uptime={2}s tor={3} log={4} MB" -f
                $h.status, $h.pid, $h.uptimeSec, $h.tor.port, [math]::Round($h.logBytes / 1MB, 2))
            if ($h.warp.probed) {
                $alive = @($h.warp.probed.alive)
                $dead = @($h.warp.probed.dead)
                Write-Host ("WARP probe: живы {0} из {1}{2}" -f $alive.Count, @($h.warp.configured).Count,
                    $(if ($dead.Count) { " | МЁРТВЫЕ: " + ($dead -join ',') } else { '' }))
                foreach ($p in $alive) {
                    if ($h.warp.probed.ips.$p) { Write-Host ("   {0,-6} {1}" -f $p, $h.warp.probed.ips.$p) }
                }
            }
            if (@($h.quotaPausedModels).Count) {
                Write-Host ("models on quota pause: {0}" -f (@($h.quotaPausedModels) -join ', '))
            }
        }
    } catch { }
}

foreach ($pair in @(@('tor', 9050), @('overflux', 9999))) {
    $n = $pair[0]; $port = $pair[1]
    $c = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) {
        $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        Write-Host ("{0,-7} port {1,-5} pid {2,-8} : {3}" -f $n, $port, $c.OwningProcess, $(if ($p) { $p.ProcessName } else { '?' }))
    } else {
        Write-Host ("{0,-7} port {1,-5} : DOWN" -f $n, $port)
    }
}

if ($torUp) {
    $ip = & curl.exe -s --max-time 25 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip 2>$null
    if ($ip) { Write-Host ("exit node: {0}" -f (($ip | Out-String) -replace '\s+', ' ')) }
}

if (Test-Path $cfgPath) {
    $text = [System.IO.File]::ReadAllText($cfgPath)
    $m = [regex]::Match($text, '"baseURL"\s*:\s*"(http://127\.0\.0\.1:9999[^"]*)"')
    if ($m.Success) {
        Write-Host ("opencode cfg : provider baseURL -> {0}  [PROXY ON]" -f $m.Groups[1].Value) -ForegroundColor Yellow
    } else {
        Write-Host "opencode cfg : no proxy baseURL   [PROXY OFF]"
    }
} else {
    Write-Host ("opencode cfg : not found at $cfgPath")
}

$task = Get-ScheduledTask -TaskName 'Opencode-Unlimited' -ErrorAction SilentlyContinue
Write-Host ("autostart    : {0}" -f $(if ($task) { 'registered' } else { 'not registered' }))

# ---------------------------------------------------------------- quota ----
Write-Host ""
Write-Host "== Квота free-моделей opencode.ai ==" -ForegroundColor Cyan

if (Test-Path $logPath) {
    $cut = (Get-Date).ToUniversalTime().AddMinutes(-$WindowMin)
    $stats = @{}
    $lastVerdict = ''
    foreach ($l in (Get-Content $logPath -Encoding UTF8)) {
        if ($l -match '^\[(?<ts>[^\]]+)\]') {
            $t = [datetime]::Parse($Matches.ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
            if ($t -lt $cut) { continue }
        }
        if ($l -match '\[model (?<m>[^\]]+)\] \(attempt') {
            $script:curModel = $Matches.m.Trim()
        }
        elseif ($l -match 'response: http (?<c>200|429)') {
            if ($script:curModel) {
                $k = $script:curModel
                if (-not $stats.ContainsKey($k)) { $stats[$k] = @{ ok = 0; rl = 0 } }
                if ($Matches.c -eq '200') { $stats[$k].ok++ } else { $stats[$k].rl++ }
                $script:curModel = $null
            }
        }
        if ($l -match 'VERDICT: (?<v>.+)$') { $lastVerdict = $Matches.v.Trim() }
    }
    Write-Host ("последние {0} мин:" -f $WindowMin)
    if ($stats.Count -eq 0) { Write-Host "  (нет запросов)" }
    foreach ($k in ($stats.Keys | Sort-Object)) {
        $s = $stats[$k]
        Write-Host ("  {0,-30} 200={1,-4} 429={2}" -f $k, $s.ok, $s.rl)
    }
    if ($lastVerdict) { Write-Host ("последний вердикт прокси: {0}" -f $lastVerdict) -ForegroundColor DarkGray }
}

if (-not $SkipProbe -and $pxUp) {
    Write-Host ""
    Write-Host "-- живой прогон НАСТОЯЩИМ клиентом opencode --" -ForegroundColor DarkGray
    # важно: проб должен идти настоящим клиентом opencode. Самодельный запрос
    # (curl) не проходит по free-квоте ВСЕГДА — любые заголовки, тело, ключ и
    # exit-IP дают 429. Поэтому curl здесь бесполезен.
    $probeModel = if ($Model) { $Model } else { 'opencode/subq-savant-1.4-free' }
    $t0 = Get-Date
    $out = (& opencode run -m $probeModel 'Ответь одним словом: OK?' 2>&1 | Out-String)
    $dt = [int]((Get-Date) - $t0).TotalSeconds
    $failed = ($out -match 'Free usage limit reached|Error:|Provider request failed')
    $answer = ($out -split "`n" | Where-Object { $_.Trim() } | Select-Object -Skip 1 -First 2) -join ' | '
    if ($failed) {
        Write-Host ("  {0}: 429/ошибка за {1}s" -f $probeModel, $dt)
        $modelShort = ($probeModel -split '/')[-1]
        $okBefore = 0
        if ($stats.ContainsKey($modelShort)) { $okBefore = $stats[$modelShort].ok }
        if ($okBefore -gt 0) {
            Write-Host ("  ВЕРДИКТ: по модели есть успехи за окно ({0} x 200) -> горячие exit-IP. Tor ПОМОЖЕТ: просто повторить." -f $okBefore) -ForegroundColor Yellow
        } else {
            Write-Host "  ВЕРДИКТ: успехов по модели нет -> дневная квота исчерпана, Tor не поможет." -ForegroundColor Yellow
        }
    } else {
        Write-Host ("  {0}: ОТВЕТИЛ за {1}s -> {2}" -f $probeModel, $dt, $answer.Substring(0, [Math]::Min(60, $answer.Length))) -ForegroundColor Green
        Write-Host "  ВЕРДИКТ: мост работает, модель отвечает. Ничего делать не надо." -ForegroundColor Green
    }
}

Write-Host ""
foreach ($lf in 'overflux.log', 'tor.log') {
    $p = Join-Path $root "logs\$lf"
    if (Test-Path $p) {
        $last = Get-Content $p -Tail 3 -ErrorAction SilentlyContinue
        if ($last) { Write-Host "--- $lf (tail) ---"; $last | ForEach-Object { "   $_" } }
    }
}
