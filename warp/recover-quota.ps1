<#
  Восстановление квоты free-моделей opencode.ai.

  ВАЖНО: не запускать во время активной работы в opencode.
  Перезапуск прокси даёт окно ~1-2 с, когда порт 9999 закрыт (клиент получит
  ECONNREFUSED и попробует ещё раз), а обновление каналов — окно ~5-10 с на
  КАЖДЫЙ канал, в течение которого этот канал не отвечает. Порядок шагов
  специально такой, чтобы в эти окна продолжали работать остальные каналы:

    1) перезапуск прокси  — сбрасывает его 15-минутные метки "канал мёртв"
                            (после них прокси уходит в Tor, а Tor под лимитом)
    2) refresh.ps1        — новые IPv6 по одному каналу за раз; остальные
                            в это время продолжают обслуживать трафик
    3) перезапуск прокси  — сбрасывает метки, появившиеся из-за шага 2
    4) живой прогон       — проверка настоящим клиентом opencode

  Использование:
    pwsh -File recover-quota.ps1                 -> шаги 1-3 (+ подсказка для шага 4)
    pwsh -File recover-quota.ps1 -Verify         -> + живой прогон free-модели
    pwsh -File recover-quota.ps1 -Ports 1080,1081
    pwsh -File recover-quota.ps1 -NoProxyRestart -> не перезапускать прокси
    pwsh -File recover-quota.ps1 -Model opencode/flint-40b-free
#>
param(
    [string]$Ports = '',
    [int]$WaitSec = 12,
    [switch]$Verify,
    [switch]$NoProxyRestart,
    [string]$Model = 'opencode/subq-savant-1.4-free'
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot

function Test-Port([int]$Port, [int]$TimeoutMs = 900) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

function Restart-Proxy {
    $marker = Join-Path $root 'overflux\main.js'
    $owner = Get-NetTCPConnection -State Listen -LocalPort 9999 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($owner) {
        $cmd = ''
        try { $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$($owner.OwningProcess)" -ErrorAction SilentlyContinue).CommandLine } catch {}
        if ($cmd -and $cmd -like "*$marker*") {
            Write-Host ("  останавливаю прокси pid=" + $owner.OwningProcess)
            Stop-Process -Id $owner.OwningProcess -Force -ErrorAction SilentlyContinue
            $t0 = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $t0 -and (Test-Port 9999)) { Start-Sleep -Milliseconds 300 }
        } else {
            Write-Warning ("порт 9999 занят чужим процессом: " + $cmd + " — не трогаю")
            return $false
        }
    } else {
        Write-Host "  прокси уже не слушает 9999"
    }
    $startScript = Join-Path $root 'start.ps1'
    if (Test-Path $startScript) {
        & $startScript -SkipCheck | ForEach-Object { "  $_" }
        $t1 = (Get-Date).AddSeconds(45)
        while ((Get-Date) -lt $t1 -and -not (Test-Port 9999)) { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Port 9999) { Write-Host "  прокси поднят, порт 9999 открыт" -ForegroundColor Green; return $true }
    Write-Warning "прокси не поднялся — смотри logs\overflux.log"
    return $false
}

Write-Host "ВОССТАНОВЛЕНИЕ КВОТЫ free-моделей" -ForegroundColor Cyan
Write-Host "Если сейчас идёт работа в opencode — подожди: перезапуск прокси" -ForegroundColor Yellow
Write-Host "даёт окно ~1-2 с без порта 9999 (клиент получит ECONNREFUSED)." -ForegroundColor Yellow
Write-Host ""

# --- 1. сбросить устаревшие метки "канал мёртв" ---------------------------
if (-not $NoProxyRestart) {
    Write-Host "[1/4] перезапускаю прокси (сброс меток 'канал мёртв')" -ForegroundColor Cyan
    Restart-Proxy | Out-Null
    Write-Host ""
}

# --- 2. новые IPv6 по одному каналу ----------------------------------------
Write-Host "[2/4] обновляю WARP-каналы по одному (новый IPv6 = новая квота)" -ForegroundColor Cyan
$refresh = Join-Path $PSScriptRoot 'refresh.ps1'
if (Test-Path $refresh) {
    if ($Ports) { & $refresh -Ports $Ports -WaitSec $WaitSec }
    else { & $refresh -WaitSec $WaitSec }
} else {
    Write-Warning "refresh.ps1 не найден рядом: $refresh"
}

# --- 2b. здоровье каналов --------------------------------------------------
Write-Host ""
Write-Host "[2b] здоровье каналов после обновления:" -ForegroundColor Cyan
$confPorts = (Get-ChildItem $PSScriptRoot -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
    ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique)
$dead = @()
foreach ($p in $confPorts) {
    $ip = (& curl.exe -s --max-time 15 --socks5-hostname "127.0.0.1:$p" https://api64.ipify.org 2>$null | Out-String).Trim()
    if ($ip) { Write-Host ("  {0,-6} : UP   IPv6 {1}" -f $p, $ip) }
    else { $dead += $p; Write-Host ("  {0,-6} : DOWN (канал не отвечает)" -f $p) -ForegroundColor Yellow }
}
if ($dead.Count) {
    Write-Host ""
    Write-Warning ("канал(ы) " + ($dead -join ', ') + " не ожили: аккаунт WARP деградировал.")
    Write-Warning "перерегистрировать аккаунт на этом порту:"
    Write-Warning ("    pwsh -File register-channels.ps1 -Ports " + ($dead -join ','))
}

# --- 3. сбросить метки, появившиеся из-за обновления ----------------------
if (-not $NoProxyRestart) {
    Write-Host ""
    Write-Host "[3/4] перезапускаю прокси ещё раз (метки из-за шага 2)" -ForegroundColor Cyan
    Restart-Proxy | Out-Null
}

# --- 4. живой прогон -------------------------------------------------------
Write-Host ""
if ($Verify) {
    Write-Host "[4/4] живой прогон: $Model" -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = (& opencode run -m $Model 'Ответь одним словом: OK?' 2>&1 | Out-String)
    $dt = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $failed = ($out -match 'Free usage limit reached|Error:|Provider request failed|timed out|ECONNREFUSED')
    if ($failed) {
        Write-Host ("  НЕ ОТВЕТИЛ за " + $dt + "s") -ForegroundColor Red
        Write-Host ("  " + (($out -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | '))
        Write-Host "  если опять 429 — нужен ещё один WARP-аккаунт (pwsh -File register-channels.ps1 -Ports <свободный>)"
    } else {
        Write-Host ("  ОТВЕТИЛ за " + $dt + "s") -ForegroundColor Green
        Write-Host ("  " + (($out -split "`n" | Where-Object { $_.Trim() } | Select-Object -Skip 1 -First 2) -join ' | '))
    }
} else {
    Write-Host "[4/4] проверить живым клиентом:" -ForegroundColor Cyan
    Write-Host ("  opencode run -m " + $Model + " 'Ответь одним словом: OK?'")
    Write-Host "  (или запусти этот скрипт с -Verify)"
}
