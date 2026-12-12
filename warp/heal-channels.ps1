<#
  Авто-лечилка WARP-каналов.

  Зачем: аккаунты Cloudflare WARP деградируют — канал перестаёт отвечать и по
  IPv6, и по upstream opencode.ai. Прокси помечает такой канал мёртвым на
  15 минут и уходит в Tor, а выходы Tor под дневным лимитом opencode.ai ->
  пользователь видит "You've used today's free messages".

  Что делает этот скрипт (как отдельная задача, раз в 5 минут):
    1. проверяет каждый канал (SOCKS -> api64.ipify.org; пусто = мёртв)
    2. мёртвый канал -> точечный refresh (новый IPv6 от Cloudflare)
    3. не ожил -> перерегистрация аккаунта WARP на этом порту
    4. живых каналов меньше MinAlive -> регистрация новых на свободных портах
    5. прокси НЕ трогает, кроме случая "живых каналов не осталось" (тогда
       клиенту всё равно плохо, и без перезапуска прокси будет 503)

  Регистрация ограничена по частоте (MinSecondsBetweenRegistrations), чтобы
  не ловить рейт-лимит Cloudflare и не забивать журнал.

  Логи: logs\heal.log, состояние: run\heal-state.json
#>
param(
    [int]$MinAlive = 4,
    [int[]]$Ports = @(),
    [int]$MaxRegistrations = 2,
    [int]$MinSecondsBetweenRegistrations = 600,
    [int]$MinSecondsBetweenRepairs = 300,
    [int]$TimeoutSec = 20
)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $root 'logs'
$runDir = Join-Path $root 'run'
$stateFile = Join-Path $runDir 'heal-state.json'
$logFile = Join-Path $logDir 'heal.log'
New-Item -ItemType Directory -Force -Path $logDir, $runDir | Out-Null

function Write-Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Host $line
    try { Add-Content -Path $logFile -Value $line -Encoding utf8 } catch {}
}

function Test-Channel([int]$Port) {
    $ip = (& curl.exe -s --max-time 15 --socks5-hostname "127.0.0.1:$Port" https://api64.ipify.org 2>$null | Out-String).Trim()
    return [pscustomobject]@{ Port = $Port; Alive = [bool]$ip; Ip = $ip }
}

function Get-State {
    if (Test-Path $stateFile) {
        try {
            $st = (Get-Content $stateFile -Raw | ConvertFrom-Json)
            if ($null -eq $st.PSObject.Properties['repairs']) { $st | Add-Member -NotePropertyName 'repairs' -NotePropertyValue ([pscustomobject]@{}) -Force }
            return $st
        } catch {}
    }
    return [pscustomobject]@{ lastRegistration = ''; registrations = 0; repairs = [pscustomobject]@{} }
}
function Save-State($st) {
    try {
        $st | ConvertTo-Json -Depth 5 | Set-Content -Path $stateFile -Encoding utf8
    } catch {}
}

# --- каналы ----------------------------------------------------------------
$confPorts = (Get-ChildItem $PSScriptRoot -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
    ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { [int]$Matches[1] } } | Sort-Object -Unique)
if ($Ports.Count -gt 0) { $confPorts = $Ports | Sort-Object -Unique }

$alive = @(); $dead = @()
foreach ($p in $confPorts) {
    $c = Test-Channel $p
    if ($c.Alive) { $alive += $c } else { $dead += $c }
}
Write-Log ("проверка: " + $alive.Count + " живых, " + $dead.Count + " мёртвых (каналов всего " + $confPorts.Count + ")")

# --- 1. чиним мёртвые: точечный refresh ------------------------------------
$state = Get-State
if ($dead.Count) {
    $refresh = Join-Path $PSScriptRoot 'refresh.ps1'
    foreach ($d in $dead) {
        # cooldown на один канал: не дёргаем его чаще, чем раз в MinSecondsBetweenRepairs
        $lastRepair = $null
        if ($state.repairs.PSObject.Properties[$d.Port]) {
            try { $lastRepair = [datetime]::Parse($state.repairs.PSObject.Properties[$d.Port].Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } catch {}
        }
        if ($lastRepair -and ((Get-Date) - $lastRepair).TotalSeconds -lt $MinSecondsBetweenRepairs) {
            Write-Log ("канал " + $d.Port + " мёртв, но прошлый ремонт был " + [math]::Round(((Get-Date) - $lastRepair).TotalSeconds) + " с назад — пропускаю (cooldown " + $MinSecondsBetweenRepairs + " с)")
            continue
        }
        Write-Log ("канал " + $d.Port + " мёртв -> refresh (новый IPv6)")
        $state.repairs | Add-Member -NotePropertyName ([string]$d.Port) -NotePropertyValue (Get-Date).ToString('o') -Force
        Save-State $state
        if (Test-Path $refresh) {
            & $refresh -Ports $d.Port -WaitSec 12 | ForEach-Object { Write-Log ("  " + $_) }
        } else {
            Write-Log ("  refresh.ps1 не найден")
        }
        Start-Sleep -Seconds 3
        $c = Test-Channel $d.Port
        if ($c.Alive) {
            Write-Log ("  канал " + $d.Port + " ожил: " + $c.Ip)
            $alive += $c
        } else {
            Write-Log ("  канал " + $d.Port + " не ожил после refresh")
        }
    }
}

# --- 2. не ожившие -> перерегистрация аккаунта -----------------------------
$lastReg = [datetime]::MinValue
if ($state.lastRegistration) {
    try { $lastReg = [datetime]::Parse($state.lastRegistration, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) } catch {}
}
$sinceLast = ((Get-Date) - $lastReg).TotalSeconds
$regAllowed = ($sinceLast -ge $MinSecondsBetweenRegistrations)

$stillDead = @()
foreach ($d in $dead) {
    $c = Test-Channel $d.Port
    if (-not $c.Alive) { $stillDead += $d.Port }
}

if ($stillDead.Count -and -not $regAllowed) {
    Write-Log ("перерегистрация отложена: с прошлой прошло " + [math]::Round($sinceLast) + " с (нужно " + $MinSecondsBetweenRegistrations + ")")
}

if ($stillDead.Count -and $regAllowed) {
    $wgcf = Get-ChildItem $PSScriptRoot -Filter 'wgcf_*_windows_amd64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $wgcf) {
        Write-Log "wgcf не найден — перерегистрация невозможна"
    } else {
        foreach ($port in ($stillDead | Select-Object -First $MaxRegistrations)) {
            Write-Log ("перерегистрация аккаунта WARP на порту " + $port)
            $acctDir = Join-Path $PSScriptRoot ("acct-{0}" -f $port)
            New-Item -ItemType Directory -Force -Path $acctDir | Out-Null
            # старые файлы аккаунта убираем в сторону (пересоздаются)
            foreach ($old in 'wgcf-account.toml','wgcf-profile.conf') {
                $op = Join-Path $acctDir $old
                if (Test-Path $op) {
                    $arc = Join-Path $acctDir ($old + '.old-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
                    Move-Item -LiteralPath $op -Destination $arc -Force
                }
            }
            $o = Join-Path $acctDir 'register.out.txt'; $e = Join-Path $acctDir 'register.err.txt'
            $p = Start-Process -FilePath $wgcf.FullName -ArgumentList @('register', '--accept-tos') `
                    -WorkingDirectory $acctDir -NoNewWindow -Wait -PassThru `
                    -RedirectStandardOutput $o -RedirectStandardError $e
            $acctFile = Join-Path $acctDir 'wgcf-account.toml'
            $tail = (Get-Content $e -ErrorAction SilentlyContinue | Select-Object -Last 2) -join ' '
            if (-not (Test-Path $acctFile) -or $tail -notmatch 'Successfully created') {
                Write-Log ("  регистрация не удалась (exit=" + $p.ExitCode + "): " + ($tail -replace '\s+',' '))
                continue
            }
            Start-Process -FilePath $wgcf.FullName -ArgumentList @('generate') -WorkingDirectory $acctDir `
                -NoNewWindow -Wait -RedirectStandardOutput (Join-Path $acctDir 'generate.out.txt') `
                -RedirectStandardError (Join-Path $acctDir 'generate.err.txt') | Out-Null
            $prof = Join-Path $acctDir 'wgcf-profile.conf'
            if (-not (Test-Path $prof)) { Write-Log "  профиль не создан"; continue }
            & (Join-Path $PSScriptRoot 'make-profile.ps1') -Port $port -Profile $prof -Out (Join-Path $PSScriptRoot ("warp-{0}.conf" -f $port)) | ForEach-Object { Write-Log ("  " + $_) }
            $state.lastRegistration = (Get-Date).ToString('o')
            $state.registrations = [int]$state.registrations + 1
            Save-State $state
            Start-Sleep -Seconds 5
            # поднимаем канал с новым профилем
            $pidFile = Join-Path $PSScriptRoot ("wireproxy-{0}.pid" -f $port)
            if (Test-Path $pidFile) {
                $pidVal = (Get-Content $pidFile -Raw).Trim()
                if ($pidVal -and (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) { Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue }
            }
            $wp = Join-Path $PSScriptRoot 'wireproxy.exe'
            if (Test-Path $wp) {
                $np = Start-Process -FilePath $wp -ArgumentList @('-c', (Join-Path $PSScriptRoot ("warp-{0}.conf" -f $port))) `
                        -WindowStyle Hidden -PassThru `
                        -RedirectStandardOutput (Join-Path $PSScriptRoot ("wireproxy-{0}.out.log" -f $port)) `
                        -RedirectStandardError  (Join-Path $PSScriptRoot ("wireproxy-{0}.err.log" -f $port))
                Set-Content -Path $pidFile -Value $np.Id -Encoding ascii
                Write-Log ("  wireproxy запущен, pid=" + $np.Id)
            }
            Start-Sleep -Seconds 10
            $c = Test-Channel $port
            if ($c.Alive) { Write-Log ("  канал " + $port + " ожил с новым аккаунтом: " + $c.Ip); $alive += $c }
            else { Write-Log ("  канал " + $port + " всё ещё не отвечает") }
        }
    }
}

# --- 3. добрать каналы до MinAlive -----------------------------------------
if ($alive.Count -lt $MinAlive -and $regAllowed) {
    $wgcf = Get-ChildItem $PSScriptRoot -Filter 'wgcf_*_windows_amd64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    $nextPort = 1085
    while ((Get-ChildItem $PSScriptRoot -Filter ("warp-{0}.conf" -f $nextPort) -ErrorAction SilentlyContinue) -and $nextPort -lt 1120) { $nextPort++ }
    Write-Log ("живых каналов " + $alive.Count + " < " + $MinAlive + " -> регистрирую новый на порту " + $nextPort)
    if ($wgcf) {
        $acctDir = Join-Path $PSScriptRoot ("acct-{0}" -f $nextPort)
        New-Item -ItemType Directory -Force -Path $acctDir | Out-Null
        $o = Join-Path $acctDir 'register.out.txt'; $e = Join-Path $acctDir 'register.err.txt'
        $p = Start-Process -FilePath $wgcf.FullName -ArgumentList @('register', '--accept-tos') `
                -WorkingDirectory $acctDir -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $o -RedirectStandardError $e
        $acctFile = Join-Path $acctDir 'wgcf-account.toml'
        $tail = (Get-Content $e -ErrorAction SilentlyContinue | Select-Object -Last 2) -join ' '
        if ((Test-Path $acctFile) -and $tail -match 'Successfully created') {
            Start-Process -FilePath $wgcf.FullName -ArgumentList @('generate') -WorkingDirectory $acctDir `
                -NoNewWindow -Wait -RedirectStandardOutput (Join-Path $acctDir 'generate.out.txt') `
                -RedirectStandardError (Join-Path $acctDir 'generate.err.txt') | Out-Null
            $prof = Join-Path $acctDir 'wgcf-profile.conf'
            if (Test-Path $prof) {
                & (Join-Path $PSScriptRoot 'make-profile.ps1') -Port $nextPort -Profile $prof -Out (Join-Path $PSScriptRoot ("warp-{0}.conf" -f $nextPort)) | ForEach-Object { Write-Log ("  " + $_) }
                $state.lastRegistration = (Get-Date).ToString('o')
                $state.registrations = [int]$state.registrations + 1
                Save-State $state
                $wp = Join-Path $PSScriptRoot 'wireproxy.exe'
                if (Test-Path $wp) {
                    $np = Start-Process -FilePath $wp -ArgumentList @('-c', (Join-Path $PSScriptRoot ("warp-{0}.conf" -f $nextPort))) `
                            -WindowStyle Hidden -PassThru `
                            -RedirectStandardOutput (Join-Path $PSScriptRoot ("wireproxy-{0}.out.log" -f $nextPort)) `
                            -RedirectStandardError  (Join-Path $PSScriptRoot ("wireproxy-{0}.err.log" -f $nextPort))
                    Set-Content -Path (Join-Path $PSScriptRoot ("wireproxy-{0}.pid" -f $nextPort)) -Value $np.Id -Encoding ascii
                    Start-Sleep -Seconds 10
                    $c = Test-Channel $nextPort
                    if ($c.Alive) { Write-Log ("  новый канал " + $nextPort + " живой: " + $c.Ip) }
                    else { Write-Log ("  новый канал " + $nextPort + " не отвечает") }
                }
            }
        } else {
            Write-Log ("  регистрация не удалась: " + ($tail -replace '\s+',' '))
        }
    }
}

# --- 4. крайний случай: живых каналов нет -> прокси надо перезапустить -----
$finalAlive = @()
foreach ($p in (Get-ChildItem $PSScriptRoot -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
                 ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { [int]$Matches[1] } } | Sort-Object -Unique)) {
    $c = Test-Channel $p
    if ($c.Alive) { $finalAlive += $c }
}
Write-Log ("итог: живых каналов " + $finalAlive.Count)
if ($finalAlive.Count -eq 0) {
    Write-Log "живых каналов не осталось — прокси без выхода (503), перезапускаю его" -ForegroundColor Yellow
    $stop = Join-Path $root 'stop.ps1'
    $start = Join-Path $root 'start.ps1'
    if ((Test-Path $stop) -and (Test-Path $start)) {
        & pwsh -NoProfile -ExecutionPolicy Bypass -File $stop | ForEach-Object { Write-Log ("  " + $_) }
        & pwsh -NoProfile -ExecutionPolicy Bypass -File $start -SkipCheck | ForEach-Object { Write-Log ("  " + $_) }
    }
}
