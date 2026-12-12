<#
  Register / remove the autostart tasks for the opencode-unlimited bridge.

    install-autostart.ps1              -> start the stack at logon
    install-autostart.ps1 -Watchdog    -> ... + a watchdog that runs every 2 minutes
    install-autostart.ps1 -Uninstall   -> remove both
#>
param([switch]$Uninstall, [switch]$Watchdog)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StartTask = 'Opencode-Unlimited'
$WatchTask = 'Opencode-Unlimited-Watchdog'

function Remove-Task([string]$Name) {
    if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false
        Write-Host "[+] task '$Name' removed"
    } else {
        Write-Host "[=] task '$Name' not registered"
    }
}

if ($Uninstall) {
    Remove-Task $StartTask
    Remove-Task $WatchTask
    exit 0
}

$pwshExe = (Get-Command pwsh -ErrorAction SilentlyContinue).Source
if (-not $pwshExe) { $pwshExe = (Get-Command powershell).Source }

# --- hidden launcher ----------------------------------------------------------
# Windows 11 по умолчанию открывает консольные приложения в Windows Terminal,
# и ТЕРМИНАЛ ИГНОРИРУЕТ -WindowStyle Hidden: каждое срабатывание задачи
# показывало видимую вкладку терминала (раз в 2 минуты от watchdog).
# Обёртка run-hidden.vbs запускает скрипт через wscript.exe (GUI-приложение,
# у него нет своей консоли) с окном в стиле 0 (скрыто) -> задача работает
# полностью в фоне, без окон и вкладок.
$hidden = Join-Path $root 'run-hidden.vbs'
$wscript = Join-Path $env:WINDIR 'System32\wscript.exe'
if (-not (Test-Path $hidden)) { throw "run-hidden.vbs not found: $hidden" }
if (-not (Test-Path $wscript)) { $wscript = 'wscript.exe' }
function Get-HiddenAction([string]$Script) {
    New-ScheduledTaskAction -Execute $wscript -Argument "//B //nologo `"$hidden`" `"$pwshExe`" `"$Script`""
}

# --- start at logon ---------------------------------------------------------
# Триггер AtLogOn ОБЯЗАТЕЛЬНО с -User: без привязки к пользователю Windows
# отклоняет регистрацию ("Отказано в доступе") для RunLevel=Limited.
# Плюс почасовой повтор как страховка: задача, зарегистрированная после
# последнего входа в Windows, иначе просто ждёт следующего входа
# (LastTaskResult=267011 "задача ещё не запускалась").
$startScript = Join-Path $root 'start.ps1'
$action = Get-HiddenAction $startScript
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$triggerHourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours 1)
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 0) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $StartTask -Action $action -Trigger @($trigger, $triggerHourly) -Settings $settings `
    -Description 'opencode-unlimited: local WARP/Tor rotating proxy for opencode.ai' -Force | Out-Null
Write-Host "[+] task '$StartTask' registered (at logon + hourly, hidden, no admin rights)"

# --- watchdog every 2 minutes ----------------------------------------------
if ($Watchdog) {
    $watchScript = Join-Path $root 'watchdog.ps1'
    $wAction = Get-HiddenAction $watchScript
    $wTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
    $wSettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $WatchTask -Action $wAction -Trigger $wTrigger -Settings $wSettings `
        -Description 'opencode-unlimited watchdog: restarts WARP/Tor + proxy if they die' -Force | Out-Null
    Write-Host "[+] task '$WatchTask' registered (every 2 minutes)"
}

Write-Host "[*] remove everything:  pwsh -File `"$(Join-Path $root 'install-autostart.ps1')`" -Uninstall"
