<#
  opencode-unlimited installer — one script, no admin rights needed.

  What it does:
    1. checks the prerequisites (node.js, curl.exe, opencode)
    2. renders tor\torrc with a FRESH control password created on this machine
    3. (optional) registers Cloudflare WARP accounts = egress channels
    4. patches ~/.config/opencode/opencode.json so the opencode provider goes
       through the local proxy (and hides the paid models)
    5. registers the autostart tasks (logon + watchdog every 2 min)
    6. starts the stack and prints the next steps

  Usage:
    pwsh -File install.ps1                       -> install without WARP channels
    pwsh -File install.ps1 -RegisterWarp         -> + register 3 WARP accounts
    pwsh -File install.ps1 -RegisterWarp -WarpChannels 5
    pwsh -File install.ps1 -SkipTor -SkipAutostart
#>
param(
    [int]$WarpChannels = 3,
    [switch]$RegisterWarp,
    [switch]$SkipTor,
    [switch]$SkipAutostart,
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$runDir = Join-Path $root 'run'
$logDir = Join-Path $root 'logs'
$bakDir = Join-Path $root 'backups'
$torExe = Join-Path $root 'tor\tor.exe'
$torTpl = Join-Path $root 'tor\torrc.template'
$torrc  = Join-Path $root 'tor\torrc'

Write-Host "=================================================" -ForegroundColor Cyan
Write-Host "  opencode-unlimited — free-модели opencode через свои IP-выходы" -ForegroundColor Cyan
Write-Host "=================================================" -ForegroundColor Cyan
Write-Host ("install folder: {0}" -f $root)
Write-Host ""

New-Item -ItemType Directory -Force -Path $runDir, $logDir, $bakDir | Out-Null

# ------------------------------------------------------- 1. prerequisites ---
Write-Host "[1/6] prerequisites" -ForegroundColor Cyan
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($nodeCmd) { Write-Host ("  node      : {0}" -f $nodeCmd.Source) }
else {
    Write-Warning "  node.js NOT found - the proxy cannot start without it."
    Write-Warning "  install it: winget install OpenJS.NodeJS.LTS   (then re-run this script)"
    exit 1
}
$curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
if ($curlCmd) { Write-Host ("  curl.exe  : {0}" -f $curlCmd.Source) }
else { Write-Warning "  curl.exe not found - the self-check and the Tor exit-IP probe will not work" }

$ocCmd = Get-Command opencode -ErrorAction SilentlyContinue
if ($ocCmd) { Write-Host ("  opencode  : {0}" -f $ocCmd.Source) }
else { Write-Warning "  opencode CLI not found - install it later (https://opencode.ai) and log in with 'opencode auth login'" }

# ------------------------------------------------------------- 2. tor -------
Write-Host ""
Write-Host "[2/6] Tor configuration" -ForegroundColor Cyan
if ($SkipTor) {
    Write-Host "  skipped (-SkipTor) -> WARP-only mode"
} elseif (-not (Test-Path $torExe)) {
    Write-Warning "  tor.exe missing -> WARP-only mode"
} elseif (-not (Test-Path $torTpl)) {
    Write-Warning "  tor\torrc.template missing -> WARP-only mode"
} else {
    # a fresh control password for THIS machine (never shipped in the archive)
    $bytes = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pw = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLower()
    Set-Content -Path (Join-Path $runDir 'tor-control-password.txt') -Value $pw -Encoding ascii -NoNewline

    $hashLine = ''
    foreach ($l in (& $torExe --hash-password $pw 2>&1)) {
        $c = ($l | Out-String).Trim()
        if ($c -match '^\d+:[0-9A-Fa-f]{16,}$') { $hashLine = $c; break }
    }
    if (-not $hashLine) {
        Write-Warning "  could not hash the control password -> Tor rotation will be limited"
        $hashLine = '16:0000000000000000000000000000000000000000000000000000000000000000'
    }
    $tpl = Get-Content $torTpl -Raw
    # tor's config parser treats a backslash inside a quoted string as an escape
    # sequence -> a path WITH spaces is written quoted with forward slashes,
    # a path without spaces is written as-is (absolute, no warnings from tor)
    function Format-TorPath([string]$p) {
        if ($p -match '\s') { return '"' + $p.Replace('\', '/') + '"' }
        return $p
    }
    $tpl = $tpl.Replace('__DATA_DIR__', (Format-TorPath (Join-Path $root 'tor\data')))
    $tpl = $tpl.Replace('__GEOIP__',    (Format-TorPath (Join-Path $root 'tor\data\geoip')))
    $tpl = $tpl.Replace('__GEOIP6__',   (Format-TorPath (Join-Path $root 'tor\data\geoip6')))
    $tpl = $tpl.Replace('__LYREBIRD__', (Format-TorPath (Join-Path $root 'tor\pluggable_transports\lyrebird.exe')))
    $tpl = $tpl.Replace('__TORLOG__',   (Format-TorPath (Join-Path $root 'logs\tor.log')))
    $tpl = $tpl.Replace('__HASHED_CONTROL_PASSWORD__', $hashLine)
    [System.IO.File]::WriteAllText($torrc, $tpl, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "  tor\torrc written (control password generated on this machine)"
}

# ------------------------------------------------------------ 3. warp -------
Write-Host ""
Write-Host "[3/6] Cloudflare WARP channels" -ForegroundColor Cyan
if ($RegisterWarp) {
    $ports = @(1080..(1079 + $WarpChannels))
    Write-Host ("  registering {0} account(s) on ports {1} (each account = its own IPv6 = its own quota)" -f $WarpChannels, ($ports -join ','))
    & (Join-Path $root 'warp\register-channels.ps1') -Ports $ports
} else {
    Write-Host "  skipped (-RegisterWarp not given)"
    Write-Host "  NEXT STEP (recommended): pwsh -File warp\register-channels.ps1 -Ports 1080,1081,1082"
    Write-Host "  one WARP account = one IPv6 = one daily free-message allowance of opencode.ai"
}

# ------------------------------------------------------- 4. opencode -------
Write-Host ""
Write-Host "[4/6] opencode configuration" -ForegroundColor Cyan
& (Join-Path $root 'enable-proxy.ps1')

# -------------------------------------------------------- 5. autostart -----
Write-Host ""
Write-Host "[5/6] autostart tasks" -ForegroundColor Cyan
if ($SkipAutostart) {
    Write-Host "  skipped (-SkipAutostart)"
} else {
    & (Join-Path $root 'install-autostart.ps1') -Watchdog
}

# ------------------------------------------------------------ 6. start -----
Write-Host ""
Write-Host "[6/6] start" -ForegroundColor Cyan
if ($NoStart) {
    Write-Host "  skipped (-NoStart)"
} else {
    & (Join-Path $root 'start.ps1')
}

Write-Host ""
Write-Host "=================================================" -ForegroundColor Green
Write-Host "  Done. Next steps:" -ForegroundColor Green
Write-Host "=================================================" -ForegroundColor Green
Write-Host "  1) log in to your opencode account (the proxy forwards your own key):"
Write-Host "        opencode auth login"
Write-Host "  2) check that the bridge works:"
Write-Host "        pwsh -File status.ps1"
Write-Host "  3) use a free model, e.g.:"
Write-Host "        opencode run -m opencode/subq-savant-1.4-free 'Ответь одним словом: OK?'"
Write-Host ""
Write-Host "  If the quota of a channel is exhausted, give it a fresh IPv6:"
Write-Host "        pwsh -File warp\refresh.ps1"
Write-Host ""
Write-Host "  Full rollback: pwsh -File rollback.ps1"
Write-Host ""
