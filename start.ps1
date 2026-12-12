<#
  opencode-unlimited launcher — WARP + Tor egress for opencode.ai.
  Local, loopback-only, fully reversible (see rollback.ps1).

  Order matters: the proxy is started FIRST so that port 9999 is listening
  immediately. If Tor is not up yet the proxy answers 503 with a clear message
  instead of the connection being refused by opencode.

  Tor is OPTIONAL here: with WARP channels present the proxy never needs it.
  Without both (no WARP channel, no Tor) the proxy fails closed with 503
  instead of leaking the real IP.
#>
param(
    [int]$TimeoutSec = 180,
    [switch]$SkipCheck,
    [switch]$SkipTor
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$torExe  = Join-Path $root 'tor\tor.exe'
$torrc   = Join-Path $root 'tor\torrc'
$runDir  = Join-Path $root 'run'
$logDir  = Join-Path $root 'logs'
$appDir  = Join-Path $root 'overflux'
$torLog  = Join-Path $logDir 'tor.log'

# PATCH #8: a scheduled task does not always see the PATH of the interactive
# shell, and then `Get-Command node` failed and the proxy did not start. So the
# path is resolved once, checked against the usual install folders, and kept
# in run\node-path.txt for the next start.
function Resolve-Node {
    $cacheFile = Join-Path $runDir 'node-path.txt'
    $cands = @()
    if (Test-Path $cacheFile) { $cands += (Get-Content $cacheFile -Raw).Trim() }
    $cmd = Get-Command node -ErrorAction SilentlyContinue
    if ($cmd) { $cands += $cmd.Source }
    if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles 'nodejs\node.exe') }
    if ($env:LOCALAPPDATA) { $cands += (Join-Path $env:LOCALAPPDATA 'Programs\nodejs\node.exe') }
    $cands += 'C:\Program Files\nodejs\node.exe'
    $cands += 'C:\Program Files (x86)\nodejs\node.exe'
    foreach ($c in $cands) {
        if ($c -and (Test-Path $c)) {
            Set-Content -Path $cacheFile -Value $c -Encoding ascii
            return $c
        }
    }
    throw 'node.exe not found. Install Node.js or put the full path into run\node-path.txt'
}
$node = Resolve-Node

# PATCH #8: log rotation for the files that Start-Process cannot rotate while
# the process runs. The old one is kept as <name>.1.
function Rotate-Log([string]$Path, [int]$MaxBytes = 20971520) {
    if (-not (Test-Path $Path)) { return }
    try {
        if ((Get-Item $Path).Length -lt $MaxBytes) { return }
        $old = "$Path.1"
        if (Test-Path $old) { Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue }
        Move-Item -LiteralPath $Path -Destination $old -Force
    } catch { }
}
Rotate-Log $torLog
Rotate-Log (Join-Path $logDir 'overflux.stdout.log')
Rotate-Log (Join-Path $logDir 'overflux.stderr.log')

New-Item -ItemType Directory -Force -Path $runDir, $logDir | Out-Null

function Test-Port([int]$Port, [int]$TimeoutMs = 900) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $c.EndConnect($ar); return $true
    } catch { return $false } finally { $c.Close() }
}

function Get-TorExitIp {
    $out = & curl.exe -s --max-time 25 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip 2>$null
    if ($LASTEXITCODE -eq 0 -and $out) { return ($out | Out-String).Trim() }
    return $null
}

Write-Host "[*] opencode-unlimited start  ->  $root"

# only one start at a time (watchdog + manual run must not race)
$mutex = New-Object System.Threading.Mutex($false, 'Local\OpencodeUnlimitedStartMutex')
if (-not $mutex.WaitOne(0)) {
    Write-Host "[=] another start is already running — nothing to do"
    exit 0
}

# ------------------------------------------------------------ proxy --------
# started first on purpose: the port must be open before opencode needs it
if (Test-Port 9999) {
    Write-Host "[=] proxy 9999 already listening"
} else {
    # PATCH #8: a bad PORT inherited from the parent shell (PORT=0 was seen)
    # made the proxy listen on a random port. The port is fixed here unless
    # the caller passes a valid one.
    if (-not ($env:PORT -match '^[1-9][0-9]{0,4}$')) { $env:PORT = '9999' }
    $env:LOG_FILE              = Join-Path $logDir 'overflux.log'
    # the control password is created by install.ps1 on THIS machine; without it
    # tor still works, but the exit-IP rotation (SIGNAL NEWNYM) stays disabled
    $pwFile = Join-Path $runDir 'tor-control-password.txt'
    if (Test-Path $pwFile) { $env:TOR_CONTROL_PASSWORD = (Get-Content $pwFile -Raw).Trim() }
    else { $env:TOR_CONTROL_PASSWORD = '' }
    $env:TOR_EXE               = $torExe
    $env:OVERFLUX_ALLOW_DIRECT = '0'
    $env:OVERFLUX_AUTOCONFIG   = '0'
    # 6 s: tor itself rate-limits SIGNAL NEWNYM (~5 s), 6 s leaves room for it
    # and still lets the new circuit be built
    $env:TOR_RETRY_DELAY_MS    = '6000'
    $env:CONNECT_TIMEOUT_MS    = '15000'
    # 10 attempts over 20 countries: the blocker is a rate-limited exit IP,
    # so every extra exit is another chance to find a clean one
    $env:MAX_TOR_ATTEMPTS      = '10'
    # short per-model quota pause; it no longer cuts the number of attempts
    $env:QUOTA_PAUSE_MS        = '60000'
    # wall-clock budget for one client request: a failing request must not hang
    # for 90 s and must still return the upstream's 429, not a 502
    # PATCH #7: raised to 180 s - one attempt may now wait up to 120 s for the
    # response headers, and a retry through another WARP channel must still fit
    # into the budget
    $env:REQUEST_BUDGET_MS    = '180000'
    # PATCH #6: watchdog of silence - if the upstream sends the headers and then
    # stops sending bytes, the stream is cut so the client gets a broken
    # connection it can retry instead of hanging on "the session thinks"
    $env:SILENCE_TIMEOUT_MS   = '45000'
    $env:FIRST_BYTE_TIMEOUT_MS = '120000'
    # PATCH #7: the socket idle timer is OFF. Node's request option `timeout`
    # fires when NO BYTES move, and the pause between the upload of a big body
    # (3.4 MB / ~990 messages) and the first byte of the answer is part of that
    # idle time - so the old 15 s timer killed every big session and parked its
    # healthy WARP channel as "dead" for 15 min. The pool ran empty, the traffic
    # fell back to tor, and the client saw a bogus "You've used today's free
    # messages". The wait is bounded explicitly instead:
    $env:SOCKET_TIMEOUT_MS     = '0'
    # deadline for the response HEADERS (the upstream accepted the request but
    # has not sent a single byte yet; a big context needs a long prefill -
    # measured 20-60 s on the live stand)
    $env:HEADERS_TIMEOUT_MS   = '120000'
    # a really broken WARP channel is parked for 2 min (the healer repairs it in
    # about a minute), not for 15
    $env:WARP_DEAD_SKIP_MS     = '120000'
    # a stored upstream error (a 429 quota message) is only replayed while it is
    # this fresh - a stale one must not be shown as the reason for a new failure
    $env:STORED_ERROR_MAX_AGE_MS = '120000'
    # PATCH #8: log rotation (20 MB per file, 3 old files) and health route
    $env:OVERFLUX_LOG_MAX_BYTES = '20971520'
    $env:OVERFLUX_LOG_KEEP      = '3'
    # PATCH #8: a WARP channel gets a shorter deadline for the answer headers,
    # so a slow channel is left early and the next one is tried
    $env:OVERFLUX_WARP_HEADERS_TIMEOUT_MS = '60000'
    # PATCH #8: a slow WARP channel is parked for 5 min (it is slow, not dead)
    $env:OVERFLUX_WARP_SLOW_SKIP_MS = '300000'
    # an exit that answered 429 stays hot for 5 min and is skipped meanwhile
    $env:HOT_EXIT_SKIP_MS     = '300000'
    # a country without a live exit is skipped for 15 min
    $env:DEAD_EXIT_SKIP_MS    = '900000'
    # no country pin -> tor picks any exit in the world, and the exits that
    # answered 429 are excluded from the selection
    $env:OVERFLUX_WIDE_EXITS  = '1'
    # an exit that answered 429 stays excluded from tor for 6 h (the daily
    # free-message allowance of that exit IP is gone until the UTC reset)
    $env:BURNED_EXIT_TTL_MS   = '21600000'
    # upper bound for the ExcludeExitNodes list
    $env:MAX_EXCLUDED_EXITS   = '60'
    # PATCH #4: Cloudflare WARP channels (userspace wireguard, one SOCKS5 port
    # per WARP account). A WARP account has its own egress IP, so it is a
    # second source of quota on top of the tor pool.
    $warpDir = Join-Path $root 'warp'
    $warpPorts = @()
    if (Test-Path $warpDir) {
        $warpPorts = (Get-ChildItem $warpDir -Filter 'warp-*.conf' -ErrorAction SilentlyContinue |
            ForEach-Object { if ($_.BaseName -match 'warp-(\d+)$') { $Matches[1] } } | Sort-Object -Unique)
    }
    if ($warpPorts.Count -gt 0) {
        $warpStart = Join-Path $warpDir 'start-warp.ps1'
        if (Test-Path $warpStart) {
            & $warpStart -Ports ($warpPorts -join ',') | ForEach-Object { Write-Host "[warp] $_" }
        }
        $env:OVERFLUX_WARP_PORTS = ($warpPorts -join ',')
        # WARP channels are the primary egress (one Cloudflare account = one
        # egress IP); tor is the fallback. Set OVERFLUX_EGRESS_ORDER=tor to
        # invert it.
        $env:OVERFLUX_EGRESS_ORDER = 'warp'
        # hop to a WARP channel after this many consecutive tor 429s
        $env:OVERFLUX_WARP_AFTER = '3'
        # park a WARP channel for 30 min after it answers 429
        $env:OVERFLUX_WARP_BURN_MS = '1800000'
        Write-Host "[*] WARP channels: $($warpPorts -join ', ')"
    } else {
        $env:OVERFLUX_WARP_PORTS = ''
        Write-Host "[!] no WARP channel configured -> only Tor (or 503 if Tor is down too)"
    }
    # start.ps1 owns the Tor lifecycle -> the proxy must not start its own instance
    $env:OVERFLUX_NO_TOR_LAUNCH = '1'
    $op = Start-Process -FilePath $node -ArgumentList @((Join-Path $appDir 'main.js')) `
            -WorkingDirectory $appDir -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $logDir 'overflux.stdout.log') `
            -RedirectStandardError  (Join-Path $logDir 'overflux.stderr.log')
    Set-Content -Path (Join-Path $runDir 'overflux.pid') -Value $op.Id -Encoding ascii
    $t0 = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $t0 -and -not (Test-Port 9999)) { Start-Sleep -Milliseconds 700 }
    if (Test-Port 9999) { Write-Host "[+] proxy started (pid $($op.Id)), port 9999 open" }
    else { Write-Warning "[!] proxy did not open port 9999; see $logDir\overflux.log" }
}

# ---------------------------------------------------------------- Tor ------
# remember where the log ends, so we only look at lines produced by THIS start
$logOffset = 0
if (Test-Path $torLog) { $logOffset = (Get-Item $torLog).Length }

if ($SkipTor) {
    Write-Host "[=] Tor skipped by request"
} elseif (-not (Test-Path $torrc)) {
    Write-Host "[=] no tor\torrc (run install.ps1 to create it) -> WARP-only mode"
} elseif (Test-Port 9050) {
    Write-Host "[=] Tor SOCKS 9050 already listening"
    $torAlreadyRunning = $true
} else {
    $torAlreadyRunning = $false
    if (-not (Test-Path $torExe)) { throw "tor.exe not found: $torExe" }
    $tp = Start-Process -FilePath $torExe -ArgumentList @('-f', $torrc) -WindowStyle Hidden -PassThru `
                        -RedirectStandardOutput (Join-Path $logDir 'tor.stdout.log') `
                        -RedirectStandardError  (Join-Path $logDir 'tor.stderr.log')
    Set-Content -Path (Join-Path $runDir 'tor.pid') -Value $tp.Id -Encoding ascii
    Write-Host "[+] Tor started (pid $($tp.Id))"
}

# a tor that was already running has produced no new bootstrap lines -> waiting
# for them would burn the whole timeout on every restart
if ($torAlreadyRunning) {
    Write-Host "[*] Tor was already running -> skipping the bootstrap wait"
    $booted = $true
} elseif ($SkipTor -or -not (Test-Path $torrc)) {
    $booted = $true
} else {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $booted = $false
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $torLog) {
            $len = (Get-Item $torLog).Length
            if ($len -gt $logOffset) {
                $fs = [System.IO.File]::Open($torLog, 'Open', 'Read', 'ReadWrite')
                try {
                    $fs.Seek($logOffset, 'Begin') | Out-Null
                    $sr = New-Object System.IO.StreamReader($fs)
                    $new = $sr.ReadToEnd()
                } finally { $fs.Close() }
                if ($new -match 'Bootstrapped 100% \(done\)') { $booted = $true; break }
            }
        }
        Start-Sleep -Seconds 2
    }
}

if ($booted -and (Test-Path $torrc) -and -not $SkipTor) {
    $exit = Get-TorExitIp
    if ($exit) { Write-Host "[+] Tor ready: $exit" } else { Write-Host "[+] Tor bootstrapped (exit IP not confirmed yet)" }
} elseif ($booted) {
    Write-Host "[*] Tor not used in this run"
} else {
    Write-Warning "[!] Tor did not report 'Bootstrapped 100%' in $TimeoutSec s; check $logDir\tor.log"
}

if (-not $SkipCheck) {
    Write-Host "[*] Self-check: request to opencode.ai through the proxy..."
    $probe = & curl.exe -s -o NUL -w '%{http_code}' --max-time 40 http://127.0.0.1:9999/inference/openai/v1/models 2>$null
    Write-Host "[*] upstream answered: HTTP $probe  (401/403 = reachable through the tunnel, auth expected)"
}
