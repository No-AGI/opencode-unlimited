<#
  Register Cloudflare WARP accounts and wire them up as egress channels.

  One account = one IPv6 /64 = one daily free-message allowance of
  opencode.ai. The more accounts, the more quota.

  A single registration normally takes a few seconds; Cloudflare throttles
  REPEATED registrations from the same IP, so the script waits between
  attempts and retries until it gets a usable account.

    pwsh -File register-channels.ps1                       -> ports 1080,1081,1082
    pwsh -File register-channels.ps1 -Ports 1080,1081      -> explicit ports
    pwsh -File register-channels.ps1 -MaxAttempts 30       -> more tries per port

  The generated files (wgcf-account.toml, wgcf-profile.conf, warp-NNNN.conf)
  contain PRIVATE KEYS. They stay in this folder and must not be shared.
#>
param(
    [int[]]$Ports = @(1080, 1081, 1082),
    [int]$MaxAttempts = 25,
    [int]$WaitSeconds = 95
)
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$wgcf = Get-ChildItem $root -Filter 'wgcf_*_windows_amd64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $wgcf) { throw "wgcf not found in $root" }

foreach ($port in $Ports) {
    Write-Host ""
    Write-Host ("=== channel {0} ===" -f $port) -ForegroundColor Cyan
    $acctDir = Join-Path $root ("acct-{0}" -f $port)
    $acctFile = Join-Path $acctDir 'wgcf-account.toml'
    $profFile = Join-Path $acctDir 'wgcf-profile.conf'
    $outFile  = Join-Path $root ("warp-{0}.conf" -f $port)

    if ((Test-Path $outFile) -and (Test-Path $acctFile)) {
        Write-Host "[=] channel $port already registered -> skipped"
        continue
    }

    $ok = $false
    for ($i = 1; $i -le $MaxAttempts; $i++) {
        New-Item -ItemType Directory -Force -Path $acctDir | Out-Null
        $o = Join-Path $acctDir 'register.out.txt'
        $e = Join-Path $acctDir 'register.err.txt'
        $p = Start-Process -FilePath $wgcf.FullName -ArgumentList @('register', '--accept-tos') `
                -WorkingDirectory $acctDir -NoNewWindow -Wait -PassThru `
                -RedirectStandardOutput $o -RedirectStandardError $e
        $tail = (Get-Content $e -ErrorAction SilentlyContinue | Select-Object -Last 2) -join ' '
        $good = (Test-Path $acctFile) -and ($tail -match 'Successfully created')
        Write-Host ("  attempt {0}/{1}: exit={2} {3}" -f $i, $MaxAttempts, $p.ExitCode, $(if ($good) { 'OK' } else { 'failed' }))
        if ($good) { $ok = $true; break }
        if ($i -lt $MaxAttempts) {
            Write-Host ("  waiting {0} s (Cloudflare throttles repeated registrations)" -f $WaitSeconds)
            Start-Sleep -Seconds $WaitSeconds
        }
    }
    if (-not $ok) {
        Write-Warning ("[!] channel {0}: no account after {1} attempts -> skip" -f $port, $MaxAttempts)
        continue
    }

    # profile (WireGuard keys + addresses)
    $o2 = Join-Path $acctDir 'generate.out.txt'
    $e2 = Join-Path $acctDir 'generate.err.txt'
    Start-Process -FilePath $wgcf.FullName -ArgumentList @('generate') -WorkingDirectory $acctDir `
        -NoNewWindow -Wait -RedirectStandardOutput $o2 -RedirectStandardError $e2 | Out-Null
    if (-not (Test-Path $profFile)) {
        Write-Warning ("[!] channel {0}: profile generation failed" -f $port)
        continue
    }

    & (Join-Path $root 'make-profile.ps1') -Port $port -Profile $profFile -Out $outFile

    # show the assigned addresses only (no keys)
    $raw = Get-Content $profFile -Raw
    $addr = ([regex]::Match($raw, '(?m)^Address\s*=\s*(.+)$')).Groups[1].Value.Trim()
    Write-Host ("[+] channel {0} ready: {1}" -f $port, $addr) -ForegroundColor Green
}

Write-Host ""
Write-Host "[*] done. start them with: pwsh -File ..\start.ps1"
