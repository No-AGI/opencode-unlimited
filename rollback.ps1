<#
  FULL ROLLBACK — returns the machine to its pre-bridge state.

  1. stops the WARP channels, Tor and the local proxy
  2. removes the autostart scheduled tasks
  3. restores ~/.config/opencode/opencode.json byte-for-byte from the backup
  4. leaves the install folder in place (delete it manually to erase everything)

  The install folder itself is NOT deleted automatically: the tor DataDirectory,
  logs and the WARP private keys stay available for auditing until you delete
  the folder yourself.
#>
param([switch]$Force)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfgPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
$bakDir  = Join-Path $root 'backups'
$origBak = Join-Path $bakDir 'opencode.json.PRE-PROXY.bak'

if (-not $Force) {
    Write-Host "About to roll back the opencode-unlimited bridge:"
    Write-Host "  - stop WARP channels + Tor + proxy"
    Write-Host "  - remove scheduled tasks 'Opencode-Unlimited' / 'Opencode-Unlimited-Watchdog'"
    Write-Host "  - restore opencode config from $origBak"
    $answer = Read-Host "Continue? (y/N)"
    if ($answer -notmatch '^(y|yes|Y|YES)$') { Write-Host "[*] cancelled"; exit 0 }
}

# 1. stop services
$stop = Join-Path $root 'stop.ps1'
if (Test-Path $stop) { & pwsh -NoProfile -ExecutionPolicy Bypass -File $stop }

# 2. autostart tasks
foreach ($t in 'Opencode-Unlimited', 'Opencode-Unlimited-Watchdog') {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $t -Confirm:$false
        Write-Host "[+] scheduled task '$t' removed"
    } else {
        Write-Host "[=] no scheduled task '$t'"
    }
}

# 3. opencode config
if (Test-Path $origBak) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    Copy-Item $cfgPath (Join-Path $bakDir "opencode.json.rollback-copy.$stamp.bak")
    $bytes = [System.IO.File]::ReadAllBytes($origBak)
    [System.IO.File]::WriteAllBytes($cfgPath, $bytes)
    $h1 = (Get-FileHash $origBak -Algorithm SHA256).Hash
    $h2 = (Get-FileHash $cfgPath -Algorithm SHA256).Hash
    Write-Host "[+] opencode config restored (sha256 match: $($h1 -eq $h2))"
} else {
    Write-Warning "[!] original backup not found: $origBak — opencode config left as is"
}

Write-Host ""
Write-Host "[*] rollback complete."
Write-Host "[*] To erase the installation completely, delete the folder:"
Write-Host "      $root"
Write-Host "[*] (keep it if you want the logs and the WARP accounts for auditing)"
