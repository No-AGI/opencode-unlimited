# Register an additional Cloudflare WARP account and wire it up as a new egress
# channel. Cloudflare rate-limits the registration (~1 account per 90 s), so
# this script is meant to be run a few times with -WaitBetweenSeconds.
#   .\new-account.ps1 -Port 1081
param(
    [Parameter(Mandatory = $true)][int]$Port,
    [int]$WaitBetweenSeconds = 95,
    [string]$Label = ''
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$wgcf = Get-ChildItem $root -Filter 'wgcf_*_windows_amd64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $wgcf) { throw "wgcf not found in $root" }

$acctDir = Join-Path $root ("acct-{0}" -f $Port)
New-Item -ItemType Directory -Force -Path $acctDir | Out-Null
Push-Location $acctDir
try {
    Write-Host "[*] registering a new WARP account for port $Port ..."
    & $wgcf.FullName register --accept-tos 2>&1 | Select-Object -Last 3
    if (-not (Test-Path (Join-Path $acctDir 'wgcf-account.toml'))) {
        throw "wgcf register did not create an account file"
    }
    & $wgcf.FullName generate 2>&1 | Select-Object -Last 2
} finally {
    Pop-Location
}

$prof = Join-Path $acctDir 'wgcf-profile.conf'
$out = Join-Path $root ("warp-{0}.conf" -f $Port)
& (Join-Path $root 'make-profile.ps1') -Port $Port -Profile $prof -Out $out

# show the assigned addresses only (no keys)
$raw = Get-Content $prof -Raw
$addr = ([regex]::Match($raw, '(?m)^Address\s*=\s*(.+)$')).Groups[1].Value.Trim()
Write-Host ("[+] account ready: {0}" -f $addr)
if ($Label) { Write-Host ("    label: {0}" -f $Label) }
if ($WaitBetweenSeconds -gt 0) {
    Write-Host ("[*] waiting {0} s before the next registration (Cloudflare rate limit)" -f $WaitBetweenSeconds)
    Start-Sleep -Seconds $WaitBetweenSeconds
}
