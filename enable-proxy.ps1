<#
  Route the opencode provider through the local proxy.

  Patches ONLY the "providers" -> "opencode" entry of the global opencode
  config (the legacy "provider" map is left untouched) and keeps a backup.

  opencode v2 has no "http.proxy" option, so the only supported way to send a
  catalog provider through a proxy is providers.<id>.settings.baseURL.

  It also disables the PAID models of that provider (they would otherwise show
  up in the model picker and fail), so only the "-free" models stay usable.

  Usage:
    pwsh -File enable-proxy.ps1            -> patch (idempotent)
    pwsh -File enable-proxy.ps1 -Restore   -> remove the baseURL override
#>
param([switch]$Restore)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfgPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
$bakDir  = Join-Path $root 'backups'
$tplPath = Join-Path $root 'templates\opencode-provider.json'
$ProxyBase = 'http://127.0.0.1:9999/inference/openai/v1'

New-Item -ItemType Directory -Force -Path $bakDir | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path $cfgPath -Parent) | Out-Null

if (Test-Path $cfgPath) {
    $text = [System.IO.File]::ReadAllText($cfgPath)
    try { $cfg = $text | ConvertFrom-Json }
    catch { throw "opencode config is not valid JSON ($cfgPath): $($_.Exception.Message)" }
} else {
    $cfg = [pscustomobject]@{}
    Write-Host "[*] opencode config not found -> a new one will be created"
}

function Set-Prop($obj, [string]$name, $value) {
    if ($null -eq $obj.PSObject.Properties[$name]) {
        $obj | Add-Member -NotePropertyName $name -NotePropertyValue $value -Force
    } else {
        $obj.PSObject.Properties[$name].Value = $value
    }
}
function Get-Prop($obj, [string]$name) {
    if ($null -eq $obj.PSObject.Properties[$name]) { return $null }
    return $obj.PSObject.Properties[$name].Value
}

# --- providers -> opencode ---------------------------------------------------
$providers = Get-Prop $cfg 'providers'
if ($null -eq $providers) {
    $providers = [pscustomobject]@{}
    Set-Prop $cfg 'providers' $providers
}
$oc = Get-Prop $providers 'opencode'
if ($null -eq $oc) {
    $oc = [pscustomobject]@{}
    Set-Prop $providers 'opencode' $oc
}

$settings = Get-Prop $oc 'settings'
if ($null -eq $settings) {
    $settings = [pscustomobject]@{}
    Set-Prop $oc 'settings' $settings
}

if ($Restore) {
    if ($null -ne $settings.PSObject.Properties['baseURL']) {
        $settings.PSObject.Properties['baseURL'].Value = $null
        Write-Host "[+] baseURL override removed (the opencode provider now talks to opencode.ai directly)"
    } else {
        Write-Host "[=] no baseURL override found"
    }
} else {
    Set-Prop $settings 'baseURL' $ProxyBase
    Write-Host "[+] providers.opencode.settings.baseURL -> $ProxyBase"

    # --- disable the paid models of that provider ----------------------------
    if (Test-Path $tplPath) {
        $tpl = Get-Content $tplPath -Raw | ConvertFrom-Json
        $tplModels = $tpl.providers.opencode.models
        $models = Get-Prop $oc 'models'
        if ($null -eq $models) {
            $models = [pscustomobject]@{}
            Set-Prop $oc 'models' $models
        }
        $added = 0
        foreach ($p in $tplModels.PSObject.Properties) {
            $name = $p.Name
            $cur = Get-Prop $models $name
            if ($null -eq $cur) {
                Set-Prop $models $name ([pscustomobject]@{ disabled = $true })
                $added++
            } elseif ($null -eq $cur.PSObject.Properties['disabled']) {
                $cur | Add-Member -NotePropertyName 'disabled' -NotePropertyValue $true -Force
                $added++
            }
        }
        Write-Host "[+] paid models disabled: $added (free '-free' models stay enabled)"
    }
}

# --- write -------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (Test-Path $cfgPath) {
    Copy-Item $cfgPath (Join-Path $bakDir "opencode.json.before-proxy.$stamp.bak")
    # stable copy for rollback.ps1
    Copy-Item $cfgPath (Join-Path $bakDir 'opencode.json.PRE-PROXY.bak') -Force
}
$json = $cfg | ConvertTo-Json -Depth 100
try { $null = $json | ConvertFrom-Json } catch { throw "resulting config is not valid JSON, nothing written: $($_.Exception.Message)" }
[System.IO.File]::WriteAllText($cfgPath, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "[+] config written: $cfgPath"
Write-Host "[*] restart opencode (or open a new session) to pick it up"
Write-Host "[*] rollback: pwsh -File rollback.ps1"
