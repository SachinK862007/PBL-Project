<#
.SYNOPSIS
    Register SecureBrowse's native messaging host for the CURRENT Windows user.

.DESCRIPTION
    Writes a native messaging manifest and a per-user registry entry under
    HKCU. No administrator rights are used and nothing machine-wide changes.

    Two modes:
      Production (default) - points at dist\securebrowse_host.exe
      -Dev                 - points at a small launcher that runs the host from
                             the project .venv, for testing without PyInstaller

.PARAMETER ExtensionId
    The 32-character extension ID from chrome://extensions. Required unless you
    pass -Dev, in which case you are prompted for it.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\register_native_host.ps1 -ExtensionId abcdefghijklmnopabcdefghijklmnop
#>

[CmdletBinding()]
param(
    [string]$ExtensionId,
    [switch]$Dev,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$HostName = 'com.securebrowse.host'
$InstallDir = Join-Path $env:LOCALAPPDATA 'SecureBrowse'
$ManifestPath = Join-Path $InstallDir "$HostName.json"
$ExePath = Join-Path $Root 'dist\securebrowse_host.exe'
$DevLauncher = Join-Path $InstallDir 'securebrowse_host_dev.cmd'

function Write-Ok([string]$t) { Write-Host "    [ok] $t" -ForegroundColor Green }
function Write-Warn2([string]$t) { Write-Host "    [!]  $t" -ForegroundColor Yellow }

Write-Host "SecureBrowse - native host registration" -ForegroundColor White
Write-Host "Host name: $HostName"

# --------------------------------------------------------------- extension id
if (-not $ExtensionId) {
    Write-Host ""
    Write-Host "Open chrome://extensions, enable Developer mode, and copy the ID" -ForegroundColor Yellow
    Write-Host "shown on the SecureBrowse card (32 letters, a-p)." -ForegroundColor Yellow
    $ExtensionId = Read-Host "Extension ID"
}

$ExtensionId = $ExtensionId.Trim()
if ($ExtensionId -notmatch '^[a-p]{32}$') {
    Write-Host ""
    Write-Host "That does not look like a Chrome extension ID." -ForegroundColor Red
    Write-Host "An ID is exactly 32 characters, using only the letters a-p." -ForegroundColor Red
    Write-Host "Received: '$ExtensionId' ($($ExtensionId.Length) characters)" -ForegroundColor Red
    exit 1
}
Write-Ok "Extension ID: $ExtensionId"

# ------------------------------------------------------------------- host path
if (-not $Dev) {
    if (-not (Test-Path $ExePath)) {
        Write-Host ""
        Write-Host "No built host found at dist\securebrowse_host.exe" -ForegroundColor Red
        Write-Host "Build it first:  powershell -File scripts\build_native_host.ps1" -ForegroundColor Yellow
        Write-Host "Or register the development host:  -Dev" -ForegroundColor Yellow
        exit 1
    }
    $HostPath = $ExePath
    Write-Ok "Using packaged host: $HostPath"

    # Smart App Control (Windows 11) blocks unsigned executables. A PyInstaller
    # build has no signature and no reputation, so Windows refuses to start it
    # and Chrome reports "native host did not answer".
    $sac = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' `
        -Name VerifiedAndReputablePolicyState -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    if ($sac -eq 1) {
        Write-Warn2 "Smart App Control is ON. Windows will probably block the unsigned packaged host."
        Write-Warn2 "If the popup stays Offline, register the development host instead:  -Dev"
    }
} else {
    $venvPython = Join-Path $Root '.venv\Scripts\python.exe'
    if (-not (Test-Path $venvPython)) {
        Write-Host "No .venv found. Run scripts\setup_windows.ps1 first." -ForegroundColor Red
        exit 1
    }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    # Chrome on Windows can launch a .cmd shim; use quoted paths for safety.
    # Chrome does not set the working directory, so the launcher must cd to the
    # project root before `python -m python_engine.native_host` can import it.
    $launcher = @(
        '@echo off',
        "cd /d `"$Root`"",
        "`"$venvPython`" -m python_engine.native_host %*"
    ) -join "`r`n"
    Set-Content -Path $DevLauncher -Value $launcher -Encoding ASCII
    $HostPath = $DevLauncher
    Write-Ok "Using development host: $HostPath"
    Write-Warn2 "Development mode requires .venv to stay in place at $Root"
}

# -------------------------------------------------------------------- manifest
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$manifest = [ordered]@{
    name            = $HostName
    description     = 'SecureBrowse local phishing detection engine (no network access)'
    path            = $HostPath
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
}

if ((Test-Path $ManifestPath) -and -not $Force) {
    $existing = Get-Content $ManifestPath -Raw | ConvertFrom-Json
    if ($existing.allowed_origins -notcontains "chrome-extension://$ExtensionId/") {
        Write-Warn2 "Replacing an existing manifest that was registered for a different extension ID."
    }
}

# Chrome reads this file as UTF-8 and a byte order mark can break the parse,
# so write it without one (Windows PowerShell's UTF8 adds a BOM).
$manifestJson = $manifest | ConvertTo-Json -Depth 5
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($ManifestPath, $manifestJson, $utf8NoBom)
Write-Ok "Manifest written: $ManifestPath"

# -------------------------------------------------------------------- registry
$regPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
}
Set-ItemProperty -Path $regPath -Name '(Default)' -Value $ManifestPath
Write-Ok "Registry entry: $regPath"

# Edge shares the Chromium native messaging mechanism.
$edgePath = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName"
try {
    if (-not (Test-Path $edgePath)) { New-Item -Path $edgePath -Force | Out-Null }
    Set-ItemProperty -Path $edgePath -Name '(Default)' -Value $ManifestPath
    Write-Ok "Edge registry entry also written"
} catch {
    Write-Warn2 "Could not write the Edge key (optional)."
}

# ------------------------------------------------------------------- self test
Write-Host ""
Write-Host "==> Verifying the host answers a ping" -ForegroundColor Cyan
try {
    $venvPythonForTest = Join-Path $Root '.venv\Scripts\python.exe'
    $probe = & $venvPythonForTest -c @"
import io, json, struct, sys
sys.path.insert(0, r'$Root')
from python_engine import native_host
from python_engine.message_protocol import encode_message
frame = encode_message({'type': 'ping', 'id': 'selftest'})
msg = native_host.handle({'type': 'ping', 'id': 'selftest'})
print(json.dumps(msg))
"@
    if ($probe -match '"ok":\s*true') {
        Write-Ok "Engine responds correctly"
    } else {
        Write-Warn2 "Engine responded, but not with a success payload: $probe"
    }
} catch {
    Write-Warn2 "Self-test could not run: $($_.Exception.Message)"
}

Write-Host ""
Write-Host "Registration complete." -ForegroundColor Green
Write-Host @"
    Finish up
    ---------
    1. Reload the extension at chrome://extensions (the reload arrow on the card).
    2. Open any normal website tab.
    3. Click the SecureBrowse icon: the Python engine row should read Connected.
    4. If it says Offline, open chrome://extensions -> SecureBrowse -> Errors,
       or launch Chrome with --enable-logging=stderr --v=1 to see the host's stderr.

    To remove the registration later:
       powershell -ExecutionPolicy Bypass -File scripts\unregister_native_host.ps1
"@ -ForegroundColor Gray
