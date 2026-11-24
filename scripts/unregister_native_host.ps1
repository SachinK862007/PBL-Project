<#
.SYNOPSIS
    Remove SecureBrowse's native messaging host registration for this user.

.DESCRIPTION
    Deletes the per-user registry entries and the generated manifest. The project
    files, the virtual environment and your local data are left untouched.
#>

[CmdletBinding()]
param(
    [switch]$RemoveDevLauncher
)

$ErrorActionPreference = 'Continue'

$HostName = 'com.securebrowse.host'
$InstallDir = Join-Path $env:LOCALAPPDATA 'SecureBrowse'
$ManifestPath = Join-Path $InstallDir "$HostName.json"
$DevLauncher = Join-Path $InstallDir 'securebrowse_host_dev.cmd'

Write-Host "SecureBrowse - removing native host registration" -ForegroundColor White

$targets = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName"
)

foreach ($path in $targets) {
    if (Test-Path $path) {
        Remove-Item -Path $path -Recurse -Force
        Write-Host "    [ok] removed registry key $path" -ForegroundColor Green
    } else {
        Write-Host "    [--] not present: $path" -ForegroundColor DarkGray
    }
}

if (Test-Path $ManifestPath) {
    Remove-Item -Path $ManifestPath -Force
    Write-Host "    [ok] deleted $ManifestPath" -ForegroundColor Green
} else {
    Write-Host "    [--] no manifest at $ManifestPath" -ForegroundColor DarkGray
}

if ($RemoveDevLauncher -and (Test-Path $DevLauncher)) {
    Remove-Item -Path $DevLauncher -Force
    Write-Host "    [ok] deleted $DevLauncher" -ForegroundColor Green
}

if ((Test-Path $InstallDir) -and -not (Get-ChildItem -Path $InstallDir -Force)) {
    Remove-Item -Path $InstallDir -Force
    Write-Host "    [ok] removed empty $InstallDir" -ForegroundColor Green
}

Write-Host ""
Write-Host "Done. Your extension, virtual environment and local data were not changed." -ForegroundColor Green
Write-Host "Delete the extension at chrome://extensions if you also want it removed from Chrome."
