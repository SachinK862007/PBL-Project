<#
.SYNOPSIS
    Build SecureBrowse's native messaging host into a standalone Windows .exe.

.DESCRIPTION
    Chrome launches a native messaging host as a plain executable. PyInstaller is
    installed into the project .venv and used from there; nothing is installed
    globally.

    Output: dist\securebrowse_host.exe
#>

[CmdletBinding()]
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$venvPython = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host "No .venv found. Run scripts\setup_windows.ps1 first." -ForegroundColor Red
    exit 1
}

Write-Host "==> Ensuring PyInstaller is available inside .venv" -ForegroundColor Cyan
& $venvPython -m pip install --quiet pyinstaller
if ($LASTEXITCODE -ne 0) {
    Write-Host "PyInstaller could not be installed. Use the script-based host instead:" -ForegroundColor Yellow
    Write-Host "  powershell -File scripts\register_native_host.ps1 -ExtensionId <ID> -Dev" -ForegroundColor Yellow
    exit 1
}

if ($Clean) {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $Root 'build')
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $Root 'dist')
}

Write-Host "==> Building dist\securebrowse_host.exe" -ForegroundColor Cyan

$entry = Join-Path $Root 'python_engine\native_host.py'
$iconPath = Join-Path $Root 'extension\assets\icons\icon128.png'

$args = @(
    '-m', 'PyInstaller',
    '--noconfirm',
    '--onefile',
    '--console',
    '--name', 'securebrowse_host',
    '--distpath', (Join-Path $Root 'dist'),
    '--workpath', (Join-Path $Root 'build'),
    '--specpath', (Join-Path $Root 'build'),
    '--paths', $Root,
    '--collect-submodules', 'sklearn',
    '--collect-data', 'sklearn',
    '--hidden-import', 'sklearn.ensemble',
    '--hidden-import', 'sklearn.tree',
    '--hidden-import', 'sklearn.utils._typedefs',
    '--add-data', "$(Join-Path $Root 'python_engine\models');python_engine/models",
    # Only the bundled brand list: the threat-intelligence download directory
    # is runtime data and must not be baked into the executable.
    '--add-data', "$(Join-Path $Root 'python_engine\resources\brands.json');python_engine/resources",
    '--add-data', "$(Join-Path $Root 'extension\data');extension/data"
)

if (Test-Path $iconPath) {
    # PyInstaller needs .ico; skip silently if only PNG is available.
    $icoPath = Join-Path $Root 'extension\assets\icons\icon.ico'
    if (Test-Path $icoPath) { $args += @('--icon', $icoPath) }
}

$args += $entry

& $venvPython @args
if ($LASTEXITCODE -ne 0) {
    Write-Host "Build failed." -ForegroundColor Red
    exit 1
}

$exe = Join-Path $Root 'dist\securebrowse_host.exe'
if (-not (Test-Path $exe)) {
    Write-Host "Build reported success but $exe is missing." -ForegroundColor Red
    exit 1
}

$sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Host "==> Built $exe ($sizeMb MB)" -ForegroundColor Green
Write-Host ""
Write-Host "The host speaks the native messaging protocol on stdin/stdout." -ForegroundColor Gray
Write-Host "Always register it in debug mode first (see register_native_host.ps1 -DebugMode)," -ForegroundColor Gray
Write-Host "because Chrome discards a host's stderr unless debugging is enabled." -ForegroundColor Gray
exit 0
