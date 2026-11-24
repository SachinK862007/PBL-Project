<#
.SYNOPSIS
    Run the SecureBrowse Python test suite and linter using the project .venv.
#>

[CmdletBinding()]
param(
    [switch]$LintOnly,
    [switch]$TestsOnly,
    [string]$Filter
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$venvPython = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPython)) {
    Write-Host "No .venv found. Run scripts\setup_windows.ps1 first." -ForegroundColor Red
    exit 1
}

$failed = $false

if (-not $LintOnly) {
    Write-Host "==> pytest" -ForegroundColor Cyan
    $pytestArgs = @('-m', 'pytest', 'tests', '-q')
    if ($Filter) { $pytestArgs += @('-k', $Filter) }
    & $venvPython @pytestArgs
    if ($LASTEXITCODE -ne 0) { $failed = $true }
}

if (-not $TestsOnly) {
    Write-Host ""
    Write-Host "==> ruff" -ForegroundColor Cyan
    & $venvPython -m ruff check python_engine ml_training tests scripts
    if ($LASTEXITCODE -ne 0) { $failed = $true }
}

Write-Host ""
if ($failed) {
    Write-Host "Some checks failed." -ForegroundColor Red
    exit 1
}
Write-Host "All checks passed." -ForegroundColor Green
exit 0
