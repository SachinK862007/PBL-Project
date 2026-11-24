<#
.SYNOPSIS
    One-command SecureBrowse setup for Windows.

.DESCRIPTION
    Creates the project-local virtual environment, installs the pinned
    dependencies into it, trains the local model if it is missing, generates the
    toolbar icons, and then hands over to build_native_host.ps1 and
    register_native_host.ps1.

    Nothing is installed globally and no administrator rights are required.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
#>

[CmdletBinding()]
param(
    [switch]$SkipModel,
    [switch]$SkipNativeHost
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "==> $Text" -ForegroundColor Cyan
}

function Write-Ok([string]$Text) {
    Write-Host "    [ok] $Text" -ForegroundColor Green
}

function Write-Warn2([string]$Text) {
    Write-Host "    [!]  $Text" -ForegroundColor Yellow
}

function Fail([string]$Text) {
    Write-Host ""
    Write-Host "SETUP FAILED: $Text" -ForegroundColor Red
    Write-Host "See documentation/installation.md for troubleshooting." -ForegroundColor Red
    exit 1
}

Write-Host "SecureBrowse - Windows setup" -ForegroundColor White
Write-Host "Project: $Root"

# ---------------------------------------------------------------- 1. Python --
Write-Step "Checking Python"
$pyLauncher = Get-Command py -ErrorAction SilentlyContinue
if ($pyLauncher) {
    $pythonVersion = & py -3 --version 2>&1
    Write-Ok "Found: $pythonVersion (via py -3)"
    $venvCommand = @('py', '-3', '-m', 'venv')
} else {
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) {
        Fail "Python 3 is not installed or not on PATH. Install Python 3.10+ from python.org and re-run."
    }
    $pythonVersion = & python --version 2>&1
    Write-Ok "Found: $pythonVersion (via python)"
    $venvCommand = @('python', '-m', 'venv')
}

# ------------------------------------------------------------- 2. .venv -----
Write-Step "Creating the project virtual environment (.venv)"
$venvPython = Join-Path $Root '.venv\Scripts\python.exe'
if (Test-Path $venvPython) {
    Write-Ok ".venv already exists - reusing it"
} else {
    & $venvCommand[0] $venvCommand[1..($venvCommand.Length - 1)] .venv
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPython)) {
        Fail "Could not create .venv. Check that Python has the venv module available."
    }
    Write-Ok ".venv created"
}

$actual = & $venvPython --version 2>&1
Write-Ok "Interpreter: $venvPython ($actual)"

# -------------------------------------------------------- 3. dependencies ---
Write-Step "Installing pinned dependencies into .venv only"
& $venvPython -m pip install --upgrade pip --quiet
if (-not (Test-Path (Join-Path $Root 'requirements.txt'))) {
    Fail "requirements.txt is missing."
}
& $venvPython -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Fail "Package installation failed. This is usually a network problem - re-run the script, or see documentation/installation.md."
}
Write-Ok "Dependencies installed"

& $venvPython -c "import sys, numpy, sklearn, joblib; print('    numpy', numpy.__version__, '| scikit-learn', sklearn.__version__)"
if ($LASTEXITCODE -ne 0) {
    Fail "Dependency verification failed inside .venv."
}

# -------------------------------------------------------------- 4. icons ----
Write-Step "Generating toolbar icons"
& $venvPython scripts\make_icons.py
if ($LASTEXITCODE -ne 0) { Write-Warn2 "Icon generation failed - the bundled icons will be used." }

# -------------------------------------------------------------- 5. model ----
if (-not $SkipModel) {
    Write-Step "Checking the local ML model"
    $metaFile = Join-Path $Root 'python_engine\models\model_meta.json'
    if (Test-Path $metaFile) {
        Write-Ok "Model artifact already present (integrity is re-verified at load time)"
        & $venvPython ml_training\evaluate_model.py
    } else {
        Write-Host "    Training the model from the synthetic, reproducible dataset..."
        & $venvPython ml_training\train_model.py
        if ($LASTEXITCODE -ne 0) {
            Write-Warn2 "Training failed. The engine will run in heuristic-only mode, which still works."
        } else {
            Write-Ok "Model trained and verified"
        }
    }
}

# ---------------------------------------------------------- 6. native host ---
if (-not $SkipNativeHost) {
    Write-Step "Building the native messaging host executable"
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build_native_host.ps1')
    if ($LASTEXITCODE -ne 0) {
        Write-Warn2 "Native host build did not finish. You can still register the script-based host later."
    }
}

# ------------------------------------------------------------ 7. wrap up -----
Write-Step "Setup complete"
Write-Host @"
    Next steps
    ----------
    1. Load the extension:  chrome://extensions  ->  Developer mode  ->  Load unpacked
                            select:  $Root\extension
    2. Copy the extension ID Chrome shows (32 letters).
    3. Register the native host:
         powershell -ExecutionPolicy Bypass -File scripts\register_native_host.ps1 -ExtensionId <YOUR_ID>
    4. Open any website, then click the SecureBrowse toolbar icon.
    5. Create your local protection lock in  Full Details -> Local protection lock.

    Run the tests at any time:
         powershell -ExecutionPolicy Bypass -File scripts\run_tests.ps1
"@ -ForegroundColor Gray
