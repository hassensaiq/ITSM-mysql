param(
    [switch]$EmptyDb,
    [int]$Port = 8008
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "  NetTrack - IT Asset, VLAN IPAM & Ticketing Server" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Locate Python 3.12+ (or Python 3), skipping broken WindowsApps stubs
$pythonCmd = $null
$candidates = @()
foreach ($cmd in (Get-Command python -All -ErrorAction SilentlyContinue)) {
    if ($cmd.Source -and $cmd.Source -notlike "*\WindowsApps\*") {
        $candidates += ,@($cmd.Source)
    }
}
foreach ($cmd in (Get-Command py -All -ErrorAction SilentlyContinue)) {
    if ($cmd.Source) {
        $candidates += ,@($cmd.Source, "-3")
    }
}
$localPythonBin = Join-Path $env:LOCALAPPDATA "Python\bin\python.exe"
if (Test-Path $localPythonBin) { $candidates += ,@($localPythonBin) }
Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA "Python") -Filter "pythoncore-3.*" -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | ForEach-Object {
        $exe = Join-Path $_.FullName "python.exe"
        if (Test-Path $exe) { $candidates += ,@($exe) }
    }

foreach ($cand in $candidates) {
    try {
        if ($cand.Count -eq 2) {
            $ver = & $cand[0] $cand[1] --version 2>&1
        } else {
            $ver = & $cand[0] --version 2>&1
        }
        if ($LASTEXITCODE -eq 0 -and $ver -match "Python 3\.") {
            $pythonCmd = $cand
            break
        }
    } catch {}
}

if (-not $pythonCmd) {
    Write-Host "[ERROR] Python 3.12+ was not found on this PC." -ForegroundColor Red
    Write-Host "Install Python 3.12 from https://www.python.org/downloads/ (check 'Add Python to PATH') and re-run." -ForegroundColor Yellow
    exit 1
}

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$venvUvicorn = Join-Path $PSScriptRoot ".venv\Scripts\uvicorn.exe"

# 2. Create or repair virtual environment (handles folder copied from another PC)
$venvWorks = $false
if (Test-Path $venvPython) {
    try {
        $venvVer = & $venvPython --version 2>&1
        if ($LASTEXITCODE -eq 0 -and $venvVer -match "Python 3\.") {
            $venvWorks = $true
        }
    } catch {}
}

if (-not $venvWorks) {
    if (Test-Path $venvPython) {
        Write-Host "[1/3] Updating virtual environment (.venv) for this PC..." -ForegroundColor Yellow
        if ($pythonCmd.Count -eq 2) {
            & $pythonCmd[0] $pythonCmd[1] -m venv --upgrade .venv
        } else {
            & $pythonCmd[0] -m venv --upgrade .venv
        }
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[1/3] Recreating virtual environment (.venv)..." -ForegroundColor Yellow
            Remove-Item -Recurse -Force .venv -ErrorAction SilentlyContinue
            if ($pythonCmd.Count -eq 2) {
                & $pythonCmd[0] $pythonCmd[1] -m venv .venv
            } else {
                & $pythonCmd[0] -m venv .venv
            }
        }
    } else {
        Write-Host "[1/3] Creating virtual environment (.venv)..." -ForegroundColor Yellow
        if ($pythonCmd.Count -eq 2) {
            & $pythonCmd[0] $pythonCmd[1] -m venv .venv
        } else {
            & $pythonCmd[0] -m venv .venv
        }
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to prepare .venv." -ForegroundColor Red
        exit 1
    }
}

# 3. Install dependencies if uvicorn cannot be imported in .venv
$depsReady = $false
try {
    & $venvPython -c "import fastapi, uvicorn" 2>&1 | Out-Null
    if ($LASTEXITCODE -eq 0) { $depsReady = $true }
} catch {}

if (-not $depsReady) {
    Write-Host "[2/3] Installing Python dependencies from requirements.txt..." -ForegroundColor Yellow
    & $venvPython -m pip install --upgrade pip
    & $venvPython -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to install dependencies. Check internet/proxy access." -ForegroundColor Red
        exit 1
    }
}

if ($EmptyDb) {
    $env:AUTO_SEED = "false"
    Write-Host "[INFO] AUTO_SEED=false (starting without sample seed data)." -ForegroundColor DarkYellow
}

# 4. Detect primary LAN IPv4 address to display shareable links
$lanIp = "127.0.0.1"
try {
    $ipObj = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.IPAddress -notlike "127.*" -and
            $_.IPAddress -notlike "169.254.*" -and
            $_.InterfaceAlias -notlike "*WSL*" -and
            $_.InterfaceAlias -notlike "*vEthernet*" -and
            $_.AddressState -eq "Preferred"
        } | Select-Object -First 1
    if ($ipObj) { $lanIp = $ipObj.IPAddress }
} catch {}

Write-Host ""
Write-Host "[3/3] Starting NetTrack on 0.0.0.0:$Port ..." -ForegroundColor Green
Write-Host ""
Write-Host "  Admin Console:          http://localhost:$Port/dashboard" -ForegroundColor White
Write-Host "  Client Portal (EN):     http://${lanIp}:$Port/submit-ticket" -ForegroundColor Cyan
Write-Host "  Client Portal (Arabic): http://${lanIp}:$Port/submit-ticket?lang=ar" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Tip: To allow other PCs on your work LAN to open the Client Portal," -ForegroundColor DarkGray
Write-Host "       run PowerShell as Administrator once and execute:" -ForegroundColor DarkGray
Write-Host "       New-NetFirewallRule -DisplayName `"NetTrack IT Portal $Port`" -Direction Inbound -LocalPort $Port -Protocol TCP -Action Allow" -ForegroundColor DarkGray
Write-Host ""
Write-Host "  Press Ctrl+C to stop the server." -ForegroundColor DarkGray
Write-Host ""

$ErrorActionPreference = "Continue"
& $venvPython -m uvicorn app.main:app --host 0.0.0.0 --port $Port
