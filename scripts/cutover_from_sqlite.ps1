# Run this script once in an Administrator PowerShell to complete the cutover:
#   1. Stops the running D:\tracking system NetTrack Server task/process (freezes SQLite).
#   2. Checkpoints & syncs the latest nettrack.db + data files into D:\ITSM-mysql\data.
#   3. Updates the "NetTrack Server" Scheduled Task to launch D:\ITSM-mysql\start_nettrack_hidden.ps1.
#   4. Starts NetTrack from D:\ITSM-mysql on port 8008.

$ErrorActionPreference = "Stop"

$OldDir = "D:\tracking system"
$NewDir = "D:\ITSM-mysql"
$TaskName = "NetTrack Server"

Write-Host "[1/5] Stopping old NetTrack Server ($OldDir)..." -ForegroundColor Yellow
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$conns = Get-NetTCPConnection -LocalPort 8008 -State Listen -ErrorAction SilentlyContinue
foreach ($c in $conns) {
    Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 2

$still = Get-NetTCPConnection -LocalPort 8008 -State Listen -ErrorAction SilentlyContinue
if ($still) {
    throw "Port 8008 is still held by PID $($still.OwningProcess). Please run PowerShell as Administrator."
}

Write-Host "[2/5] Checkpointing and freezing $OldDir\data\nettrack.db..." -ForegroundColor Yellow
$VenvPy = Join-Path $NewDir ".venv\Scripts\python.exe"
& $VenvPy -c "import sqlite3; src=sqlite3.connect(r'$OldDir\data\nettrack.db'); src.execute('PRAGMA wal_checkpoint(TRUNCATE)'); dst=sqlite3.connect(r'$NewDir\data\nettrack.db'); src.backup(dst); dst.close(); src.close(); print('Synced final SQLite state cleanly.')"

Set-Content -Path (Join-Path $OldDir "FROZEN_DO_NOT_RUN.txt") -Value "Frozen on $(Get-Date -Format o). Active NetTrack instance moved to D:\ITSM-mysql." -Encoding UTF8

Write-Host "[3/5] Ensuring integration tables exist..." -ForegroundColor Yellow
& $VenvPy (Join-Path $NewDir "scripts\init_integration_tables.py")

Write-Host "[4/5] Re-pointing Scheduled Task '$TaskName' to $NewDir..." -ForegroundColor Yellow
$NewScript = Join-Path $NewDir "start_nettrack_hidden.ps1"
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$NewScript`""
Set-ScheduledTask -TaskName $TaskName -Action $Action | Out-Null

Write-Host "[5/5] Starting $NewDir on port 8008..." -ForegroundColor Green
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 3
Get-NetTCPConnection -LocalPort 8008 -State Listen | Select-Object LocalAddress, LocalPort, State, OwningProcess
Write-Host "Cutover complete! Open http://localhost:8008/dashboard" -ForegroundColor Cyan
