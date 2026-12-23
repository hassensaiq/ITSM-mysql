param(
    [string]$RepoPath = "D:\ITSM-mysql",
    [string]$DbName = "nettrack",
    [string]$DbUser = "nettrack_user",
    [string]$MySqlHost = "127.0.0.1",
    [int]$MySqlPort = 3306
)

$ErrorActionPreference = "Stop"

$mysqlExe = "C:\Program Files\MySQL\MySQL Server 8.4\bin\mysql.exe"
if (-not (Test-Path $mysqlExe)) {
    throw "mysql.exe not found at $mysqlExe"
}

$venvPy = Join-Path $RepoPath ".venv\Scripts\python.exe"
$envFile = Join-Path $RepoPath ".env"
$sqliteDb = Join-Path $RepoPath "data\nettrack.db"
$migratePy = Join-Path $RepoPath "scripts\migrate_sqlite_to_mysql.py"
$restartPs1 = Join-Path $RepoPath "scripts\restart_nettrack.ps1"

function ConvertFrom-SecurePlain([Security.SecureString]$sec) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

Write-Host "=== NetTrack SQLite -> MySQL 8.4 Cutover ===" -ForegroundColor Cyan
$rootSec = Read-Host "Enter your MySQL 'root' password" -AsSecureString
$appSec  = Read-Host "Choose password for '$DbUser' (letters/numbers only recommended)" -AsSecureString
$rootPwd = ConvertFrom-SecurePlain $rootSec
$appPwd  = ConvertFrom-SecurePlain $appSec

if (-not $appPwd) {
    throw "Password for $DbUser cannot be empty."
}

Write-Host "[1/5] Creating database '$DbName' and user '$DbUser'..." -ForegroundColor Yellow
$sql = @"
CREATE DATABASE IF NOT EXISTS ``$DbName`` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DbUser'@'localhost' IDENTIFIED BY '$appPwd';
CREATE USER IF NOT EXISTS '$DbUser'@'127.0.0.1' IDENTIFIED BY '$appPwd';
ALTER USER '$DbUser'@'localhost' IDENTIFIED BY '$appPwd';
ALTER USER '$DbUser'@'127.0.0.1' IDENTIFIED BY '$appPwd';
GRANT ALL PRIVILEGES ON ``$DbName``.* TO '$DbUser'@'localhost';
GRANT ALL PRIVILEGES ON ``$DbName``.* TO '$DbUser'@'127.0.0.1';
FLUSH PRIVILEGES;
"@

$env:MYSQL_PWD = $rootPwd
try {
    $sql | & $mysqlExe -h $MySqlHost -P $MySqlPort -u root
    if ($LASTEXITCODE -ne 0) {
        throw "MySQL database/user creation failed (exit $LASTEXITCODE). Check your root password."
    }
} finally {
    Remove-Item Env:MYSQL_PWD -ErrorAction SilentlyContinue
}

Write-Host "[2/5] Stopping NetTrack Server for a clean final SQLite snapshot..." -ForegroundColor Yellow
Get-NetTCPConnection -LocalPort 8008 -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique |
    ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2

Write-Host "[3/5] Migrating all 15 tables from SQLite -> MySQL..." -ForegroundColor Yellow
$encodedPwd = [uri]::EscapeDataString($appPwd)
$mysqlUrl = "mysql+pymysql://${DbUser}:${encodedPwd}@${MySqlHost}:${MySqlPort}/${DbName}?charset=utf8mb4"
& $venvPy $migratePy --sqlite $sqliteDb --mysql $mysqlUrl --truncate
if ($LASTEXITCODE -ne 0) {
    throw "Migration failed (exit $LASTEXITCODE). Your SQLite database is untouched; starting NetTrack back on SQLite."
}

Write-Host "[4/5] Updating DATABASE_URL in .env..." -ForegroundColor Yellow
$envText = Get-Content -Path $envFile -Raw
Copy-Item -Path $envFile -Destination "$envFile.bak_sqlite" -Force
if ($envText -match '(?m)^DATABASE_URL=.*$') {
    $envText = [regex]::Replace($envText, '(?m)^DATABASE_URL=.*$', "DATABASE_URL=$mysqlUrl")
} else {
    $envText = ($envText.TrimEnd() + "`r`nDATABASE_URL=$mysqlUrl`r`n")
}
Set-Content -Path $envFile -Value $envText -Encoding UTF8 -NoNewline

Write-Host "[5/5] Restarting NetTrack Server on MySQL..." -ForegroundColor Green
& $restartPs1
if ($LASTEXITCODE -ne 0) {
    throw "Restart check failed. Backup env saved at $envFile.bak_sqlite"
}

Write-Host "Cutover complete! NetTrack is now running on MySQL 8.4." -ForegroundColor Cyan
Write-Host "Original SQLite file kept safely at $sqliteDb as rollback." -ForegroundColor DarkGray
