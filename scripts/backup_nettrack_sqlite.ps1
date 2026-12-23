param(
    [string]$RepoPath = "D:\ITSM-mysql",
    [string]$SecondaryDir = "D:\Backups\NetTrack",
    [int]$RetentionCount = 30
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -Path $SecondaryDir)) {
    New-Item -ItemType Directory -Path $SecondaryDir -Force | Out-Null
}

$logFile = Join-Path $SecondaryDir "backup.log"
$timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

function Write-BackupLog([string]$Level, [string]$Message) {
    $line = "[$timestamp] [$Level] $Message"
    Add-Content -Path $logFile -Value $line -Encoding UTF8
    Write-Output $line
}

$venvPython = Join-Path $RepoPath ".venv\Scripts\python.exe"
if (-not (Test-Path -Path $venvPython)) {
    Write-BackupLog "ERROR" "Python venv not found at $venvPython"
    exit 1
}

try {
    $pyCode = @"
import json, sys
sys.path.insert(0, r'$RepoPath')
from app.backup_manager import create_backup
result = create_backup(
    retention_count=$RetentionCount,
    secondary_dir=r'$SecondaryDir',
    include_vault_key=True,
)
print(json.dumps({
    'filename': result.get('filename'),
    'size_kb': result.get('size_kb'),
    'secondary_copy': result.get('copied_secondary'),
    'secondary_error': result.get('secondary_error'),
    'counts': result.get('counts'),
}))
"@
    $raw = $pyCode | & $venvPython -
    if ($LASTEXITCODE -ne 0) {
        Write-BackupLog "ERROR" "Backup command failed with exit code ${LASTEXITCODE}: $raw"
        exit 1
    }
    $info = $raw | ConvertFrom-Json
    if ($info.secondary_error) {
        Write-BackupLog "WARN" "Created $($info.filename) ($($info.size_kb) KB) but secondary copy failed: $($info.secondary_error)"
        exit 1
    }
    Write-BackupLog "OK" "Created $($info.filename) ($($info.size_kb) KB); secondary=$($info.secondary_copy); counts=$($info.counts | ConvertTo-Json -Compress)"
    exit 0
}
catch {
    Write-BackupLog "ERROR" $_.Exception.Message
    exit 1
}
