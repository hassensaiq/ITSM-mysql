param(
    [string]$TaskName = "NetTrack Server",
    [int]$Port = 8008,
    [int]$WaitSeconds = 20
)

$ErrorActionPreference = "Stop"

Write-Output "Stopping any existing listener on port $Port..."
$listeners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($listeners) {
    $pids = $listeners | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($procId in $pids) {
        if ($procId -and $procId -gt 0) {
            Write-Output "  Stopping PID $procId"
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2
}

Write-Output "Starting scheduled task '$TaskName'..."
Start-ScheduledTask -TaskName $TaskName

$healthUrl = "http://127.0.0.1:$Port/health"
$deadline = (Get-Date).AddSeconds($WaitSeconds)
while ((Get-Date) -lt $deadline) {
    try {
        $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 3
        if ($resp.status -eq "ok") {
            $newPid = (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty OwningProcess)
            Write-Output "[OK] NetTrack Server is healthy on port $Port (PID $newPid)."
            exit 0
        }
    } catch {
        Start-Sleep -Seconds 1
    }
}

Write-Output "[ERROR] Timed out waiting for $healthUrl"
exit 1
