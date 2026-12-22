<#
.SYNOPSIS
    Production readiness smoke test for NetTrack ITSM-mysql.
.DESCRIPTION
    Runs non-destructive readiness checks (.gitignore, /health) and optional
    end-to-end checks when Zabbix / Admin / Restricted tokens are supplied.
#>
param(
    [string]$BaseUrl = "http://localhost:8008",
    [string]$ZabbixSecret = $env:ZABBIX_WEBHOOK_SECRET,
    [string]$AdminToken = $env:NETTRACK_ADMIN_TOKEN,
    [string]$RestrictedToken = $env:NETTRACK_VIEWER_TOKEN,
    [string]$RepoPath = ".",
    [string]$HostName = "B-REP1",
    [string]$HostIp = "10.0.10.25",
    [string]$CsvOutPath = ".\smoke_audit_export.csv"
)

$ErrorActionPreference = "Stop"
$BaseUrl = $BaseUrl.TrimEnd("/")

$results = New-Object System.Collections.Generic.List[object]

function Add-CheckResult {
    param(
        [string]$Check,
        [string]$Outcome,
        [string]$Detail
    )
    $results.Add([PSCustomObject]@{
        Status = $Outcome
        Check  = $Check
        Detail = $Detail
    })
}

function New-SessionFromToken {
    param(
        [string]$Url,
        [string]$Token
    )
    $ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $uri = [Uri]$Url
    $cookie = New-Object System.Net.Cookie("nettrack_session", $Token, "/", $uri.Host)
    $ws.Cookies.Add($cookie)
    return $ws
}

function Get-HttpFailureCode {
    param($Exception)
    try {
        if ($Exception.Response -and $Exception.Response.StatusCode) {
            return [int]$Exception.Response.StatusCode.value__
        }
    } catch {}
    return 0
}

# (a) Check .gitignore contains .env
try {
    $giPath = Join-Path (Resolve-Path $RepoPath).Path ".gitignore"
    if (-not (Test-Path $giPath)) {
        Add-CheckResult ".gitignore excludes .env" "FAIL" ".gitignore not found at $giPath"
    } else {
        $lines = Get-Content -Path $giPath | ForEach-Object { $_.Trim() }
        if ($lines -contains ".env") {
            Add-CheckResult ".gitignore excludes .env" "PASS" "Verified .env in $giPath"
        } else {
            Add-CheckResult ".gitignore excludes .env" "FAIL" ".env entry missing from $giPath"
        }
    }
} catch {
    Add-CheckResult ".gitignore excludes .env" "FAIL" $_.Exception.Message
}

# (b) GET /health returns HTTP 200 with status == "ok"
try {
    $resp = Invoke-WebRequest -Uri "$BaseUrl/health" -Method Get -UseBasicParsing -TimeoutSec 8
    $json = $resp.Content | ConvertFrom-Json
    if ($resp.StatusCode -eq 200 -and $json.status -eq "ok") {
        Add-CheckResult "GET /health" "PASS" "HTTP 200 (status=ok)"
    } else {
        Add-CheckResult "GET /health" "FAIL" "Unexpected response: HTTP $($resp.StatusCode) body=$($resp.Content)"
    }
} catch {
    $code = Get-HttpFailureCode $_.Exception
    $detail = if ($code -gt 0) { "HTTP $code" } else { $_.Exception.Message }
    Add-CheckResult "GET /health" "FAIL" $detail
}

# (c) Full Zabbix loop (when -ZabbixSecret is set)
if ([string]::IsNullOrWhiteSpace($ZabbixSecret)) {
    Add-CheckResult "Zabbix webhook -> snapshot -> resolve loop" "SKIP" "ZabbixSecret / ZABBIX_WEBHOOK_SECRET not set"
} else {
    $evtId = "smoke-zbx-" + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $headers = @{ "X-Zabbix-Token" = $ZabbixSecret }
    try {
        $probBody = @{
            event_id      = $evtId
            trigger_id    = "smoke-trig-1"
            event_status  = "PROBLEM"
            severity      = "Average"
            host_name     = $HostName
            host_ip       = $HostIp
            alert_title   = "Smoke test alert on $HostName"
            alert_message = "Automated readiness smoke check"
            event_time    = (Get-Date).ToUniversalTime().ToString("o")
        } | ConvertTo-Json -Compress

        $probResp = Invoke-RestMethod -Uri "$BaseUrl/api/webhooks/zabbix" -Method Post -Headers $headers -ContentType "application/json" -Body $probBody -TimeoutSec 10
        $ticketId = $probResp.ticket_id
        if (-not $ticketId) {
            throw "No ticket_id returned from PROBLEM webhook"
        }

        $snapBody = @{
            captured_by    = "smoke_test"
            status         = "completed"
            cpu_percent    = 12.5
            ram_used_pct   = 44.0
            disk_free_gb   = 50.0
            uptime_seconds = 1234
            ip_address     = $HostIp
        } | ConvertTo-Json -Compress
        $snapResp = Invoke-RestMethod -Uri "$BaseUrl/api/tickets/$ticketId/snapshots" -Method Post -ContentType "application/json" -Body $snapBody -TimeoutSec 10

        $remInfo = "remediation skipped (no AdminToken)"
        if (-not [string]::IsNullOrWhiteSpace($AdminToken)) {
            $admSession = New-SessionFromToken -Url $BaseUrl -Token $AdminToken
            $remBody = @{ playbook_key = "flush_dns" } | ConvertTo-Json -Compress
            $remResp = Invoke-RestMethod -Uri "$BaseUrl/api/tickets/$ticketId/remediations" -Method Post -WebSession $admSession -ContentType "application/json" -Body $remBody -TimeoutSec 10
            $remInfo = "remediation=$($remResp.status)"
        }

        $resBody = @{
            event_id      = $evtId
            trigger_id    = "smoke-trig-1"
            event_status  = "RESOLVED"
            severity      = "Average"
            host_name     = $HostName
            host_ip       = $HostIp
            alert_title   = "Smoke test alert on $HostName"
            alert_message = "Resolved by smoke test"
            event_time    = (Get-Date).ToUniversalTime().ToString("o")
        } | ConvertTo-Json -Compress
        $resResp = Invoke-RestMethod -Uri "$BaseUrl/api/webhooks/zabbix" -Method Post -Headers $headers -ContentType "application/json" -Body $resBody -TimeoutSec 10

        if ($resResp.action -eq "resolved" -and $snapResp.status -eq "completed") {
            Add-CheckResult "Zabbix webhook -> snapshot -> resolve loop" "PASS" "ticket_id=$ticketId, $remInfo, action=resolved"
        } else {
            Add-CheckResult "Zabbix webhook -> snapshot -> resolve loop" "FAIL" "Unexpected result: action=$($resResp.action) snap=$($snapResp.status)"
        }
    } catch {
        $code = Get-HttpFailureCode $_.Exception
        $detail = if ($code -gt 0) { "HTTP $code - $($_.Exception.Message)" } else { $_.Exception.Message }
        Add-CheckResult "Zabbix webhook -> snapshot -> resolve loop" "FAIL" $detail
    }
}

# (d) RBAC 403 enforcement (when -RestrictedToken is set)
if ([string]::IsNullOrWhiteSpace($RestrictedToken)) {
    Add-CheckResult "RBAC 403 on /api/audit-logs" "SKIP" "RestrictedToken / NETTRACK_VIEWER_TOKEN not set"
} else {
    try {
        $rSession = New-SessionFromToken -Url $BaseUrl -Token $RestrictedToken
        $rResp = Invoke-WebRequest -Uri "$BaseUrl/api/audit-logs" -Method Get -WebSession $rSession -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 8
        Add-CheckResult "RBAC 403 on /api/audit-logs" "FAIL" "Expected 403, got HTTP $($rResp.StatusCode)"
    } catch {
        $code = Get-HttpFailureCode $_.Exception
        if ($code -eq 403) {
            Add-CheckResult "RBAC 403 on /api/audit-logs" "PASS" "HTTP 403 enforced for restricted role"
        } else {
            Add-CheckResult "RBAC 403 on /api/audit-logs" "FAIL" "Expected 403, got HTTP $code ($($_.Exception.Message))"
        }
    }
}

# (e) Audit log CSV export (when -AdminToken is set)
if ([string]::IsNullOrWhiteSpace($AdminToken)) {
    Add-CheckResult "Audit log CSV export" "SKIP" "AdminToken / NETTRACK_ADMIN_TOKEN not set"
} else {
    try {
        $admSession = New-SessionFromToken -Url $BaseUrl -Token $AdminToken
        Invoke-WebRequest -Uri "$BaseUrl/api/audit-logs/export" -Method Get -WebSession $admSession -OutFile $CsvOutPath -UseBasicParsing -TimeoutSec 15
        if ((Test-Path $CsvOutPath) -and ((Get-Item $CsvOutPath).Length -gt 0)) {
            $bytes = (Get-Item $CsvOutPath).Length
            Add-CheckResult "Audit log CSV export" "PASS" "Wrote $bytes bytes to $CsvOutPath"
        } else {
            Add-CheckResult "Audit log CSV export" "FAIL" "CSV file missing or empty at $CsvOutPath"
        }
    } catch {
        $code = Get-HttpFailureCode $_.Exception
        $detail = if ($code -gt 0) { "HTTP $code - $($_.Exception.Message)" } else { $_.Exception.Message }
        Add-CheckResult "Audit log CSV export" "FAIL" $detail
    }
}

Write-Host ""
Write-Host "=== NetTrack Smoke Test Summary ($BaseUrl) ===" -ForegroundColor Cyan
foreach ($row in $results) {
    $tag = "[$($row.Status)]"
    $color = if ($row.Status -eq "PASS") { "Green" } elseif ($row.Status -eq "FAIL") { "Red" } else { "Yellow" }
    Write-Host ("{0,-7} {1,-44} {2}" -f $tag, $row.Check, $row.Detail) -ForegroundColor $color
}
Write-Host ""

$hasFailure = ($results | Where-Object { $_.Status -eq "FAIL" }).Count -gt 0
if ($hasFailure) {
    exit 1
}
exit 0
