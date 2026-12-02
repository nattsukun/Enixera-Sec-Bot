# ==============================================================================
# Enixera-Sec-Bot Read-Only Windows Server Posture & Log Collector (v0.2.0)
# SAFE: Zero system mutations — writes JSON snapshot for offline analysis via
#       `enixera-sec-bot audit snapshot <file.json>`.
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\enixera_sec_bot_collect_windows.ps1
# ==============================================================================
param(
    [string]$Out = "enixera_windows_snapshot_$($env:COMPUTERNAME)_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
)

$ErrorActionPreference = "SilentlyContinue"

$listening = @(Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess)
$firewall = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
$tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | Select-Object -First 80 TaskName, TaskPath, State, @{
    Name = 'Execute'; Expression = { ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; ' }
})
$failedLogons = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625 } -MaxEvents 40 | Select-Object TimeCreated, Id, @{
    Name = 'Excerpt'; Expression = { ($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(220, ($_.Message -replace '\s+', ' ').Length)) }
})

$snap = [ordered]@{
    schema_version       = "enixera_sec_bot-snapshot/v1"
    collected_at_utc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    hostname             = $env:COMPUTERNAME
    os                   = "Windows"
    release              = [System.Environment]::OSVersion.VersionString
    listening            = $listening
    firewall             = $firewall
    scheduled_tasks      = $tasks
    recent_failed_logons = $failedLogons
}

$snap | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 $Out
Write-Host "[Enixera-Sec-Bot] Read-only Windows snapshot written to: $Out"
