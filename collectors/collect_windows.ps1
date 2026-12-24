# ==============================================================================
# Enixera-Sec-Bot Read-Only Windows Server Posture & Log Collector (v0.5.6)
# SAFE: Zero system mutations — writes JSON snapshot for offline analysis via
#       `enixera-sec-bot audit snapshot <file.json>`.
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\collect_windows.ps1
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

# IIS / .NET Framework / NemesIIS (CVE-2026-142748) read-only posture
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$dotnetV4Rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$dotnetV35 = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install
$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, @{
    Name = 'InstalledOn'; Expression = { if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { '' } }
})
$pendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$w3wpProcs = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
$w3wpIds = @($w3wpProcs | ForEach-Object { $_.Id })
$w3wpChildren = @()
if ($w3wpIds.Count -gt 0) {
    $w3wpChildren = @(Get-CimInstance Win32_Process | Where-Object { $w3wpIds -contains $_.ParentProcessId } | Select-Object @{n='name';e={$_.Name}}, @{n='pid';e={$_.ProcessId}}, @{n='command_line';e={$_.CommandLine}})
}
$iisLogTail = ""
$latestIisLog = Get-ChildItem -Path "C:\inetpub\logs\LogFiles\W3SVC*\*.log" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($latestIisLog) {
    $iisLogTail = (Get-Content -Path $latestIisLog.FullName -Tail 150 -ErrorAction SilentlyContinue) -join "`n"
}
$localAdmins = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
$mpPref = Get-MpPreference -ErrorAction SilentlyContinue
$defExcl = [ordered]@{
    exclusion_path      = @($mpPref.ExclusionPath)
    exclusion_process   = @($mpPref.ExclusionProcess)
    exclusion_extension = @($mpPref.ExclusionExtension)
}

$iisPosture = [ordered]@{
    iis_installed       = [bool]$w3svc
    w3svc_status        = if ($w3svc) { [string]$w3svc.Status } else { "absent" }
    w3wp_running        = ($w3wpIds.Count -gt 0)
    dotnet_v4_release   = $dotnetV4Rel
    dotnet_v35          = $dotnetV35
    recent_hotfixes     = $hotfixes
    pending_reboot      = [bool]$pendingReboot
    w3wp_children       = $w3wpChildren
    local_admins        = $localAdmins
    defender_exclusions = $defExcl
}

$smbSrv = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
$smbConfig = if ($smbSrv) {
    [ordered]@{
        encrypt_data        = [bool]$smbSrv.EncryptData
        enable_multichannel = [bool]$smbSrv.EnableMultiChannel
        signing_algorithms  = @($smbSrv.SigningAlgorithms)
        smb_direct_rdma     = [bool](Get-NetAdapterRdma -ErrorAction SilentlyContinue | Where-Object { $_.Enabled })
    }
} else { @{} }
$nodeVer = (& node -v 2>$null | Select-Object -First 1)
$javaVer = ((& java -version 2>&1) -join " ")
$phpVer = (& php -v 2>$null | Select-Object -First 1)

$snap = [ordered]@{
    schema_version       = "enixera_sec_bot-snapshot/v1"
    collected_at_utc     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    hostname             = $env:COMPUTERNAME
    os                   = "Windows"
    release              = [System.Environment]::OSVersion.VersionString
    listening            = $listening
    firewall             = $firewall
    local_admins         = $localAdmins
    scheduled_tasks      = $tasks
    recent_failed_logons = $failedLogons
    iis_posture          = $iisPosture
    smb_config           = $smbConfig
    node_version         = if ($nodeVer) { [string]$nodeVer } else { "" }
    java_version         = if ($javaVer) { [string]$javaVer } else { "" }
    php_version          = if ($phpVer) { [string]$phpVer } else { "" }
    recent_iis_log_tail  = $iisLogTail
}

$snap | ConvertTo-Json -Depth 6 | Out-File -Encoding utf8 $Out
Write-Host "[Enixera-Sec-Bot] Read-only Windows snapshot written to: $Out"
