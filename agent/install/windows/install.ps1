#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and runs pfsensemon-agent as a persistent NT AUTHORITY\SYSTEM Windows Scheduled Task.
.DESCRIPTION
    Because pfsensemon-agent is compiled as a zero-dependency pure-Go stdlib binary without
    external Windows SCM service libraries, this installer registers a hardened Scheduled Task
    running as NT AUTHORITY\SYSTEM at startup (unlimited execution time, automatic restart).
#>
param(
    [string]$BinaryPath = "",
    [string]$VectorUrl = "http://192.168.1.10:5142/v1/events",
    [string]$Token = "",
    [ValidateSet("balanced", "minimal")]
    [string]$PrivacyProfile = "balanced",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$TaskName = "PfsenseMonAgent"
$InstallDir = Join-Path $env:ProgramFiles "PfsenseMonAgent"
$BinDst = Join-Path $InstallDir "pfsensemon-agent.exe"
$DataDir = Join-Path $env:ProgramData "PfsenseMonAgent"
$StateDir = Join-Path $DataDir "state"
$ConfigPath = Join-Path $DataDir "agent.yaml"

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    if (Test-Path $BinDst) {
        Remove-Item -Force $BinDst
    }
    Write-Host "Uninstalled $TaskName (configuration preserved in $DataDir)."
    exit 0
}

if ([string]::IsNullOrWhiteSpace($BinaryPath) -or -not (Test-Path $BinaryPath)) {
    throw "Please specify a valid -BinaryPath pointing to pfsensemon-agent-windows-amd64.exe."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

Copy-Item -Force $BinaryPath $BinDst

if (-not (Test-Path $ConfigPath)) {
    $EffectiveToken = if ([string]::IsNullOrWhiteSpace($Token)) { "replace-with-random-bearer-token" } else { $Token }
    $YamlContent = @"
vector_url: "$VectorUrl"
bearer_token: "$EffectiveToken"
privacy_profile: "$PrivacyProfile"
state_dir: "$StateDir"
buffer_max_mb: 50
flush_interval_seconds: 10
heartbeat_interval_seconds: 300
socket_poll_interval_seconds: 15
socket_dedup_window_seconds: 60
persistence_poll_interval_seconds: 60
"@
    Set-Content -Path $ConfigPath -Value $YamlContent -Encoding UTF8

    # Restrict agent.yaml ACL strictly to SYSTEM and Administrators
    $Acl = Get-Acl $ConfigPath
    $Acl.SetAccessRuleProtection($true, $false)
    $Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("NT AUTHORITY\SYSTEM", "FullControl", "Allow")))
    $Acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administrators", "FullControl", "Allow")))
    Set-Acl -Path $ConfigPath -AclObject $Acl
    Write-Host "Created $ConfigPath with restricted SYSTEM/Administrators ACL."
} else {
    Write-Host "Existing $ConfigPath preserved."
}

$Action = New-ScheduledTaskAction -Execute $BinDst -Argument "run --config `"$ConfigPath`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Installed and started Scheduled Task '$TaskName' as NT AUTHORITY\SYSTEM."
