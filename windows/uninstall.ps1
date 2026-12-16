# SocField Windows agent - uninstaller.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'https://socfield.com/api/v1/nodes/uninstall.ps1' | iex"
#   (or, from a copy of the file)  .\uninstall.ps1 [-KeepData]
#
# Removes the "SocFieldAgent" and "SocFieldUpdater" scheduled tasks, every Windows Firewall rule (group "SocField Active Defense") and IIS IP
# restriction / URL sequence the agent created, the program folder (including the private Python runtime) and, unless
# -KeepData, %ProgramData%\SocField (configuration, credentials, state, logs). Your websites, IIS settings and other
# services are not touched. Delete the node in the SocField dashboard to release its slot.
[CmdletBinding()]
param([switch]$KeepData)

function Invoke-SocFieldUninstall {
    $ErrorActionPreference = 'Stop'
    function Say([string]$m) { Write-Host "[socfield] $m" }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '[socfield] ERROR: run this in an elevated (Administrator) PowerShell.'
    }
    $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $programDir = Join-Path $programFiles 'SocField'
    $dataDir = Join-Path $env:ProgramData 'SocField'
    $python = Join-Path $programDir 'python\python.exe'
    $agent = Join-Path $programDir 'agent.py'
    Say 'removing the SocField agent'

    # 1) stop the agent first, so nothing re-creates rules while they are removed
    $updater = Get-ScheduledTask -TaskName 'SocFieldUpdater' -ErrorAction SilentlyContinue
    if ($updater) {
        Stop-ScheduledTask -TaskName 'SocFieldUpdater' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'SocFieldUpdater' -Confirm:$false -ErrorAction SilentlyContinue
    }
    $task = Get-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'SocFieldAgent' -Confirm:$false -ErrorAction SilentlyContinue
    }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($agent, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.ProcessId -ne $PID } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    # 2) withdraw active defense: the agent knows exactly which IIS entries it added; the firewall group is removed either way
    $runtime = $null
    if (Test-Path -LiteralPath $python) { $runtime = $python }
    elseif (Test-Path -LiteralPath $agent) {
        $found = Get-Command python.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $runtime = $found.Source }
    }
    if ($runtime -and (Test-Path -LiteralPath $agent)) {
        $env:SF_ENV_FILE = Join-Path $dataDir 'agent.env'
        try { & $runtime -I $agent enforce-clear 2>&1 | Out-Null } catch { }
        Remove-Item Env:\SF_ENV_FILE -ErrorAction SilentlyContinue
    }
    Get-NetFirewallRule -Group 'SocField Active Defense' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

    # 2b) files the dashboard locked (SYSTEM-only ACL) get their original ACL back before the records are deleted
    $malware = Join-Path $programDir 'malware_scanner.py'
    $stateDir = Join-Path $dataDir 'state'
    if ($runtime -and (Test-Path -LiteralPath $malware) -and (Test-Path -LiteralPath (Join-Path $stateDir 'locks.json'))) {
        try { & $runtime -I $malware unlock-all $stateDir 2>&1 | ForEach-Object { Say "$_" } } catch { Say 'warning: some locked files could not be released; reset their ACL with icacls <file> /reset' }
    }

    # 2c) the customer-held backup key is the only way to restore the zero-knowledge backups: it survives the uninstall
    $backupKey = Join-Path $dataDir 'backup.key'
    if (-not $KeepData -and (Test-Path -LiteralPath $backupKey)) {
        $keepDir = Join-Path $env:ProgramData 'SocField-backup-key'
        New-Item -ItemType Directory -Force -Path $keepDir | Out-Null
        & icacls $keepDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        Copy-Item -LiteralPath $backupKey -Destination (Join-Path $keepDir 'backup.key') -Force
        Say "your backup key was kept at $keepDir\backup.key (without it your backups cannot be restored)"
    }

    # 3) files
    if (Test-Path -LiteralPath $programDir) { Remove-Item -LiteralPath $programDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (-not $KeepData -and (Test-Path -LiteralPath $dataDir)) { Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $programDir) { Say "warning: $programDir could not be removed completely (a file is in use); delete it after a reboot" }
    Say 'agent removed. Your websites and services were not touched. Delete the node in the SocField dashboard to release its slot.'
}

Invoke-SocFieldUninstall
