# SocField Windows Server agent installer (public 1-line PowerShell).
#
#   (elevated PowerShell prompt)
#   [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $env:SF_ENROLL_TOKEN='sfe_xxxxxxxx'; irm 'https://socfield.com/install.ps1' | iex
#
# Optional environment (set before irm | iex):
#   SF_API_URL=https://socfield.com
#   SF_WEB_ROOTS=D:\sites;E:\www
#   SF_FIM_PATHS=...
#   SF_ENFORCE_SAFE_CIDRS=203.0.113.0/24
#   SF_ENFORCE_PROTECT_PORTS=3389,5985
#   SF_ALLOW_ENFORCE=0          disable Windows Firewall / IIS bans (on by default)
#   SF_IIS_PROXY_MODE=1         IIS sits behind Cloudflare
#   SF_LOG_PROXY_HEADERS=1      add X-Forwarded-For and CF-Connecting-IP to the IIS logs
#   SF_AUTO_UPDATE=0            do not install the signed self-update task SocFieldUpdater (default: on)
#   SF_UNINSTALL=1              remove the agent
#
# What it does: requires an elevated 64-bit PowerShell 5.1+; finds or installs a private Python 3.12
# runtime (Authenticode-verified); downloads agent/socfield-agent-win.py and checks its SHA-256;
# writes %ProgramData%\SocField\agent.env; enrols; seals the integrity manifest; registers the SYSTEM
# task SocFieldAgent and, unless SF_AUTO_UPDATE=0, the on-demand SYSTEM task SocFieldUpdater.
# The updater verifies the hub HMAC + SHA-256, swaps agent.py atomically, restarts SocFieldAgent and
# rolls back if the new program does not report healthy. The agent tails IIS W3SVC logs, watches
# Security Event ID 4625 (RDP / remote brute force) and blocks malicious IPs with Windows Defender
# Firewall (New-NetFirewallRule / netsh advfirewall). Never calls exit, so irm | iex stays safe.

function Invoke-SocFieldPublicInstall {
    $ErrorActionPreference = 'Stop'
    function Say([string]$m) { Write-Host "[socfield] $m" }
    function Fail([string]$m) { throw "[socfield] ERROR: $m" }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Fail 'run this in an elevated (Administrator) PowerShell.'
    }
    if ($PSVersionTable.PSVersion.Major -lt 5) { Fail 'PowerShell 5.1 or newer is required.' }
    if (-not [Environment]::Is64BitOperatingSystem) { Fail 'a 64-bit Windows Server is required.' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
    $ProgressPreference = 'SilentlyContinue'

    $api = if ($env:SF_API_URL) { $env:SF_API_URL.TrimEnd('/') } else { 'https://socfield.com' }
    if ($api -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$') { Fail 'SF_API_URL must be a plain https:// origin.' }

    $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $programDir = Join-Path $programFiles 'SocField'
    $dataDir = Join-Path $env:ProgramData 'SocField'
    $stateDir = Join-Path $dataDir 'state'
    $updateDir = Join-Path $stateDir 'update'
    $logDir = Join-Path $dataDir 'logs'
    $pythonDir = Join-Path $programDir 'python'
    $agentPath = Join-Path $programDir 'agent.py'
    $envFile = Join-Path $dataDir 'agent.env'

    if ($env:SF_UNINSTALL -eq '1') {
        Say 'removing the SocField agent'
        Stop-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'SocFieldAgent' -Confirm:$false -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName 'SocFieldUpdater' -Confirm:$false -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $agentPath) {
            $python = Join-Path $pythonDir 'python.exe'
            if (-not (Test-Path -LiteralPath $python)) { $python = 'python.exe' }
            try { & $python -I $agentPath enforce-clear } catch { }
        }
        Get-NetFirewallRule -Group 'SocField Active Defense' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Get-NetFirewallRule -Group 'SocField Origin Lock' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Remove-Item -LiteralPath $programDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue
        Say 'agent removed. Delete the node in the SocField dashboard to release its slot.'
        return
    }

    $existing = Get-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue
    if ($existing) { Stop-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
    foreach ($dir in @($programDir, $dataDir, $stateDir, $logDir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    & icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not restrict the permissions of $dataDir" }

    function Test-Python([string]$exe) {
        if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { return $false }
        try {
            & $exe -I -c 'import ssl, ctypes, winreg, sys; sys.exit(0 if sys.version_info >= (3, 8) and sys.maxsize > 2**32 else 1)' 2>$null
            return ($LASTEXITCODE -eq 0)
        } catch { return $false }
    }
    $python = Join-Path $pythonDir 'python.exe'
    if (-not (Test-Python $python)) {
        $python = $null
        $candidates = @()
        $candidates += (Get-ChildItem 'HKLM:\SOFTWARE\Python\PythonCore\*\InstallPath' -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.GetValue('') 'python.exe' })
        $candidates += (Get-ChildItem "$env:SystemDrive\Python3*\python.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($c in $candidates) {
            if ($c -and $c -match '^(?i)[A-Z]:\\(Program Files|Python3)' -and (Test-Python $c)) { $python = $c; break }
        }
        if (-not $python) {
            $version = '3.12.10'
            $url = "https://www.python.org/ftp/python/$version/python-$version-embed-amd64.zip"
            Say "installing a private Python $version runtime (python.org embeddable package)"
            $zip = Join-Path $env:TEMP ("socfield-python-{0}.zip" -f ([guid]::NewGuid().ToString('N')))
            try {
                Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 300
                if (Test-Path -LiteralPath $pythonDir) { Remove-Item -LiteralPath $pythonDir -Recurse -Force }
                Expand-Archive -LiteralPath $zip -DestinationPath $pythonDir -Force
            } finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
            $sig = Get-AuthenticodeSignature -FilePath (Join-Path $pythonDir 'python.exe')
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
                Remove-Item -LiteralPath $pythonDir -Recurse -Force -ErrorAction SilentlyContinue
                Fail "the downloaded Python runtime is not signed by the Python Software Foundation (status: $($sig.Status)); refusing to use it."
            }
            $python = Join-Path $pythonDir 'python.exe'
            if (-not (Test-Python $python)) { Fail 'the Python runtime does not work on this server (Visual C++ runtime missing?).' }
        }
    }
    Say "using Python at $python"

    $want = ((Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?os=windows&format=sha256" -UseBasicParsing -TimeoutSec 60).Content -as [string]).Trim().ToLower()
    if ($want -notmatch '^[a-f0-9]{64}$') { Fail 'no valid checksum available for the agent.' }
    $tmpAgent = Join-Path $env:TEMP ("socfield-agent-{0}.py" -f ([guid]::NewGuid().ToString('N')))
    try {
        Say "downloading the Windows Server agent from $api"
        Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?os=windows" -OutFile $tmpAgent -UseBasicParsing -TimeoutSec 120
        $have = (Get-FileHash -LiteralPath $tmpAgent -Algorithm SHA256).Hash.ToLower()
        if ($have -ne $want) { Fail "agent checksum mismatch (expected $want, got $have); refusing to install." }
        & $python -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $tmpAgent
        if ($LASTEXITCODE -ne 0) { Fail 'the downloaded agent is not valid Python.' }
        Copy-Item -LiteralPath $tmpAgent -Destination $agentPath -Force
    } finally { Remove-Item -LiteralPath $tmpAgent -Force -ErrorAction SilentlyContinue }
    Say "agent installed to $agentPath (sha256 $($have.Substring(0, 16))...)"

    function Set-EnvValue([string]$key, [string]$value) {
        if ([string]::IsNullOrEmpty($value)) { return }
        $lines = @()
        if (Test-Path -LiteralPath $envFile) { $lines = @(Get-Content -LiteralPath $envFile) }
        $done = $false
        $out = foreach ($line in $lines) { if ($line -match ('^' + [regex]::Escape($key) + '=')) { $done = $true; "$key=$value" } else { $line } }
        if (-not $done) { $out = @($out) + "$key=$value" }
        [IO.File]::WriteAllText($envFile, ((@($out) -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
    }
    if (-not (Test-Path -LiteralPath $envFile)) {
        [IO.File]::WriteAllText($envFile, "# SocField agent configuration (managed by install.ps1; credentials are written by 'enroll')`n", (New-Object Text.UTF8Encoding($false)))
    }
    Set-EnvValue 'SF_API_URL' $api
    Set-EnvValue 'SF_STATE_DIR' $stateDir
    Set-EnvValue 'SF_LOG_DIR' $logDir
    Set-EnvValue 'SF_INTERVAL' '30'
    $autoUpdate = if ($env:SF_AUTO_UPDATE -eq '0') { '0' } else { '1' }
    Set-EnvValue 'SF_AUTO_UPDATE' $autoUpdate
    if ($env:SF_WEB_ROOTS) { Set-EnvValue 'SF_WEB_ROOTS' $env:SF_WEB_ROOTS }
    if ($env:SF_FIM_PATHS) { Set-EnvValue 'SF_FIM_PATHS' $env:SF_FIM_PATHS }
    if ($env:SF_ALLOW_ENFORCE -ne '0') {
        Set-EnvValue 'SF_ALLOW_ENFORCE' '1'
        $safe = @()
        if ($env:SF_ENFORCE_SAFE_CIDRS) { $safe += ($env:SF_ENFORCE_SAFE_CIDRS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        try {
            Get-NetTCPConnection -State Established -LocalPort 3389, 5985, 5986 -ErrorAction SilentlyContinue | ForEach-Object {
                $ra = $_.RemoteAddress
                if ($ra -and $ra -notin @('127.0.0.1', '::1', '0.0.0.0', '::')) { $safe += $(if ($ra.Contains(':')) { "$ra/128" } else { "$ra/32" }) }
            }
        } catch { }
        $safe = @($safe | Select-Object -Unique)
        if ($safe.Count -gt 0) { Set-EnvValue 'SF_ENFORCE_SAFE_CIDRS' ($safe -join ',') }
        if ($env:SF_ENFORCE_PROTECT_PORTS) { Set-EnvValue 'SF_ENFORCE_PROTECT_PORTS' $env:SF_ENFORCE_PROTECT_PORTS }
        if ($env:SF_IIS_PROXY_MODE -eq '1') { Set-EnvValue 'SF_IIS_PROXY_MODE' '1' }
    }

    $env:SF_ENV_FILE = $envFile
    try {
        if (-not (Select-String -LiteralPath $envFile -Pattern '^SF_HMAC_KEY=' -Quiet)) {
            if (-not $env:SF_ENROLL_TOKEN) { Fail 'SF_ENROLL_TOKEN is required for the first install (create one in the dashboard: Console > Servers).' }
            if ($env:SF_ENROLL_TOKEN -notmatch '^sfe_[a-f0-9]{48}$') { Fail 'the enrolment token is malformed.' }
            Say 'enrolling this machine'
            & $python -I $agentPath enroll
            if ($LASTEXITCODE -ne 0) { Fail 'enrolment failed (the token may have been used already: create a new command in the dashboard).' }
        } else {
            Say 'already enrolled; keeping the existing credentials'
        }
        & $python -I $agentPath manifest-seal
        if ($LASTEXITCODE -ne 0) { Say 'warning: could not write the integrity manifest' }
    } finally {
        Remove-Item Env:\SF_ENV_FILE -ErrorAction SilentlyContinue
    }

    if ($env:SF_LOG_PROXY_HEADERS -eq '1' -or $env:SF_IIS_PROXY_MODE -eq '1') {
        try {
            Import-Module WebAdministration -ErrorAction Stop
            $filter = 'system.applicationHost/sites/siteDefaults/logFile/customFields'
            foreach ($header in @('X-Forwarded-For', 'CF-Connecting-IP')) {
                $present = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -Name '.' | Select-Object -ExpandProperty Collection | Where-Object { $_.logFieldName -eq $header }
                if (-not $present) {
                    Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -Name '.' -Value @{ logFieldName = $header; sourceName = $header; sourceType = 'RequestHeader' }
                    Say "IIS now logs the $header header"
                }
            }
        } catch { Say "warning: could not change the IIS logging fields ($($_.Exception.Message))" }
    }

    $action = New-ScheduledTaskAction -Execute $python -Argument ('-I "{0}" run' -f $agentPath) -WorkingDirectory $programDir
    $atStartup = New-ScheduledTaskTrigger -AtStartup
    $watchdog = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName 'SocFieldAgent' -Description 'SocField security agent (telemetry, IIS / RDP 4625, FIM, Windows Firewall, origin lockdown)' `
        -Action $action -Trigger @($atStartup, $watchdog) -Principal $principal -Settings $settings -Force | Out-Null

    # Signed opt-in self-update helper: an on-demand SYSTEM task the agent starts when the hub offers a signed release.
    if ($autoUpdate -eq '0') {
        Unregister-ScheduledTask -TaskName 'SocFieldUpdater' -Confirm:$false -ErrorAction SilentlyContinue
    } else {
        New-Item -ItemType Directory -Force -Path $updateDir | Out-Null
        $updAction = New-ScheduledTaskAction -Execute $python -Argument ('-I "{0}" update-apply' -f $agentPath) -WorkingDirectory $programDir
        $updSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
        Register-ScheduledTask -TaskName 'SocFieldUpdater' -Description 'SocField agent self-update helper (started by the agent; verifies HMAC + SHA-256, installs and health-checks a signed release)' `
            -Action $updAction -Principal $principal -Settings $updSettings -Force | Out-Null
        Say 'self-update enabled: when the hub releases a newer agent it is verified (HMAC + SHA-256), swapped in and rolled back automatically if it does not start'
    }
    Start-ScheduledTask -TaskName 'SocFieldAgent'
    Start-Sleep -Seconds 6
    $state = (Get-ScheduledTask -TaskName 'SocFieldAgent').State
    $logFile = Join-Path $logDir 'agent.log'
    if ($state -eq 'Running') {
        Say 'agent is running.'
        Say "  status:  Get-ScheduledTask SocFieldAgent        log:  Get-Content '$logFile' -Tail 30 -Wait"
        Say '  active defense: Windows Defender Firewall (New-NetFirewallRule, group "SocField Active Defense") + IIS. RDP 3389 stays open.'
        Say "  remove:  `$env:SF_UNINSTALL='1'; irm '$api/install.ps1' | iex"
    } else {
        if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail 20 | ForEach-Object { Write-Host $_ } }
        Fail "the agent task is not running (state: $state). See the log above or $logFile."
    }
}

Invoke-SocFieldPublicInstall
