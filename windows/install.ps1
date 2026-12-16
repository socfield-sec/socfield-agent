# SocField Windows Server agent installer (Windows Server 2016 / 2019 / 2022, 64-bit, PowerShell 5.1+).
#
#   Run in an elevated PowerShell (the dashboard shows the ready-made command for your tenant, valid 10 minutes):
#     powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; irm 'https://socfield.com/api/v1/nodes/install.ps1?token=sfi1....' | iex"
#   With options:
#     & ([scriptblock]::Create((irm 'https://socfield.com/api/v1/nodes/install.ps1?token=sfi1....'))) -NoEnforce -WebRoots 'D:\sites'
#   Remove:
#     & ([scriptblock]::Create((irm 'https://socfield.com/api/v1/nodes/install.ps1?token=sfi1....'))) -Uninstall
#     (or: irm 'https://socfield.com/api/v1/nodes/uninstall.ps1' | iex)
#
# The hub renders this file for ONE tenant and ONE link: it carries (as $SfBaked* values) the API URL, the one-time
# enrolment token, the expected agent SHA-256 and an HMAC signature of the whole script (the SF-SIGNATURE line below and
# the X-SF-Script-Signature response header). The link works for 10 minutes and a handful of downloads.
#
# What it does: finds or installs a private Python 3.12 runtime (Authenticode-verified python.org embeddable package, only
# when no suitable system Python exists); downloads the agent and verifies its SHA-256; writes %ProgramData%\SocField\agent.env
# (SYSTEM + Administrators only); enrols this machine (the hub binds the node to the MachineGuid, so a copied agent cannot talk
# to the hub); records an integrity manifest; registers the resilient scheduled task "SocFieldAgent" (SYSTEM, at startup, restarts on
# failure, 5-minute watchdog trigger). Nothing of IIS or your sites is changed unless you pass -LogProxyHeaders.
#
# SF-SIGNATURE: @@SF_SIG@@
[CmdletBinding()]
param(
    [switch]$Uninstall,          # remove everything (see uninstall.ps1)
    [switch]$KeepData,           # with -Uninstall: keep %ProgramData%\SocField
    [switch]$NoEnforce,          # do not enable active defense (Windows Firewall / IIS bans)
    [string]$WebRoots = '',      # extra folders for file-integrity monitoring, ';' separated (C:\inetpub\wwwroot is watched when present)
    [string]$FimPaths = '',      # replace the default critical-file list, ';' separated
    [string]$SafeCidrs = '',     # extra networks that must never be blocked (e.g. your office), ',' separated
    [string]$ProtectPorts = '',  # extra local ports that active defense never filters (3389 RDP is always protected), ',' separated
    [switch]$IisProxyMode,       # IIS sits behind Cloudflare / a proxy: let the IP restrictions look at X-Forwarded-For too
    [string]$IisDenySequences = '', # request-filtering URL sequences to deny, ',' separated, e.g. '/.git,/.env' (optional hardening)
    [switch]$LogProxyHeaders,    # add X-Forwarded-For and CF-Connecting-IP to the IIS logs (real client IPs behind Cloudflare)
    [switch]$IntegrityEnforce,   # go dormant when the agent file no longer matches the sealed manifest
    [switch]$NoAutoUpdate,       # do not install the zero-downtime self-update task (updates then need a re-run of this installer)
    [switch]$AutoFix,            # let the dashboard's 1-Click Fix change IIS request filtering / Remote Desktop settings on this server (opt-in)
    [switch]$Quarantine,         # let the dashboard quarantine / restore flagged scripts (moved into %ProgramData%\SocField\state\quarantine; opt-in)
    [switch]$Lock,               # let the dashboard 1-Click Lock a flagged script (SYSTEM-only ACL, original ACL saved; opt-in)
    [switch]$GuardKill,          # let the Runtime Guard terminate cmd.exe / powershell.exe ... spawned below w3wp.exe / php-cgi.exe (opt-in; default: report only)
    [switch]$NoGuard,            # do not run the Runtime Webshell Process & Outbound Guard at all
    [string]$ApiUrl = ''
)
# @@SF_BAKED@@
$SfUninstallB64 = '@@UNINSTALL_B64@@'

function Invoke-SocFieldInstall {
    $ErrorActionPreference = 'Stop'
    function Say([string]$m) { Write-Host "[socfield] $m" }
    function Fail([string]$m) { throw "[socfield] ERROR: $m" }
    function Baked([string]$name) {
        $v = Get-Variable -Name ('SfBaked' + $name) -ValueOnly -ErrorAction SilentlyContinue
        if ($null -eq $v) { return '' }
        return [string]$v
    }

    # ---- checks -------------------------------------------------------------------------------------------------------
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Fail 'run this in an elevated (Administrator) PowerShell.'
    }
    if ($PSVersionTable.PSVersion.Major -lt 5) { Fail 'PowerShell 5.1 or newer is required.' }
    if (-not [Environment]::Is64BitOperatingSystem) { Fail 'a 64-bit Windows Server is required.' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
    $ProgressPreference = 'SilentlyContinue'

    $mode = Baked 'Mode'; if (-not $mode) { $mode = 'install' }
    if ($Uninstall -or $mode -eq 'uninstall') {
        if ($SfUninstallB64 -like '@@*') {
            $copy = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'uninstall.ps1' } else { '' }
            if (-not $copy -or -not (Test-Path -LiteralPath $copy)) { Fail 'this copy of install.ps1 was not rendered by the hub and uninstall.ps1 is not next to it.' }
            $source = Get-Content -Raw -LiteralPath $copy
        } else {
            $source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($SfUninstallB64))
        }
        & ([scriptblock]::Create($source)) -KeepData:$KeepData
        return
    }

    # ---- parameters (validated: nothing is ever interpreted as code) -------------------------------------------------
    $api = $ApiUrl; if (-not $api) { $api = Baked 'ApiUrl' }; if (-not $api) { $api = 'https://socfield.com' }
    $api = $api.TrimEnd('/')
    if ($api -notmatch '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$') { Fail 'the API URL must be a plain https:// origin.' }
    $token = Baked 'EnrollToken'; if (-not $token -and $env:SF_ENROLL_TOKEN) { $token = $env:SF_ENROLL_TOKEN }
    if ($token -and $token -notmatch '^sfe_[a-f0-9]{48}$') { Fail 'the enrolment token is malformed.' }
    $expires = Baked 'Expires'
    if ($expires -and $expires -ne '0') {
        if ($expires -notmatch '^[0-9]{1,12}$') { Fail 'malformed expiry.' }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if ($now -gt ([int64]$expires + 600)) { Fail 'this install command has expired; create a new one in the dashboard.' }
    }
    foreach ($list in @($WebRoots, $FimPaths)) {
        foreach ($p in ($list -split ';' | Where-Object { $_ })) {
            if ($p -notmatch '^[A-Za-z]:[\\/][^<>"|?*;:]{0,240}$' -or $p -match '\.\.') { Fail "invalid path '$p' (use absolute local paths like D:\sites, separated by ';')." }
        }
    }
    if ($SafeCidrs -and $SafeCidrs -notmatch '^[0-9a-fA-F:./, ]{2,500}$') { Fail '-SafeCidrs must be comma separated IPv4/IPv6 addresses or CIDRs.' }
    if ($ProtectPorts -and $ProtectPorts -notmatch '^[0-9, ]{1,100}$') { Fail '-ProtectPorts must be digits and commas.' }
    if ($IisDenySequences -and $IisDenySequences -notmatch '^(/[A-Za-z0-9._~-]{1,64})(,\s*/[A-Za-z0-9._~-]{1,64})*$') { Fail '-IisDenySequences must look like /.git,/.env' }

    $programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $programDir = Join-Path $programFiles 'SocField'
    $dataDir = Join-Path $env:ProgramData 'SocField'
    $stateDir = Join-Path $dataDir 'state'
    $logDir = Join-Path $dataDir 'logs'
    $pythonDir = Join-Path $programDir 'python'
    $agentPath = Join-Path $programDir 'agent.py'
    $envFile = Join-Path $dataDir 'agent.env'

    # ---- stop a previous install, create folders with locked-down ACLs -----------------------------------------------
    $updaterTask = Get-ScheduledTask -TaskName 'SocFieldUpdater' -ErrorAction SilentlyContinue
    if ($updaterTask) { Stop-ScheduledTask -TaskName 'SocFieldUpdater' -ErrorAction SilentlyContinue }
    $existing = Get-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue
    if ($existing) { Stop-ScheduledTask -TaskName 'SocFieldAgent' -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
    $updateDir = Join-Path $stateDir 'update'
    foreach ($dir in @($programDir, $dataDir, $stateDir, $logDir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    # SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) only: the folder holds the node's HMAC key
    & icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not restrict the permissions of $dataDir" }

    # ---- Python runtime ----------------------------------------------------------------------------------------------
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
            # only system-wide installs: never a per-user Python or the Microsoft Store stub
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

    # ---- download the agent (SHA-256 pinned) -------------------------------------------------------------------------
    $want = (Baked 'AgentSha256').ToLower()
    if (-not $want) { $want = ((Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?os=windows&format=sha256" -UseBasicParsing -TimeoutSec 60).Content -as [string]).Trim().ToLower() }
    if ($want -notmatch '^[a-f0-9]{64}$') { Fail 'no valid checksum available for the agent.' }
    $tmpAgent = Join-Path $env:TEMP ("socfield-agent-{0}.py" -f ([guid]::NewGuid().ToString('N')))
    try {
        Say "downloading the agent from $api"
        Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?os=windows" -OutFile $tmpAgent -UseBasicParsing -TimeoutSec 120
        $have = (Get-FileHash -LiteralPath $tmpAgent -Algorithm SHA256).Hash.ToLower()
        if ($have -ne $want) { Fail "agent checksum mismatch (expected $want, got $have); refusing to install." }
        & $python -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $tmpAgent
        if ($LASTEXITCODE -ne 0) { Fail 'the downloaded agent is not valid Python.' }
        Copy-Item -LiteralPath $tmpAgent -Destination $agentPath -Force
    } finally { Remove-Item -LiteralPath $tmpAgent -Force -ErrorAction SilentlyContinue }
    Say "agent installed to $agentPath (sha256 $($have.Substring(0, 16))...)"

    # ---- download the configuration scanner (optional, SHA-256 pinned; a failure never stops the install) -----------------
    $scannerWant = (Baked 'ScannerSha256').ToLower()
    $scannerPath = Join-Path $programDir 'vuln_scanner.py'
    if ($scannerWant -match '^[a-f0-9]{64}$') {
        $tmpScanner = Join-Path $env:TEMP ("socfield-scanner-{0}.py" -f ([guid]::NewGuid().ToString('N')))
        try {
            Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?file=vuln_scanner" -OutFile $tmpScanner -UseBasicParsing -TimeoutSec 120
            $haveScanner = (Get-FileHash -LiteralPath $tmpScanner -Algorithm SHA256).Hash.ToLower()
            if ($haveScanner -ne $scannerWant) { throw "checksum mismatch (expected $scannerWant, got $haveScanner)" }
            & $python -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $tmpScanner
            if ($LASTEXITCODE -ne 0) { throw 'the downloaded scanner is not valid Python' }
            Copy-Item -LiteralPath $tmpScanner -Destination $scannerPath -Force
            Say "configuration scanner installed to $scannerPath (Security Posture score in the dashboard)"
        } catch {
            Say "warning: the configuration scanner was not installed ($($_.Exception.Message)); the agent works without it"
        } finally { Remove-Item -LiteralPath $tmpScanner -Force -ErrorAction SilentlyContinue }
    }

    # ---- download the deep malware module (optional, SHA-256 pinned; scanner + lock + quarantine + Runtime Guard) -----------
    $malwareWant = (Baked 'MalwareSha256').ToLower()
    $malwarePath = Join-Path $programDir 'malware_scanner.py'
    $malwareOk = $false
    if ($malwareWant -match '^[a-f0-9]{64}$') {
        $tmpMalware = Join-Path $env:TEMP ("socfield-malware-{0}.py" -f ([guid]::NewGuid().ToString('N')))
        try {
            Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?file=malware_scanner" -OutFile $tmpMalware -UseBasicParsing -TimeoutSec 120
            $haveMalware = (Get-FileHash -LiteralPath $tmpMalware -Algorithm SHA256).Hash.ToLower()
            if ($haveMalware -ne $malwareWant) { throw "checksum mismatch (expected $malwareWant, got $haveMalware)" }
            & $python -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $tmpMalware
            if ($LASTEXITCODE -ne 0) { throw 'the downloaded module is not valid Python' }
            Copy-Item -LiteralPath $tmpMalware -Destination $malwarePath -Force
            $malwareOk = $true
            Say "deep malware module installed to $malwarePath (web-shell scanner, runtime guard, 1-Click Lock)"
        } catch {
            Say "warning: the deep malware module was not installed ($($_.Exception.Message)); the agent works without it"
        } finally { Remove-Item -LiteralPath $tmpMalware -Force -ErrorAction SilentlyContinue }
    }

    # ---- download the zero-knowledge backup worker (optional, SHA-256 pinned; it does nothing until a backup key exists) ----
    $backupWant = (Baked 'BackupSha256').ToLower()
    $backupPath = Join-Path $programDir 'backup_worker.py'
    if ($backupWant -match '^[a-f0-9]{64}$') {
        $tmpBackup = Join-Path $env:TEMP ("socfield-backup-{0}.py" -f ([guid]::NewGuid().ToString('N')))
        try {
            Invoke-WebRequest -Uri "$api/api/v1/agent_download.php?file=backup_worker" -OutFile $tmpBackup -UseBasicParsing -TimeoutSec 120
            $haveBackup = (Get-FileHash -LiteralPath $tmpBackup -Algorithm SHA256).Hash.ToLower()
            if ($haveBackup -ne $backupWant) { throw "checksum mismatch (expected $backupWant, got $haveBackup)" }
            & $python -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $tmpBackup
            if ($LASTEXITCODE -ne 0) { throw 'the downloaded module is not valid Python' }
            Copy-Item -LiteralPath $tmpBackup -Destination $backupPath -Force
            Say "backup worker installed to $backupPath (create your backup key once with: & '$python' '$backupPath' keygen)"
        } catch {
            Say "warning: the backup worker was not installed ($($_.Exception.Message)); the agent works without it"
        } finally { Remove-Item -LiteralPath $tmpBackup -Force -ErrorAction SilentlyContinue }
    }

    # ---- configuration -----------------------------------------------------------------------------------------------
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
    Set-EnvValue 'SF_WEB_ROOTS' (($WebRoots -split ';' | Where-Object { $_ }) -join ';')
    Set-EnvValue 'SF_FIM_PATHS' (($FimPaths -split ';' | Where-Object { $_ }) -join ';')
    if ($IntegrityEnforce) { Set-EnvValue 'SF_INTEGRITY_ENFORCE' '1' }
    Set-EnvValue 'SF_AUTO_UPDATE' $(if ($NoAutoUpdate) { '0' } else { '1' })
    if ($AutoFix) { Set-EnvValue 'SF_ALLOW_AUTOFIX' '1' }
    if ($malwareOk) {
        if ($Quarantine) { Set-EnvValue 'SF_ALLOW_QUARANTINE' '1' }
        if ($Lock) { Set-EnvValue 'SF_ALLOW_LOCK' '1' }
        if ($GuardKill) { Set-EnvValue 'SF_ALLOW_GUARD' '1' }
        if ($NoGuard) { Set-EnvValue 'SF_GUARD' 'off' }
    }
    if (-not $NoEnforce) {
        Set-EnvValue 'SF_ALLOW_ENFORCE' '1'
        # Anti-Lockout: the address(es) this administrator is connected from right now are never blocked
        $safe = @()
        if ($SafeCidrs) { $safe += ($SafeCidrs -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        try {
            Get-NetTCPConnection -State Established -LocalPort 3389, 5985, 5986 -ErrorAction SilentlyContinue | ForEach-Object {
                $ra = $_.RemoteAddress
                if ($ra -and $ra -notin @('127.0.0.1', '::1', '0.0.0.0', '::')) { $safe += $(if ($ra.Contains(':')) { "$ra/128" } else { "$ra/32" }) }
            }
        } catch { }
        $safe = @($safe | Select-Object -Unique)
        if ($safe.Count -gt 0) { Set-EnvValue 'SF_ENFORCE_SAFE_CIDRS' ($safe -join ',') }
        if ($ProtectPorts) { Set-EnvValue 'SF_ENFORCE_PROTECT_PORTS' ((@('3389', '5985', '5986', '22') + ($ProtectPorts -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) | Select-Object -Unique) -join ',') }
        if ($IisProxyMode) { Set-EnvValue 'SF_IIS_PROXY_MODE' '1' }
        if ($IisDenySequences) { Set-EnvValue 'SF_IIS_DENY_SEQUENCES' (($IisDenySequences -split ',' | ForEach-Object { $_.Trim() }) -join ',') }
    }

    # ---- enrol (once) ------------------------------------------------------------------------------------------------
    $env:SF_ENV_FILE = $envFile
    try {
        if (-not (Select-String -LiteralPath $envFile -Pattern '^SF_HMAC_KEY=' -Quiet)) {
            if (-not $token) { Fail 'no enrolment token: create a command in the dashboard (Servers > Add server).' }
            Say 'enrolling this machine'
            $env:SF_ENROLL_TOKEN = $token
            & $python -I $agentPath enroll
            if ($LASTEXITCODE -ne 0) { Fail 'enrolment failed (the link may have been used already: create a new command in the dashboard).' }
        } else {
            Say 'already enrolled; keeping the existing credentials'
        }
        # ---- integrity manifest (in Program Files: only administrators can rewrite it) ---------------------------------
        & $python -I $agentPath manifest-seal
        if ($LASTEXITCODE -ne 0) { Say "warning: could not write the integrity manifest" }
    } finally {
        Remove-Item Env:\SF_ENROLL_TOKEN -ErrorAction SilentlyContinue
        Remove-Item Env:\SF_ENV_FILE -ErrorAction SilentlyContinue
    }

    # ---- optional: real client IPs in the IIS logs --------------------------------------------------------------------
    if ($LogProxyHeaders) {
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

    # ---- resilient scheduled task ------------------------------------------------------------------------------------
    $action = New-ScheduledTaskAction -Execute $python -Argument ('-I "{0}" run' -f $agentPath) -WorkingDirectory $programDir
    $atStartup = New-ScheduledTaskTrigger -AtStartup
    $watchdog = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
    Register-ScheduledTask -TaskName 'SocFieldAgent' -Description 'SocField security agent (telemetry, IIS / event-log monitoring, FIM, active defense)' `
        -Action $action -Trigger @($atStartup, $watchdog) -Principal $principal -Settings $settings -Force | Out-Null

    # ---- zero-downtime self-update helper: an on-demand SYSTEM task the agent starts when the hub offers a signed release -----
    if ($NoAutoUpdate) {
        Unregister-ScheduledTask -TaskName 'SocFieldUpdater' -Confirm:$false -ErrorAction SilentlyContinue
    } else {
        New-Item -ItemType Directory -Force -Path $updateDir | Out-Null
        $updAction = New-ScheduledTaskAction -Execute $python -Argument ('-I "{0}" update-apply' -f $agentPath) -WorkingDirectory $programDir
        $updSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
        Register-ScheduledTask -TaskName 'SocFieldUpdater' -Description 'SocField agent self-update helper (started by the agent; verifies, installs and health-checks a signed release)' `
            -Action $updAction -Principal $principal -Settings $updSettings -Force | Out-Null
    }
    Start-ScheduledTask -TaskName 'SocFieldAgent'
    Start-Sleep -Seconds 6
    $state = (Get-ScheduledTask -TaskName 'SocFieldAgent').State
    $logFile = Join-Path $logDir 'agent.log'
    if ($state -eq 'Running') {
        Say 'agent is running.'
        Say "  status:  Get-ScheduledTask SocFieldAgent        log:  Get-Content '$logFile' -Tail 30 -Wait"
        if (-not $NoEnforce) { Say '  active defense: Windows Firewall rules (group "SocField Active Defense") + IIS IP restrictions. Never blocked: this server, the SocField hub, RDP/WinRM sessions and port 3389, Cloudflare, Tailscale 100.64.0.0/10, private ranges.' }
        Say "  remove:  irm '$api/api/v1/nodes/uninstall.ps1' | iex"
    } else {
        if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail 20 | ForEach-Object { Write-Host $_ } }
        Fail "the agent task is not running (state: $state). See the log above or $logFile."
    }
}

Invoke-SocFieldInstall
