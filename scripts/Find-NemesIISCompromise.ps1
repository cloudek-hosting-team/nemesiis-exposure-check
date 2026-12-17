<#PSScriptInfo
.VERSION 1.0.0
.GUID fb90f891-f4dc-460d-8658-f84a42728fa6
.AUTHOR Cloudek Hosting
.COMPANYNAME Cloudek Hosting
.COPYRIGHT (c) 2026 Cloudek Hosting. MIT License.
.TAGS IIS NemesIIS CVE-2026-142748 Autohunt Compromise IncidentResponse Forensics Security WindowsServer
.LICENSEURI https://github.com/cloudek-hosting-team/nemesiis-exposure-check/blob/main/LICENSE
.PROJECTURI https://www.cloudekhosting.com/blog/nemesiis-cve-2026-142748-patch-guide.html
.RELEASENOTES
First PowerShell Gallery release. Source: https://github.com/cloudek-hosting-team/nemesiis-exposure-check
#>

<#
.SYNOPSIS
  Read-only compromise check for IIS servers after NemesIIS (CVE-2026-142748), the IIS out-of-band flaw
  (CVE-2026-105519) and the NemesIIS Autohunt worm. One file. Checks this server, or many servers over
  PowerShell remoting.

.DESCRIPTION
  Changes nothing on any server. It looks for the signs published by Huntress (12 Dec 2026) and Microsoft
  (11 Dec 2026, updated 15 Dec 2026 for the Autohunt worm), and reports every check as:
    [FOUND]        a strong sign worth investigating (a lead, not proof)
    [REVIEW]       something many servers have for normal reasons: confirm it is yours
    [none]         nothing found by this check
    [n/a]          does not apply here (for example IIS checks on a server without IIS)
    [NOT CHECKED]  the check could not run (no access, or a log or feature it needs is missing)

  Checks per server:
    1. Files and folders the published NemesIIS activity used (C:\Windows\Temp\o_xxxxxx.txt, DeviceHealth, netsvc ...).
    2. NemesIIS Autohunt loader names (iis.exe, iisadmin.exe, iisadmin.exe.exe, dll.exe, dllhost.exe) outside System32.
    3. Web files (.aspx .ashx .asmx) created or changed since -Since in every IIS site folder, and _vti_xxxxxx.aspx names.
    4. Files with the .sorry ransomware extension in web folders, ProgramData and Users.
    5. Scheduled tasks: \Microsoft\Windows\DeviceHealth\, MicrosoftEdgeUpdateTaskXXXX, WinDefUpd, WinDefUpdBoot,
       and tasks that run iis/dll loader names from outside System32.
    6. Security log: new accounts (4720) and new scheduled tasks (4698) since -Since.
    7. Processes started by the IIS worker (w3wp.exe): cmd, powershell, whoami, hostname, certutil, vbc
       (Security 4688 with process-creation auditing, and Sysmon event 1 if Sysmon is installed).
    8. Microsoft Defender: detections since -Since, Worm:Win32/IISNemes, and any exclusions.
    9. IIS global modules loaded from outside the Windows folders.
   10. IIS request logs since -Since: NemesIIS patterns (WinSxS paths, o_xxxxxx.txt, curly-quote ,1) payloads)
       and CVE-2026-105519 cookieless markers /(X( (some apps use cookieless sessions normally).
   11. DNS cache entries for IPdeny, which the Autohunt worm uses to fetch country IP lists (short-lived; weak signal).

  What it cannot tell you: whether ASP.NET machine keys were stolen. If a server was reachable while unpatched,
  plan to replace its machine keys anyway (see the guide below).

  "Nothing found" is not proof that a server is clean: attackers delete files and logs, and some checks depend on
  auditing that may be off. Not tested on a compromised server; treat results as leads to investigate.
  Guide: https://www.cloudekhosting.com/blog/nemesiis-compromise-check-and-cleanup.html

  This server:   run in an elevated Windows PowerShell, no parameters.
  Many servers:  run from an admin workstation. Needs WinRM on the targets and a local administrator
                 account there. Writes NemesIIS_Compromise_Fleet_<timestamp>.csv and one text report per server.
                 UNREACHABLE means unknown, not clean.

.PARAMETER Since
  Start of the window to search (default 2026-12-08, the day the NemesIIS fix was released).

.EXAMPLE
  .\Find-NemesIISCompromise.ps1

.EXAMPLE
  .\Find-NemesIISCompromise.ps1 -Since 2026-12-01

.EXAMPLE
  .\Find-NemesIISCompromise.ps1 -ComputerName web01,web02

.EXAMPLE
  .\Find-NemesIISCompromise.ps1 -ListPath .\servers.txt -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ListPath,
    [datetime]$Since = [datetime]'2026-12-08',
    [string]$OutputFolder = (Get-Location).Path,
    [pscredential]$Credential,
    [int]$ThrottleLimit = 16
)

# The whole check lives in this block so the same code runs here or on remote servers. Read-only throughout.
$checkBlock = {
    param([datetime]$Since)
    Set-StrictMode -Off
    $ErrorActionPreference = 'Continue'
    $script:leads = 0
    $script:reviews = 0
    $script:skipped = 0
    $maxShown = 10

    function Show-Found([string]$label, $items) {
        $list = @($items | Where-Object { $_ })
        if ($list.Count -gt 0) {
            $script:leads++
            Write-Output ("   [FOUND] {0}: {1}" -f $label, $list.Count)
            $list | Select-Object -First $maxShown | ForEach-Object { Write-Output ("           {0}" -f $_) }
            if ($list.Count -gt $maxShown) { Write-Output ("           ... and {0} more" -f ($list.Count - $maxShown)) }
        } else {
            Write-Output ("   [none]  {0}" -f $label)
        }
    }
    function Show-Review([string]$label, $items) {
        $list = @($items | Where-Object { $_ })
        if ($list.Count -gt 0) {
            $script:reviews++
            Write-Output ("   [REVIEW] {0}: {1}" -f $label, $list.Count)
            $list | Select-Object -First $maxShown | ForEach-Object { Write-Output ("           {0}" -f $_) }
            if ($list.Count -gt $maxShown) { Write-Output ("           ... and {0} more" -f ($list.Count - $maxShown)) }
        } else {
            Write-Output ("   [none]  {0}" -f $label)
        }
    }
    function Show-NotApplicable([string]$label, [string]$why) {
        Write-Output ("   [n/a]   {0}: {1}" -f $label, $why)
    }
    function Show-Skipped([string]$label, [string]$why) {
        $script:skipped++
        Write-Output ("   [NOT CHECKED] {0}: {1}" -f $label, $why)
    }
    function Test-OutsideWindows([string]$path) {
        if (-not $path) { return $false }
        $p = [Environment]::ExpandEnvironmentVariables($path.Trim('"'))
        return -not ($p -match '(?i)^[a-z]:\\Windows\\(System32|SysWOW64|WinSxS)\\' -or $p -match '(?i)^%(systemroot|windir)%\\')
    }

    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { }
    Write-Output ("Host: {0}  |  {1}  |  window: since {2:yyyy-MM-dd}  |  checked {3:yyyy-MM-dd HH:mm zzz}" -f $env:COMPUTERNAME, $os.Caption, $Since, (Get-Date))
    Write-Output ''

    # ---------- IIS site folders and log folders (read with appcmd.exe, no WebAdministration module needed)
    $webRoots = @()
    $logDirs = @()
    $appcmd = Join-Path $env:WINDIR 'System32\inetsrv\appcmd.exe'
    $iisRead = $false
    $iisInstalled = Test-Path $appcmd
    if (-not $iisInstalled) { try { $iisInstalled = [bool](Get-Service W3SVC -ErrorAction Stop) } catch { } }
    if (Test-Path $appcmd) {
        try {
            $vdirX = [xml](& $appcmd list vdir /xml | Out-String)
            $siteX = [xml](& $appcmd list site /config /xml | Out-String)
            $webRoots = @($vdirX.appcmd.VDIR | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) } | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
            $logDirs = @($siteX.appcmd.SITE | ForEach-Object { $_.site.logFile.directory } | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })
            $iisRead = $true
        } catch { }
    }
    $logDirs = @(@($logDirs) + (Join-Path $env:SystemDrive 'inetpub\logs\LogFiles') | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique)

    # ---------- 1. Files and folders from the published NemesIIS activity (Huntress)
    Write-Output '1. Files and folders used in published NemesIIS attacks'
    $temp = Join-Path $env:WINDIR 'Temp'
    $hits = @()
    $hits += Get-ChildItem -LiteralPath $temp -Filter 'o_*.txt' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^o_[A-Za-z0-9]{6}\.txt$' } | ForEach-Object { $_.FullName }
    $hits += Get-ChildItem -LiteralPath $env:ProgramData -Filter 'DeviceHealth*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
    $hits += @((Join-Path $env:ProgramData 'netsvc'), (Join-Path $temp 'gp.exe'), (Join-Path $temp 'svchost.exe')) | Where-Object { Test-Path -LiteralPath $_ }
    Show-Found 'NemesIIS files and folders' $hits
    Write-Output ''

    # ---------- 2. NemesIIS Autohunt loader names outside System32 (Microsoft, 15 Dec 2026; not a complete list)
    Write-Output '2. NemesIIS Autohunt loader files (outside System32)'
    $loaderNames = 'iis.exe', 'iisadmin.exe', 'iisadmin.exe.exe', 'dll.exe', 'dllhost.exe'
    $searchRoots = @($env:ProgramData, $temp, (Join-Path $env:SystemDrive 'Users\Public'), (Join-Path $env:SystemDrive 'inetpub')) + $webRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique
    $loaders = foreach ($root in $searchRoots) {
        Get-ChildItem -LiteralPath $root -Recurse -Depth 4 -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $loaderNames -contains $_.Name.ToLowerInvariant() } | ForEach-Object { '{0}  (changed {1:yyyy-MM-dd HH:mm})' -f $_.FullName, $_.LastWriteTime }
    }
    Show-Found 'Autohunt loader names in ProgramData, Windows\Temp, Users\Public and web folders' $loaders
    Write-Output ''

    # ---------- 3. Web files created or changed in the window, and _vti_ names (possible web shells)
    Write-Output '3. Web files created or changed since the start of the window (possible web shells)'
    if (-not $iisInstalled) {
        Show-NotApplicable 'IIS site folders' 'IIS is not installed on this server'
    } elseif (-not $iisRead) {
        Show-Skipped 'IIS site folders' 'IIS is installed but its configuration could not be read (run as administrator)'
    } elseif (-not $webRoots) {
        Write-Output '   [none]  no IIS site folders found'
    } else {
        $all = @(foreach ($root in $webRoots) { Get-ChildItem -LiteralPath $root -Recurse -Force -File -Include *.aspx, *.ashx, *.asmx -ErrorAction SilentlyContinue })
        $fmt = { '{0}  (created {1:yyyy-MM-dd HH:mm}, changed {2:yyyy-MM-dd HH:mm})' -f $_.FullName, $_.CreationTime, $_.LastWriteTime }
        Show-Found '_vti_ + 6 hex .aspx files (name used by NemesIIS web shells)' ($all | Where-Object { $_.Name -match '^_vti_[0-9a-f]{6}\.aspx$' } | ForEach-Object $fmt)
        Show-Review ("other .aspx/.ashx/.asmx created or changed in the window, in {0} site folder(s) (your own deployments show here too)" -f $webRoots.Count) ($all | Where-Object { $_.Name -notmatch '^_vti_[0-9a-f]{6}\.aspx$' -and ($_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since) } | ForEach-Object $fmt)
    }
    Write-Output ''

    # ---------- 4. Ransomware extension reported in NemesIIS follow-on attacks
    Write-Output '4. Files with the .sorry ransomware extension'
    $sorryRoots = @($webRoots) + @($env:ProgramData, (Join-Path $env:SystemDrive 'Users')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique
    $sorry = foreach ($root in $sorryRoots) { Get-ChildItem -LiteralPath $root -Recurse -Depth 6 -File -Force -Filter '*.sorry' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
    Show-Found '.sorry files in web folders, ProgramData and Users' $sorry
    Write-Output ''

    # ---------- 5. Scheduled tasks (Huntress; Microsoft for the Autohunt worm)
    Write-Output '5. Scheduled tasks'
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
        $bad = foreach ($t in $tasks) {
            $exe = @($t.Actions | ForEach-Object { $_.Execute }) -join '; '
            $why = $null
            if ($t.TaskPath -like '\Microsoft\Windows\DeviceHealth\*') { $why = 'DeviceHealth task path (NemesIIS)' }
            elseif ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9a-f]{4}$') { $why = 'MicrosoftEdgeUpdateTask + 4 hex (NemesIIS)' }
            elseif ($t.TaskName -in 'WinDefUpd', 'WinDefUpdBoot') { $why = 'NemesIIS Autohunt worm task name' }
            elseif ($exe -match '(?i)\\(iis|iisadmin|iisadmin\.exe|dll|dllhost)\.exe"?($|;)' -and (Test-OutsideWindows ($exe -split ';')[0])) { $why = 'runs an Autohunt loader name from outside System32' }
            if ($why) { '{0}{1}  -> {2}  [{3}]' -f $t.TaskPath, $t.TaskName, $exe, $why }
        }
        Show-Found 'tasks matching published NemesIIS or Autohunt patterns' $bad
    } else { Show-Skipped 'scheduled tasks' 'Get-ScheduledTask is not available' }
    Write-Output ''

    # ---------- 6. New accounts and new scheduled tasks in the Security log
    Write-Output '6. Security log: new accounts (4720) and new scheduled tasks (4698)'
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720, 4698; StartTime = $Since } -MaxEvents 500 -ErrorAction Stop)
        Show-Review 'events 4720 / 4698 in the window (check each one is yours)' ($ev | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}  {2}' -f $_.TimeCreated, $_.Id, (($_.Message -split "`n")[0]).Trim() })
    } catch {
        if ($_.Exception.Message -match 'No events were found') { Write-Output '   [none]  events 4720 / 4698 in the window' }
        else { Show-Skipped 'Security log' ($_.Exception.Message -replace '\s+', ' ') }
    }
    Write-Output ''

    # ---------- 7. Processes started by the IIS worker process
    Write-Output '7. Processes started by w3wp.exe (IIS worker)'
    $children = '(?i)\\(cmd|powershell|pwsh|whoami|hostname|certutil|vbc)\.exe$'
    $procHits = @()
    $anySource = $false
    try {
        $p4688 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 20000 -ErrorAction Stop)
        $anySource = $true
        foreach ($e in $p4688) {
            $data = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $data[$_.Name] = $_.'#text' }
            if ($data['ParentProcessName'] -match '(?i)\\w3wp\.exe$' -and $data['NewProcessName'] -match $children) {
                $procHits += '{0:yyyy-MM-dd HH:mm}  w3wp.exe -> {1}  (Security 4688)' -f $e.TimeCreated, $data['NewProcessName']
            }
        }
    } catch { if ($_.Exception.Message -match 'No events were found') { $anySource = $true } }
    try {
        $sys = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since } -MaxEvents 20000 -ErrorAction Stop)
        $anySource = $true
        foreach ($e in $sys) {
            $data = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $data[$_.Name] = $_.'#text' }
            if ($data['ParentImage'] -match '(?i)\\w3wp\.exe$' -and $data['Image'] -match $children) {
                $procHits += '{0:yyyy-MM-dd HH:mm}  w3wp.exe -> {1}  (Sysmon 1)' -f $e.TimeCreated, $data['Image']
            }
        }
    } catch { if ($_.Exception.Message -match 'No events were found') { $anySource = $true } }
    if ($anySource) {
        Show-Found 'w3wp.exe starting cmd, powershell, whoami, hostname, certutil or vbc (vbc can be normal compiling)' $procHits
        if (-not $p4688) { Write-Output '           note: no 4688 events: process-creation auditing may be off, so this check sees less' }
    } else { Show-Skipped 'process history' 'no Security 4688 or Sysmon events could be read' }
    Write-Output ''

    # ---------- 8. Microsoft Defender
    Write-Output '8. Microsoft Defender'
    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        try {
            $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
            $names = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName }
            Show-Found 'Defender detections in the window' ($det | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}  {2}' -f $_.InitialDetectionTime, $names[[string]$_.ThreatID], (@($_.Resources) -join ', ') })
            Show-Found 'Worm:Win32/IISNemes (NemesIIS Autohunt)' (Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.ThreatName -like '*IISNemes*' } | ForEach-Object { $_.ThreatName })
            $pref = Get-MpPreference -ErrorAction Stop
            $excl = @($pref.ExclusionPath) + @($pref.ExclusionProcess | ForEach-Object { "process: $_" }) + @($pref.ExclusionExtension | ForEach-Object { "extension: $_" }) | Where-Object { $_ }
            Show-Review 'Defender exclusions (the worm adds its own; check each one is yours)' $excl
        } catch { Show-Skipped 'Defender' ($_.Exception.Message -replace '\s+', ' ') }
    } else { Show-Skipped 'Defender' 'Defender cmdlets not available (other antivirus, or Defender removed)' }
    Write-Output ''

    # ---------- 9. IIS global modules from unexpected folders
    Write-Output '9. IIS global modules loaded from outside the Windows folders'
    if (-not $iisInstalled) {
        Show-NotApplicable 'IIS global modules' 'IIS is not installed on this server'
    } elseif ($iisRead) {
        try {
            $modX = [xml](& $appcmd list config /section:system.webServer/globalModules /xml | Out-String)
            $mods = $modX.SelectNodes('//globalModules/add') | Where-Object { Test-OutsideWindows $_.image } | ForEach-Object { '{0}  {1}' -f $_.name, $_.image }
            Show-Review 'modules outside C:\Windows (many products install their own: check each one)' $mods
        } catch { Show-Skipped 'IIS global modules' ($_.Exception.Message -replace '\s+', ' ') }
    } else { Show-Skipped 'IIS global modules' 'IIS is installed but its configuration could not be read' }
    Write-Output ''

    # ---------- 10. IIS request logs
    Write-Output '10. IIS request logs since the start of the window'
    if (-not $logDirs -and -not $iisInstalled) {
        Show-NotApplicable 'IIS logs' 'IIS is not installed on this server'
    } elseif (-not $logDirs) {
        Show-Skipped 'IIS logs' 'IIS is installed but no log folder was found (logging off, or logs moved)'
    } else {
        $logFiles = @(foreach ($d in $logDirs) { Get-ChildItem -LiteralPath $d -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } })
        Write-Output ("   {0} log file(s) in {1}" -f $logFiles.Count, ($logDirs -join '; '))
        $patterns = [ordered]@{
            'NemesIIS: WinSxS path in a request'                       = 'WinSxS'
            'NemesIIS: o_xxxxxx.txt output file requested'            = 'o_[A-Za-z0-9]{6}\.txt'
            'NemesIIS: curly or full-width quote followed by ,1)'     = '([\u201C\u201D\uFF02]|%E2%80%9[CD]|%EF%BC%82),1\)'
            'CVE-2026-105519: cookieless /(X( marker (can be normal)' = '/\(X\('
        }
        foreach ($label in $patterns.Keys) {
            $m = @($logFiles | Select-String -Pattern $patterns[$label] -ErrorAction SilentlyContinue)
            $shown = $m | ForEach-Object { '{0}:{1}  {2}' -f $_.Filename, $_.LineNumber, ($_.Line.Substring(0, [Math]::Min(220, $_.Line.Length))) }
            if ($label -like 'CVE-2026-105519*') { Show-Review $label $shown } else { Show-Found $label $shown }
        }
        Write-Output '           note: judge by the request, not the status code; exploit requests returned 200, 404 and 500'
    }
    Write-Output ''

    # ---------- 11. DNS cache: IPdeny lookups (Autohunt fetches country IP lists from IPdeny)
    Write-Output '11. DNS cache: IPdeny lookups (weak signal; the cache is short-lived)'
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        Show-Found 'IPdeny names in the DNS cache' (Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -like '*ipdeny*' } | ForEach-Object { $_.Entry } | Sort-Object -Unique)
    } else { Show-Skipped 'DNS cache' 'Get-DnsClientCache is not available' }
    Write-Output ''

    Write-Output 'Not checkable here: whether ASP.NET machine keys were stolen. If this server was reachable while unpatched, plan to replace them.'
    if ($script:leads -gt 0) {
        Write-Output ("RESULT: LEADS FOUND ({0}). Investigate each [FOUND] item; treat the server as possibly compromised until explained. Guide: https://www.cloudekhosting.com/blog/nemesiis-compromise-check-and-cleanup.html" -f $script:leads)
    } elseif ($script:reviews -gt 0) {
        Write-Output ("RESULT: REVIEW ({0}). No strong signs, but confirm each [REVIEW] item is yours.{1}" -f $script:reviews, $(if ($script:skipped -gt 0) { " {0} check(s) could not run." -f $script:skipped } else { '' }))
    } elseif ($script:skipped -gt 0) {
        Write-Output ("RESULT: INCOMPLETE. Nothing found, but {0} check(s) could not run. Fix access and run again." -f $script:skipped)
    } else {
        Write-Output 'RESULT: NOTHING FOUND in these checks. This is not proof the server is clean: files and logs can be deleted.'
    }
}

$servers = @()
if ($ComputerName) { $servers += $ComputerName }
if ($ListPath) { $servers += Get-Content -LiteralPath $ListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') } }
$servers = @($servers | Sort-Object -Unique)

# ---------- This server
if (-not $servers) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Not running as administrator. Open PowerShell with "Run as administrator" and run it again.'; return }
    & $checkBlock -Since $Since
    return
}

# ---------- Many servers (in parallel, up to -ThrottleLimit at a time)
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$rows = @()
$common = @{ ComputerName = $servers; ScriptBlock = $checkBlock; ArgumentList = @($Since); ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
if ($Credential) { $common.Credential = $Credential }
Write-Host "Checking $($servers.Count) server(s), up to $ThrottleLimit at a time ..."
$remoteErrors = $null
$all = @(Invoke-Command @common)

foreach ($s in $servers) {
    $lines = @($all | Where-Object { $_.PSComputerName -eq $s } | ForEach-Object { [string]$_ })
    if ($lines.Count -gt 0) {
        Set-Content -LiteralPath (Join-Path $OutputFolder "NemesIIS_Compromise_${s}_$stamp.txt") -Value ($lines -join [Environment]::NewLine) -Encoding UTF8
        $result = ($lines | Where-Object { $_ -match '^RESULT:' } | Select-Object -Last 1)
        if (-not $result) { $result = 'RESULT: INCOMPLETE (no result line returned)' }
        $status = if ($result -match '^RESULT: (LEADS FOUND|REVIEW|INCOMPLETE|NOTHING FOUND)') { $Matches[1] } else { 'INCOMPLETE' }
        $found = @($lines | Where-Object { $_ -match '^\s+\[FOUND\]' } | ForEach-Object { ($_ -replace '^\s+\[FOUND\]\s*', '') })
        $review = @($lines | Where-Object { $_ -match '^\s+\[REVIEW\]' } | ForEach-Object { ($_ -replace '^\s+\[REVIEW\]\s*', '') })
        # The exclusion values are the indented lines right after the Defender exclusions heading.
        $excl = @()
        $i = [array]::FindIndex([string[]]$lines, [Predicate[string]]{ param($l) $l -match '^\s+\[REVIEW\] Defender exclusions' })
        if ($i -ge 0) { for ($j = $i + 1; $j -lt $lines.Count -and $lines[$j] -match '^\s{11}\S' -and $lines[$j] -notmatch '^\s+\.\.\. and'; $j++) { $excl += $lines[$j].Trim() } }
        $rows += [pscustomobject]@{ Server = $s; Result = $status; Leads = $found.Count; ToReview = $review.Count; Found = ($found -join ' | '); Review = ($review -join ' | '); Exclusions = (($excl | Sort-Object) -join ' | '); Detail = ($result -replace '^RESULT:\s*', '') }
    } else {
        $err = @($remoteErrors | Where-Object { "$($_.TargetObject)" -eq $s -or "$($_.Exception.Message)" -like "*$s*" } | Select-Object -First 1)
        $msg = if ($err) { ($err[0].Exception.Message -replace '\s+', ' ').Trim() } else { 'No output returned (unreachable, access denied or WinRM off). Treat as unknown.' }
        $rows += [pscustomobject]@{ Server = $s; Result = 'UNREACHABLE'; Leads = ''; ToReview = ''; Found = ''; Review = ''; Exclusions = ''; Detail = $msg }
    }
}

$csv = Join-Path $OutputFolder "NemesIIS_Compromise_Fleet_$stamp.csv"
$rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$rows | Format-Table Server, Result, Leads, ToReview -AutoSize
Write-Host "Summary CSV: $csv"
# Identical exclusions everywhere usually come from one policy (Group Policy, Intune or Configuration Manager).
$exclGroups = @($rows | Where-Object { $_.Exclusions } | Group-Object Exclusions | Sort-Object Count -Descending)
if ($exclGroups.Count -gt 0) {
    $top = $exclGroups[0]
    Write-Host ("Defender exclusions: {0} server(s) share the same list ({1}); {2} other list(s). A shared list is usually your policy: confirm it once, then look at the servers that differ." -f $top.Count, $top.Name, ($exclGroups.Count - 1))
}
Write-Host 'LEADS FOUND, REVIEW, INCOMPLETE and UNREACHABLE all need follow-up. NOTHING FOUND is not proof a server is clean.'
