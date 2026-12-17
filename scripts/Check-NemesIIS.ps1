<#PSScriptInfo
.VERSION 1.0.0
.GUID 82f7c2e5-976d-45b8-a641-17fc16e57d69
.AUTHOR Cloudek Hosting
.COMPANYNAME Cloudek Hosting
.COPYRIGHT (c) 2026 Cloudek Hosting. MIT License.
.TAGS IIS NemesIIS CVE-2026-142748 CVE-2026-105519 IIS2Bleed CVE-2026-145705 Security Vulnerability ASPNET WindowsServer
.LICENSEURI https://github.com/cloudek-hosting-team/nemesiis-exposure-check/blob/main/LICENSE
.PROJECTURI https://www.cloudekhosting.com/blog/nemesiis-cve-2026-142748-patch-guide.html
.RELEASENOTES
First PowerShell Gallery release. Source: https://github.com/cloudek-hosting-team/nemesiis-exposure-check
#>

<#
.SYNOPSIS
  Read-only exposure check for three IIS vulnerabilities, reported separately for every server:
    CVE-2026-142748 ("NemesIIS": unauthenticated RCE in ASP.NET on .NET Framework, IIS)
    CVE-2026-105519 (IIS path-handling access-restriction bypass, fixed by the 10 Dec 2026 out-of-band Windows update)
    CVE-2026-145705 ("IIS2Bleed": HTTP.sys memory disclosure, fixed by the 8 Dec 2026 Windows cumulative update)
  One file. Checks this server, or many servers over PowerShell remoting.

.DESCRIPTION
  Changes nothing on any server.
  Checks per server:
    1. .NET Framework 4.x and 2.0/3.5 System.Web.dll file versions vs the fixed builds published 8 Dec 2026.
    2. Hotfixes installed on/after 8 Dec 2026.
    3. Whether IIS and the ASP.NET 3.5 / 4.x features are installed.
    4. Every IIS application, its app pool's .NET CLR version, the pool state and the site bindings.
       A started site/app on a pool with CLR v4.0 or v2.0 is a classic ASP.NET exposure path.
    5. NemesIIS verdict: NOT EXPOSED / EXPOSED-PATCHED / EXPOSED-UNPATCHED / CHECK.
    6. CVE-2026-105519 verdict, same four values: IIS with a started site, and the OS build (major.UBR)
       compared with the fixed build for that Windows release.
    7. CVE-2026-145705 (IIS2Bleed) verdict: NOT LISTED / PATCHED / UNPATCHED / CHECK, from the OS build, plus the HTTP/2 and
       HTTP/3 settings. Fixed builds from Microsoft's Security Update Guide (16 Dec 2026): Server 2019 17763.9623,
       Server 2022 20348.6016, Server 2025 26100.34029 (hotpatch 26100.33917). Server 2016 and 2012 are not listed as affected.
  For signs that a server was already attacked, use Find-NemesIISCompromise.ps1 (same folder on the site).

  Fixed builds (System.Web.dll file version), from the public advisories (watchTowr / Censys, Dec 2026):
    4.8.1 line: 4.8.9366.0 or later (4.8.10011.0 on Windows 11 26H2)
    4.8 line:   4.8.4813.0 or later
    4.6.2-4.7.2: 4.7.4152.0 or later
    3.5 / 2.0:  2.0.50727.8990, .9077 or .9192 or later, depending on the Windows release
  Confirm against Microsoft's update guide for CVE-2026-142748 before relying on a result.

  CVE-2026-105519 fixed OS builds (Windows update, 10 Dec 2026):
    Server 2025 10.0.26100.34034 (KB5143580) and Server 2022 10.0.20348.6019 (KB5143584): both confirmed on Microsoft's KB pages.
    Server 2025 Azure Edition with hotpatch: Microsoft's hotpatch KB5143588 (10 Dec 2026, no restart) also fixes CVE-2026-105519 and
    lands at build 10.0.26100.33922, below the number above. Such servers are reported as CHECK, not UNPATCHED.
    Server 2016 10.0.14393.9784 (KB5143581) and Server 2019 10.0.17763.9625 (KB5143582): from the watchTowr FAQ only;
    Microsoft's MSRC table was not readable when this was written. Confirm before relying on them.
    Windows 10 / 11 client builds are included, also from watchTowr. Server 2012 / 2012 R2 are not listed in any source: reported as CHECK.
  Scope: reported for any server that has IIS with a started site. Sources disagree on whether ASP.NET Forms authentication is a
  precondition, so this check does not rely on it. The exploit leaves no evidence on disk: review IIS request logs.

  This server:   run in an elevated Windows PowerShell, no parameters.
  Many servers:  run from an admin workstation. Needs WinRM on the targets and a local administrator
                 account there. Writes NemesIIS_Fleet_<timestamp>.csv and one text report per server.
                 UNREACHABLE means unknown, not safe.

.EXAMPLE
  .\Check-NemesIIS.ps1

.EXAMPLE
  .\Check-NemesIIS.ps1 -ComputerName web01,web02

.EXAMPLE
  .\Check-NemesIIS.ps1 -ComputerName (Get-ADComputer -Filter 'OperatingSystem -like "*Server*" -and Enabled -eq $true' | Select-Object -ExpandProperty Name)

.EXAMPLE
  .\Check-NemesIIS.ps1 -ListPath .\servers.txt -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ListPath,
    [string]$OutputFolder = (Get-Location).Path,
    [pscredential]$Credential,
    [int]$ThrottleLimit = 16
)

# The whole check lives in this block so the same code runs here or on remote servers.
$checkBlock = {
    Set-StrictMode -Off
    $ErrorActionPreference = 'Continue'

    function Get-FileVer([string]$p) {
        if (-not (Test-Path $p)) { return $null }
        $fv = (Get-Item $p).VersionInfo.FileVersion
        if (-not $fv) { return $null }
        try { return [version](($fv -split '\s')[0]) } catch { return $null }
    }

    $os = Get-CimInstance Win32_OperatingSystem
    Write-Output "Host: $env:COMPUTERNAME  |  $($os.Caption) build $($os.BuildNumber)  |  checked $(Get-Date -Format 'yyyy-MM-dd HH:mm zzz')"
    Write-Output ''

    # ---------- 1. .NET Framework versions
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    $v4 = Get-FileVer "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    $v2 = Get-FileVer "$env:WINDIR\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
    Write-Output "1. .NET Framework"
    Write-Output ("   4.x release key: {0}  version: {1}" -f $(if ($ndp) { $ndp.Release } else { 'n/a' }), $(if ($ndp) { $ndp.Version } else { 'n/a' }))
    Write-Output ("   System.Web.dll (4.x): {0}" -f $(if ($v4) { $v4 } else { 'not present' }))
    Write-Output ("   System.Web.dll (2.0/3.5): {0}" -f $(if ($v2) { $v2 } else { 'not present' }))

    $v4Patched = $null
    if ($v4) {
        if ($v4.Major -eq 4 -and $v4.Minor -eq 8 -and $v4.Build -ge 9000) { $v4Patched = ($v4 -ge [version]'4.8.9366.0') }
        elseif ($v4.Major -eq 4 -and $v4.Minor -eq 8) { $v4Patched = ($v4 -ge [version]'4.8.4813.0') }
        elseif ($v4.Major -eq 4 -and $v4.Minor -eq 7) { $v4Patched = ($v4 -ge [version]'4.7.4152.0') }
        else { $v4Patched = 'CHECK' }   # e.g. 4.6.x: not in the lookup above, so never report it as patched
    }
    $v2Patched = $null
    if ($v2) {
        if ($v2 -lt [version]'2.0.50727.8990') { $v2Patched = $false }
        elseif ($v2 -ge [version]'2.0.50727.9192') { $v2Patched = $true }
        elseif ($v4 -and $v4.Major -eq 4 -and $v4.Minor -eq 8 -and $v4.Build -ge 9000) { $v2Patched = $false }  # 3.5 + 4.8.1 row: fixed at .9192
        else { $v2Patched = 'CHECK' }   # .8990/.9077 are the fixed builds on some releases only
    }
    Write-Output ("   4.x patched: {0}   2.0/3.5 patched: {1}" -f $(if ($null -eq $v4Patched) { 'n/a' } else { $v4Patched }), $(if ($null -eq $v2Patched) { 'n/a' } else { $v2Patched }))
    Write-Output ''

    # ---------- 2. Recent hotfixes
    Write-Output "2. Hotfixes installed on/after 2026-12-08"
    $hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-08' }
    if ($hf) { $hf | Sort-Object InstalledOn | ForEach-Object { Write-Output ("   {0}  {1}  {2}" -f $_.HotFixID, $_.Description, $_.InstalledOn.ToString('yyyy-MM-dd')) } }
    else { Write-Output '   none' }
    Write-Output ''

    # ---------- 3. IIS and ASP.NET features
    Write-Output "3. IIS / ASP.NET features"
    $iisInstalled = $false; $asp45 = $null; $asp35 = $null
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $iisInstalled = [bool](Get-WindowsFeature Web-Server -ErrorAction SilentlyContinue | Where-Object Installed)
        $asp45 = [bool](Get-WindowsFeature Web-Asp-Net45 -ErrorAction SilentlyContinue | Where-Object Installed)
        $asp35 = [bool](Get-WindowsFeature Web-Asp-Net -ErrorAction SilentlyContinue | Where-Object Installed)
    } else {
        $iisInstalled = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
        $f = Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue
        if ($f) {
            $asp45 = [bool]($f | Where-Object { $_.FeatureName -eq 'IIS-ASPNET45' -and $_.State -eq 'Enabled' })
            $asp35 = [bool]($f | Where-Object { $_.FeatureName -eq 'IIS-ASPNET' -and $_.State -eq 'Enabled' })
        }
    }
    Write-Output "   IIS installed: $iisInstalled   ASP.NET 4.x feature: $asp45   ASP.NET 3.5 feature: $asp35"
    Write-Output ''

    # ---------- 4. Sites, apps, pools (read via appcmd.exe; works without the WebAdministration module)
    $exposedPaths = @()
    $startedSites = @()
    $iisReadOk = $true
    if ($iisInstalled) {
        $appcmd = Join-Path $env:WINDIR 'System32\inetsrv\appcmd.exe'
        $poolX = $null; $siteX = $null; $appX = $null; $vdirX = $null
        try {
            if (-not (Test-Path $appcmd)) { throw 'appcmd.exe not found' }
            $poolX = [xml](& $appcmd list apppool /xml | Out-String)
            $siteX = [xml](& $appcmd list site /xml | Out-String)
            $appX  = [xml](& $appcmd list app /xml | Out-String)
            $vdirX = [xml](& $appcmd list vdir /xml | Out-String)
            if (-not $poolX -or -not $siteX -or -not $appX) { throw 'empty appcmd output' }
        } catch { $iisReadOk = $false; Write-Output "4. IIS configuration could NOT be read ($($_.Exception.Message)). Run elevated." }
        if ($iisReadOk) {
            Write-Output "4. IIS applications (site / app path -> pool [CLR, pipeline, state]; bindings)"
            $pools = @{}
            foreach ($p in @($poolX.appcmd.APPPOOL)) { if ($p) { $pools[$p.'APPPOOL.NAME'] = $p } }
            $vdirs = @{}
            foreach ($v in @($vdirX.appcmd.VDIR)) { if ($v -and $v.path -eq '/') { $vdirs[$v.'APP.NAME'] = $v.physicalPath } }
            foreach ($s in @($siteX.appcmd.SITE)) {
                if (-not $s) { continue }
                $sname = $s.'SITE.NAME'
                if ($s.state -eq 'Started') { $startedSites += $sname }
                foreach ($a in @($appX.appcmd.APP | Where-Object { $_ -and $_.'SITE.NAME' -eq $sname })) {
                    $poolName = $a.'APPPOOL.NAME'
                    $p = $pools[$poolName]
                    $clr = if ($p) { [string]$p.RuntimeVersion } else { '?' }
                    $clrLabel = if ([string]::IsNullOrEmpty($clr)) { 'No Managed Code' } else { $clr }
                    $pipe = if ($p) { $p.PipelineMode } else { '?' }
                    $pstate = if ($p) { $p.state } else { '?' }
                    $core = $false
                    $phys = $vdirs[$a.'APP.NAME']
                    if ($phys) {
                        $wc = Join-Path ([Environment]::ExpandEnvironmentVariables($phys)) 'web.config'
                        if (Test-Path $wc) { $core = [bool](Select-String -Path $wc -Pattern 'AspNetCoreModule' -SimpleMatch -Quiet) }
                    }
                    $flag = ''
                    if ($s.state -eq 'Started' -and $pstate -eq 'Started' -and ($clr -eq 'v4.0' -or $clr -eq 'v2.0')) {
                        $flag = if ($core) { '  <-- ASP.NET Core app on a CLR pool: set pool to No Managed Code' } else { '  <-- classic ASP.NET exposure path' }
                        $exposedPaths += "$($sname)$($a.path) [$clr]"
                    }
                    Write-Output ("   {0}{1} -> {2} [{3}, {4}, {5}]{6}{7}" -f $sname, $a.path, $poolName, $clrLabel, $pipe, $pstate, $(if ($core) { ' (ASP.NET Core)' } else { '' }), $flag)
                }
                Write-Output "      bindings: $($s.bindings)   (site state: $($s.state))"
            }
        }
    } else { Write-Output "4. IIS not installed" }
    Write-Output ''

    # ---------- 5. Verdict
    $unpatched = ([string]$v4Patched -eq 'False') -or ([string]$v2Patched -eq 'False')
    $check = ([string]$v2Patched -eq 'CHECK') -or ([string]$v4Patched -eq 'CHECK')
    if ($iisInstalled -and -not $iisReadOk) {
        $verdict = "CHECK (fail closed): IIS is installed but its sites/pools could not be read. Treat as exposed$(if ($unpatched) { ' and UNPATCHED' }) until confirmed."
    } elseif (-not $iisInstalled -or $exposedPaths.Count -eq 0) {
        $verdict = 'NOT EXPOSED via IIS (no started site/app on a CLR v2/v4 pool). Still install the December .NET Framework update.'
    } elseif ($unpatched) {
        $verdict = "EXPOSED-UNPATCHED: patch now. Paths: $($exposedPaths -join '; ')"
    } elseif ($check) {
        $verdict = "CHECK: 2.0/3.5 build needs confirming against Microsoft's table for this Windows release. Paths: $($exposedPaths -join '; ')"
    } else {
        $verdict = "EXPOSED-PATCHED (fixed builds present). Paths: $($exposedPaths -join '; ')"
    }
    Write-Output "5. VERDICT: $verdict"
    Write-Output ''

    # ---------- 6. CVE-2026-105519 (IIS out-of-band fix, OS build comparison)
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
    $osBuild = [int]$os.BuildNumber
    $isServer = ($os.ProductType -ne 1)
    $fixedMap = @{}
    if ($isServer) {
        $fixedMap = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
    } else {
        $fixedMap = @{ 14393 = 9784; 17763 = 9625; 19044 = 7943; 19045 = 7943; 26100 = 10251; 26200 = 10251; 26300 = 10251; 28000 = 3782 }
    }
    $fixedUbr = $fixedMap[$osBuild]
    Write-Output "6. CVE-2026-105519 (IIS out-of-band update, 10 Dec 2026)"
    Write-Output ("   OS build: 10.0.{0}.{1}   fixed build for this release: {2}" -f $osBuild, $(if ($null -ne $ubr) { $ubr } else { '?' }), $(if ($fixedUbr) { "10.0.$osBuild.$fixedUbr" } else { 'not listed' }))
    $oobPatched = $null
    if ($fixedUbr -and $null -ne $ubr) { $oobPatched = ([int]$ubr -ge [int]$fixedUbr) }
    # Server 2025 hotpatch (KB5143588, Azure Edition) fixes the flaw at 26100.33922 without a restart, so a build in this band may be patched.
    $hotpatchBand = ($isServer -and $osBuild -eq 26100 -and $null -ne $ubr -and [int]$ubr -ge 33922 -and [int]$ubr -lt 34034)
    if (-not $iisInstalled) {
        $oob = 'NOT EXPOSED (IIS not installed). Still install the 10 Dec 2026 update on its normal schedule.'
    } elseif (-not $iisReadOk) {
        $oob = "CHECK (fail closed): IIS is installed but its sites could not be read. Treat as exposed$(if ($oobPatched -eq $false) { ' and UNPATCHED' }) until confirmed."
    } elseif ($startedSites.Count -eq 0) {
        $oob = 'NOT EXPOSED (IIS installed, no started site). Patch before any site is started.'
    } elseif ($hotpatchBand) {
        $oob = "CHECK: build 10.0.26100.$ubr is in the Server 2025 hotpatch range. If this server is on hotpatch (Azure Edition), KB5143588 fixes CVE-2026-105519 at 26100.33922 without a restart; confirm KB5143588 is installed (Get-HotFix -Id KB5143588). Otherwise install KB5143580. Started sites: $($startedSites -join '; ')"
    } elseif ($null -eq $oobPatched) {
        $oob = "CHECK: no fixed build is listed for OS build $osBuild (for example Server 2012 / 2012 R2) or the update revision could not be read. Confirm against Microsoft's update guide. Started sites: $($startedSites -join '; ')"
    } elseif ($oobPatched) {
        $oob = "EXPOSED-PATCHED (OS build is at or above the fixed build). Started sites: $($startedSites -join '; ')"
    } else {
        $oob = "EXPOSED-UNPATCHED: install the 10 Dec 2026 out-of-band Windows update and restart. Started sites: $($startedSites -join '; ')"
    }
    Write-Output "6. VERDICT (CVE-2026-105519): $oob"
    Write-Output ''

    # ---------- 7. CVE-2026-145705 (IIS2Bleed, HTTP.sys, Windows update 8 Dec 2026)
    # Fixed builds from Microsoft's Security Update Guide (checked 16 Dec 2026). Server 2016 / 1607 and 2012 are not listed as affected.
    if ($isServer) { $bleedMap = @{ 17763 = 9623; 20348 = 6016; 26100 = 34029 } }
    else { $bleedMap = @{ 17763 = 9623; 19044 = 7940; 19045 = 7940; 26100 = 10248; 26200 = 10248; 26300 = 10248; 28000 = 3779 } }
    $bleedUbr = $bleedMap[$osBuild]
    $http = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
    $proto = { param($v) if ($null -eq $v) { 'default (on)' } elseif ([int]$v -eq 0) { 'off' } else { 'on' } }
    Write-Output "7. CVE-2026-145705 (IIS2Bleed, HTTP.sys, Windows update 8 Dec 2026)"
    Write-Output ("   fixed build for this release: {0}   HTTP/2 over TLS: {1}   HTTP/2 cleartext: {2}   HTTP/3: {3}" -f $(if ($bleedUbr) { "10.0.$osBuild.$bleedUbr" } else { 'not listed' }), $(if ($osBuild -lt 14393) { 'not supported' } else { & $proto $http.EnableHttp2Tls }), $(if ($osBuild -lt 14393) { 'not supported' } else { & $proto $http.EnableHttp2Cleartext }), $(if ($osBuild -lt 20348) { 'not supported' } else { & $proto $http.EnableHttp3 }))
    $bleedHot = ($isServer -and $osBuild -eq 26100 -and $null -ne $ubr -and [int]$ubr -ge 33917 -and [int]$ubr -lt 34029)
    if ($osBuild -eq 14393 -or $osBuild -lt 14393) {
        $bleed = 'NOT LISTED: Microsoft does not list this Windows release as affected. Keep it on the normal monthly updates.'
    } elseif ($null -eq $bleedUbr -or $null -eq $ubr) {
        $bleed = "CHECK: no fixed build is listed for OS build $osBuild, or the update revision could not be read. Confirm in Microsoft's update guide for CVE-2026-145705."
    } elseif ($bleedHot) {
        $bleed = "CHECK: build 10.0.26100.$ubr is in the Server 2025 hotpatch range (hotpatch fix at 26100.33917). Confirm the December hotpatch is installed; otherwise install the December cumulative update."
    } elseif ([int]$ubr -ge [int]$bleedUbr) {
        $bleed = "PATCHED (OS build is at or above the fixed build).$(if ($iisInstalled) { '' } else { ' IIS is not installed, but other services also use HTTP.sys.' })"
    } else {
        $bleed = "UNPATCHED: install the December 2026 Windows cumulative update (or the 10 Dec out-of-band update, which includes it) and restart.$(if ($iisInstalled) { ' IIS is installed: higher priority.' } else { ' IIS is not installed, but other services also use HTTP.sys.' })"
    }
    Write-Output "7. VERDICT (CVE-2026-145705): $bleed"
}

$servers = @()
if ($ComputerName) { $servers += $ComputerName }
if ($ListPath) { $servers += Get-Content -LiteralPath $ListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') } }
$servers = @($servers | Sort-Object -Unique)

# ---------- This server
if (-not $servers) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Warning 'Not running as administrator. Open PowerShell with "Run as administrator" and run it again.'; return }
    & $checkBlock
    return
}

# ---------- Many servers (all in parallel, up to -ThrottleLimit at a time)
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$rows = @()
$common = @{ ComputerName = $servers; ScriptBlock = $checkBlock; ThrottleLimit = $ThrottleLimit; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'remoteErrors' }
if ($Credential) { $common.Credential = $Credential }
Write-Host "Checking $($servers.Count) server(s), up to $ThrottleLimit at a time ..."
$remoteErrors = $null
$all = @(Invoke-Command @common)

foreach ($s in $servers) {
    $lines = @($all | Where-Object { $_.PSComputerName -eq $s } | ForEach-Object { [string]$_ })
    if ($lines.Count -gt 0) {
        $out = $lines -join [Environment]::NewLine
        $verdict = ($lines | Where-Object { $_ -match '^5\. VERDICT:' } | Select-Object -Last 1)
        if (-not $verdict) { $verdict = '5. VERDICT: CHECK (no verdict line returned)' }
        $verdict = $verdict -replace '^5\. VERDICT:\s*', ''
        $status = if ($verdict -match '^(NOT EXPOSED|EXPOSED-PATCHED|EXPOSED-UNPATCHED|CHECK)') { $Matches[1] } else { 'CHECK' }
        $oobV = ($lines | Where-Object { $_ -match '^6\. VERDICT \(CVE-2026-105519\):' } | Select-Object -Last 1)
        if (-not $oobV) { $oobV = '6. VERDICT (CVE-2026-105519): CHECK (no verdict line returned)' }
        $oobV = $oobV -replace '^6\. VERDICT \(CVE-2026-105519\):\s*', ''
        $oobStatus = if ($oobV -match '^(NOT EXPOSED|EXPOSED-PATCHED|EXPOSED-UNPATCHED|CHECK)') { $Matches[1] } else { 'CHECK' }
        $bleedV = ($lines | Where-Object { $_ -match '^7\. VERDICT \(CVE-2026-145705\):' } | Select-Object -Last 1)
        if (-not $bleedV) { $bleedV = '7. VERDICT (CVE-2026-145705): CHECK (no verdict line returned)' }
        $bleedV = $bleedV -replace '^7\. VERDICT \(CVE-2026-145705\):\s*', ''
        $bleedStatus = if ($bleedV -match '^(NOT LISTED|PATCHED|UNPATCHED|CHECK)') { $Matches[1] } else { 'CHECK' }
        Set-Content -LiteralPath (Join-Path $OutputFolder "NemesIIS_${s}_$stamp.txt") -Value $out -Encoding UTF8
        $rows += [pscustomobject]@{ Server = $s; NemesIIS = $status; IIS_OOB_105519 = $oobStatus; IIS2Bleed_145705 = $bleedStatus; NemesIIS_Detail = $verdict; OOB_Detail = $oobV; IIS2Bleed_Detail = $bleedV }
    } else {
        $err = @($remoteErrors | Where-Object { "$($_.TargetObject)" -eq $s -or "$($_.Exception.Message)" -like "*$s*" } | Select-Object -First 1)
        $msg = if ($err) { ($err[0].Exception.Message -replace '\s+', ' ').Trim() } else { 'No output returned (unreachable, access denied or WinRM off). Treat as unknown.' }
        $rows += [pscustomobject]@{ Server = $s; NemesIIS = 'UNREACHABLE'; IIS_OOB_105519 = 'UNREACHABLE'; IIS2Bleed_145705 = 'UNREACHABLE'; NemesIIS_Detail = $msg; OOB_Detail = $msg; IIS2Bleed_Detail = $msg }
    }
}

$csv = Join-Path $OutputFolder "NemesIIS_Fleet_$stamp.csv"
$rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$rows | Format-Table Server, NemesIIS, IIS_OOB_105519, IIS2Bleed_145705 -AutoSize
Write-Host "Summary CSV: $csv"
Write-Host "Anything marked EXPOSED-UNPATCHED, UNPATCHED, CHECK or UNREACHABLE needs follow-up. NOT EXPOSED still needs the December update."
Write-Host "Patched is not the same as clean: check exposed servers for signs of attack with Find-NemesIISCompromise.ps1."
