# NemesIIS, IIS2Bleed and compromise check (CVE-2026-142748, CVE-2026-105519, CVE-2026-145705)

Two read-only PowerShell scripts for Windows Server and IIS admins. `Check-NemesIIS.ps1` tells you whether a server is exposed and patched. `Find-NemesIISCompromise.ps1` looks for signs that a server was already compromised, including by the **NemesIIS Autohunt** worm. Both run on one server or a whole fleet.

`Check-NemesIIS.ps1` tells you, separately, whether a Windows server is exposed to two IIS flaws: NemesIIS (CVE-2026-142748, ASP.NET on .NET Framework / IIS remote code execution, fixed by the 8 Dec 2026 .NET Framework updates) and CVE-2026-105519 (IIS access-restriction bypass, fixed by the 10 Dec 2026 out-of-band Windows update). It changes nothing on the server.

Full explanation and patch guide: https://www.cloudekhosting.com/blog/nemesiis-cve-2026-142748-patch-guide.html

## What it checks

1. `System.Web.dll` build for .NET Framework 4.x and 2.0/3.5 against the fixed builds in the public advisories.
2. Hotfixes installed on or after 8 Dec 2026.
3. Whether IIS and the ASP.NET 3.5 / 4.x features are installed.
4. Every IIS site and application, its app pool's CLR version and state, and the bindings. A started app on a CLR v2.0 or v4.0 pool is a classic ASP.NET exposure path.
5. A NemesIIS verdict: `NOT EXPOSED`, `EXPOSED-PATCHED`, `EXPOSED-UNPATCHED` or `CHECK`. If IIS is installed but cannot be read, it reports `CHECK` and treats the host as exposed.
6. A CVE-2026-105519 verdict with the same four values: IIS installed with a started site, and the Windows build compared with the fixed build for that release (for example Server 2022 10.0.20348.6019, Server 2025 10.0.26100.34034).

7. An IIS2Bleed verdict for CVE-2026-145705 (HTTP.sys, fixed by the 8 Dec 2026 Windows update): `PATCHED`, `UNPATCHED`, `NOT LISTED` or `CHECK`, using the fixed builds on Microsoft's update guide (Server 2019 17763.9623, Server 2022 20348.6016, Server 2025 26100.34029, or 26100.33917 with hotpatch). It also shows whether HTTP/2 and HTTP/3 are on. The fleet CSV gets an `IIS2Bleed_145705` column.

## One server (this machine)

Run in an elevated Windows PowerShell 5.1 session on the server:

```powershell
.\scripts\Check-NemesIIS.ps1 | Tee-Object -FilePath ".\NemesIIS_$env:COMPUTERNAME.txt"
```

## Many servers

Run from an admin workstation. WinRM must be enabled on the targets and your account must be a local administrator on each. The check is sent to each server and run in memory, so nothing is installed.

```powershell
.\scripts\Check-NemesIIS.ps1 -ComputerName web01,web02,app03
.\scripts\Check-NemesIIS.ps1 -ListPath .\servers.txt -Credential (Get-Credential)
```

`servers.txt` has one server name per line; lines starting with `#` are ignored. The output is `NemesIIS_Fleet_<timestamp>.csv` (columns `NemesIIS` and `IIS_OOB_105519`, plus a detail column for each) and one text report per server. Unreachable servers are listed as `UNREACHABLE`: treat them as unknown, not safe.

## Limits

- The fixed build numbers come from public advisories (watchTowr, Censys, December 2026). Confirm them against Microsoft's update guide for CVE-2026-142748 before you rely on a result.
- CVE-2026-105519 fixed builds: Server 2022 (KB5143584) and Server 2025 (KB5143580) are confirmed on Microsoft's KB pages. Server 2016 (KB5143581, 14393.9784), Server 2019 (KB5143582, 17763.9625) and the Windows 10 / 11 builds come from the watchTowr write-up only, because Microsoft's advisory table could not be read. Server 2012 / 2012 R2 are not listed in any source and report `CHECK`. Confirm against Microsoft's update guide.
- Server 2025 Azure Edition with hotpatch: KB5143588 fixes CVE-2026-105519 without a restart at build 10.0.26100.33922, below the KB5143580 number. Builds from 26100.33922 to 26100.34033 are reported as `CHECK`: confirm with `Get-HotFix -Id KB5143588`. This case has not been tested on a real hotpatch server.
- Sources disagree on whether CVE-2026-105519 needs ASP.NET Forms authentication, so the check flags any server with IIS and a started site. The exploit leaves no evidence on disk: review IIS request logs.
- The NemesIIS check looks at IIS-hosted ASP.NET only, and reads the 64-bit framework files. `NOT EXPOSED` does not remove the need to install the December .NET Framework update.
- It does not show whether a server was already compromised: use `Find-NemesIISCompromise.ps1` for that.
- It has been run on real Windows servers in single-server and multi-server mode, but not on every Windows Server release. Read the output before you act on it.
- Reports contain host names, site names and bindings. Do not commit them (they are in `.gitignore`).

## Was the server already compromised?

`Find-NemesIISCompromise.ps1` runs 11 read-only checks for signs of compromise:

- the Autohunt scheduled tasks `WinDefUpd` and `WinDefUpdBoot`
- loader files such as `iis.exe`, `iisadmin.exe` or `dllhost.exe` outside System32
- Defender exclusions and detections of `Worm:Win32/IISNemes.A`
- unexpected IIS global modules
- new or changed files in web folders
- cookieless `/(X(` markers in IIS logs
- new accounts and scheduled tasks in the Security log (events 4720 and 4698)
- and more

```powershell
.\scripts\Find-NemesIISCompromise.ps1                                  # this server
.\scripts\Find-NemesIISCompromise.ps1 -ComputerName web01,web02        # over WinRM
.\scripts\Find-NemesIISCompromise.ps1 -ListPath .\servers.txt -Since 2026-12-01 -Credential (Get-Credential)
```

Each server gets one of four results:

- `LEADS FOUND`: investigate now.
- `REVIEW`: needs a human look, and is often legitimate, such as a backup tool's Defender exclusion.
- `INCOMPLETE`: a check could not run.
- `NOTHING FOUND`: none of the checks found a sign of compromise.

Servers without IIS show `n/a` for the IIS checks. A fleet run writes `NemesIIS_Compromise_Fleet_<timestamp>.csv` (columns Server, Result, Leads, ToReview, Found, Review, Exclusions, Detail) and one text file per server. It also says when many servers share the same Defender exclusion list, which usually means a group policy rather than an attacker.

`NOTHING FOUND` is not proof that a server is clean. Microsoft says a reboot is required after patching: restarting IIS or recycling app pools is not enough.

## After patching

Use these guides:

- [Check for NemesIIS compromise and clean up](https://www.cloudekhosting.com/blog/nemesiis-compromise-check-and-cleanup.html)
- [Detect NemesIIS at the firewall, WAF or IPS](https://www.cloudekhosting.com/blog/detect-nemesiis-firewall-waf-ips.html)
- [Related IIS2Bleed CVE-2026-145705: check and fix](https://www.cloudekhosting.com/blog/iis2bleed-cve-2026-145705-check-and-fix.html)

## Licence

MIT. Provided as is, without warranty. Maintained by [Cloudek Hosting](https://www.cloudekhosting.com).

## Install from the PowerShell Gallery

Once published there, install either script with:

```powershell
Install-Script -Name Check-NemesIIS -Scope CurrentUser
Install-Script -Name Find-NemesIISCompromise -Scope CurrentUser
```

Until then, download the files from `scripts/` in this repository.
