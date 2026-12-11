# NemesIIS exposure check (CVE-2026-142748)

Read-only PowerShell script that tells you whether a Windows server is exposed to NemesIIS, the ASP.NET on .NET Framework / IIS remote code execution flaw fixed in the December 2026 updates. It changes nothing on the server.

Full explanation and patch guide: https://www.cloudekhosting.com/blog/nemesiis-cve-2026-142748-patch-guide.html

## What it checks

1. `System.Web.dll` build for .NET Framework 4.x and 2.0/3.5 against the fixed builds in the public advisories.
2. Hotfixes installed on or after 8 Dec 2026.
3. Whether IIS and the ASP.NET 3.5 / 4.x features are installed.
4. Every IIS site and application, its app pool's CLR version and state, and the bindings. A started app on a CLR v2.0 or v4.0 pool is a classic ASP.NET exposure path.
5. A verdict: `NOT EXPOSED`, `EXPOSED-PATCHED`, `EXPOSED-UNPATCHED` or `CHECK`. If IIS is installed but cannot be read, it reports `CHECK` and treats the host as exposed.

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

`servers.txt` has one server name per line; lines starting with `#` are ignored. The output is `NemesIIS_Fleet_<timestamp>.csv` plus one text report per server. Unreachable servers are listed as `UNREACHABLE`: treat them as unknown, not safe.

## Limits

- The fixed build numbers come from public advisories (watchTowr, Censys, December 2026). Confirm them against Microsoft's update guide for CVE-2026-142748 before you rely on a result.
- It looks at IIS-hosted ASP.NET only, and reads the 64-bit framework files. `NOT EXPOSED` does not remove the need to install the December .NET Framework update.
- It does not show whether a server was already compromised.
- It has been run on real Windows servers in single-server and multi-server mode, but not on every Windows Server release. Read the output before you act on it.
- Reports contain host names, site names and bindings. Do not commit them (they are in `.gitignore`).

## Licence

MIT. Provided as is, without warranty. Maintained by [Cloudek Hosting](https://www.cloudekhosting.com).
