# WinSystemAudit

A PowerShell script that looks through a Windows PC, explains what it found and changes only what you confirm. One readable file, no installation, nothing leaves the computer.

**Website: [winsystemaudit.benedikt-pkr.info](https://winsystemaudit.benedikt-pkr.info)**

[![CI](https://github.com/Beneking102/WinSystemAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Beneking102/WinSystemAudit/actions/workflows/ci.yml)

## Use

Download [WinSystemAudit.ps1](WinSystemAudit.ps1), read it, then start it:

```powershell
powershell -ExecutionPolicy Bypass -File .\WinSystemAudit.ps1
```

`Bypass` applies to this one start only and leaves the setting of the computer as it is. The menu offers the inventory, the possible changes one by one, and the report.

A normal PowerShell is enough for most checks. Started as administrator, the script also reads the error counters of the drives, the component store of Windows, the exclusions of Defender and old driver packages. What it could not check is listed as not checked.

For a scheduled task or a script of your own:

```powershell
.\WinSystemAudit.ps1 -ReportOnly -Format Markdown, Json -ReportDir D:\Reports
```

`-ReportOnly` asks nothing and changes nothing. The language follows Windows: German on a German system, English everywhere else, or whatever `-Language en` or `-Language de` says.

It needs Windows 10 or 11 and PowerShell 5.1, which is part of Windows, or PowerShell 7.

## What it checks

| Area | Checks |
|---|---|
| Windows | end of security updates, pending restart, damaged system files |
| Security | virus protection, age of the definitions, wide Defender exclusions, firewall, drive encryption, Secure Boot, memory integrity, User Account Control, Remote Desktop, SMB 1, login passwords stored in plain text |
| Hardware and stability | microcode of Intel processors with the known voltage problem, memory speed, health and errors of the drives, hardware errors, blue screens and hard restarts of the last 90 days |
| Drivers and devices | drivers older than four years, devices that do not work, driver packages that a newer version has replaced |
| Autostart and PATH | autostart entries whose program is gone, missing and repeated folders in your PATH |
| Storage | free space, caches, temporary files, extension folders that VS Code no longer uses, unfinished Steam downloads, large virtual disks of WSL and Docker, repeated downloads, Recycle Bin |
| Apps | preinstalled apps that Windows runs fine without |

## What it can change

Only things from the last inventory, and each one only after its own yes. Before that, the script shows the exact target or command.

| Change | Safety net |
|---|---|
| Remove an autostart entry without a program | the old value is written to `Changes.log` |
| Clean your PATH | the old value is written to `Changes.log`; entries like `%USERPROFILE%\bin` stay as they are |
| Remove a replaced driver package | the package is saved first; Windows refuses if a device still uses it |
| Empty a cache, temporary files older than a day, an unfinished Steam download | links to other folders are never followed; Steam and VS Code must be closed |
| Remove a preinstalled app | not every app can be installed again, the script says so |
| Empty your Recycle Bin | gone for good |

As administrator you can create a restore point before the first change. It covers settings and drivers, not deleted files.

## What it never does

- reset or reinstall Windows
- touch installed games or your personal files
- change security settings: it names the problem and the place where you can change it
- download anything or send anything anywhere
- count a check that failed as a good result

The [tests](tests/WinSystemAudit.Tests.ps1) check these limits on every change, for example that nothing happens without a yes and that no folder outside the known places is ever emptied.

## Report

Reports are saved in `%USERPROFILE%\WinSystemAudit-Report`, as Markdown or JSON. Your user name is left out. They still describe your computer in detail, so look at a report before you pass it on. [docs/sample-report.md](docs/sample-report.md) is a real one from a test machine of GitHub.

## Limits

- The script knows the usual places, not every program. A short report does not prove that a computer is clean or secure.
- It is not a virus scanner.
- The end dates of Windows versions and the microcode version are written into the script and are as current as the script itself.

## Contributing

Issues and pull requests are welcome. A new check only reads and calls `Add-Finding`. A new change needs an entry in `Get-FixDescription` and `Invoke-Fix`, and a test. Run the tests with [Pester](https://pester.dev) 5: `Invoke-Pester tests`.

Questions and security reports: contact@benedikt-pkr.info

## License

[MIT](LICENSE)
