# Sample report

A real report from a test machine of GitHub, which was given a few typical leftovers beforehand (see [tests/end-to-end.ps1](../tests/end-to-end.ps1)). Test machines are set up loosely on purpose, so the list is longer than on most PCs.

---

# WinSystemAudit 2.0.0

2026-12-29T22:57:22+00:00, with administrator rights

## Windows

- Windows: Windows Server 2025 Datacenter 24H2, Build 26100.34034
- Component store: no damage recorded

## Security

- Firewall: on for all networks

| Level | Finding | Size | Detail | What to do |
|---|---|---:|---|---|
| High | No active virus protection |  | The real-time protection of Microsoft Defender is off. | Windows Security > Virus & threat protection |
| Low | Tamper protection of Defender is off |  | Malware can switch off Defender more easily. | Windows Security > Virus & threat protection settings |
| Medium | Defender ignores very large folders |  | C:\, D:\ | Exclude single folders instead, or nothing at all. |
| Medium | The system drive is not encrypted |  | Whoever has the drive can read everything on it. This matters most for laptops. | Settings > Privacy & security > Device encryption. Save the recovery key first. |
| Medium | Secure Boot is off |  |  | Can be switched on in the UEFI settings of the PC. |
| Low | Memory integrity is off |  | It keeps unsigned code out of the Windows kernel. Old drivers can stand in the way. | Windows Security > Device security > Core isolation |
| Medium | Programs get administrator rights without asking |  | ConsentPromptBehaviorAdmin = 0 | UserAccountControlSettings.exe, second level from the top |
| Low | Remote Desktop accepts connections |  |  | Settings > System > Remote Desktop, if you do not use it |
| High | A login password is stored in plain text |  | HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword | Remove the value and change the password. |

## Hardware and stability

- Processor: AMD EPYC 9V45 96-Core Processor
- Memory: 16 GB
- Drive: Virtual_Disk NVME Premium, 150.0 GB
- Drive: Microsoft NVMe Direct Disk v2, 220.0 GB
- Hardware errors: none in 90 days
- Crashes: none worth mentioning in 90 days

## Drivers and devices

- Drivers: 64, 0 not from Microsoft

| Level | Finding | Size | Detail | What to do |
|---|---|---:|---|---|
| Medium | Device does not work: unknown device |  | Code 28 (no driver installed), VMBUS\{C376C1C3-D276-48D2-90A9-C04748072C60}\{C4E5E7D1-D748-4AFC-979D-683167910A55} | devmgmt.msc |

## Autostart and PATH

- Autostart entries: 4
- PATH: 69 entries for everyone, 4 for you

| Level | Finding | Size | Detail | What to do |
|---|---|---:|---|---|
| Low | Autostart entry without a program: Example Updater |  | HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run, C:\Program Files\Example App\updater.exe |  |
| Low | 3 useless entries in your PATH |  | C:\Python27\Scripts; C:\Program Files (x86)\Example App\bin; %SystemRoot% |  |

## Storage

- Drive C:: 24.2 GB of 149.9 GB free
- Drive D:: 219.9 GB of 220.0 GB free

| Level | Finding | Size | Detail | What to do |
|---|---|---:|---|---|
| Low | Cache: npm | 188 MB | %USERPROFILE%\AppData\Local\npm-cache |  |
| Low | Cache: pip | 60 MB | %USERPROFILE%\AppData\Local\pip\Cache |  |
| Low | Temporary files older than a day | 328 MB | %USERPROFILE%\AppData\Local\Temp |  |
| Low | Your Recycle Bin | 120 MB |  |  |

## Apps you may not need

| Level | Finding | Size | Detail | What to do |
|---|---|---:|---|---|
| Low | App: Feedback Hub |  | Microsoft.WindowsFeedbackHub 1.2512.16303.0 | Only remove what you do not use. Not every app can be installed again later. |

## Changes.log after every change was confirmed

```
2026-12-29 22:57:23  Removed autostart entry HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Example Updater. It was: C:\Program Files\Example App\updater.exe /background
2026-12-29 22:57:23  Cleaned your PATH. It was: %USERPROFILE%\AppData\Local;C:\Python27\Scripts;C:\Program Files (x86)\Example App\bin;%SystemRoot%
2026-12-29 22:57:23  Emptied %USERPROFILE%\AppData\Local\npm-cache, 188 MB
2026-12-29 22:57:23  Emptied %USERPROFILE%\AppData\Local\pip\Cache, 60 MB
2026-12-29 22:57:23  Emptied %USERPROFILE%\AppData\Local\Temp, 328 MB
2026-12-29 22:57:23  Emptied the Recycle Bin, 120 MB
2026-12-29 22:57:24  Removed app Microsoft.WindowsFeedbackHub_1.2512.16303.0_x64__8wekyb3d8bbwe
```
