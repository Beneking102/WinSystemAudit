#Requires -Version 5.1
<#
.SYNOPSIS
    WinSystemAudit: looks through a Windows PC, explains what it found and changes only what you confirm.

.DESCRIPTION
    One plain text script. Read it before you run it, that is what it is made for.

    What it promises:
      - The inventory only reads. Nothing is changed, installed or sent anywhere.
      - Every change is shown with its exact target first and needs its own confirmation.
      - Whatever can be saved before a change is saved: registry values, the PATH variable, driver packages.
      - Installed games, personal files and security settings are never changed.
      - A check that could not run says so. It never counts as a good result.

.PARAMETER ReportOnly
    Runs the inventory, saves the report and ends. Asks nothing and changes nothing.

.PARAMETER Format
    Markdown (default), Json, or both.

.PARAMETER ReportDir
    Folder for reports, the change log and driver backups.

.PARAMETER Language
    auto (default) uses German on a German Windows and English everywhere else.

.EXAMPLE
    .\WinSystemAudit.ps1

.EXAMPLE
    .\WinSystemAudit.ps1 -ReportOnly -Format Markdown, Json

.NOTES
    Version 2.0.0
    By Benedikt Pankratz, MIT License
    https://github.com/Beneking102/WinSystemAudit
#>
[CmdletBinding()]
param(
    [switch]$ReportOnly,
    [ValidateSet('Markdown', 'Json')]
    [string[]]$Format = 'Markdown',
    [string]$ReportDir = (Join-Path $env:USERPROFILE 'WinSystemAudit-Report'),
    [ValidateSet('auto', 'en', 'de')]
    [string]$Language = 'auto'
)

$ErrorActionPreference = 'Stop'
$script:Version = '2.0.0'
$script:German = $Language -eq 'de' -or ($Language -eq 'auto' -and (Get-UICulture).TwoLetterISOLanguageName -eq 'de')
$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Facts = New-Object System.Collections.Generic.List[object]
$script:Changes = New-Object System.Collections.Generic.List[string]
$script:Area = ''

# ---------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------

function T {
    # Both languages next to each other, so that neither is forgotten.
    param([string]$English, [string]$German)
    if ($script:German) { $German } else { $English }
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { '{0:N1} GB' -f ($Bytes / 1GB) }
    elseif ($Bytes -ge 1MB) { '{0:N0} MB' -f ($Bytes / 1MB) }
    else { '{0:N0} KB' -f ($Bytes / 1KB) }
}

function Get-LevelName {
    param([string]$Level)
    switch ($Level) {
        'high' { T 'High' 'Hoch' }
        'medium' { T 'Medium' 'Mittel' }
        'low' { T 'Low' 'Niedrig' }
        default { T 'Not checked' 'Nicht geprüft' }
    }
}

function Write-Fact {
    param([string]$Name, [string]$Value)
    $script:Facts.Add([pscustomobject]@{ Area = $script:Area; Name = $Name; Value = $Value })
    Write-Host ('  {0,-26} {1}' -f $Name, $Value) -ForegroundColor Gray
}

function Add-Finding {
    # Fix is empty for everything the script only reports.
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('high', 'medium', 'low', 'unknown')][string]$Level,
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = '',
        [string]$Advice = '',
        [long]$Bytes = 0,
        [hashtable]$Fix
    )
    $script:Findings.Add([pscustomobject]@{
            Id = $Id; Area = $script:Area; Level = $Level; Title = $Title; Detail = $Detail; Advice = $Advice; Bytes = $Bytes; Fix = $Fix
        })
    $color = switch ($Level) { 'high' { 'Red' } 'medium' { 'Yellow' } 'low' { 'White' } default { 'DarkGray' } }
    $size = if ($Bytes -gt 0) { ', ' + (Format-Size $Bytes) } else { '' }
    Write-Host ('  [{0}] {1}{2}' -f (Get-LevelName $Level), $Title, $size) -ForegroundColor $color
    if ($Detail) { Write-Host "      $Detail" -ForegroundColor DarkGray }
}

function Invoke-Check {
    # A check that fails is reported as not checked, never as fine.
    param([string]$Name, [scriptblock]$Check, [switch]$NeedsAdmin)
    if ($NeedsAdmin -and -not $script:IsAdmin) {
        Add-Finding -Id 'check.skipped' -Level unknown -Title $Name -Detail (T 'Needs a PowerShell started as administrator.' 'Braucht eine als Administrator gestartete PowerShell.')
        return
    }
    try { & $Check }
    catch { Add-Finding -Id 'check.failed' -Level unknown -Title $Name -Detail $_.Exception.Message.Trim() }
}

function Start-Area {
    param([string]$Name)
    $script:Area = $Name
    Write-Host ''
    Write-Host $Name -ForegroundColor Cyan
}

# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    (Get-Item -LiteralPath $Path).GetValue($Name, $null)
}

function Get-EventCount {
    param([hashtable]$Filter)
    try { @(Get-WinEvent -FilterHashtable $Filter).Count }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { throw } }
}

function Test-Link {
    param([IO.FileSystemInfo]$Item)
    [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Get-FolderSize {
    # Does not follow links. With OlderThan, counts only files that were neither created nor changed since then.
    param([string]$Path, [datetime]$OlderThan = [datetime]::MaxValue)
    $sum = [long]0
    $everything = $OlderThan -eq [datetime]::MaxValue
    $open = New-Object 'System.Collections.Generic.Stack[string]'
    $open.Push($Path)
    while ($open.Count -gt 0) {
        try {
            foreach ($entry in (New-Object IO.DirectoryInfo $open.Pop()).EnumerateFileSystemInfos()) {
                # Same as Test-Link, written out because this runs for every single file
                if ([int]$entry.Attributes -band 1024) { continue }
                if ($entry -is [IO.DirectoryInfo]) { $open.Push($entry.FullName) }
                elseif ($everything -or ($entry.LastWriteTime -lt $OlderThan -and $entry.CreationTime -lt $OlderThan)) { $sum += $entry.Length }
            }
        }
        catch [UnauthorizedAccessException], [IO.IOException] { Write-Verbose $_.Exception.Message }
    }
    $sum
}

function Clear-Folder {
    # Empties a folder and returns the bytes that are really gone. Links are left alone, and so is what they point to.
    param([string]$Path, [datetime]$OlderThan = [datetime]::MaxValue)
    $freed = [long]0
    foreach ($entry in (New-Object IO.DirectoryInfo $Path).GetFileSystemInfos()) {
        if (Test-Link $entry) { continue }
        try {
            if ($entry -is [IO.DirectoryInfo]) {
                $freed += Clear-Folder -Path $entry.FullName -OlderThan $OlderThan
                if ($entry.CreationTime -lt $OlderThan -and $entry.GetFileSystemInfos().Count -eq 0) { $entry.Delete() }
            }
            elseif ($entry.LastWriteTime -lt $OlderThan -and $entry.CreationTime -lt $OlderThan) {
                $size = $entry.Length
                if ($entry.IsReadOnly) { $entry.IsReadOnly = $false }
                $entry.Delete()
                $freed += $size
            }
        }
        catch [UnauthorizedAccessException], [IO.IOException] { Write-Verbose $_.Exception.Message }
    }
    $freed
}

function Get-CommandTarget {
    # The program a command line starts, or nothing if that cannot be said for sure.
    param([string]$Command)
    $line = [Environment]::ExpandEnvironmentVariables($Command).Trim()
    if ($line -match '^"([^"]+)"') { $target = $Matches[1] }
    elseif ($line -match '^(.+?\.(?:exe|com|bat|cmd|vbs|js|ps1|lnk))(?:\s|,|$)') { $target = $Matches[1] }
    else { return $null }
    # Without a full path Windows searches for the program itself, for example rundll32.exe
    if ($target -notmatch '^[A-Za-z]:\\') { return $null }
    $target
}

function Test-MissingPath {
    # Missing only counts if the drive is there: an unplugged disk is no reason to delete an entry.
    param([string]$Path)
    $full = [Environment]::ExpandEnvironmentVariables($Path)
    if ($full -notmatch '^[A-Za-z]:\\' -or $full -match '%') { return $false }
    $drive = New-Object IO.DriveInfo $full.Substring(0, 1)
    if (-not $drive.IsReady -or $drive.DriveType -ne 'Fixed') { return $false }
    -not (Test-Path -LiteralPath $full)
}

function Get-WindowsSupportEnd {
    # Last day with security updates, from learn.microsoft.com/lifecycle (as of December 2026)
    param([int]$Build, [string]$Edition)
    if ($Edition -match 'EnterpriseS|IoT|Server') { return $null }
    $long = $Edition -match '^(Enterprise|Education)'
    $dates = @{
        19045 = '2025-10-14', '2025-10-14'
        22000 = '2023-10-10', '2024-10-08'
        22621 = '2024-10-08', '2025-10-14'
        22631 = '2025-11-11', '2026-11-10'
        26100 = '2026-10-13', '2027-10-12'
        26200 = '2027-10-12', '2028-10-10'
        26300 = '2028-10-10', '2029-10-09'
        28000 = '2028-03-14', '2029-03-13'
    }
    if ($dates.ContainsKey($Build)) { return [datetime]$dates[$Build][[int]$long] }
    if ($Build -lt 22000) { return [datetime]'2025-10-14' }
    $null
}

# ---------------------------------------------------------------------
# Inventory: reads only
# ---------------------------------------------------------------------

function Get-WindowsInventory {
    Start-Area 'Windows'
    Invoke-Check (T 'Windows version' 'Windows-Version') {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $os = Get-CimInstance Win32_OperatingSystem
        $build = [int]$os.BuildNumber
        Write-Fact 'Windows' ('{0} {1}, Build {2}.{3}' -f ($os.Caption -replace '^Microsoft '), (Get-RegistryValue $key 'DisplayVersion'), $build, (Get-RegistryValue $key 'UBR'))
        $end = if ($os.ProductType -eq 1) { Get-WindowsSupportEnd -Build $build -Edition (Get-RegistryValue $key 'EditionID') }
        if ($end -and $end -lt (Get-Date).Date) {
            Add-Finding -Id 'windows.support' -Level high -Title (T 'This Windows version no longer gets security updates' 'Diese Windows-Version bekommt keine Sicherheitsupdates mehr') `
                -Detail (T "Support ended on $($end.ToString('yyyy-MM-dd'))." "Der Support endete am $($end.ToString('dd.MM.yyyy')).") `
                -Advice (T 'Install the current version with Windows Update. For Windows 10, check whether you have Extended Security Updates.' 'Über Windows Update die aktuelle Version installieren. Bei Windows 10 prüfen, ob du an den erweiterten Sicherheitsupdates teilnimmst.')
        }
        elseif ($end) { Write-Fact (T 'Security updates until' 'Sicherheitsupdates bis') $end.ToString('yyyy-MM-dd') }
    }
    Invoke-Check (T 'Pending restart' 'Ausstehender Neustart') {
        if (Test-PendingRestart) {
            Add-Finding -Id 'windows.restart' -Level medium -Title (T 'A restart is pending to finish updates' 'Für Updates steht ein Neustart aus') -Advice (T 'Restart Windows before you clean anything up.' 'Windows neu starten, bevor du etwas bereinigst.')
        }
    }
    Invoke-Check (T 'Windows component store' 'Windows-Komponentenspeicher') -NeedsAdmin {
        $state = [string](Repair-WindowsImage -Online -CheckHealth).ImageHealthState
        if ($state -eq 'Healthy') { Write-Fact (T 'Component store' 'Komponentenspeicher') (T 'no damage recorded' 'kein Schaden vermerkt') }
        else {
            Add-Finding -Id 'windows.components' -Level high -Title (T 'Windows system files are damaged' 'Windows-Systemdateien sind beschädigt') -Detail "ImageHealthState: $state" `
                -Advice 'DISM /Online /Cleanup-Image /RestoreHealth, sfc /scannow'
        }
    }
}

function Test-PendingRestart {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Get-SecurityInventory {
    Start-Area (T 'Security' 'Sicherheit')
    Invoke-Check (T 'Virus protection' 'Virenschutz') {
        $products = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct)
        $active = @($products | Where-Object { ($_.productState -shr 12 -band 0xF) -eq 1 })
        # Windows Server does not register its virus protection, so ask Defender as well
        $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($active.Count -gt 0) { Write-Fact (T 'Virus protection' 'Virenschutz') (($active.displayName | Select-Object -Unique) -join ', ') }
        elseif ($defender.RealTimeProtectionEnabled) { Write-Fact (T 'Virus protection' 'Virenschutz') 'Microsoft Defender' }
        else {
            Add-Finding -Id 'security.antivirus' -Level high -Title (T 'No active virus protection' 'Kein aktiver Virenschutz') -Detail $(if ($defender) { T 'The real-time protection of Microsoft Defender is off.' 'Der Echtzeitschutz von Microsoft Defender ist aus.' }) -Advice (T 'Windows Security > Virus & threat protection' 'Windows-Sicherheit > Viren- & Bedrohungsschutz')
        }
    }
    Invoke-Check 'Microsoft Defender' {
        $defender = Get-MpComputerStatus
        # With another product installed, Defender steps back on purpose
        if ($defender.AMRunningMode -eq 'Normal') {
            if ($defender.AntivirusSignatureAge -gt 7) {
                Add-Finding -Id 'security.signatures' -Level medium -Title (T "Virus definitions are $($defender.AntivirusSignatureAge) days old" "Virendefinitionen sind $($defender.AntivirusSignatureAge) Tage alt") -Advice 'Update-MpSignature'
            }
            if (-not $defender.IsTamperProtected) {
                Add-Finding -Id 'security.tamper' -Level low -Title (T 'Tamper protection of Defender is off' 'Manipulationsschutz von Defender ist aus') -Detail (T 'Malware can switch off Defender more easily.' 'Schadsoftware kann Defender leichter abschalten.') -Advice (T 'Windows Security > Virus & threat protection settings' 'Windows-Sicherheit > Einstellungen für Viren- & Bedrohungsschutz')
            }
        }
    }
    Invoke-Check (T 'Defender exclusions' 'Defender-Ausnahmen') -NeedsAdmin {
        $wide = @((Get-MpPreference).ExclusionPath | Where-Object { $_ -and (Test-WideExclusion $_) })
        if ($wide.Count -gt 0) {
            Add-Finding -Id 'security.exclusions' -Level medium -Title (T 'Defender ignores very large folders' 'Defender ignoriert sehr große Ordner') -Detail ($wide -join ', ') -Advice (T 'Exclude single folders instead, or nothing at all.' 'Besser nur einzelne Ordner ausnehmen oder gar nichts.')
        }
    }
    Invoke-Check 'Firewall' {
        $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.Enabled -ne 'True' })
        if ($off.Count -gt 0) {
            Add-Finding -Id 'security.firewall' -Level high -Title (T 'The Windows firewall is off' 'Die Windows-Firewall ist aus') -Detail ($off.Name -join ', ') -Advice (T 'Windows Security > Firewall & network protection' 'Windows-Sicherheit > Firewall- & Netzwerkschutz')
        }
        else { Write-Fact 'Firewall' (T 'on for all networks' 'für alle Netzwerke an') }
    }
    Invoke-Check (T 'Drive encryption' 'Laufwerksverschlüsselung') {
        $drive = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self
        switch ([int]$drive.ExtendedProperty('System.Volume.BitLockerProtection')) {
            { $_ -in 1, 3 } { Write-Fact (T 'Drive encryption' 'Laufwerksverschlüsselung') (T 'on' 'an') }
            5 { Add-Finding -Id 'security.encryption' -Level medium -Title (T 'Drive encryption is suspended' 'Laufwerksverschlüsselung ist angehalten') -Detail $env:SystemDrive -Advice "Resume-BitLocker -MountPoint $env:SystemDrive" }
            default {
                Add-Finding -Id 'security.encryption' -Level medium -Title (T 'The system drive is not encrypted' 'Das Systemlaufwerk ist nicht verschlüsselt') -Detail (T 'Whoever has the drive can read everything on it. This matters most for laptops.' 'Wer das Laufwerk hat, kann alles darauf lesen. Am wichtigsten ist das bei Laptops.') -Advice (T 'Settings > Privacy & security > Device encryption. Save the recovery key first.' 'Einstellungen > Datenschutz und Sicherheit > Geräteverschlüsselung. Vorher den Wiederherstellungsschlüssel sichern.')
            }
        }
    }
    Invoke-Check 'Secure Boot' {
        $state = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
        if ($state -eq 1) { Write-Fact 'Secure Boot' (T 'on' 'an') }
        else { Add-Finding -Id 'security.secureboot' -Level medium -Title (T 'Secure Boot is off' 'Secure Boot ist aus') -Advice (T 'Can be switched on in the UEFI settings of the PC.' 'Lässt sich im UEFI des PCs einschalten.') }
    }
    Invoke-Check (T 'Memory integrity' 'Speicherintegrität') {
        $guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        if ($guard.SecurityServicesRunning -contains 2) { Write-Fact (T 'Memory integrity' 'Speicherintegrität') (T 'on' 'an') }
        else { Add-Finding -Id 'security.integrity' -Level low -Title (T 'Memory integrity is off' 'Speicherintegrität ist aus') -Detail (T 'It keeps unsigned code out of the Windows kernel. Old drivers can stand in the way.' 'Sie hält nicht signierten Code aus dem Windows-Kern heraus. Alte Treiber können das verhindern.') -Advice (T 'Windows Security > Device security > Core isolation' 'Windows-Sicherheit > Gerätesicherheit > Kernisolierung') }
    }
    Invoke-Check (T 'User Account Control' 'Benutzerkontensteuerung') {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ((Get-RegistryValue $key 'EnableLUA') -eq 0) {
            Add-Finding -Id 'security.uac' -Level high -Title (T 'User Account Control is switched off' 'Die Benutzerkontensteuerung ist abgeschaltet') -Detail (T 'Every program you start has full control of the PC.' 'Jedes gestartete Programm hat die volle Kontrolle über den PC.') -Advice 'UserAccountControlSettings.exe'
        }
        elseif ((Get-RegistryValue $key 'ConsentPromptBehaviorAdmin') -eq 0) {
            Add-Finding -Id 'security.uac' -Level medium -Title (T 'Programs get administrator rights without asking' 'Programme bekommen Administratorrechte ohne Nachfrage') -Detail 'ConsentPromptBehaviorAdmin = 0' -Advice (T 'UserAccountControlSettings.exe, second level from the top' 'UserAccountControlSettings.exe, zweite Stufe von oben')
        }
    }
    Invoke-Check 'Remote Desktop' {
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        if ((Get-RegistryValue $key 'fDenyTSConnections') -eq 0) {
            $safe = (Get-RegistryValue "$key\WinStations\RDP-Tcp" 'UserAuthentication') -eq 1
            Add-Finding -Id 'security.rdp' -Level $(if ($safe) { 'low' } else { 'high' }) -Title (T 'Remote Desktop accepts connections' 'Remotedesktop nimmt Verbindungen an') `
                -Detail $(if (-not $safe) { T 'Without network level authentication, so the login screen is open to everyone in the network.' 'Ohne Authentifizierung auf Netzwerkebene, der Anmeldebildschirm steht also allen im Netzwerk offen.' }) -Advice (T 'Settings > System > Remote Desktop, if you do not use it' 'Einstellungen > System > Remotedesktop, falls du es nicht nutzt')
        }
    }
    Invoke-Check 'SMB 1' {
        $smb = Get-CimInstance Win32_OptionalFeature -Filter "Name='SMB1Protocol'"
        if ($smb -and $smb.InstallState -eq 1) {
            Add-Finding -Id 'security.smb1' -Level high -Title (T 'The old file sharing protocol SMB 1 is installed' 'Das alte Freigabeprotokoll SMB 1 ist installiert') -Detail (T 'WannaCry spread through it in 2017.' 'Darüber hat sich 2017 WannaCry verbreitet.') -Advice 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'
        }
    }
    Invoke-Check (T 'Automatic login' 'Automatische Anmeldung') {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        # Only whether it exists. The password itself is neither shown nor saved.
        if (Get-RegistryValue $key 'DefaultPassword') {
            Add-Finding -Id 'security.autologin' -Level high -Title (T 'A login password is stored in plain text' 'Ein Anmeldepasswort ist im Klartext gespeichert') -Detail "$key\DefaultPassword" -Advice (T 'Remove the value and change the password.' 'Den Wert entfernen und das Passwort ändern.')
        }
    }
}

function Test-WideExclusion {
    param([string]$Path)
    $clean = [Environment]::ExpandEnvironmentVariables($Path).TrimEnd('\', '*')
    $wide = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:PUBLIC, $env:USERPROFILE, (Split-Path $env:USERPROFILE), $env:TEMP, $env:LOCALAPPDATA, $env:APPDATA, (Join-Path $env:USERPROFILE 'Downloads'))
    $clean -match '^[A-Za-z]:$' -or $wide -contains $clean
}

function Get-HardwareInventory {
    Start-Area (T 'Hardware and stability' 'Hardware und Stabilität')
    Invoke-Check (T 'Processor' 'Prozessor') {
        $cpu = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
        Write-Fact (T 'Processor' 'Prozessor') ($cpu.ProcessorNameString.Trim() -replace '\s+', ' ')
        $revision = Get-MicrocodeRevision $cpu.'Update Revision'
        if (Test-MicrocodeOutdated -Identifier $cpu.Identifier -Name $cpu.ProcessorNameString -Revision $revision) {
            Add-Finding -Id 'hardware.microcode' -Level high -Title (T 'The processor needs a BIOS update' 'Der Prozessor braucht ein BIOS-Update') `
                -Detail (T ('Microcode 0x{0:X}. Desktop processors of this Intel generation can wear out without 0x12F or newer.' -f $revision) ('Microcode 0x{0:X}. Desktop-Prozessoren dieser Intel-Generation können ohne 0x12F oder neuer Schaden nehmen.' -f $revision)) `
                -Advice (T 'Install the latest BIOS of the mainboard and load the Intel default settings.' 'Das neueste BIOS des Mainboards installieren und die Intel-Standardwerte laden.')
        }
        # Virtual machines report only ones
        elseif ($null -ne $revision -and $revision -ne [uint32]::MaxValue) { Write-Fact 'Microcode' ('0x{0:X}' -f $revision) }
    }
    Invoke-Check (T 'Memory' 'Arbeitsspeicher') {
        $modules = @(Get-CimInstance Win32_PhysicalMemory)
        $rated = ($modules | Measure-Object Speed -Minimum).Minimum
        $actual = ($modules | Measure-Object ConfiguredClockSpeed -Minimum).Minimum
        $total = [long]($modules | Measure-Object Capacity -Sum).Sum
        Write-Fact (T 'Memory' 'Arbeitsspeicher') ('{0:N0} GB{1}' -f ($total / 1GB), $(if ($actual) { ", $actual MT/s" }))
        if ($actual -and $rated -and $actual -lt $rated * 0.9) {
            Add-Finding -Id 'hardware.memory' -Level low -Title (T 'The memory runs slower than it could' 'Der Arbeitsspeicher läuft langsamer als möglich') -Detail "$actual / $rated MT/s" -Advice (T 'Switch on XMP or EXPO in the BIOS.' 'XMP oder EXPO im BIOS einschalten.')
        }
    }
    Invoke-Check (T 'Drives' 'Laufwerke') {
        foreach ($disk in Get-PhysicalDisk) {
            Write-Fact (T 'Drive' 'Laufwerk') ('{0}, {1}' -f $disk.FriendlyName.Trim(), (Format-Size $disk.Size))
            if ([string]$disk.HealthStatus -ne 'Healthy') {
                Add-Finding -Id 'hardware.disk' -Level high -Title (T 'A drive reports problems' 'Ein Laufwerk meldet Probleme') -Detail "$($disk.FriendlyName): $($disk.HealthStatus)" -Advice (T 'Back up your data now.' 'Jetzt die Daten sichern.')
            }
        }
    }
    Invoke-Check (T 'Error counters of the drives' 'Fehlerzähler der Laufwerke') -NeedsAdmin {
        foreach ($disk in Get-PhysicalDisk) {
            $counter = $disk | Get-StorageReliabilityCounter
            if ($counter.ReadErrorsUncorrected -gt 0 -or $counter.WriteErrorsUncorrected -gt 0) {
                Add-Finding -Id 'hardware.diskerrors' -Level high -Title (T 'A drive could not correct errors' 'Ein Laufwerk konnte Fehler nicht korrigieren') -Detail ('{0}: {1} / {2}' -f $disk.FriendlyName, $counter.ReadErrorsUncorrected, $counter.WriteErrorsUncorrected) -Advice (T 'Back up your data now.' 'Jetzt die Daten sichern.')
            }
            if ($counter.Wear -ge 80) {
                Add-Finding -Id 'hardware.diskwear' -Level medium -Title (T 'A drive has used up most of its life' 'Ein Laufwerk hat den Großteil seiner Lebensdauer hinter sich') -Detail "$($disk.FriendlyName): $($counter.Wear) %"
            }
        }
    }
    $since = (Get-Date).AddDays(-90)
    Invoke-Check (T 'Hardware errors' 'Hardwarefehler') {
        $count = Get-EventCount @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; Level = 1, 2, 3; StartTime = $since }
        if ($count -gt 0) { Add-Finding -Id 'stability.hardware' -Level high -Title (T "$count hardware errors in 90 days" "$count Hardwarefehler in 90 Tagen") -Detail 'WHEA-Logger' -Advice (T 'Check overclocking, memory settings and BIOS version.' 'Übertaktung, Speichereinstellungen und BIOS-Version prüfen.') }
        else { Write-Fact (T 'Hardware errors' 'Hardwarefehler') (T 'none in 90 days' 'keine in 90 Tagen') }
    }
    Invoke-Check (T 'Crashes' 'Abstürze') {
        $blue = Get-EventCount @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since }
        $hard = Get-EventCount @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since }
        if ($blue -gt 0) { Add-Finding -Id 'stability.bluescreen' -Level high -Title (T "$blue blue screens in 90 days" "$blue Bluescreens in 90 Tagen") -Advice (T 'perfmon /rel shows when and why.' 'perfmon /rel zeigt, wann und warum.') }
        if ($hard -gt 2) { Add-Finding -Id 'stability.restarts' -Level medium -Title (T "$hard times not shut down properly in 90 days" "$hard Mal in 90 Tagen nicht richtig heruntergefahren") -Detail (T 'Power cuts, long presses of the power button and crashes all count.' 'Stromausfälle, langes Drücken des Netzschalters und Abstürze zählen alle mit.') -Advice 'perfmon /rel' }
        if ($blue -eq 0 -and $hard -le 2) { Write-Fact (T 'Crashes' 'Abstürze') (T 'none worth mentioning in 90 days' 'keine nennenswerten in 90 Tagen') }
    }
}

function Get-MicrocodeRevision {
    # Four bytes, or eight with the revision in the upper half
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { return $null }
    if ($Bytes.Length -ge 8) { return [BitConverter]::ToUInt32($Bytes, 4) }
    if ($Bytes.Length -ge 4) { return [BitConverter]::ToUInt32($Bytes, 0) }
    $null
}

function Test-MicrocodeOutdated {
    # Only the chip that Intel names as affected (Raptor Lake, B0671). Mobile versions with HX are not.
    param([string]$Identifier, [string]$Name, $Revision)
    $null -ne $Revision -and $Identifier -match 'Family 6 Model 183 Stepping 1$' -and $Name -notmatch '\dHX\b' -and $Revision -lt 0x12F
}

function Get-DriverInventory {
    Start-Area (T 'Drivers and devices' 'Treiber und Geräte')
    Invoke-Check (T 'Age of the drivers' 'Alter der Treiber') {
        $classes = 'NET', 'SCSIADAPTER', 'HDC', 'MEDIA', 'DISPLAY', 'BLUETOOTH'
        $limit = (Get-Date).AddYears(-4)
        $drivers = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceName -and $_.DriverDate })
        $script:DriversInUse = @($drivers.InfName | Select-Object -Unique)
        $other = @($drivers | Where-Object { $_.DriverProviderName -notmatch '^Microsoft' })
        Write-Fact (T 'Drivers' 'Treiber') (T "$($drivers.Count), $($other.Count) not from Microsoft" "$($drivers.Count), davon $($other.Count) nicht von Microsoft")
        $old = @($other | Where-Object { $_.DeviceClass -in $classes -and $_.DriverDate -lt $limit } | Sort-Object DriverDate | Group-Object InfName)
        foreach ($group in $old) {
            $driver = $group.Group[0]
            Add-Finding -Id 'drivers.old' -Level low -Title (T "Driver from $($driver.DriverDate.Year): $($driver.DeviceName)" "Treiber von $($driver.DriverDate.Year): $($driver.DeviceName)") -Detail "$($driver.DriverProviderName) $($driver.DriverVersion)" `
                -Advice (T 'Old is not broken. If the device makes trouble, look for a newer driver on the website of the PC or device maker.' 'Alt heißt nicht kaputt. Falls das Gerät Probleme macht, beim Hersteller des PCs oder Geräts nach einem neueren Treiber sehen.')
        }
    }
    Invoke-Check (T 'Devices with errors' 'Geräte mit Fehlern') {
        # 22: switched off by the user, 45: not plugged in
        foreach ($device in Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -notin 0, 22, 45 }) {
            $name = if ($device.Name) { $device.Name } else { T 'unknown device' 'unbekanntes Gerät' }
            Add-Finding -Id 'drivers.error' -Level medium -Title (T "Device does not work: $name" "Gerät funktioniert nicht: $name") -Detail "$(Get-DeviceProblem $device.ConfigManagerErrorCode), $($device.DeviceID)" -Advice 'devmgmt.msc'
        }
    }
    Invoke-Check (T 'Old driver packages' 'Alte Treiberpakete') -NeedsAdmin {
        $packages = @(Get-WindowsDriver -Online | ForEach-Object {
                [pscustomobject]@{ Name = $_.Driver; Inf = (Split-Path $_.OriginalFileName -Leaf); Provider = $_.ProviderName; Class = $_.ClassName; Version = $_.Version; Date = $_.Date; Folder = (Split-Path $_.OriginalFileName) }
            })
        foreach ($package in Select-SupersededDriver -Packages $packages -InUse $script:DriversInUse) {
            $size = if (Test-Path -LiteralPath $package.Folder) { Get-FolderSize $package.Folder } else { 0 }
            Add-Finding -Id 'drivers.superseded' -Level low -Title (T "Replaced driver package: $($package.Inf)" "Abgelöstes Treiberpaket: $($package.Inf)") -Detail "$($package.Name), $($package.Provider) $($package.Version)" -Bytes $size `
                -Fix @{ Kind = 'driver'; Name = $package.Name }
        }
    }
}

function Get-DeviceProblem {
    param([int]$Code)
    $text = switch ($Code) {
        10 { T 'cannot start' 'kann nicht starten' }
        28 { T 'no driver installed' 'kein Treiber installiert' }
        31 { T 'the driver cannot be loaded' 'der Treiber lässt sich nicht laden' }
        43 { T 'reported an error and was stopped' 'hat einen Fehler gemeldet und wurde angehalten' }
        51 { T 'waits for another device' 'wartet auf ein anderes Gerät' }
        52 { T 'the driver is not signed' 'der Treiber ist nicht signiert' }
    }
    if ($text) { "Code $Code ($text)" } else { "Code $Code" }
}

function Select-SupersededDriver {
    # Of several versions of the same package, all but the newest, and never one that a device uses.
    param([object[]]$Packages, [string[]]$InUse)
    # Without knowing what is in use there is nothing to offer
    if (-not $InUse) { return }
    foreach ($group in $Packages | Group-Object Inf, Provider, Class | Where-Object Count -GT 1) {
        $sorted = @($group.Group | Sort-Object { [version]$_.Version }, Date -Descending)
        $sorted | Select-Object -Skip 1 | Where-Object { $InUse -notcontains $_.Name }
    }
}

function Get-StartInventory {
    Start-Area (T 'Autostart and PATH' 'Autostart und PATH')
    Invoke-Check 'Autostart' {
        $keys = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        $count = 0
        foreach ($path in $keys | Where-Object { Test-Path $_ }) {
            $key = Get-Item -LiteralPath $path
            foreach ($name in $key.GetValueNames() | Where-Object { $_ }) {
                $count++
                $command = [string]$key.GetValue($name)
                $target = Get-CommandTarget $command
                if (-not $target -or -not (Test-MissingPath $target)) { continue }
                Add-Finding -Id 'start.orphan' -Level low -Title (T "Autostart entry without a program: $name" "Autostart-Eintrag ohne Programm: $name") -Detail "$path, $target" -Fix @{ Kind = 'autostart'; Key = $path; Name = $name }
            }
        }
        Write-Fact (T 'Autostart entries' 'Autostart-Einträge') $count
    }
    Invoke-Check 'PATH' {
        $user = Get-UserPath
        $system = @([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ })
        $remove = @(Select-UselessPathEntry -User $user.Entries -System $system)
        Write-Fact 'PATH' (T "$($system.Count) entries for everyone, $($user.Entries.Count) for you" "$($system.Count) Einträge für alle, $($user.Entries.Count) für dich")
        if ($remove.Count -gt 0) {
            Add-Finding -Id 'start.path' -Level low -Title (T "$($remove.Count) useless entries in your PATH" "$($remove.Count) nutzlose Einträge in deinem PATH") -Detail ($remove -join '; ') -Fix @{ Kind = 'path'; Remove = $remove }
        }
    }
}

function Get-UserPath {
    # Unexpanded, so that entries like %USERPROFILE%\bin stay as they are
    $key = Get-Item 'HKCU:\Environment'
    $value = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $kind = if ($key.GetValueNames() -contains 'Path') { $key.GetValueKind('Path') } else { 'ExpandString' }
    [pscustomobject]@{ Value = $value; Kind = $kind; Entries = @($value -split ';' | Where-Object { $_ }) }
}

function Select-UselessPathEntry {
    # Folders that no longer exist, and entries that come a second time
    param([string[]]$User, [string[]]$System)
    $normal = { param($entry) [Environment]::ExpandEnvironmentVariables($entry).Trim().TrimEnd('\').ToLowerInvariant() }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($entry in $System) { [void]$seen.Add((& $normal $entry)) }
    foreach ($entry in $User) {
        if (-not $seen.Add((& $normal $entry)) -or (Test-MissingPath $entry)) { $entry }
    }
}

function Get-StorageInventory {
    Start-Area (T 'Storage' 'Speicherplatz')
    Invoke-Check (T 'Free space' 'Freier Platz') {
        foreach ($volume in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object Size) {
            Write-Fact (T "Drive $($volume.DeviceID)" "Laufwerk $($volume.DeviceID)") (T "$(Format-Size $volume.FreeSpace) of $(Format-Size $volume.Size) free" "$(Format-Size $volume.FreeSpace) von $(Format-Size $volume.Size) frei")
            if ($volume.FreeSpace / $volume.Size -lt 0.1) { Add-Finding -Id 'storage.full' -Level medium -Title (T "Drive $($volume.DeviceID) is almost full" "Laufwerk $($volume.DeviceID) ist fast voll") -Detail (Format-Size $volume.FreeSpace) }
        }
    }
    foreach ($cache in Get-CacheList) {
        if (-not (Test-Path -LiteralPath $cache.Path) -or ($cache.NeedsAdmin -and -not $script:IsAdmin)) { continue }
        Invoke-Check $cache.Name {
            $bytes = Get-FolderSize -Path $cache.Path -OlderThan $cache.OlderThan
            if ($bytes -lt 50MB) { return }
            # A folder that was moved elsewhere with a link is only reported
            $fix = if (-not (Test-Link (Get-Item -LiteralPath $cache.Path -Force))) { @{ Kind = 'cache'; Path = $cache.Path; OlderThan = $cache.OlderThan } }
            Add-Finding -Id 'storage.cache' -Level low -Title $cache.Name -Detail $cache.Path -Bytes $bytes -Fix $fix
        }
    }
    Invoke-Check 'VS Code' {
        foreach ($folder in Get-UnusedExtensionFolder -Root (Join-Path $env:USERPROFILE '.vscode\extensions') -Profiles (Join-Path $env:APPDATA 'Code\User\profiles')) {
            Add-Finding -Id 'storage.extension' -Level low -Title (T "VS Code no longer uses this extension folder: $($folder.Name)" "VS Code nutzt diesen Erweiterungsordner nicht mehr: $($folder.Name)") -Detail $folder.FullName -Bytes (Get-FolderSize $folder.FullName) -Fix @{ Kind = 'extension'; Path = $folder.FullName }
        }
    }
    Invoke-Check 'Steam' {
        foreach ($folder in Get-SteamDownload) {
            $bytes = Get-FolderSize $folder.FullName
            if ($bytes -lt 50MB) { continue }
            Add-Finding -Id 'storage.steam' -Level low -Title (T "Unfinished Steam download (app $($folder.Name))" "Unfertiger Steam-Download (App $($folder.Name))") -Detail $folder.FullName -Bytes $bytes -Advice (T 'Only useful if you do not want the download any more. Steam starts it again from the beginning.' 'Nur sinnvoll, wenn du den Download nicht mehr willst. Steam beginnt ihn sonst von vorn.') -Fix @{ Kind = 'steam'; Path = $folder.FullName }
        }
    }
    Invoke-Check (T 'Virtual disks' 'Virtuelle Festplatten') {
        foreach ($disk in Get-VirtualDiskFile) {
            if ($disk.Length -lt 5GB) { continue }
            Add-Finding -Id 'storage.vhdx' -Level low -Title (T "Large virtual disk: $($disk.Name)" "Große virtuelle Festplatte: $($disk.Name)") -Detail "$($disk.FullName), $(Format-Size $disk.Length)" -Advice (T 'Belongs to WSL or Docker. Clean up inside first, for example with docker system prune. The file itself only shrinks with "compact vdisk" in diskpart.' 'Gehört zu WSL oder Docker. Zuerst innen aufräumen, zum Beispiel mit docker system prune. Die Datei selbst wird erst mit "compact vdisk" in diskpart kleiner.')
        }
    }
    Invoke-Check 'Downloads' {
        foreach ($group in Get-RepeatedDownload -Path (Join-Path $env:USERPROFILE 'Downloads')) {
            Add-Finding -Id 'storage.downloads' -Level low -Title (T "Downloaded more than once: $($group.Name)" "Mehrfach heruntergeladen: $($group.Name)") -Detail "$($group.Files -join ', '), $(Format-Size $group.Bytes)" -Advice (T 'Your folder, your decision. This script never deletes anything in it.' 'Dein Ordner, deine Entscheidung. Dieses Skript löscht darin nie etwas.')
        }
    }
    Invoke-Check (T 'Recycle Bin' 'Papierkorb') {
        $bytes = Get-RecycleBinSize
        if ($bytes -ge 50MB) { Add-Finding -Id 'storage.recyclebin' -Level low -Title (T 'Your Recycle Bin' 'Dein Papierkorb') -Bytes $bytes -Fix @{ Kind = 'recyclebin' } }
    }
}

function Get-CacheList {
    $always = [datetime]::MaxValue
    $yesterday = (Get-Date).AddDays(-1)
    $list = @(
        @('npm', "$env:LOCALAPPDATA\npm-cache"),
        @('pip', "$env:LOCALAPPDATA\pip\Cache"),
        @('uv', "$env:LOCALAPPDATA\uv\cache"),
        @('Yarn', "$env:LOCALAPPDATA\Yarn\Cache"),
        @('NuGet', "$env:LOCALAPPDATA\NuGet\v3-cache"),
        @('NVIDIA DirectX', "$env:LOCALAPPDATA\NVIDIA\DXCache"),
        @('NVIDIA OpenGL', "$env:LOCALAPPDATA\NVIDIA\GLCache"),
        @('AMD DirectX', "$env:LOCALAPPDATA\AMD\DxCache"),
        @('DirectX', "$env:LOCALAPPDATA\D3DSCache"),
        @('VS Code', "$env:APPDATA\Code\CachedData"),
        @((T 'VS Code extension files' 'VS Code Erweiterungsdateien'), "$env:APPDATA\Code\CachedExtensionVSIXs")
    )
    foreach ($entry in $list) { [pscustomobject]@{ Name = "Cache: $($entry[0])"; Path = $entry[1]; OlderThan = $always; NeedsAdmin = $false } }
    # Installers and running programs still need fresh files
    [pscustomobject]@{ Name = (T 'Temporary files older than a day' 'Temporäre Dateien, älter als ein Tag'); Path = (Get-Item -LiteralPath $env:TEMP).FullName; OlderThan = $yesterday; NeedsAdmin = $false }
    [pscustomobject]@{ Name = (T 'Downloaded Windows updates' 'Heruntergeladene Windows-Updates'); Path = "$env:SystemRoot\SoftwareDistribution\Download"; OlderThan = $yesterday; NeedsAdmin = $true }
}

function Get-UnusedExtensionFolder {
    # VS Code writes down which folders each profile uses. Without that list nothing is reported.
    param([string]$Root, [string]$Profiles)
    $main = Join-Path $Root 'extensions.json'
    if (-not (Test-Path -LiteralPath $main)) { return }
    $lists = @($main) + @(Get-ChildItem -Path (Join-Path $Profiles '*\extensions.json') -ErrorAction SilentlyContinue | ForEach-Object FullName)
    $used = foreach ($list in $lists) {
        # The parentheses take the list apart in PowerShell 5.1 as well
        foreach ($extension in (Get-Content -LiteralPath $list -Raw -Encoding UTF8 | ConvertFrom-Json)) {
            $extension.relativeLocation
            if ($extension.location.path) { Split-Path $extension.location.path -Leaf }
        }
    }
    if (-not $used) { return }
    $recent = (Get-Date).AddDays(-1)
    Get-ChildItem -LiteralPath $Root -Directory -Force | Where-Object {
        $_.Name -match '^\.[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$|^[^.]+\..+-\d+\.\d+\.\d+' -and $used -notcontains $_.Name -and $_.CreationTime -lt $recent -and -not (Test-Link $_)
    }
}

function Get-SteamDownload {
    # Only steamapps\downloading. Installed games are in steamapps\common, which this script never opens.
    $steam = Get-RegistryValue 'HKCU:\Software\Valve\Steam' 'SteamPath'
    if (-not $steam) { return }
    $libraries = @($steam -replace '/', '\')
    $file = Join-Path $libraries[0] 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $file) {
        $libraries += Select-String -LiteralPath $file -Pattern '"path"\s+"([^"]+)"' | ForEach-Object { $_.Matches[0].Groups[1].Value -replace '\\\\', '\' }
    }
    foreach ($library in $libraries | Sort-Object -Unique) {
        $folder = Join-Path $library 'steamapps\downloading'
        if (Test-Path -LiteralPath $folder) { Get-ChildItem -LiteralPath $folder -Directory | Where-Object { $_.Name -match '^\d+$' -and -not (Test-Link $_) } }
    }
}

function Get-VirtualDiskFile {
    $folders = @(Join-Path $env:LOCALAPPDATA 'Docker\wsl\disk')
    if (Test-Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss') {
        $folders += Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' | ForEach-Object { $_.GetValue('BasePath') } | Where-Object { $_ } | ForEach-Object { $_ -replace '^\\\\\?\\' }
    }
    foreach ($folder in $folders | Sort-Object -Unique) {
        if (Test-Path -LiteralPath $folder) { Get-ChildItem -LiteralPath $folder -Filter '*.vhdx' -File }
    }
}

function Get-RepeatedDownload {
    # Browsers add (1), (2) and so on if a file of that name is already there
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $files = @(Get-ChildItem -LiteralPath $Path -File)
    foreach ($group in $files | Group-Object { $_.Name -replace '\s*\(\d+\)(?=(\.[^.]+)?$)' } | Where-Object Count -GT 1) {
        $bytes = [long]($group.Group | Measure-Object Length -Sum).Sum
        if ($bytes -ge 100MB) { [pscustomobject]@{ Name = $group.Name; Files = @($group.Group | Sort-Object LastWriteTime | ForEach-Object Name); Bytes = $bytes } }
    }
}

function Get-RecycleBinSize {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sum = [long]0
    foreach ($drive in [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -eq 'Fixed' }) {
        $bin = Join-Path $drive.Name ('$Recycle.Bin\' + $sid)
        if (Test-Path -LiteralPath $bin) { $sum += Get-FolderSize $bin }
    }
    $sum
}

function Get-AppInventory {
    Start-Area (T 'Apps you may not need' 'Apps, die du vielleicht nicht brauchst')
    Invoke-Check (T 'Preinstalled apps' 'Vorinstallierte Apps') {
        # Windows runs fine without them. Whether you do is for you to say.
        $names = @{
            'Microsoft.BingNews' = 'News'; 'Microsoft.BingWeather' = 'Weather'; 'Microsoft.BingSearch' = 'Bing Search'
            'Microsoft.MicrosoftSolitaireCollection' = 'Solitaire'; 'Clipchamp.Clipchamp' = 'Clipchamp'; 'Microsoft.People' = 'People'
            'Microsoft.WindowsMaps' = 'Maps'; 'Microsoft.WindowsFeedbackHub' = 'Feedback Hub'; 'Microsoft.Windows.DevHome' = 'Dev Home'
            'Microsoft.Todos' = 'To Do'; 'Microsoft.MicrosoftOfficeHub' = 'Microsoft 365'; 'Microsoft.ZuneMusic' = 'Media Player'
            'Microsoft.ZuneVideo' = 'Movies & TV'; 'MicrosoftCorporationII.QuickAssist' = 'Quick Assist'
        }
        foreach ($package in Get-AppxPackage | Where-Object { $names.ContainsKey($_.Name) }) {
            Add-Finding -Id 'apps.optional' -Level low -Title "App: $($names[$package.Name])" -Detail "$($package.Name) $($package.Version)" -Advice (T 'Only remove what you do not use. Not every app can be installed again later.' 'Nur entfernen, was du nicht nutzt. Nicht jede App lässt sich später wieder installieren.') -Fix @{ Kind = 'app'; Package = $package.PackageFullName }
        }
    }
}

function Invoke-Inventory {
    $script:Findings.Clear()
    $script:Facts.Clear()
    $script:DriversInUse = @()
    Get-WindowsInventory
    Get-SecurityInventory
    Get-HardwareInventory
    Get-DriverInventory
    Get-StartInventory
    Get-StorageInventory
    Get-AppInventory

    $bytes = [long]($script:Findings | Where-Object Fix | Measure-Object Bytes -Sum).Sum
    $count = { param($level) @($script:Findings | Where-Object Level -EQ $level).Count }
    Write-Host ''
    Write-Host (T 'Summary' 'Zusammenfassung') -ForegroundColor Cyan
    foreach ($level in 'high', 'medium', 'low', 'unknown') { Write-Host ('  {0,-14} {1}' -f (Get-LevelName $level), (& $count $level)) }
    if ($bytes -gt 0) { Write-Host ('  {0,-14} {1}' -f (T 'Can be freed' 'Freizumachen'), (Format-Size $bytes)) }
}

# ---------------------------------------------------------------------
# Changes: each one only after its own confirmation
# ---------------------------------------------------------------------

function Read-Answer {
    # yes, no or quit. Anything unclear is a no.
    param([string]$Question)
    $answer = Read-Host ('  {0} {1}' -f $Question, (T '[y = yes, Enter = no, q = stop]' '[j = ja, Enter = nein, q = aufhören]'))
    if ($answer -match '^\s*(y|yes|j|ja)\s*$') { 'yes' } elseif ($answer -match '^\s*q\s*$') { 'quit' } else { 'no' }
}

function Write-Change {
    # Goes to the file at once, so that nothing is lost if the window is closed.
    param([string]$Text)
    $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Text
    $script:Changes.Add($line)
    if (-not (Test-Path -LiteralPath $ReportDir)) { [void](New-Item -ItemType Directory -Path $ReportDir) }
    Add-Content -LiteralPath (Join-Path $ReportDir 'Changes.log') -Value $line -Encoding UTF8
}

function Get-FixDescription {
    param([hashtable]$Fix)
    switch ($Fix.Kind) {
        'autostart' { "Remove-ItemProperty -LiteralPath '$($Fix.Key)' -Name '$($Fix.Name)'" }
        'path' { T "Remove these entries from your PATH: $($Fix.Remove -join '; ')" "Diese Einträge aus deinem PATH entfernen: $($Fix.Remove -join '; ')" }
        'driver' { T "Save the package, then: pnputil /delete-driver $($Fix.Name)" "Paket sichern, dann: pnputil /delete-driver $($Fix.Name)" }
        'app' { "Remove-AppxPackage -Package $($Fix.Package)" }
        'recyclebin' { 'Clear-RecycleBin -Force' }
        'extension' { T "Delete the folder $($Fix.Path)" "Den Ordner $($Fix.Path) löschen" }
        default { T "Delete the contents of $($Fix.Path)" "Den Inhalt von $($Fix.Path) löschen" }
    }
}

function Test-DeletionTarget {
    # Last look before something is deleted: only the places this script is meant to clean.
    param([string]$Kind, [string]$Path)
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $full -PathType Container) -or (Test-Link (Get-Item -LiteralPath $full -Force))) { return $false }
    switch ($Kind) {
        'cache' { @(Get-CacheList | ForEach-Object { [IO.Path]::GetFullPath($_.Path).TrimEnd('\') }) -contains $full }
        'extension' { (Split-Path $full) -eq (Join-Path $env:USERPROFILE '.vscode\extensions') }
        'steam' { $full -match '\\steamapps\\downloading\\\d+$' }
        default { $false }
    }
}

function Invoke-Fix {
    # Returns what was done as text, or throws. Never reports more than what really happened.
    param([Parameter(Mandatory)][hashtable]$Fix)
    if ($Fix.Kind -in 'cache', 'extension', 'steam' -and -not (Test-DeletionTarget -Kind $Fix.Kind -Path $Fix.Path)) { throw (T "Not one of the folders this script may clean: $($Fix.Path)" "Kein Ordner, den dieses Skript aufräumen darf: $($Fix.Path)") }
    switch ($Fix.Kind) {
        'autostart' {
            $old = [string](Get-Item -LiteralPath $Fix.Key).GetValue($Fix.Name, '', 'DoNotExpandEnvironmentNames')
            Remove-ItemProperty -LiteralPath $Fix.Key -Name $Fix.Name
            T "Removed autostart entry $($Fix.Key)\$($Fix.Name). It was: $old" "Autostart-Eintrag $($Fix.Key)\$($Fix.Name) entfernt. Er lautete: $old"
        }
        'path' {
            $path = Get-UserPath
            $left = New-Object System.Collections.Generic.List[string]
            $left.AddRange([string[]]$path.Entries)
            # From the back, because of two equal entries the first one stays
            foreach ($entry in $Fix.Remove) { $index = $left.LastIndexOf($entry); if ($index -ge 0) { $left.RemoveAt($index) } }
            Set-UserPath -Value ($left -join ';') -Kind $path.Kind
            T "Cleaned your PATH. It was: $($path.Value)" "Deinen PATH bereinigt. Er lautete: $($path.Value)"
        }
        'driver' {
            if ($Fix.Name -notmatch '^oem\d+\.inf$') { throw $Fix.Name }
            $backup = Join-Path $ReportDir ('Drivers\' + $Fix.Name)
            [void](New-Item -ItemType Directory -Path $backup -Force)
            $output = & pnputil.exe /export-driver $Fix.Name $backup
            if ($LASTEXITCODE -ne 0) { throw ($output -join ' ') }
            # Without /force, so that Windows refuses if a device still uses the package
            $output = & pnputil.exe /delete-driver $Fix.Name
            if ($LASTEXITCODE -ne 0) { throw ($output -join ' ') }
            T "Removed driver package $($Fix.Name). Saved in: $backup" "Treiberpaket $($Fix.Name) entfernt. Gesichert in: $backup"
        }
        'app' {
            Remove-AppxPackage -Package $Fix.Package
            T "Removed app $($Fix.Package)" "App $($Fix.Package) entfernt"
        }
        'recyclebin' {
            $before = Get-RecycleBinSize
            Clear-RecycleBin -Force
            T "Emptied the Recycle Bin, $(Format-Size ($before - (Get-RecycleBinSize)))" "Papierkorb geleert, $(Format-Size ($before - (Get-RecycleBinSize)))"
        }
        'extension' {
            if (Get-Process -Name Code -ErrorAction SilentlyContinue) { throw (T 'Close VS Code first.' 'Zuerst VS Code schließen.') }
            $freed = Clear-Folder $Fix.Path
            [IO.Directory]::Delete($Fix.Path)
            T "Deleted $($Fix.Path), $(Format-Size $freed)" "$($Fix.Path) gelöscht, $(Format-Size $freed)"
        }
        'steam' {
            if (Get-Process -Name steam -ErrorAction SilentlyContinue) { throw (T 'Close Steam first.' 'Zuerst Steam schließen.') }
            $freed = Clear-Folder $Fix.Path
            T "Emptied $($Fix.Path), $(Format-Size $freed)" "$($Fix.Path) geleert, $(Format-Size $freed)"
        }
        'cache' {
            if ($Fix.Path -like "$env:SystemRoot\*" -and (Test-PendingRestart)) { throw (T 'Restart Windows first, updates are being installed.' 'Zuerst Windows neu starten, es werden gerade Updates installiert.') }
            $freed = Clear-Folder -Path $Fix.Path -OlderThan $Fix.OlderThan
            T "Emptied $($Fix.Path), $(Format-Size $freed)" "$($Fix.Path) geleert, $(Format-Size $freed)"
        }
        default { throw "Unknown: $($Fix.Kind)" }
    }
}

function Set-UserPath {
    param([string]$Value, $Kind)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try { $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]$Kind) } finally { $key.Close() }
    # Setting any variable tells the running programs that the environment has changed
    [Environment]::SetEnvironmentVariable('WinSystemAudit', $null, 'User')
}

function New-RestorePoint {
    # True if it is fine to go on.
    if (-not $script:IsAdmin -or -not (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue)) {
        Write-Host (T '  A restore point needs Windows PowerShell started as administrator.' '  Ein Wiederherstellungspunkt braucht eine als Administrator gestartete Windows PowerShell.') -ForegroundColor Yellow
        return $true
    }
    $answer = Read-Answer (T 'Create a restore point first? It covers settings and drivers, not deleted files.' 'Zuerst einen Wiederherstellungspunkt anlegen? Er umfasst Einstellungen und Treiber, nicht gelöschte Dateien.')
    if ($answer -eq 'quit') { return $false }
    if ($answer -eq 'no') { return $true }
    try {
        # Windows allows one a day. If there already is one, it only warns.
        Checkpoint-Computer -Description 'WinSystemAudit' -RestorePointType MODIFY_SETTINGS -WarningVariable warned -WarningAction SilentlyContinue
        if ($warned) { throw [string]$warned[0] }
        Write-Change (T 'Created a restore point' 'Wiederherstellungspunkt angelegt')
        return $true
    }
    catch {
        Write-Host "  $($_.Exception.Message)" -ForegroundColor Yellow
        return (Read-Answer (T 'No restore point was created. Go on without one?' 'Es wurde kein Wiederherstellungspunkt angelegt. Ohne weitermachen?')) -eq 'yes'
    }
}

function Start-Fixing {
    $open = @($script:Findings | Where-Object Fix)
    if ($open.Count -eq 0) {
        Write-Host (T '  Nothing to do. Run the inventory first (1).' '  Nichts zu tun. Zuerst die Inventur ausführen (1).')
        return
    }
    if (-not (New-RestorePoint)) { return }
    foreach ($finding in $open) {
        Write-Host ''
        Write-Host ('  {0}{1}' -f $finding.Title, $(if ($finding.Bytes) { ', ' + (Format-Size $finding.Bytes) })) -ForegroundColor White
        Write-Host "  $(Get-FixDescription $finding.Fix)" -ForegroundColor DarkGray
        if ($finding.Advice) { Write-Host "  $($finding.Advice)" -ForegroundColor DarkGray }
        $answer = Read-Answer (T 'Do it?' 'Ausführen?')
        if ($answer -eq 'quit') { break }
        if ($answer -eq 'no') { continue }
        try {
            $done = Invoke-Fix $finding.Fix
            Write-Change $done
            Write-Host "  $done" -ForegroundColor Green
            $finding.Fix = $null
        }
        catch { Write-Host "  $(T 'Not done:' 'Nicht ausgeführt:') $($_.Exception.Message)" -ForegroundColor Red }
    }
    if ($script:Changes.Count -gt 0) { Write-Host "`n  $(T 'Everything that was changed is in' 'Alle Änderungen stehen in') $(Join-Path $ReportDir 'Changes.log')" }
}

# ---------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------

function Hide-UserName {
    # So that a report can be shared: the user folder and the user name are replaced.
    param([string]$Text)
    if (-not $Text) { return $Text }
    $hidden = $Text -replace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%'
    $hidden -replace ('(?i)(\\Users\\)' + [regex]::Escape((Split-Path $env:USERPROFILE -Leaf)) + '(?=\\|$|;|,)'), '$1...'
}

function ConvertTo-ReportData {
    [ordered]@{
        tool = 'WinSystemAudit'
        version = $script:Version
        created = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
        administrator = $script:IsAdmin
        facts = @($script:Facts | ForEach-Object { [ordered]@{ area = $_.Area; name = $_.Name; value = (Hide-UserName $_.Value) } })
        findings = @($script:Findings | ForEach-Object {
                [ordered]@{
                    id = $_.Id; area = $_.Area; level = $_.Level; title = (Hide-UserName $_.Title); detail = (Hide-UserName $_.Detail); advice = (Hide-UserName $_.Advice)
                    bytes = $_.Bytes; change = $(if ($_.Fix) { Hide-UserName (Get-FixDescription $_.Fix) } else { $null })
                }
            })
        changes = @($script:Changes | ForEach-Object { Hide-UserName $_ })
    }
}

function ConvertTo-MarkdownReport {
    param($Data)
    $cell = { param($text) ([string]$text) -replace '\|', '\|' -replace '\r?\n', ' ' }
    "# WinSystemAudit $($Data.version)"
    ''
    "$($Data.created), $(if ($Data.administrator) { T 'with administrator rights' 'mit Administratorrechten' } else { T 'without administrator rights' 'ohne Administratorrechte' })"
    foreach ($area in @(@($Data.facts) + @($Data.findings) | ForEach-Object { $_.area } | Select-Object -Unique)) {
        ''
        "## $area"
        $facts = @($Data.facts | Where-Object { $_.area -eq $area })
        if ($facts) { ''; foreach ($fact in $facts) { "- $($fact.name): $($fact.value)" } }
        $findings = @($Data.findings | Where-Object { $_.area -eq $area })
        if ($findings) {
            ''
            "| $(T 'Level' 'Stufe') | $(T 'Finding' 'Befund') | $(T 'Size' 'Größe') | $(T 'Detail' 'Einzelheiten') | $(T 'What to do' 'Was tun') |"
            '|---|---|---:|---|---|'
            foreach ($finding in $findings) {
                "| $(Get-LevelName $finding.level) | $(& $cell $finding.title) | $(if ($finding.bytes) { Format-Size $finding.bytes }) | $(& $cell $finding.detail) | $(& $cell $finding.advice) |"
            }
        }
    }
    if ($Data.changes) { ''; "## $(T 'Changes' 'Änderungen')"; ''; foreach ($change in $Data.changes) { "- $change" } }
}

function Save-Report {
    if ($script:Facts.Count -eq 0) { Write-Host (T '  Run the inventory first (1).' '  Zuerst die Inventur ausführen (1).'); return }
    if (-not (Test-Path -LiteralPath $ReportDir)) { [void](New-Item -ItemType Directory -Path $ReportDir) }
    $data = ConvertTo-ReportData
    $name = Join-Path $ReportDir ('Report_{0}' -f (Get-Date -Format 'yyyy-MM-dd_HHmmss'))
    if ($Format -contains 'Markdown') { ConvertTo-MarkdownReport $data | Set-Content -LiteralPath "$name.md" -Encoding UTF8; Write-Host "  $name.md" -ForegroundColor Green }
    if ($Format -contains 'Json') { ConvertTo-Json $data -Depth 5 | Set-Content -LiteralPath "$name.json" -Encoding UTF8; Write-Host "  $name.json" -ForegroundColor Green }
}

# ---------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------

function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host "WinSystemAudit $script:Version" -ForegroundColor Cyan
        if (-not $script:IsAdmin) { Write-Host (T '  Without administrator rights a few checks are skipped.' '  Ohne Administratorrechte entfallen einige Prüfungen.') -ForegroundColor Yellow }
        Write-Host (T '  1  Inventory (only reads)' '  1  Inventur (liest nur)')
        Write-Host (T '  2  Go through the possible changes, one by one' '  2  Mögliche Änderungen einzeln durchgehen')
        Write-Host (T '  3  Save the report' '  3  Bericht speichern')
        Write-Host (T '  4  Exit' '  4  Beenden')
        switch (Read-Host (T '  Your choice' '  Deine Wahl')) {
            '1' { Invoke-Inventory }
            '2' { Start-Fixing }
            '3' { Save-Report }
            '4' { return }
        }
    }
}

# Loaded with a dot (as the tests do), the script only defines its functions.
if ($MyInvocation.InvocationName -ne '.') {
    if ($ReportOnly) { Invoke-Inventory; Write-Host ''; Save-Report }
    else { Show-Menu }
}
