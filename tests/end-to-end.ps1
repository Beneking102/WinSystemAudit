# Makes real changes, so it only runs on a machine that is thrown away afterwards.
#
# Prepares the leftovers that collect on every computer, takes the inventory,
# says yes to every change and then looks whether exactly that has happened.
param([string]$ReportDir = 'report-changes')

$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'Only for the CI.' }

function Assert-That([string]$What, [bool]$Holds) {
    if (-not $Holds) { throw "Wrong: $What" }
    Write-Host "ok: $What"
}

# A program that was removed without its autostart entry, next to one that works
$run = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if (-not (Test-Path $run)) { [void](New-Item $run -Force) }
[void](New-ItemProperty $run -Name 'Example Updater' -Value 'C:\Program Files\Example App\updater.exe /background' -Force)
[void](New-ItemProperty $run -Name 'Editor' -Value "$env:SystemRoot\notepad.exe /x" -Force)

# Folders in the PATH that are gone, one that is there twice and one with a variable
$environment = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$environment.SetValue('Path', '%USERPROFILE%\AppData\Local;C:\Python27\Scripts;C:\Program Files (x86)\Example App\bin;%SystemRoot%', 'ExpandString')
$environment.Close()

# Caches that fill up by installing things
$env:npm_config_cache = Join-Path $env:LOCALAPPDATA 'npm-cache'
npm cache add next@16 typescript@5 @img/sharp-win32-x64 | Out-Null
npm cache add @next/swc-win32-x64-msvc electron-to-chromium | Out-Null
pip download --quiet --no-deps --dest (Join-Path $env:TEMP 'wheels') numpy scipy pandas

# Something in the Recycle Bin
$file = Join-Path $env:USERPROFILE 'old-video.mp4'
$stream = [IO.File]::Create($file); $stream.SetLength(120MB); $stream.Close()
Add-Type -AssemblyName Microsoft.VisualBasic
[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($file, 'OnlyErrorDialogs', 'SendToRecycleBin')

. (Join-Path $PSScriptRoot '..\WinSystemAudit.ps1') -Language en -ReportDir $ReportDir -Format Markdown, Json
Invoke-Inventory
Save-Report

$offered = @($script:Findings | Where-Object Fix | ForEach-Object { $_.Fix.Kind })
Write-Host "Offered: $($offered -join ', ')"
foreach ($kind in 'autostart', 'path', 'cache', 'recyclebin') { Assert-That "$kind is offered" ($offered -contains $kind) }
Assert-That 'one autostart entry is offered' (@($offered -eq 'autostart').Count -eq 1)

$fresh = Join-Path $env:TEMP 'fresh.txt'
Set-Content $fresh 'needed'
$cache = Join-Path $env:LOCALAPPDATA 'npm-cache'
$before = Get-FolderSize $cache

function Read-Answer { 'yes' }
Start-Fixing

$values = (Get-Item $run).GetValueNames()
Assert-That 'the orphaned autostart entry is gone' ($values -notcontains 'Example Updater')
Assert-That 'the other autostart entries are still there' ($values -contains 'Editor')
Assert-That 'the PATH keeps its variable' ((Get-UserPath).Value -eq '%USERPROFILE%\AppData\Local')
Assert-That 'the PATH keeps its type' ([string](Get-UserPath).Kind -eq 'ExpandString')
Assert-That 'the npm cache was full and is empty' ($before -gt 50MB -and (Get-FolderSize $cache) -lt 1MB)
Assert-That 'fresh temporary files are still there' (Test-Path $fresh)
Assert-That 'the Recycle Bin is empty' ((Get-RecycleBinSize) -lt 1MB)
$log = Get-Content (Join-Path $ReportDir 'Changes.log')
Assert-That 'the log has the old autostart value' ([bool]($log -match 'updater\.exe /background'))
Assert-That 'the log has the old PATH' ([bool]($log -match 'Python27'))
Assert-That 'every offered change is in the log' (@($log).Count -ge $offered.Count)
$log
