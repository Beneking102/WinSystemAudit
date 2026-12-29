BeforeAll {
    # Loading with a dot only defines the functions
    . (Join-Path $PSScriptRoot '..\WinSystemAudit.ps1') -Language en -ReportDir (Join-Path $TestDrive 'report')
    Mock Write-Host { }
}

Describe 'Get-CommandTarget' {
    It 'finds the program in <Command>' -ForEach @(
        @{ Command = '"C:\Program Files\App\app.exe" --hidden'; Target = 'C:\Program Files\App\app.exe' }
        @{ Command = 'C:\Program Files\App\app.exe -x'; Target = 'C:\Program Files\App\app.exe' }
        @{ Command = 'C:\Tools\app.exe'; Target = 'C:\Tools\app.exe' }
        @{ Command = 'C:\Old.exe files\app.exe /tray'; Target = 'C:\Old.exe' }
    ) { Get-CommandTarget $Command | Should -Be $Target }

    It 'expands variables' { Get-CommandTarget '%SystemRoot%\system32\app.exe' | Should -Be "$env:SystemRoot\system32\app.exe" }

    It 'does not guess about <_>' -ForEach 'rundll32.exe shell32.dll,Start', 'app', '\\server\share\app.exe' {
        Get-CommandTarget $_ | Should -BeNullOrEmpty
    }
}

Describe 'Test-MissingPath' {
    It 'recognizes a missing folder on a fixed drive' { Test-MissingPath "$env:SystemDrive\does-not-exist-4711" | Should -BeTrue }
    It 'accepts existing folders' { Test-MissingPath '%SystemRoot%' | Should -BeFalse }
    It 'says nothing about <_>' -ForEach 'B:\tools', '\\server\share', '%NOT_SET_4711%\bin', 'relative\path' { Test-MissingPath $_ | Should -BeFalse }
}

Describe 'Select-UselessPathEntry' {
    It 'finds missing folders and repetitions, and keeps the first one' {
        $user = '%SystemRoot%', 'C:\does-not-exist-4711', "$env:SystemRoot\", 'B:\stick'
        Select-UselessPathEntry -User $user -System @() | Should -Be 'C:\does-not-exist-4711', "$env:SystemRoot\"
    }
    It 'finds what the PATH for everyone already has' {
        Select-UselessPathEntry -User $env:ProgramFiles -System "$env:ProgramFiles\" | Should -Be $env:ProgramFiles
    }
}

Describe 'Cleaning the PATH' {
    It 'leaves variables, order and type alone' {
        Mock Get-UserPath { [pscustomobject]@{ Value = '%USERPROFILE%\bin;C:\gone;C:\a;C:\a'; Kind = 'ExpandString'; Entries = '%USERPROFILE%\bin', 'C:\gone', 'C:\a', 'C:\a' } }
        Mock Set-UserPath { }
        Invoke-Fix @{ Kind = 'path'; Remove = 'C:\gone', 'C:\a' } | Should -BeLike '*%USERPROFILE%\bin;C:\gone;C:\a;C:\a'
        Should -Invoke Set-UserPath -Times 1 -Exactly -ParameterFilter { $Value -eq '%USERPROFILE%\bin;C:\a' -and $Kind -eq 'ExpandString' }
    }
    # Changes the real variable, so only on a machine that is thrown away afterwards
    It 'writes the value without expanding it' -Skip:(-not $env:CI) {
        $before = Get-UserPath
        try {
            Set-UserPath -Value '%USERPROFILE%\bin;C:\a' -Kind ExpandString
            $after = Get-UserPath
            $after.Value | Should -Be '%USERPROFILE%\bin;C:\a'
            [string]$after.Kind | Should -Be 'ExpandString'
        }
        finally { Set-UserPath -Value $before.Value -Kind $before.Kind }
    }
}

Describe 'Select-SupersededDriver' {
    BeforeAll {
        function New-Package($Name, $Version, $Inf = 'net.inf') { [pscustomobject]@{ Name = $Name; Inf = $Inf; Provider = 'Maker'; Class = 'Net'; Version = $Version; Date = [datetime]'2024-01-01' } }
        $packages = (New-Package 'oem1.inf' '9.0.0.0'), (New-Package 'oem2.inf' '10.0.0.0'), (New-Package 'oem3.inf' '2.0.0.0'), (New-Package 'oem4.inf' '1.0.0.0' 'other.inf')
    }
    It 'keeps the newest version, compared as a number' { (Select-SupersededDriver $packages -InUse 'oem9.inf').Name | Should -Be 'oem1.inf', 'oem3.inf' }
    It 'never offers a package that a device uses' { (Select-SupersededDriver $packages -InUse 'oem1.inf').Name | Should -Be 'oem3.inf' }
    It 'offers nothing if it does not know what is in use' { Select-SupersededDriver $packages -InUse @() | Should -BeNullOrEmpty }
}

Describe 'Removing drivers' {
    It 'never forces Windows' {
        $calls = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\WinSystemAudit.ps1'), [ref]$null, [ref]$null).FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -like 'pnputil*' }, $true)
        $calls.Count | Should -Be 2
        $calls | ForEach-Object { $_.Extent.Text | Should -Not -Match '/force|/uninstall' }
    }
    It 'accepts only names of driver packages' { { Invoke-Fix @{ Kind = 'driver'; Name = '..\x.inf' } } | Should -Throw }
}

Describe 'Microcode' {
    It '<Name> with 0x<Text> is outdated: <Expected>' -ForEach @(
        @{ Name = '13th Gen Intel(R) Core(TM) i9-13900K'; Id = 'Intel64 Family 6 Model 183 Stepping 1'; Revision = 0x129; Text = '129'; Expected = $true }
        @{ Name = '13th Gen Intel(R) Core(TM) i9-13900K'; Id = 'Intel64 Family 6 Model 183 Stepping 1'; Revision = 0x12F; Text = '12F'; Expected = $false }
        @{ Name = '13th Gen Intel(R) Core(TM) i9-13980HX'; Id = 'Intel64 Family 6 Model 183 Stepping 1'; Revision = 0x100; Text = '100'; Expected = $false }
        @{ Name = '13th Gen Intel(R) Core(TM) i3-13100'; Id = 'Intel64 Family 6 Model 151 Stepping 5'; Revision = 0x3A; Text = '3A'; Expected = $false }
    ) { Test-MicrocodeOutdated -Identifier $Id -Name $Name -Revision $Revision | Should -Be $Expected }

    It 'reads both layouts' {
        Get-MicrocodeRevision (0x2F, 1, 0, 0) | Should -Be 0x12F
        Get-MicrocodeRevision (0, 0, 0, 0, 0x2F, 1, 0, 0) | Should -Be 0x12F
    }
}

Describe 'Get-WindowsSupportEnd' {
    It 'knows that Enterprise gets updates for longer' {
        Get-WindowsSupportEnd 26100 'Professional' | Should -Be ([datetime]'2026-10-13')
        Get-WindowsSupportEnd 26100 'Enterprise' | Should -Be ([datetime]'2027-10-12')
    }
    It 'does not judge what it does not know' {
        Get-WindowsSupportEnd 99999 'Core' | Should -BeNullOrEmpty
        Get-WindowsSupportEnd 19044 'EnterpriseS' | Should -BeNullOrEmpty
    }
}

Describe 'Folders' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid())
        $outside = Join-Path $TestDrive ([guid]::NewGuid())
        [void](New-Item -ItemType Directory "$root\deep\deeper", $outside)
        [IO.File]::WriteAllBytes("$root\deep\deeper\a.bin", (New-Object byte[] 1000))
        [IO.File]::WriteAllBytes("$root\b.bin", (New-Object byte[] 500))
        [IO.File]::WriteAllBytes("$outside\keep.bin", (New-Object byte[] 9000))
        [void](New-Item -ItemType Junction -Path "$root\link" -Target $outside)
    }
    It 'does not count what a link points to' { Get-FolderSize $root | Should -Be 1500 }
    It 'empties the folder, but not through a link' {
        Clear-Folder $root | Should -Be 1500
        Test-Path "$root\deep" | Should -BeFalse
        Test-Path "$outside\keep.bin" | Should -BeTrue
    }
    It 'reports only what is really gone' {
        $open = [IO.File]::Open("$root\b.bin", 'Open', 'Read', 'None')
        try { Clear-Folder $root | Should -Be 1000 } finally { $open.Close() }
        Test-Path "$root\b.bin" | Should -BeTrue
    }
    It 'leaves fresh files alone' {
        $old = (Get-Date).AddDays(-9)
        [IO.File]::SetLastWriteTime("$root\b.bin", $old)
        Clear-Folder $root -OlderThan (Get-Date).AddDays(-1) | Should -Be 0
        [IO.File]::SetCreationTime("$root\b.bin", $old)
        Get-FolderSize $root -OlderThan (Get-Date).AddDays(-1) | Should -Be 500
        Clear-Folder $root -OlderThan (Get-Date).AddDays(-1) | Should -Be 500
        Test-Path "$root\deep\deeper\a.bin" | Should -BeTrue
    }
}

Describe 'Test-DeletionTarget' {
    It 'refuses <Kind> for <Path>' -ForEach @(
        @{ Kind = 'cache'; Path = $env:USERPROFILE }
        @{ Kind = 'cache'; Path = "$env:LOCALAPPDATA\npm-cache\..\.." }
        @{ Kind = 'extension'; Path = $env:USERPROFILE }
        @{ Kind = 'steam'; Path = "$env:ProgramFiles" }
        @{ Kind = 'other'; Path = $env:TEMP }
    ) { Test-DeletionTarget -Kind $Kind -Path $Path | Should -BeFalse }

    It 'accepts the folder for temporary files' { Test-DeletionTarget -Kind cache -Path $env:TEMP | Should -BeTrue }
    It 'accepts Steam downloads, but no games' {
        [void](New-Item -ItemType Directory "$TestDrive\steamapps\downloading\440", "$TestDrive\steamapps\common\Game")
        Test-DeletionTarget -Kind steam -Path "$TestDrive\steamapps\downloading\440" | Should -BeTrue
        Test-DeletionTarget -Kind steam -Path "$TestDrive\steamapps\downloading\440\..\..\common\Game" | Should -BeFalse
        Test-DeletionTarget -Kind steam -Path "$TestDrive\steamapps\common\Game" | Should -BeFalse
    }
    It 'stops a change before anything is deleted' {
        Mock Clear-Folder { }
        { Invoke-Fix @{ Kind = 'cache'; Path = $env:USERPROFILE; OlderThan = [datetime]::MaxValue } } | Should -Throw
        Should -Invoke Clear-Folder -Times 0
    }
}

Describe 'Get-UnusedExtensionFolder' {
    BeforeEach {
        $extensions = Join-Path $TestDrive ([guid]::NewGuid())
        $profiles = Join-Path $TestDrive ([guid]::NewGuid())
        $names = 'ms.python-1.0.0-win32-x64', 'ms.python-2.0.0-win32-x64', 'ms.python-3.0.0', '.0d9f1a5e-1111-2222-3333-444455556666', 'my-notes'
        foreach ($name in $names) { (New-Item -ItemType Directory "$extensions\$name").CreationTime = (Get-Date).AddDays(-3) }
        [void](New-Item -ItemType Directory "$profiles\work")
        '[{"identifier":{"id":"ms.python"},"version":"3.0.0","relativeLocation":"ms.python-3.0.0"},{"identifier":{"id":"x.y"},"version":"1.0.0","relativeLocation":"x.y-1.0.0"}]' | Set-Content "$extensions\extensions.json"
    }
    It 'keeps what another profile uses' {
        '[{"version":"2.0.0","location":{"path":"/c:/x/extensions/ms.python-2.0.0-win32-x64"}}]' | Set-Content "$profiles\work\extensions.json"
        (Get-UnusedExtensionFolder -Root $extensions -Profiles $profiles).Name | Sort-Object | Should -Be '.0d9f1a5e-1111-2222-3333-444455556666', 'ms.python-1.0.0-win32-x64'
    }
    It 'reports nothing without the list of VS Code' {
        Remove-Item "$extensions\extensions.json"
        Get-UnusedExtensionFolder -Root $extensions -Profiles $profiles | Should -BeNullOrEmpty
    }
}

Describe 'Get-RepeatedDownload' {
    It 'puts copies together' {
        $folder = Join-Path $TestDrive 'downloads'
        [void](New-Item -ItemType Directory $folder)
        foreach ($name in 'setup.exe', 'setup (1).exe', 'notes (2024).txt') { $file = [IO.File]::Create("$folder\$name"); $file.SetLength(60MB); $file.Close() }
        $found = @(Get-RepeatedDownload $folder)
        $found.Count | Should -Be 1
        $found[0].Name | Should -Be 'setup.exe'
        $found[0].Bytes | Should -Be 120MB
    }
}

Describe 'Autostart' {
    It 'removes one entry and writes down what it was' {
        $key = "$((Get-PSDrive TestRegistry).Root)" -replace '^HKEY_CURRENT_USER', 'HKCU:'
        [void](New-ItemProperty -LiteralPath $key -Name 'Gone' -Value '%ProgramFiles%\Gone\gone.exe' -PropertyType ExpandString)
        [void](New-ItemProperty -LiteralPath $key -Name 'Stays' -Value 'x')
        Invoke-Fix @{ Kind = 'autostart'; Key = $key; Name = 'Gone' } | Should -BeLike '*It was: %ProgramFiles%\Gone\gone.exe'
        (Get-Item -LiteralPath $key).GetValueNames() | Should -Be 'Stays'
    }
}

Describe 'Honest results' {
    BeforeEach { $script:Findings.Clear(); $script:Area = 'Test' }
    It 'reports a failed check as not checked' {
        Invoke-Check 'Broken' { throw 'no access' }
        $script:Findings[0].Level | Should -Be 'unknown'
        $script:Findings[0].Detail | Should -Be 'no access'
    }
    It 'reports a check that needs more rights as not checked' {
        $before = $script:IsAdmin
        try { $script:IsAdmin = $false; Invoke-Check 'Drives' { throw 'must not run' } -NeedsAdmin } finally { $script:IsAdmin = $before }
        $script:Findings[0].Id | Should -Be 'check.skipped'
    }
    It 'tells no events from an unreadable log' {
        Get-EventCount @{ LogName = 'System'; Id = 1; ProviderName = 'Microsoft-Windows-Kernel-General'; StartTime = (Get-Date).AddYears(1) } | Should -Be 0
        { Get-EventCount @{ LogName = 'does-not-exist-4711' } } | Should -Throw
    }
}

Describe 'Confirmation' {
    BeforeEach {
        $script:Findings.Clear(); $script:Area = 'Test'
        foreach ($name in 'one', 'two', 'three') { Add-Finding -Id 'x' -Level low -Title $name -Fix @{ Kind = 'app'; Package = $name } }
        Mock New-RestorePoint { $true }
        Mock Write-Change { }
        Mock Invoke-Fix { 'done' }
    }
    It 'takes <Text> as <Meaning>' -ForEach @(
        @{ Text = 'y'; Meaning = 'yes' }, @{ Text = ' Ja '; Meaning = 'yes' }, @{ Text = ''; Meaning = 'no' }, @{ Text = 'yellow'; Meaning = 'no' }, @{ Text = 'n'; Meaning = 'no' }, @{ Text = 'q'; Meaning = 'quit' }
    ) {
        Mock Read-Host { $Text }
        Read-Answer 'Question' | Should -Be $Meaning
    }
    It 'changes nothing without a yes' {
        Mock Read-Host { '' }
        Start-Fixing
        Should -Invoke Read-Host -Times 3 -Exactly
        Should -Invoke Invoke-Fix -Times 0
    }
    It 'asks about every single change' {
        $script:answers = New-Object 'System.Collections.Generic.Queue[string]' (, [string[]]('n', 'y', 'q'))
        Mock Read-Host { $script:answers.Dequeue() }
        Start-Fixing
        Should -Invoke Invoke-Fix -Times 1 -Exactly -ParameterFilter { $Fix.Package -eq 'two' }
        Should -Invoke Invoke-Fix -Times 1 -Exactly
    }
    It 'can describe every kind of change' {
        foreach ($fix in @{ Kind = 'autostart'; Key = 'k'; Name = 'n' }, @{ Kind = 'path'; Remove = 'a' }, @{ Kind = 'driver'; Name = 'oem1.inf' }, @{ Kind = 'app'; Package = 'p' }, @{ Kind = 'recyclebin' }, @{ Kind = 'extension'; Path = 'p' }, @{ Kind = 'cache'; Path = 'p' }, @{ Kind = 'steam'; Path = 'p' }) {
            Get-FixDescription $fix | Should -Not -BeNullOrEmpty
        }
    }
}

Describe 'Report' {
    It 'does not contain the name of the user' {
        Hide-UserName "$env:USERPROFILE\AppData" | Should -Be '%USERPROFILE%\AppData'
        Hide-UserName "D:\Users\$(Split-Path $env:USERPROFILE -Leaf)\x" | Should -Be 'D:\Users\...\x'
    }
    It 'is written in both formats' {
        $script:Findings.Clear(); $script:Facts.Clear(); $script:Area = 'Test'
        Write-Fact 'Name' 'Value'
        Add-Finding -Id 'x' -Level high -Title 'A | B' -Detail "$env:USERPROFILE\x" -Bytes 2GB
        # Save-Report sees this variable instead of the parameter
        $Format = 'Markdown', 'Json'
        $Format.Count | Should -Be 2
        Save-Report
        Get-Content (Get-ChildItem "$TestDrive\report\*.md") -Raw | Should -BeLike '*| High | A \| B |*%USERPROFILE%\x*'
        $json = Get-Content (Get-ChildItem "$TestDrive\report\*.json") -Raw
        # Windows PowerShell writes {} for an empty result, which is not the same as nothing
        $json | Should -Match '"change":\s+null'
        $data = $json | ConvertFrom-Json
        $data.findings[0].bytes | Should -Be 2GB
    }
}
