# Findings of the file and Defender checks: what the actions of the app rely on.

BeforeAll {
    . "$PSScriptRoot\TestHelpers.ps1"
    . (Get-ModuleScript Common)
    . (Get-ModuleScript CommandRisk)
    . (Get-ModuleScript FileSystem)
    . (Get-ModuleScript Security)
}

Describe 'Suspicious files' {
    It 'ties the action to the scanned file with its hash' {
        # A system process name on an unsigned file: always reported
        $f = Join-Path $TestDrive 'svchost.exe'
        Set-Content -LiteralPath $f -Value 'not a program'
        $script:Findings.Clear()
        Test-SuspiciousFile -File (Get-Item -LiteralPath $f) -Depth 0 -Category 'Suspicious files'
        $script:Findings.Count | Should -Be 1
        $script:Findings[0].Remedy.Kind | Should -Be 'QuarantineFile'
        $script:Findings[0].Remedy.Sha256 | Should -Be (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
    }
}

Describe 'Defender exclusions' {
    It 'keeps once an exclusion read from both Defender and the registry' {
        $list = @(
            [pscustomobject]@{ Type = 'Path'; Value = 'C:\Games' }
            [pscustomobject]@{ Type = 'IP address'; Value = '10.0.0.1' }
            [pscustomobject]@{ Type = 'Paths'; Value = 'c:\games' }
            [pscustomobject]@{ Type = 'IpAddresses'; Value = '10.0.0.1' }
            [pscustomobject]@{ Type = 'Processes'; Value = 'C:\Games' }
        )
        $kept = @(Select-UniqueExclusion $list)
        ($kept | ForEach-Object Type) -join ',' | Should -Be 'Path,IP address,Processes'
    }
    It 'accepts an empty list' {
        @(Select-UniqueExclusion @()).Count | Should -Be 0
    }
}
