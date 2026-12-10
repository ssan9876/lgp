<#
.SYNOPSIS
    Checks Invoke-LgpUpdate.ps1 without a domain: it parses, and -WhatIf lists
    the GPO, or each Linux computer with its ssh command, without running
    anything. Stub ActiveDirectory and GroupPolicy modules stand in for the
    real ones (the stub Set-GPRegistryValue fails if it runs). Exits 1 on a
    failure.

.EXAMPLE
    powershell -NoProfile -File tools\windows\Test-InvokeLgpUpdate.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Invoke-LgpUpdate.ps1'
$failures = @()
function Test-That([string]$What, [bool]$Ok, [string]$Shown) {
    if ($Ok) { "ok    $What" } else { "FAIL  $What`n$Shown"; $script:failures += $What }
}

$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
Test-That 'the script parses' (-not $errors) ($errors -join "`n")

$analyzer = Get-Module -ListAvailable PSScriptAnalyzer
if ($analyzer) {
    $issues = @(Invoke-ScriptAnalyzer -Path $script -Severity Warning, Error)
    Test-That 'PSScriptAnalyzer finds nothing' ($issues.Count -eq 0) ($issues | Out-String)
}
else {
    'skip  PSScriptAnalyzer is not installed'
}

$stubs = Join-Path ([System.IO.Path]::GetTempPath()) ("lgp-stubs-" + [guid]::NewGuid())
try {
    New-Item -ItemType Directory -Force (Join-Path $stubs 'ActiveDirectory'), (Join-Path $stubs 'GroupPolicy') | Out-Null
    Set-Content -Path (Join-Path $stubs 'ActiveDirectory\ActiveDirectory.psm1') -Value @'
function Get-ADComputer {
    param($SearchBase, $SearchScope, $Filter, $Properties)
    [pscustomobject]@{ Name = 'LINUX01'; dNSHostName = 'linux01.corp.example.com'; operatingSystem = 'Ubuntu' }
    [pscustomobject]@{ Name = 'ROCKY01'; dNSHostName = 'rocky01.corp.example.com'; operatingSystem = 'Rocky Linux' }
    [pscustomobject]@{ Name = 'WIN11'; dNSHostName = 'win11.corp.example.com'; operatingSystem = 'Windows 11 Pro' }
    [pscustomobject]@{ Name = 'NOOS'; dNSHostName = 'noos.corp.example.com'; operatingSystem = $null }
}
'@
    Set-Content -Path (Join-Path $stubs 'GroupPolicy\GroupPolicy.psm1') -Value @'
function Get-GPO {
    param($Name, $Guid)
    [pscustomobject]@{ DisplayName = 'Linux Baseline'; Id = [guid]'b0c1a2d3-0000-4000-8000-000000000001'; Computer = [pscustomobject]@{ DSVersion = 3 } }
}
function Set-GPRegistryValue {
    param($Guid, $Key, $ValueName, $Type, $Value)
    throw "Set-GPRegistryValue ran: $Key $ValueName"
}
'@
    $env:PSModulePath = "$stubs;$env:PSModulePath"
    # "What if:" lines go to the host, not to a stream: run the script in a
    # child PowerShell (the same one as this) and read what it prints.
    $exe = (Get-Process -Id $PID).Path
    function Invoke-Child { & $exe -NoProfile -ExecutionPolicy Bypass -File $script @args 2>&1 | Out-String -Width 400 }

    $ou = 'OU=Linux,DC=corp,DC=example,DC=com'
    $out = Invoke-Child -OU $ou -Force -User jdoe -WhatIf
    Test-That '-OU -WhatIf lists each Linux computer with its ssh command' (
        $out -match 'linux01\.corp\.example\.com' -and $out -match 'rocky01\.corp\.example\.com' -and
        $out -match [regex]::Escape('ssh -K -o GSSAPIAuthentication=yes -o BatchMode=yes -o ConnectTimeout=15 -l jdoe linux01.corp.example.com sudo -n lgp update --force')
    ) $out
    Test-That '-OU -WhatIf leaves out Windows computers and ones without an operating system' ($out -notmatch 'win11|noos') $out
    Test-That '-OU -WhatIf runs nothing (no result rows)' ($out -notmatch 'Succeeded|Failed') $out

    Test-That 'host keys are checked unless asked' ($out -notmatch 'StrictHostKeyChecking') $out

    $out = Invoke-Child -OU $ou -Computer rocky01 -AcceptNewHostKey -WhatIf
    Test-That '-Computer keeps only the named computer' ($out -match 'rocky01' -and $out -notmatch 'linux01' -and $out -match 'sudo -n lgp update"') $out
    Test-That '-AcceptNewHostKey trusts a new key only' ($out -match 'StrictHostKeyChecking=accept-new') $out

    $out = Invoke-Child -OU $ou -Computer nothere -WhatIf
    Test-That 'no Linux computer: a warning' ($out -match 'No Linux computer found') $out

    $out = Invoke-Child -Gpo 'Linux Baseline' -WhatIf
    Test-That '-Gpo -WhatIf names the GPO and the value, and writes nothing' (
        $out -match 'Linux Baseline' -and $out -match [regex]::Escape('HKLM\Software\Policies\LinuxGP\GroupPolicy\RefreshRequest') -and $out -notmatch 'ran:'
    ) $out
}
finally {
    Remove-Item -Recurse -Force $stubs -ErrorAction SilentlyContinue
}

if ($failures) { exit 1 }
