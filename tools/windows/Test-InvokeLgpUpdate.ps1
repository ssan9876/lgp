<#
.SYNOPSIS
    Checks Invoke-LgpUpdate.ps1 without a domain: it parses, and -WhatIf lists
    the GPO, or each Linux computer with its ssh command, without running
    anything. Stub ActiveDirectory and GroupPolicy modules stand in for the
    real ones (the stub Set-GPRegistryValue fails if it runs). Then it runs
    the script with a stand-in for ssh.exe: the arguments ssh gets, invalid
    host names skipped, a sudo refusal, a changed and an unknown host key,
    another ssh failure, and a computer that does not answer
    (its ssh stopped). Takes about half a minute. Exits 1 on a failure.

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
    # An OU with no Linux computer, for the warning that says so.
    if ($SearchBase -like 'OU=Windows,*') {
        [pscustomobject]@{ Name = 'WIN11'; dNSHostName = 'win11.corp.example.com'; operatingSystem = 'Windows 11 Pro' }
        return
    }
    [pscustomobject]@{ Name = 'LINUX01'; dNSHostName = 'linux01.corp.example.com'; SamAccountName = 'LINUX01$'; operatingSystem = 'Ubuntu' }
    [pscustomobject]@{ Name = 'ROCKY01'; dNSHostName = 'rocky01.corp.example.com'; SamAccountName = 'ROCKY01$'; operatingSystem = 'Rocky Linux' }
    [pscustomobject]@{ Name = 'WIN11'; dNSHostName = 'win11.corp.example.com'; operatingSystem = 'Windows 11 Pro' }
    [pscustomobject]@{ Name = 'NOOS'; dNSHostName = 'noos.corp.example.com'; operatingSystem = $null }
    [pscustomobject]@{ Name = 'BADOPT'; dNSHostName = '-oProxyCommand=calc.exe'; operatingSystem = 'Ubuntu' }
    [pscustomobject]@{ Name = 'BADAT'; dNSHostName = 'jdoe@linux02.corp.example.com'; operatingSystem = 'Ubuntu' }
    [pscustomobject]@{ Name = 'BADNL'; dNSHostName = "linux03.corp.example.com`n"; operatingSystem = 'Ubuntu' }
    [pscustomobject]@{ Name = 'BADK'; dNSHostName = ([string][char]0x212A + 'linux04.corp.example.com'); operatingSystem = 'Ubuntu' }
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
    Test-That '-OU -WhatIf lists each Linux computer with its ssh command (no ticket delegation, -- before the host)' (
        $out -match 'linux01\.corp\.example\.com' -and $out -match 'rocky01\.corp\.example\.com' -and
        $out -match [regex]::Escape('ssh -o GSSAPIAuthentication=yes -o GSSAPIDelegateCredentials=no -o BatchMode=yes -o ConnectTimeout=15 -l jdoe -- linux01.corp.example.com sudo -n lgp update --force') -and
        $out -notmatch ' -K '
    ) $out
    Test-That '-OU -WhatIf leaves out Windows computers and ones without an operating system' ($out -notmatch 'win11|noos') $out
    Test-That '-OU -WhatIf runs nothing (no result rows)' ($out -notmatch 'Succeeded|Failed') $out
    Test-That 'a host name that is an ssh option, has a user@, ends in a newline or has a Kelvin sign is skipped, never given to ssh' (
        $out -match 'BADOPT\s+Skipped \(invalid host name\)' -and $out -match 'BADAT\s+Skipped \(invalid host name\)' -and
        $out -match 'BADNL\s+Skipped \(invalid host name\)' -and $out -match 'BADK\s+Skipped \(invalid host name\)' -and
        $out -notmatch 'ssh .*linux0[34]' -and
        $out -notmatch 'ssh .*ProxyCommand' -and $out -notmatch 'ssh .*jdoe@'
    ) $out

    Test-That 'host keys are checked unless asked' ($out -notmatch 'StrictHostKeyChecking') $out

    $out = Invoke-Child -OU $ou -Computer rocky01 -AcceptNewHostKey -WhatIf
    Test-That '-Computer keeps only the named computer' ($out -match 'rocky01' -and $out -notmatch 'linux01' -and $out -match 'sudo -n lgp update"') $out
    Test-That '-AcceptNewHostKey trusts a new key only' ($out -match 'StrictHostKeyChecking=accept-new') $out

    # "No Linux computer found in <OU>" is for an OU that has none; when only
    # the names given are missing, their Skipped rows say so (issue #28).
    $out = Invoke-Child -OU $ou -Computer nothere -WhatIf
    Test-That '-Computer naming only missing computers: their Skipped row, no "no Linux computer in the OU" warning' (
        $out -match 'nothere\s+Skipped\s+not found in' -and $out -notmatch 'No Linux computer found'
    ) $out
    $winOu = 'OU=Windows,DC=corp,DC=example,DC=com'
    $out = Invoke-Child -OU $winOu -WhatIf
    Test-That 'an OU with no Linux computer: a warning that says so' ($out -match [regex]::Escape("No Linux computer found in $winOu")) $out
    $out = Invoke-Child -OU $winOu -Computer linux01 -WhatIf
    Test-That 'an OU with no Linux computer, with -Computer: the warning and the Skipped row' (
        $out -match [regex]::Escape("No Linux computer found in $winOu") -and $out -match 'linux01\s+Skipped\s+not found in'
    ) $out

    $out = Invoke-Child -Gpo 'Linux Baseline' -WhatIf
    Test-That '-Gpo -WhatIf names the GPO and the value, and writes nothing' (
        $out -match 'Linux Baseline' -and $out -match [regex]::Escape('HKLM\Software\Policies\LinuxGP\GroupPolicy\RefreshRequest') -and $out -notmatch 'ran:'
    ) $out

    # Runs with a stand-in for ssh.exe (built with the .NET Framework's C#
    # compiler, so that stopping it stops all of it): LGP_FAKE_SSH says what it does.
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $fake = Join-Path $stubs 'fake-ssh.exe'
    $marker = Join-Path $stubs 'ssh-finished.txt'
    Set-Content -Path (Join-Path $stubs 'fake-ssh.cs') -Encoding Ascii -Value @"
class FakeSsh {
    static int Main(string[] args) {
        switch (System.Environment.GetEnvironmentVariable("LGP_FAKE_SSH")) {
            case "args": System.Console.WriteLine("args: " + string.Join("|", args)); return 3;
            case "sudo": System.Console.Error.WriteLine("sudo: a password is required"); return 1;
            case "changed":
                // What Windows OpenSSH printed in the lab for a re-created VM (BUG-11).
                System.Console.Error.WriteLine("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
                System.Console.Error.WriteLine("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @");
                System.Console.Error.WriteLine("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
                System.Console.Error.WriteLine("IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!");
                System.Console.Error.WriteLine("Add correct host key in C:\\Users\\svc-lgp/.ssh/known_hosts to get rid of this message.");
                System.Console.Error.WriteLine("Offending ECDSA key in C:\\Users\\svc-lgp/.ssh/known_hosts:6");
                System.Console.Error.WriteLine("Host key for linux01.corp.example.com has changed and you have requested strict checking.");
                System.Console.Error.WriteLine("Host key verification failed.");
                return 255;
            case "unknown":
                System.Console.Error.WriteLine("No ECDSA host key is known for linux01.corp.example.com and you have requested strict checking.");
                System.Console.Error.WriteLine("Host key verification failed.");
                return 255;
            case "refused":
                System.Console.Error.WriteLine("ssh: connect to host linux01.corp.example.com port 22: Connection refused");
                return 255;
            case "sleep":
                System.Threading.Thread.Sleep(20000);
                System.IO.File.WriteAllText(System.Environment.GetEnvironmentVariable("LGP_FAKE_MARKER"), "finished");
                return 0;
            default: return 0;
        }
    }
}
"@
    if (Test-Path $csc) {
        $built = & $csc /nologo /target:exe "/out:$fake" (Join-Path $stubs 'fake-ssh.cs') 2>&1
        if ($LASTEXITCODE -ne 0) { throw "cannot build the ssh stand-in: $built" }
    }
    $env:LGP_FAKE_MARKER = $marker
    # The rows, as objects, from a child PowerShell; $LASTEXITCODE is then the script's exit code.
    function Invoke-ChildRow([hashtable]$Params) {
        & $exe -NoProfile -ExecutionPolicy Bypass -Command { param($s, $p) & $s @p; exit $LASTEXITCODE } -args $script, $Params
    }
    # ssh.exe that cannot start: each job fails; each is a row, and the run goes on.
    $rows = @(Invoke-ChildRow @{ OU = $ou; SshPath = (Join-Path $stubs 'no-such-ssh.exe') })
    Test-That 'a job that fails gives a failed row, and the others still report' (
        ($rows.Computer -join ',') -eq 'BADAT,BADK,BADNL,BADOPT,LINUX01,ROCKY01' -and
        @($rows | Where-Object { $_.Status -eq 'Failed' -and $_.Detail -match '^the job running ssh failed: ' -and $_.Detail -notmatch 'no result' }).Count -eq 2
    ) ($rows | Format-List | Out-String -Width 400)
    if (Test-Path $fake) {
        $env:LGP_FAKE_SSH = 'ok'
        $rows = @(Invoke-ChildRow @{ OU = $ou; User = 'jdoe'; SshPath = $fake })
        $code = $LASTEXITCODE
        $shown = $rows | Format-List | Out-String -Width 400
        $linux = $rows | Where-Object Computer -eq 'LINUX01'
        Test-That 'a run gives one row per computer, invalid host names skipped (exit code 1)' (
            ($rows.Computer -join ',') -eq 'BADAT,BADK,BADNL,BADOPT,LINUX01,ROCKY01' -and
            @($rows | Where-Object Status -eq 'Skipped (invalid host name)').Count -eq 4 -and
            @($rows | Where-Object Status -eq 'Succeeded').Count -eq 2 -and $code -eq 1
        ) "exit code $code`n$shown"
        Test-That 'success: Succeeded' ($linux -and $linux.ExitCode -eq 0 -and $linux.Detail -eq 'Group Policy refreshed') $shown

        # A name in -Computer that finds no Linux computer (misspelt, a Windows
        # computer) gets its own row, and the exit code says so.
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = @('linux01', 'linux0l', 'WIN11'); SshPath = $fake })
        $code = $LASTEXITCODE
        $shown = "exit code $code`n" + ($rows | Format-List | Out-String -Width 400)
        Test-That '-Computer: a name not found gets a Skipped row, and exit code 1' (
            ($rows.Computer -join ',') -eq 'LINUX01,linux0l,WIN11' -and
            $rows[0].Status -eq 'Succeeded' -and
            @($rows | Where-Object { $_.Status -eq 'Skipped' -and $null -eq $_.ExitCode -and $_.Detail -eq "not found in $ou or not a Linux computer" }).Count -eq 2 -and
            $code -eq 1
        ) $shown
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = @('LINUX01.CORP.EXAMPLE.COM', 'rocky01$'); SshPath = $fake })
        $code = $LASTEXITCODE
        $shown = "exit code $code`n" + ($rows | Format-List | Out-String -Width 400)
        Test-That '-Computer: all found (DNS name in capitals, sAMAccountName): one row each, Succeeded, exit code 0' (
            ($rows.Computer -join ',') -eq 'LINUX01,ROCKY01' -and @($rows | Where-Object Status -eq 'Succeeded').Count -eq 2 -and $code -eq 0
        ) $shown
        # Run with -File (a scheduled task): the table is printed, and the process exit code is 1.
        $printed = & $exe -NoProfile -ExecutionPolicy Bypass -File $script -OU $ou -Computer linux0l -SshPath $fake 2>&1 | Out-String -Width 400
        $code = $LASTEXITCODE
        Test-That '-File: the table is printed and the exit code is 1, no "no Linux computer in the OU" warning' (
            $printed -match 'linux0l\s+Skipped\s+not found in' -and $printed -notmatch 'No Linux computer found' -and $code -eq 1
        ) "exit code $code`n$printed"
        $printed = & $exe -NoProfile -ExecutionPolicy Bypass -File $script -OU $ou -Computer linux01 -SshPath $fake 2>&1 | Out-String -Width 400
        $code = $LASTEXITCODE
        Test-That '-File: all succeeded, exit code 0' ($printed -match 'LINUX01\s+Succeeded' -and $code -eq 0) "exit code $code`n$printed"
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'nothere'; SshPath = $fake })
        $code = $LASTEXITCODE
        Test-That '-Computer: none found: the Skipped row, exit code 1' (
            $rows.Count -eq 1 -and $rows[0].Computer -eq 'nothere' -and $rows[0].Status -eq 'Skipped' -and $code -eq 1
        ) ("exit code $code`n" + ($rows | Format-List | Out-String -Width 400))
        # A blank name (an empty CSV cell) is a name that finds nothing, never
        # "no -Computer": it must not refresh the whole OU (issue #27).
        foreach ($blank in @('', ' ')) {
            $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = $blank; SshPath = $fake })
            $code = $LASTEXITCODE
            Test-That "-Computer '$blank': one Skipped row, nothing refreshed, exit code 1" (
                $rows.Count -eq 1 -and $rows[0].Computer -eq $blank -and $rows[0].Status -eq 'Skipped' -and
                $rows[0].Detail -eq "not found in $ou or not a Linux computer" -and $code -eq 1
            ) ("exit code $code`n" + ($rows | Format-List | Out-String -Width 400))
        }
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = @('', 'linux01'); SshPath = $fake })
        $code = $LASTEXITCODE
        Test-That "-Computer @('', 'linux01'): linux01 refreshed, the blank name Skipped, nothing else" (
            ($rows.Computer -join ',') -eq 'LINUX01,' -and $rows[0].Status -eq 'Succeeded' -and $rows[1].Status -eq 'Skipped' -and $code -eq 1
        ) ("exit code $code`n" + ($rows | Format-List | Out-String -Width 400))
        # The stand-in prints what it got and exits 3: the row shows its last line.
        $env:LGP_FAKE_SSH = 'args'
        $linux = Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; User = 'jdoe'; SshPath = $fake }
        $shown = $linux | Format-List | Out-String -Width 400
        Test-That 'ssh gets the host after -- and the remote command as one argument' (
            $linux -and $linux.Status -eq 'Failed' -and $linux.Detail -eq 'args: -o|GSSAPIAuthentication=yes|-o|GSSAPIDelegateCredentials=no|-o|BatchMode=yes|-o|ConnectTimeout=15|-l|jdoe|--|linux01.corp.example.com|sudo -n lgp update'
        ) $shown

        $env:LGP_FAKE_SSH = 'sudo'
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; SshPath = $fake })
        Test-That 'a sudo refusal is explained' (
            $rows.Count -eq 1 -and $rows[0].Status -eq 'Failed' -and $rows[0].ExitCode -eq 1 -and $rows[0].Detail -match '^sudo refused'
        ) ($rows | Format-List | Out-String -Width 400)

        # A changed host key has its own detail: -AcceptNewHostKey cannot help there.
        $env:LGP_FAKE_SSH = 'changed'
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; SshPath = $fake; AcceptNewHostKey = $true })
        Test-That 'a changed host key: check the computer, then ssh-keygen -R; -AcceptNewHostKey not suggested' (
            $rows.Count -eq 1 -and $rows[0].Status -eq 'Failed (ssh)' -and $rows[0].ExitCode -eq 255 -and
            $rows[0].Detail -eq 'host key changed: check the computer (it may not be the one you expect), then remove the old key with ssh-keygen -R linux01.corp.example.com' -and
            $rows[0].Detail -notmatch 'AcceptNewHostKey'
        ) ($rows | Format-List | Out-String -Width 400)
        $env:LGP_FAKE_SSH = 'unknown'
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; SshPath = $fake })
        Test-That 'an unknown host key: connect once, or -AcceptNewHostKey' (
            $rows.Count -eq 1 -and $rows[0].Status -eq 'Failed (ssh)' -and $rows[0].Detail -eq 'unknown host key: connect once with ssh, or use -AcceptNewHostKey'
        ) ($rows | Format-List | Out-String -Width 400)
        $env:LGP_FAKE_SSH = 'refused'
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; SshPath = $fake })
        Test-That 'another ssh failure: its last line, as before' (
            $rows.Count -eq 1 -and $rows[0].Status -eq 'Failed (ssh)' -and $rows[0].Detail -eq 'ssh: connect to host linux01.corp.example.com port 22: Connection refused'
        ) ($rows | Format-List | Out-String -Width 400)

        $env:LGP_FAKE_SSH = 'sleep'
        $started = Get-Date
        $rows = @(Invoke-ChildRow @{ OU = $ou; Computer = 'linux01'; SshPath = $fake; TimeoutSeconds = 10 })
        $took = ((Get-Date) - $started).TotalSeconds
        Test-That 'a computer that does not answer in time: reported, and its ssh stopped' (
            $rows.Count -eq 1 -and $rows[0].Status -eq 'Failed (timeout; ssh stopped)' -and $rows[0].Detail -eq 'no answer within 10 seconds; lgp update may still finish there' -and $took -lt 18
        ) ("took $took s`n" + ($rows | Format-List | Out-String -Width 400))
        # The stand-in would write its marker 20 seconds after it started had it not been stopped.
        Start-Sleep -Seconds ([math]::Max(0, [int](23 - ((Get-Date) - $started).TotalSeconds)))
        Test-That 'the stopped ssh did not go on' (-not (Test-Path $marker)) 'the stand-in finished after the timeout'
    }
    else {
        'skip  runs with an ssh stand-in: no .NET Framework C# compiler'
    }
}
finally {
    Remove-Item -Recurse -Force $stubs -ErrorAction SilentlyContinue
}

if ($failures) { exit 1 }
