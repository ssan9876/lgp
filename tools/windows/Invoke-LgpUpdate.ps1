<#
.SYNOPSIS
    Makes Linux computers running lgp refresh Group Policy now: the Linux
    counterpart of GPMC's "Group Policy Update...".

.DESCRIPTION
    Linux computers do not answer GPMC's "Group Policy Update...". This script
    offers two ways instead.

    -Gpo touches a GPO: it writes the value RefreshRequest (the time, UTC) under
    HKLM\Software\Policies\LinuxGP\GroupPolicy in the GPO's Computer
    Configuration. No lgp setting reads that value, but it raises the GPO's
    version, so every lgp computer the GPO applies to sees the change at its
    next change watch check (every 5 minutes unless the policy "Refresh when
    Group Policy changes" says otherwise) and refreshes within two minutes after.
    Needs the GroupPolicy module (GPMC) and the right to edit the GPO.

    -OU runs "sudo lgp update" over SSH on each Linux computer in an OU (or on
    the ones named with -Computer), several at a time, and shows a table with
    one row per computer, like GPMC does. It finds the Linux computers by their
    operatingSystem attribute (lgp join writes the distribution's name there;
    every computer whose operatingSystem does not start with "Windows" is
    taken). It signs in with your Kerberos ticket (Windows OpenSSH, GSSAPI)
    without handing the ticket to the computer (no delegation: lgp update
    needs none), so each computer needs GSSAPIAuthentication in sshd and a
    sudo rule that lets you run lgp (for example the Linux policy for sudo
    rights). A computer whose DNS host name is not a plain host name is
    skipped. A computer that does not answer within -TimeoutSeconds is
    reported, and the ssh.exe on this computer stopped; lgp update on the Linux
    computer may still finish. The script exits with code 1 when a computer
    was skipped or failed or the OU has no Linux computer, 0 when every one
    succeeded.
    Needs the ActiveDirectory module (RSAT) and ssh.exe (OpenSSH client).

    -WhatIf lists what would be done (the GPO, or each computer and the
    command) without doing it.

.PARAMETER Gpo
    The display name of the GPO to touch.

.PARAMETER OU
    The distinguished name of the OU whose Linux computers refresh (with its
    child OUs).

.PARAMETER Computer
    Only these computers of the OU (their name, DNS host name or
    sAMAccountName, with or without its "$"). A name that finds no Linux
    computer in the OU gets its own row: Skipped, "not found in <OU> or not a
    Linux computer". So does a blank name (an empty CSV cell), $null or an
    empty list (an empty CSV): one Skipped row with a blank Computer. It never
    stands for the whole OU.

.PARAMETER Force
    Runs "lgp update --force": every GPO is downloaded again, like gpupdate /force.

.PARAMETER User
    The account to sign in with over SSH. Default: yours.

.PARAMETER AcceptNewHostKey
    Trusts the SSH host key of a computer this Windows account has not
    connected to before (StrictHostKeyChecking=accept-new); a changed key is
    still refused ("host key changed": check the computer, then remove the old
    key with ssh-keygen -R <host>). Without it, connect to each computer once
    with ssh first.

.PARAMETER ThrottleLimit
    How many computers refresh at the same time. Default: 10.

.PARAMETER TimeoutSeconds
    How long to wait for one computer. Default: 300. Then its ssh.exe here is
    stopped; lgp update on that computer may still finish.

.EXAMPLE
    .\Invoke-LgpUpdate.ps1 -Gpo "Linux Baseline"

.EXAMPLE
    .\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -WhatIf

.EXAMPLE
    .\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -Computer linux01 -Force
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Gpo')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Gpo')]
    [ValidateNotNullOrEmpty()]
    [string]$Gpo,

    [Parameter(Mandatory = $true, ParameterSetName = 'OU')]
    [ValidateNotNullOrEmpty()]
    [string]$OU,

    [Parameter(ParameterSetName = 'OU')]
    [string[]]$Computer,

    [Parameter(ParameterSetName = 'OU')]
    [switch]$Force,

    [Parameter(ParameterSetName = 'OU')]
    [string]$User,

    [Parameter(ParameterSetName = 'OU')]
    [switch]$AcceptNewHostKey,

    [Parameter(ParameterSetName = 'OU')]
    [ValidateRange(1, 100)]
    [int]$ThrottleLimit = 10,

    [Parameter(ParameterSetName = 'OU')]
    [ValidateRange(10, 3600)]
    [int]$TimeoutSeconds = 300,

    # Another ssh.exe (Test-InvokeLgpUpdate.ps1 uses a stand-in).
    [Parameter(ParameterSetName = 'OU', DontShow = $true)]
    [string]$SshPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Where lgp keeps its Linux > Group Policy settings; no policy reads this value.
$RefreshKey = 'HKLM\Software\Policies\LinuxGP\GroupPolicy'
$RefreshValue = 'RefreshRequest'

function Update-LgpGpo {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Name)
    Import-Module GroupPolicy -ErrorAction Stop
    $target = Get-GPO -Name $Name -ErrorAction Stop
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    if ($PSCmdlet.ShouldProcess("GPO '$($target.DisplayName)' {$($target.Id)}", "Set $RefreshKey\$RefreshValue = $stamp (raises the GPO's version)")) {
        $null = Set-GPRegistryValue -Guid $target.Id -Key $RefreshKey -ValueName $RefreshValue -Type String -Value $stamp
        $after = Get-GPO -Guid $target.Id
        [pscustomobject]@{
            Gpo             = $after.DisplayName
            ComputerVersion = $after.Computer.DSVersion
            RefreshRequest  = $stamp
            Note            = 'lgp computers in its scope refresh at their next change watch check (5 minutes by default) plus up to 2 minutes'
        }
    }
}

# The names -Computer finds a computer by: its name, DNS host name and
# sAMAccountName with or without the final "$" (-contains ignores case).
function Get-LgpComputerName {
    param($Found)
    $names = @($Found.Name, $Found.dNSHostName)
    $sam = $Found.PSObject.Properties['SamAccountName']
    if ($sam -and $sam.Value) { $names += @($sam.Value, ($sam.Value -replace '\$\z', '')) }
    @($names | Where-Object { $_ })
}

# The Linux computers of the OU (only the ones -Computer names, if it is
# given), and each name in -Computer that found none of them: it was not
# refreshed, and gets its own row.
# $ByName, not the truthiness of $Name, says whether -Computer was given:
# -Computer '' (an empty CSV cell, say) is a one-element array that tests
# false, and must not widen the run to the whole OU. A blank name is a name
# that finds nothing, so it gets its Skipped row like any other.
function Get-LgpComputer {
    param([string]$SearchBase, [string[]]$Name, [bool]$ByName)
    Import-Module ActiveDirectory -ErrorAction Stop
    $found = @(Get-ADComputer -SearchBase $SearchBase -SearchScope Subtree -Filter * -Properties operatingSystem, dNSHostName |
            Where-Object { $_.operatingSystem -and $_.operatingSystem -notlike 'Windows*' })
    # Counted before -Computer filters: "no Linux computer in the OU" must not
    # be said when only the named ones are missing (their rows say that).
    $inOU = $found.Count
    $missing = @()
    if ($ByName) {
        # -Computer $null arrives as $null, not as one name: [string] makes it ''.
        $Name = @($Name | ForEach-Object { [string]$_ })
        # -Computer @() (an empty CSV, say) is no name at all: like '', one
        # Skipped row, never an empty run that exits 0 (REV-ps-followups-1).
        if ($Name.Count -eq 0) { $Name = @('') }
        $found = @($found | Where-Object { $names = Get-LgpComputerName $_; @($Name | Where-Object { $names -contains $_ }).Count -gt 0 })
        $missing = @($Name | Where-Object { $n = $_; @($found | Where-Object { (Get-LgpComputerName $_) -contains $n }).Count -eq 0 })
    }
    [pscustomobject]@{ Found = @($found | Sort-Object Name); Missing = $missing; InOU = $inOU }
}

# A DNS host name, nothing else: a value from the directory that started with
# "-" (an ssh option) or held "@" or spaces would change what ssh does.
# Case-sensitive (-cnotmatch: with -notmatch the Kelvin sign matches "k") and
# anchored at the very end (\z: "$" also matches before a final newline).
$HostPattern = '\A[A-Za-z0-9][A-Za-z0-9.-]*\z'

# The ssh.exe arguments for one computer: Kerberos (GSSAPI) without handing
# the ticket to the computer, never a password prompt (BatchMode), "--" so
# the host is never read as an option, and sudo -n so a missing sudo rule
# fails at once.
function Get-LgpSshArgument {
    param([string]$HostName, [string]$Login, [bool]$Full, [bool]$NewKey)
    $remote = 'sudo -n lgp update'
    if ($Full) { $remote += ' --force' }
    $sshArgs = @('-o', 'GSSAPIAuthentication=yes', '-o', 'GSSAPIDelegateCredentials=no', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15')
    if ($NewKey) { $sshArgs += @('-o', 'StrictHostKeyChecking=accept-new') }
    if ($Login) { $sshArgs += @('-l', $Login) }
    $sshArgs + @('--', $HostName, $remote)
}

# The command line for Process.Start (Windows PowerShell 5.1 has no
# ArgumentList): arguments with spaces in double quotes.
function Join-LgpArgument {
    param([string[]]$Arguments)
    ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
}

function Invoke-LgpOverSsh {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Targets, [string]$Login, [bool]$Full, [bool]$NewKey, [int]$Throttle, [int]$Timeout, [string]$Ssh)
    $results = @()
    $planned = foreach ($c in $Targets) {
        $hostName = if ($c.dNSHostName) { $c.dNSHostName } else { $c.Name }
        if ($hostName -cnotmatch $HostPattern) {
            $results += [pscustomobject]@{ Computer = $c.Name; Status = 'Skipped (invalid host name)'; ExitCode = $null; Detail = "not a host name: '$hostName'" }
            continue
        }
        $sshArgs = Get-LgpSshArgument -HostName $hostName -Login $Login -Full $Full -NewKey $NewKey
        if ($PSCmdlet.ShouldProcess($hostName, "ssh $($sshArgs -join ' ')")) {
            [pscustomobject]@{ Computer = $c.Name; Host = $hostName; Args = $sshArgs }
        }
    }
    if ($planned) {
        if (-not $Ssh) {
            $found = Get-Command ssh.exe -ErrorAction SilentlyContinue
            if (-not $found) { throw 'ssh.exe was not found: install the OpenSSH client (Settings > Optional features).' }
            $Ssh = $found.Source
        }
        $results += Invoke-LgpSshJob -Planned $planned -Ssh $Ssh -Throttle $Throttle -Timeout $Timeout
    }
    $results
}

# Runs ssh for each planned computer, $Throttle at a time. Each job stops its
# ssh.exe when it has not finished within $Timeout seconds.
function Invoke-LgpSshJob {
    param($Planned, [string]$Ssh, [int]$Throttle, [int]$Timeout)
    $work = {
        param($SshPath, $CommandLine, $TimeoutMs)
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = $SshPath
        $info.Arguments = $CommandLine
        $info.UseShellExecute = $false
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.RedirectStandardInput = $true
        $info.CreateNoWindow = $true
        $process = [System.Diagnostics.Process]::Start($info)
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMs)) {
            try { $process.Kill() } catch { $null = $_ }
            $null = $process.WaitForExit(5000)
            return [pscustomobject]@{ TimedOut = $true; ExitCode = $null; Output = @() }
        }
        $process.WaitForExit()
        $text = $stdout.Result + "`n" + $stderr.Result
        [pscustomobject]@{ TimedOut = $false; ExitCode = $process.ExitCode; Output = @($text -split "\r?\n") }
    }
    $jobs = @()
    foreach ($p in $Planned) {
        while (@($jobs | Where-Object { $_.Job.State -eq 'Running' }).Count -ge $Throttle) {
            Start-Sleep -Milliseconds 200
        }
        $jobArgs = @($Ssh, (Join-LgpArgument -Arguments $p.Args), ($Timeout * 1000))
        $jobs += [pscustomobject]@{ Plan = $p; Job = Start-Job -ScriptBlock $work -ArgumentList $jobArgs }
    }
    foreach ($j in $jobs) {
        # One job that failed (ssh.exe could not start, say) is one failed row:
        # the others still report, and every job is removed.
        $r = $null
        $why = 'no result'
        try {
            $r = Receive-Job -Job $j.Job -Wait -ErrorAction Stop
        }
        catch {
            $why = $_.Exception.Message
        }
        finally {
            Remove-Job -Job $j.Job -Force -ErrorAction SilentlyContinue
        }
        if (-not $r) {
            ConvertTo-LgpResult -Plan $j.Plan -ExitCode $null -Output @("the job running ssh failed: $why")
        }
        elseif ($r.TimedOut) {
            ConvertTo-LgpResult -Plan $j.Plan -ExitCode $null -Output @("no answer within $Timeout seconds; lgp update may still finish there") -TimedOut
        }
        else {
            ConvertTo-LgpResult -Plan $j.Plan -ExitCode $r.ExitCode -Output $r.Output
        }
    }
}

# One row of the result table. lgp update exits 0 when the refresh had no
# error, 1 when it did; ssh exits 255 when it could not connect or sign in.
function ConvertTo-LgpResult {
    param($Plan, $ExitCode, [string[]]$Output, [switch]$TimedOut)
    $lines = @($Output | Where-Object { $_ -and $_.Trim() })
    $status = if ($TimedOut) {
        'Failed (timeout; ssh stopped)'
    }
    elseif ($null -eq $ExitCode) {
        'Failed'
    }
    elseif ($ExitCode -eq 0) {
        'Succeeded'
    }
    elseif ($ExitCode -eq 255) {
        'Failed (ssh)'
    }
    else {
        'Failed'
    }
    $detail = if ($ExitCode -eq 0) {
        'Group Policy refreshed'
    }
    elseif ($lines | Where-Object { $_ -match 'a password is required|not allowed to execute|not in the sudoers' }) {
        'sudo refused: give this account a sudo rule for lgp without a password'
    }
    elseif ($lines | Where-Object { $_ -match 'REMOTE HOST IDENTIFICATION HAS CHANGED|^Offending .* key in |Host key for .* has changed' }) {
        # -AcceptNewHostKey cannot help (accept-new refuses a changed key by
        # design), and a changed key may mean another computer answers.
        "host key changed: check the computer (it may not be the one you expect), then remove the old key with ssh-keygen -R $($Plan.Host)"
    }
    elseif ($lines | Where-Object { $_ -match 'Host key verification failed' }) {
        'unknown host key: connect once with ssh, or use -AcceptNewHostKey'
    }
    elseif ($ExitCode -eq 1 -and ($lines -match '^\s*ERROR')) {
        @($lines -match '^\s*ERROR')[0].Trim()
    }
    elseif ($lines) {
        $lines[-1].Trim()
    }
    else {
        ''
    }
    [pscustomobject]@{ Computer = $Plan.Computer; Status = $status; ExitCode = $ExitCode; Detail = $detail }
}

$failed = $false
if ($PSCmdlet.ParameterSetName -eq 'Gpo') {
    Update-LgpGpo -Name $Gpo
}
else {
    $search = Get-LgpComputer -SearchBase $OU -Name $Computer -ByName $PSBoundParameters.ContainsKey('Computer')
    # One object per computer: PowerShell shows them as a table (Computer,
    # Status, ExitCode, Detail), and they can be piped on.
    $rows = @()
    if ($search.InOU -eq 0) {
        Write-Warning "No Linux computer found in $OU (computers whose operatingSystem does not start with 'Windows')."
    }
    if ($search.Found.Count -gt 0) {
        $rows += @(Invoke-LgpOverSsh -Targets $search.Found -Login $User -Full $Force.IsPresent -NewKey $AcceptNewHostKey.IsPresent -Throttle $ThrottleLimit -Timeout $TimeoutSeconds -Ssh $SshPath)
    }
    $rows += @($search.Missing | ForEach-Object {
            [pscustomobject]@{ Computer = $_; Status = 'Skipped'; ExitCode = $null; Detail = "not found in $OU or not a Linux computer" }
        })
    $rows
    # Nothing to refresh is a failure too: a wrong OU must not look like success.
    $failed = $search.InOU -eq 0 -or @($rows | Where-Object { $_.Status -ne 'Succeeded' }).Count -gt 0
}

# The exit code, for a script or scheduled task that runs this one. Run with
# -File (no command line text), exit would end the process before PowerShell
# prints the table, so the host is told to exit with 1 when the script ends
# instead; at a prompt that would close it. Success says 0 as well, or the
# caller would read the $LASTEXITCODE of whatever ran before; not when
# dot-sourced, where exit would end the caller's session.
if ($Host.Name -eq 'ConsoleHost' -and -not $MyInvocation.Line) {
    if ($failed) { $Host.SetShouldExit(1) }
}
elseif ($failed) { exit 1 }
elseif ($MyInvocation.InvocationName -ne '.') { exit 0 }
