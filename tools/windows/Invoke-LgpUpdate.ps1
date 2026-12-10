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
    taken). It signs in with your Kerberos ticket (Windows OpenSSH, ssh -K),
    so each computer needs GSSAPIAuthentication in sshd and a sudo rule that
    lets you run lgp (for example the Linux policy for sudo rights).
    Needs the ActiveDirectory module (RSAT) and ssh.exe (OpenSSH client).

    -WhatIf lists what would be done (the GPO, or each computer and the
    command) without doing it.

.PARAMETER Gpo
    The display name of the GPO to touch.

.PARAMETER OU
    The distinguished name of the OU whose Linux computers refresh (with its
    child OUs).

.PARAMETER Computer
    Only these computers of the OU (their name or DNS host name).

.PARAMETER Force
    Runs "lgp update --force": every GPO is downloaded again, like gpupdate /force.

.PARAMETER User
    The account to sign in with over SSH. Default: yours.

.PARAMETER AcceptNewHostKey
    Trusts the SSH host key of a computer this Windows account has not
    connected to before (StrictHostKeyChecking=accept-new); a changed key is
    still refused. Without it, connect to each computer once with ssh first.

.PARAMETER ThrottleLimit
    How many computers refresh at the same time. Default: 10.

.PARAMETER TimeoutSeconds
    How long to wait for one computer. Default: 300.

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
    [int]$TimeoutSeconds = 300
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

function Get-LgpComputer {
    param([string]$SearchBase, [string[]]$Name)
    Import-Module ActiveDirectory -ErrorAction Stop
    $found = Get-ADComputer -SearchBase $SearchBase -SearchScope Subtree -Filter * -Properties operatingSystem, dNSHostName |
        Where-Object { $_.operatingSystem -and $_.operatingSystem -notlike 'Windows*' }
    if ($Name) {
        $found = $found | Where-Object { $Name -contains $_.Name -or $Name -contains $_.dNSHostName }
    }
    $found | Sort-Object Name
}

# The ssh.exe arguments for one computer: Kerberos with delegation (-K), never a
# password prompt (BatchMode), and sudo -n so a missing sudo rule fails at once.
function Get-LgpSshArgument {
    param([string]$HostName, [string]$Login, [bool]$Full, [bool]$NewKey)
    $remote = 'sudo -n lgp update'
    if ($Full) { $remote += ' --force' }
    $sshArgs = @('-K', '-o', 'GSSAPIAuthentication=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15')
    if ($NewKey) { $sshArgs += @('-o', 'StrictHostKeyChecking=accept-new') }
    if ($Login) { $sshArgs += @('-l', $Login) }
    $sshArgs + @($HostName, $remote)
}

function Invoke-LgpOverSsh {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Targets, [string]$Login, [bool]$Full, [bool]$NewKey, [int]$Throttle, [int]$Timeout)
    $ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
    $planned = foreach ($c in $Targets) {
        $hostName = if ($c.dNSHostName) { $c.dNSHostName } else { $c.Name }
        $sshArgs = Get-LgpSshArgument -HostName $hostName -Login $Login -Full $Full -NewKey $NewKey
        if ($PSCmdlet.ShouldProcess($hostName, "ssh $($sshArgs -join ' ')")) {
            [pscustomobject]@{ Computer = $c.Name; Host = $hostName; Args = $sshArgs }
        }
    }
    if (-not $planned) { return }
    if (-not $ssh) { throw 'ssh.exe was not found: install the OpenSSH client (Settings > Optional features).' }

    $work = {
        param($SshPath, $SshArgs)
        $output = & $SshPath @SshArgs 2>&1 | ForEach-Object { "$_" }
        [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = @($output) }
    }
    $jobs = @()
    $results = @()
    foreach ($p in $planned) {
        while (@($jobs | Where-Object { $_.Job.State -eq 'Running' }).Count -ge $Throttle) {
            Start-Sleep -Milliseconds 200
        }
        $jobs += [pscustomobject]@{ Plan = $p; Job = Start-Job -ScriptBlock $work -ArgumentList $ssh.Source, $p.Args; Started = Get-Date }
    }
    foreach ($j in $jobs) {
        $left = [math]::Max(1, $Timeout - [int]((Get-Date) - $j.Started).TotalSeconds)
        $done = Wait-Job -Job $j.Job -Timeout $left
        if (-not $done) {
            Stop-Job -Job $j.Job
            $results += ConvertTo-LgpResult -Plan $j.Plan -ExitCode $null -Output @("no answer within $Timeout seconds")
        }
        else {
            $r = Receive-Job -Job $j.Job
            $results += ConvertTo-LgpResult -Plan $j.Plan -ExitCode $r.ExitCode -Output $r.Output
        }
        Remove-Job -Job $j.Job -Force
    }
    $results
}

# One row of the result table. lgp update exits 0 when the refresh had no
# error, 1 when it did; ssh exits 255 when it could not connect or sign in.
function ConvertTo-LgpResult {
    param($Plan, $ExitCode, [string[]]$Output)
    $lines = @($Output | Where-Object { $_ -and $_.Trim() })
    $status = if ($null -eq $ExitCode) {
        'Failed (timeout)'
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

if ($PSCmdlet.ParameterSetName -eq 'Gpo') {
    Update-LgpGpo -Name $Gpo
}
else {
    $targets = @(Get-LgpComputer -SearchBase $OU -Name $Computer)
    if ($targets.Count -eq 0) {
        Write-Warning "No Linux computer found in $OU (computers whose operatingSystem does not start with 'Windows')."
        return
    }
    # One object per computer: PowerShell shows them as a table (Computer,
    # Status, ExitCode, Detail), and they can be piped on.
    Invoke-LgpOverSsh -Targets $targets -Login $User -Full $Force.IsPresent -NewKey $AcceptNewHostKey.IsPresent -Throttle $ThrottleLimit -Timeout $TimeoutSeconds
}
