#Requires -Version 7.0
<#
.SYNOPSIS
    Run a single shell command on a remote Linux lab host via SSH.

.DESCRIPTION
    Invoke-RemoteLinuxCommand executes the command supplied via -Command on
    the remote host using the local OpenSSH client. It captures stdout and
    stderr (combined), records the exit code, and returns a structured
    [pscustomobject].

    Authentication is delegated to OpenSSH -- set up an SSH key in advance.
    Passwords are never accepted as parameters and never stored. The command
    is sent verbatim; the user is responsible for any quoting.

.PARAMETER HostName
    Remote host name or IP. Use -HostName, not -Host (which collides with
    PowerShell's automatic $Host variable).

.PARAMETER User
    Remote SSH user. Defaults to the current Windows user.

.PARAMETER Command
    Shell command to run on the remote host. Quote it.

.PARAMETER Port
    Remote SSH port. Defaults to 22.

.PARAMETER TimeoutSeconds
    SSH connect timeout in seconds. Defaults to 10.

.EXAMPLE
    PS> .\Invoke-RemoteLinuxCommand.ps1 -HostName 192.0.2.50 -User labuser `
            -Command "getenforce"

.EXAMPLE
    PS> .\Invoke-RemoteLinuxCommand.ps1 -HostName lab-host -User labuser `
            -Command "sudo ausearch -m AVC -ts recent" |
            Select-Object -ExpandProperty Output

.OUTPUTS
    PSCustomObject with HostName, User, Port, Command, ExitCode, Success,
    Output, Timestamp.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$HostName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Command,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$User = $env:USERNAME,

    [Parameter()]
    [ValidateRange(1, 65535)]
    [int]$Port = 22,

    [Parameter()]
    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
    Write-Error -Message "OpenSSH client (ssh) not found in PATH."
    return
}

$target = "${User}@${HostName}:${Port}"
$operation = "Run remote command: $Command"
if (-not $PSCmdlet.ShouldProcess($target, $operation)) {
    return
}

$sshArgs = @(
    '-o', 'BatchMode=yes',
    '-o', "ConnectTimeout=$TimeoutSeconds",
    '-o', 'StrictHostKeyChecking=accept-new',
    '-p', $Port,
    "${User}@${HostName}",
    $Command
)

$output = & ssh @sshArgs 2>&1
$exitCode = $LASTEXITCODE

[pscustomobject]@{
    HostName  = $HostName
    User      = $User
    Port      = $Port
    Command   = $Command
    ExitCode  = $exitCode
    Success   = ($exitCode -eq 0)
    Output    = $output
    Timestamp = (Get-Date).ToUniversalTime()
}
