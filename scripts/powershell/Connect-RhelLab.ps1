#Requires -Version 7.0
<#
.SYNOPSIS
    Probe a Red Hat-compatible Linux lab host over SSH and report what's there.

.DESCRIPTION
    Connect-RhelLab opens a one-shot SSH session to the lab VM, runs a small
    read-only script (hostname, kernel, distribution, SELinux mode), and emits
    a single [pscustomobject] describing the result. It does NOT modify the
    remote host.

    Authentication is delegated to the local OpenSSH client. The script uses
    BatchMode=yes so it will never sit waiting for a password -- set up an SSH
    key first (see WINDOWS_POWERSHELL_GUIDE.md). No passwords are stored or
    accepted as parameters.

.PARAMETER HostName
    Remote host name or IPv4 address. (-HostName, not -Host -- the latter
    collides with PowerShell's automatic $Host variable.)

.PARAMETER User
    Remote SSH user. Defaults to the current Windows user.

.PARAMETER Port
    Remote SSH port. Defaults to 22.

.PARAMETER TimeoutSeconds
    SSH connect timeout. Defaults to 10 seconds.

.EXAMPLE
    PS> .\Connect-RhelLab.ps1 -HostName 192.0.2.50 -User labuser

.EXAMPLE
    PS> .\Connect-RhelLab.ps1 -HostName lab-host -User labuser -Port 2222 |
            Format-List

.OUTPUTS
    PSCustomObject with HostName, User, Port, Success, ExitCode,
    RemoteHostname, Kernel, DistributionName, SelinuxMode, RawOutput,
    Timestamp.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$HostName,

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
    Write-Error -Message ("OpenSSH client (ssh) not found in PATH. " +
        "Install it via Settings > Apps > Optional Features, or " +
        "Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0.")
    return
}

$target = "${User}@${HostName}:${Port}"
if (-not $PSCmdlet.ShouldProcess($target, 'Probe Linux host over SSH')) {
    return
}

$remoteScript = @'
set -u
hostname
uname -srm
awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2}' /etc/os-release
if command -v getenforce >/dev/null 2>&1; then getenforce; else echo NA; fi
'@

$sshArgs = @(
    '-o', 'BatchMode=yes',
    '-o', "ConnectTimeout=$TimeoutSeconds",
    '-o', 'StrictHostKeyChecking=accept-new',
    '-p', $Port,
    "${User}@${HostName}",
    'bash -s'
)

$raw = $remoteScript | & ssh @sshArgs 2>&1
$exitCode = $LASTEXITCODE

$lines = @($raw | ForEach-Object { [string]$_ })
$success = ($exitCode -eq 0) -and ($lines.Count -ge 4)

[pscustomobject]@{
    HostName         = $HostName
    User             = $User
    Port             = $Port
    Success          = $success
    ExitCode         = $exitCode
    RemoteHostname   = if ($success) { $lines[0] } else { $null }
    Kernel           = if ($success) { $lines[1] } else { $null }
    DistributionName = if ($success) { $lines[2] } else { $null }
    SelinuxMode      = if ($success) { $lines[3] } else { $null }
    RawOutput        = $raw
    Timestamp        = (Get-Date).ToUniversalTime()
}
