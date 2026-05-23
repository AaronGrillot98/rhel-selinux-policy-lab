#Requires -Version 7.0
<#
.SYNOPSIS
    Read SELinux status from a remote RHEL-compatible host and return it as
    an object.

.DESCRIPTION
    Get-SelinuxStatus runs getenforce + sestatus on the remote host over SSH,
    parses the output, and returns a structured [pscustomobject] with the
    common fields (current mode, configured mode, policy name, etc.). It is
    read-only.

    Useful for scripted checks of multiple hosts:

        @('lab-host-1','lab-host-2') |
            ForEach-Object { .\Get-SelinuxStatus.ps1 -HostName $_ -User labuser }

.PARAMETER HostName
    Remote host name or IP. Use -HostName, not -Host.

.PARAMETER User
    Remote SSH user. Defaults to the current Windows user.

.PARAMETER Port
    Remote SSH port. Defaults to 22.

.PARAMETER TimeoutSeconds
    SSH connect timeout. Defaults to 10 seconds.

.EXAMPLE
    PS> .\Get-SelinuxStatus.ps1 -HostName 192.0.2.50 -User labuser

.EXAMPLE
    PS> .\Get-SelinuxStatus.ps1 -HostName lab-host -User labuser |
            Select-Object HostName, CurrentMode, PolicyName

.OUTPUTS
    PSCustomObject with HostName, Success, CurrentMode, ConfiguredMode,
    PolicyMlsStatus, PolicyDenyUnknown, LoadedPolicyName, MountPoint,
    RootDirectory, RawOutput, Timestamp.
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
    Write-Error -Message "OpenSSH client (ssh) not found in PATH."
    return
}

$target = "${User}@${HostName}:${Port}"
if (-not $PSCmdlet.ShouldProcess($target, 'Query SELinux status')) {
    return
}

$remoteScript = @'
set -u
echo "::GETENFORCE::"
getenforce 2>/dev/null || echo NA
echo "::SESTATUS::"
sestatus 2>/dev/null || true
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

$current = $null
$configured = $null
$mls = $null
$denyUnknown = $null
$policy = $null
$mountPoint = $null
$rootDir = $null

$section = ''
foreach ($line in $lines) {
    if ($line -eq '::GETENFORCE::') { $section = 'enforce'; continue }
    if ($line -eq '::SESTATUS::')   { $section = 'sestatus'; continue }

    if ($section -eq 'enforce' -and $line.Trim()) {
        $current = $line.Trim()
        continue
    }

    if ($section -eq 'sestatus') {
        switch -Regex ($line) {
            '^SELinux status:\s+(.+)$'           { }
            '^SELinuxfs mount:\s+(.+)$'          { $mountPoint  = $Matches[1].Trim() }
            '^SELinux root directory:\s+(.+)$'   { $rootDir     = $Matches[1].Trim() }
            '^Loaded policy name:\s+(.+)$'       { $policy      = $Matches[1].Trim() }
            '^Current mode:\s+(.+)$'             { if (-not $current) { $current = $Matches[1].Trim() } }
            '^Mode from config file:\s+(.+)$'    { $configured  = $Matches[1].Trim() }
            '^Policy MLS status:\s+(.+)$'        { $mls         = $Matches[1].Trim() }
            '^Policy deny_unknown status:\s+(.+)$' { $denyUnknown = $Matches[1].Trim() }
        }
    }
}

[pscustomobject]@{
    HostName          = $HostName
    Success           = ($exitCode -eq 0)
    ExitCode          = $exitCode
    CurrentMode       = $current
    ConfiguredMode    = $configured
    PolicyMlsStatus   = $mls
    PolicyDenyUnknown = $denyUnknown
    LoadedPolicyName  = $policy
    MountPoint        = $mountPoint
    RootDirectory     = $rootDir
    RawOutput         = $raw
    Timestamp         = (Get-Date).ToUniversalTime()
}
