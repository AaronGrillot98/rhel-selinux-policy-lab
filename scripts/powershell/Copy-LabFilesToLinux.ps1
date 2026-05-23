#Requires -Version 7.0
<#
.SYNOPSIS
    Copy lab files from a Windows host to a remote Linux lab host using scp.

.DESCRIPTION
    Copy-LabFilesToLinux wraps the local OpenSSH scp client. It validates that
    the local path exists, calls scp, and returns a structured
    [pscustomobject] describing the result.

    Authentication is delegated to OpenSSH -- set up an SSH key in advance.
    Passwords are never accepted as parameters and never stored.

.PARAMETER HostName
    Remote host name or IP. Use -HostName, not -Host.

.PARAMETER LocalPath
    Local file or directory to upload. Wildcards are not expanded by this
    script -- pass a single path. If it is a directory, the script enables -r.

.PARAMETER RemotePath
    Destination path on the remote host.

.PARAMETER User
    Remote SSH user. Defaults to the current Windows user.

.PARAMETER Port
    Remote SSH port. Defaults to 22.

.PARAMETER TimeoutSeconds
    SSH connect timeout. Defaults to 10 seconds.

.EXAMPLE
    PS> .\Copy-LabFilesToLinux.ps1 -HostName 192.0.2.50 -User labuser `
            -LocalPath .\scripts\bash -RemotePath /home/labuser/scripts

.EXAMPLE
    PS> .\Copy-LabFilesToLinux.ps1 -HostName lab-host -User labuser `
            -LocalPath .\examples\audit-logs\httpd-denial.log `
            -RemotePath /tmp/selinux-lab/

.OUTPUTS
    PSCustomObject with HostName, User, Port, LocalPath, RemotePath, Mode
    (File|Directory), ExitCode, Success, Output, Timestamp.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$HostName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$LocalPath,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$RemotePath,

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

if (-not (Get-Command scp -ErrorAction SilentlyContinue)) {
    Write-Error -Message "OpenSSH scp client not found in PATH."
    return
}

if (-not (Test-Path -LiteralPath $LocalPath)) {
    Write-Error -Message "Local path does not exist: $LocalPath"
    return
}

$item = Get-Item -LiteralPath $LocalPath
$mode = if ($item.PSIsContainer) { 'Directory' } else { 'File' }

$target = "${User}@${HostName}:${RemotePath}"
$operation = "scp $mode '$LocalPath' -> $target"
if (-not $PSCmdlet.ShouldProcess($target, $operation)) {
    return
}

$scpArgs = @(
    '-o', 'BatchMode=yes',
    '-o', "ConnectTimeout=$TimeoutSeconds",
    '-o', 'StrictHostKeyChecking=accept-new',
    '-P', $Port
)
if ($mode -eq 'Directory') { $scpArgs += '-r' }
$scpArgs += $item.FullName
$scpArgs += $target

$output = & scp @scpArgs 2>&1
$exitCode = $LASTEXITCODE

[pscustomobject]@{
    HostName   = $HostName
    User       = $User
    Port       = $Port
    LocalPath  = $item.FullName
    RemotePath = $RemotePath
    Mode       = $mode
    ExitCode   = $exitCode
    Success    = ($exitCode -eq 0)
    Output     = $output
    Timestamp  = (Get-Date).ToUniversalTime()
}
