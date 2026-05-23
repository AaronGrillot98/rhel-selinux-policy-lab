# PowerShell helpers — `scripts/powershell/`

Four PowerShell 7 scripts that let a Windows user drive the rhel-selinux-policy-lab
without ever opening a terminal on the Linux VM. They use the built-in OpenSSH
client, return structured PowerShell objects (not strings), and never store or
accept passwords on the command line.

## Requirements

- PowerShell 7.0+ (`pwsh`). The scripts won't run on Windows PowerShell 5.1 —
  they explicitly declare `#Requires -Version 7.0`.
- OpenSSH client on Windows (ships with Windows 10/11, or install via
  **Settings > Apps > Optional features > OpenSSH Client**).
- An SSH key pair already configured for the lab VM. See
  [`../../WINDOWS_POWERSHELL_GUIDE.md`](../../WINDOWS_POWERSHELL_GUIDE.md).

All scripts use `BatchMode=yes` — they will **not** sit waiting for a password.
If your key isn't set up, the script fails fast with an exit code instead of
hanging.

## Why `-HostName` and not `-Host`?

`-Host` collides with PowerShell's automatic `$Host` variable. Using
`-HostName` keeps the parameter name unambiguous and lets the scripts pass
PSScriptAnalyzer without warnings.

## Scripts

| Script | What it does |
|---|---|
| [`Connect-RhelLab.ps1`](Connect-RhelLab.ps1) | Probes the lab VM and returns hostname, kernel, distribution, and SELinux mode. |
| [`Invoke-RemoteLinuxCommand.ps1`](Invoke-RemoteLinuxCommand.ps1) | Runs a single shell command remotely and returns stdout/stderr + exit code as an object. |
| [`Get-SelinuxStatus.ps1`](Get-SelinuxStatus.ps1) | Parses `getenforce` + `sestatus` into a typed object (current mode, configured mode, policy name, mount point). |
| [`Copy-LabFilesToLinux.ps1`](Copy-LabFilesToLinux.ps1) | scp-uploads a file or directory to the lab VM. |

## Quick examples

```powershell
# 1. Smoke-test the connection.
.\Connect-RhelLab.ps1 -HostName 192.0.2.50 -User labuser

# 2. Run a single read-only command.
.\Invoke-RemoteLinuxCommand.ps1 -HostName 192.0.2.50 -User labuser `
    -Command "getenforce"

# 3. Get a structured SELinux status object.
.\Get-SelinuxStatus.ps1 -HostName 192.0.2.50 -User labuser |
    Format-List

# 4. Push the lab scripts to the VM.
.\Copy-LabFilesToLinux.ps1 -HostName 192.0.2.50 -User labuser `
    -LocalPath ..\bash -RemotePath /home/labuser/lab-scripts
```

## Object output

Every script emits a `[pscustomobject]`. That means you can pipe results:

```powershell
@('192.0.2.50','192.0.2.51') |
    ForEach-Object { .\Get-SelinuxStatus.ps1 -HostName $_ -User labuser } |
    Where-Object { $_.CurrentMode -ne 'Enforcing' } |
    Select-Object HostName, CurrentMode, ConfiguredMode |
    Format-Table
```

## Safety scope

These helpers were written for a **defensive, educational** lab. They do not:

- Store, prompt for, or accept passwords as parameters.
- Modify SELinux policy, services, or files on the remote host. The closest
  any of them comes is `Copy-LabFilesToLinux.ps1`, which scp-uploads to a path
  you specify.
- Bypass host-key checking. `StrictHostKeyChecking=accept-new` adds a new
  host to your known_hosts on first contact and refuses to silently accept
  changes afterwards.

If you want any of these to *change* the remote host, run the corresponding
bash script under `../bash/` — those are designed to mutate state, and they
do it with traps, root checks, and idempotency guards.

## Linting

Run [PSScriptAnalyzer](https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/overview):

```powershell
Install-Module -Name PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path . -Recurse -Severity Warning,Error
```

All four scripts should report zero issues.
