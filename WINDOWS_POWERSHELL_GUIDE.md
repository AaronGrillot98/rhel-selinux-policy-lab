# Windows PowerShell Guide

Drive the rhel-selinux-policy-lab from Windows. This guide covers
installing PowerShell 7, configuring OpenSSH, generating an SSH key,
copying it to the Linux VM, and using the helper scripts under
[`scripts/powershell/`](scripts/powershell/).

> **Why PowerShell 7 and not 5.1?** The helper scripts declare
> `#Requires -Version 7.0` to get modern parameter-binding, structured
> object output, and consistent UTF-8 behavior. Windows PowerShell 5.1
> still ships on Windows 10/11 — leave it alone; install PS7
> side-by-side.

## 1. Install PowerShell 7

Open **Windows Terminal** (or `cmd.exe`) and run:

```cmd
winget install --id Microsoft.PowerShell --source winget
```

Verify:

```powershell
pwsh -Version
# PowerShell 7.5.0 or later
```

From here on, use `pwsh` to start sessions rather than `powershell`.

## 2. Confirm OpenSSH is available

PowerShell 7 ships on top of Windows' built-in OpenSSH client. Confirm:

```powershell
Get-Command ssh
Get-Command scp
```

If they aren't found:

```powershell
# Run as Administrator.
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

You should now see `ssh.exe` in `C:\Windows\System32\OpenSSH\`.

## 3. Generate an SSH key (if you don't have one)

```powershell
ssh-keygen -t ed25519 -C "selinux-lab-$env:USERNAME"
# Accept the default path (~/.ssh/id_ed25519). Add a passphrase.
```

`ssh-agent` can hold the passphrase for the session so you only type it
once:

```powershell
# Run as Administrator the first time to start the service.
Set-Service ssh-agent -StartupType Automatic
Start-Service ssh-agent
ssh-add ~\.ssh\id_ed25519
```

Print your public key — you'll paste it into the VM next:

```powershell
Get-Content ~\.ssh\id_ed25519.pub
```

## 4. Put the public key on the Linux VM

In the VM (or via the VM's console), as `labuser`:

```bash
mkdir -p ~/.ssh
chmod 700 ~/.ssh
echo 'ssh-ed25519 AAAA... selinux-lab-aaron' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
restorecon -Rv ~/.ssh    # important: SELinux expects these labels
```

> **SELinux note:** the `restorecon` step is easy to forget and breaks
> SSH key auth silently. `~/.ssh/authorized_keys` must be labeled
> `ssh_home_t`. If you copy the file with `scp` and skip restorecon,
> you'll see "Permission denied (publickey)" with no obvious cause.

## 5. Verify connectivity

From PowerShell on Windows:

```powershell
# Replace with your VM's IP / port. For VirtualBox NAT + port forward,
# the IP is 127.0.0.1 and the port is whatever you forwarded (e.g. 2222).
ssh -p 2222 labuser@127.0.0.1 'getenforce'
```

Expected: `Enforcing` printed back to your terminal.

If it hangs on a password prompt, your key isn't being used. Verify
`~/.ssh/authorized_keys` on the VM has the right line and that
`restorecon` ran.

## 6. Use the helper scripts

```powershell
cd path\to\rhel-selinux-policy-lab\scripts\powershell
```

### Probe the lab VM

```powershell
.\Connect-RhelLab.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser
```

Returns a single object you can pipe:

```
HostName         : 127.0.0.1
User             : labuser
Port             : 2222
Success          : True
RemoteHostname   : lab-host
Kernel           : Linux 5.14.0-427.13.1.el9_4.x86_64 x86_64
DistributionName : Rocky Linux 9.4 (Blue Onyx)
SelinuxMode      : Enforcing
...
```

### Run a one-off command

```powershell
.\Invoke-RemoteLinuxCommand.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser `
    -Command "sudo ausearch -m AVC -ts recent | tail -20"
```

> If `sudo` over SSH asks for a password, configure passwordless `sudo`
> for `labuser` in the VM (`sudo visudo` → `labuser ALL=(ALL) NOPASSWD:
> ALL`). Only do this in your lab VM, never in production.

### Get a typed SELinux status object

```powershell
.\Get-SelinuxStatus.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser |
    Format-List
```

### Copy files up

```powershell
.\Copy-LabFilesToLinux.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser `
    -LocalPath ..\bash -RemotePath /home/labuser/lab-scripts
```

The `Mode` field of the returned object will say `Directory` (it
auto-detected) and `scp -r` was used.

## 7. A useful pattern: check many hosts

Because every script returns an object, you can fan out cheaply:

```powershell
@(
    @{ HostName = '127.0.0.1'; Port = 2222 }
    @{ HostName = '127.0.0.1'; Port = 2223 }
) | ForEach-Object {
    .\Get-SelinuxStatus.ps1 -HostName $_.HostName -Port $_.Port -User labuser
} | Where-Object { $_.CurrentMode -ne 'Enforcing' } |
    Select-Object HostName, CurrentMode, ConfiguredMode |
    Format-Table
```

That's the same pipeline shape you'd use against fifty servers.

## 8. Common troubleshooting

**`ssh` from PowerShell prompts for a password every time**
Either your key isn't loaded into `ssh-agent`, or
`~/.ssh/authorized_keys` on the VM has wrong perms or labels. Verify
both ends:

```bash
# On the VM:
ls -lZ ~/.ssh/authorized_keys
# expect: -rw------- ... unconfined_u:object_r:ssh_home_t:s0 ...
```

**"Host key verification failed."**
The VM's host key changed (you reinstalled). Remove the stale entry:

```powershell
ssh-keygen -R '[127.0.0.1]:2222'
```

Then reconnect once to accept the new key.

**`scp` says "lost connection"**
Often a path problem. Quote remote paths and use `${HostName}:path`
form. The Copy-LabFilesToLinux script handles this for you.

**`Invoke-ScriptAnalyzer` flags warnings**
Make sure you've installed the latest module:

```powershell
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
```

Then run from `scripts/powershell/`:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Severity Warning,Error
```

All four scripts in this repo should report zero issues.

**`BatchMode=yes` means I can't type a password — by design**
The scripts intentionally fail fast rather than hang on a prompt. Set
up your SSH key once and you'll never deal with this again.

## 9. Why `-HostName` (not `-Host`)?

PowerShell has a built-in automatic variable `$Host`. A parameter named
`-Host` shadows it, which the script analyzer flags and which can cause
subtle bugs (your script's `$Host` is now the parameter value, not the
host info object). Every script in this lab uses `-HostName` to stay
clear of that collision.

## 10. Where to look next

- [`scripts/powershell/README.md`](scripts/powershell/README.md) —
  inline reference for the four helpers.
- [`LAB_WALKTHROUGH.md`](LAB_WALKTHROUGH.md) — run the full lab once
  you're connected.
- [`SCREENSHOTS_GUIDE.md`](SCREENSHOTS_GUIDE.md) — what to capture for
  a portfolio post that shows the Windows-driving-Linux workflow.
