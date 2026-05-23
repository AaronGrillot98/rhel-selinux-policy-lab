# Beginner Setup Guide

Get from "I have a Windows laptop" to "I just ran the SELinux lab end to
end" in roughly 60 minutes. No prior Linux experience required, but you
should be comfortable installing software on Windows.

> **Where you'll end up:** A virtual machine running a Red Hat-family
> Linux distribution, the lab repo cloned into your home directory, the
> Python CLI installed, and a successful run of `mock-demo` followed by
> the full walkthrough.

## 1. Install a hypervisor

You need something that runs Linux VMs. Pick one:

| Option | Best for | Cost |
|---|---|---|
| **VirtualBox** | Beginners, free, cross-platform | Free |
| **VMware Workstation Pro** | Mature, fast, polished | Free for personal use |
| **Hyper-V** | Built into Windows 11 Pro / Enterprise | Free |
| **Proxmox VE** | Lab server / homelab | Free |

For a first time, **VirtualBox** is the simplest. Download it from
<https://www.virtualbox.org/wiki/Downloads> and install with defaults.

## 2. Download a RHEL-compatible Linux ISO

The lab targets RHEL 9. You have four reasonable choices:

| Distribution | Why pick it |
|---|---|
| **Rocky Linux 9** ⭐ | Closest 1:1 to RHEL 9. Free and recommended. |
| **AlmaLinux 9** | Also 1:1 to RHEL 9. Either is fine. |
| **CentOS Stream 9** | Upstream of RHEL — a little ahead of the released RHEL. |
| **Fedora KDE (42+)** | Newer policy. Modern desktop. Acceptable if you accept slightly different label names. |

Download links:

- Rocky Linux 9 minimal: <https://rockylinux.org/download>
- AlmaLinux 9 minimal: <https://almalinux.org/get-almalinux>
- Fedora KDE: <https://fedoraproject.org/spins/kde>

Get the **minimal** ISO (~1.5 GB) unless you specifically want a GUI.

## 3. Create the VM

In VirtualBox: **New → Linux → Red Hat (64-bit)**. Recommended settings:

- **CPUs:** 2
- **RAM:** 4 GB
- **Disk:** 30 GB dynamically allocated
- **Network:** NAT (default) is fine. If you want to SSH in from
  PowerShell on the same machine, add a **port forwarding** rule:
  Host `2222` → Guest `22`. Then in PowerShell you can connect as
  `ssh -p 2222 labuser@127.0.0.1`.

Attach the ISO and boot.

## 4. Install Linux

Follow the installer:

- **Software selection:** "Minimal Install" or "Server" — no GUI needed.
- **User:** create a regular user named `labuser` and **check "Make this
  user administrator"** so they get `sudo` rights. Set a password.
- **Root password:** set one or disable root login. The lab does not
  need root login over SSH.
- **Network:** turn the interface **On** before clicking Done. The
  installer needs internet to pull packages.

Reboot. Log in as `labuser`.

## 5. Confirm SELinux is enforcing

```bash
$ getenforce
Enforcing
```

If it says `Disabled` (rare on a fresh install), follow Red Hat's
[Enabling SELinux](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/9/html/using_selinux/changing-selinux-states-and-modes_using-selinux)
guide. The lab cannot run without SELinux.

## 6. Install Git and Python

```bash
sudo dnf install -y git python3 python3-pip
python3 --version    # should be >= 3.11
```

Rocky/Alma 9 ship Python 3.9 by default. The lab requires Python 3.11+.
On RHEL/Rocky/Alma 9 you can install Python 3.11 via:

```bash
sudo dnf install -y python3.11 python3.11-pip
alias python3=python3.11   # for the current shell
```

On Fedora KDE the default `python3` is already 3.12+.

## 7. Clone the repository

```bash
cd ~
git clone https://github.com/<your-username>/rhel-selinux-policy-lab.git
cd rhel-selinux-policy-lab
```

(If you haven't pushed to GitHub yet, use the path you cloned to.)

## 8. Set up a Python virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

The last command installs the package in editable mode plus the dev
dependencies (`pytest`, `ruff`, `mypy`, `bandit`, `pip-audit`).

## 9. Run the offline mock demo

```bash
python3 -m selinux_lab.cli mock-demo
```

This runs against bundled synthetic audit data. It does **not** need
SELinux or root — perfect for verifying the install. You should see a
summary table followed by a Markdown report with three denials
classified.

## 10. Run the environment check

```bash
./scripts/bash/00_check_environment.sh
```

Read the output — it will tell you which tools the lab needs that
aren't installed yet.

## 11. Install the lab tools and run the walkthrough

```bash
sudo ./scripts/bash/01_install_lab_tools.sh
```

Then follow [`LAB_WALKTHROUGH.md`](LAB_WALKTHROUGH.md) from step 3
onwards.

## 12. (Optional) Use PowerShell from Windows to drive the VM

If you want to keep working from Windows and just *use* the Linux VM
remotely:

```powershell
# Test the connection.
cd path\to\rhel-selinux-policy-lab\scripts\powershell
.\Connect-RhelLab.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser

# Run a single command remotely.
.\Invoke-RemoteLinuxCommand.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser `
    -Command "getenforce"

# Get a structured SELinux status object.
.\Get-SelinuxStatus.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser |
    Format-List
```

Full details in [`WINDOWS_POWERSHELL_GUIDE.md`](WINDOWS_POWERSHELL_GUIDE.md).

## Common troubleshooting

**`python3 -m selinux_lab.cli` says "No module named selinux_lab"**
You forgot to activate the virtual environment after a new shell.
Run `source .venv/bin/activate` and retry.

**`pip install -e ".[dev]"` fails with "metadata-generation-failed"**
A stale README placeholder is missing. Verify `README.md` exists at the
repo root.

**`getenforce` says `Disabled`**
You need to re-enable SELinux. On RHEL 9+ this requires a kernel
parameter change. Edit `/etc/selinux/config` to set `SELINUX=enforcing`,
remove `selinux=0` from your kernel command line if present, then
reboot. The lab cannot run without enforcement.

**HTTP 403 in step 4 but no AVC denial in the audit log**
`auditd` may not be running. Check with `systemctl status auditd` and
start it with `sudo systemctl enable --now auditd`. Or `dontaudit` may
be suppressing it — try `sudo semodule -DB` (then `sudo semodule -B`
when done).

**The `ssh` command on Windows says "Permission denied (publickey)"**
You haven't put your public key into the VM's `~/.ssh/authorized_keys`
yet. The Windows PowerShell guide walks through that setup.

**`dnf` is slow or fails on Rocky/Alma**
Use the closest mirror:
`sudo dnf config-manager --setopt=fastestmirror=True`. Or switch to
your country's mirror manually.

**`semanage` is not found**
Run `sudo dnf install -y policycoreutils-python-utils`. This is what
script 01 installs; if you skipped it, install it now.

## You're done when…

- [ ] `getenforce` returns `Enforcing` in the VM
- [ ] `python3 -m selinux_lab.cli mock-demo` produces output
- [ ] `./scripts/bash/00_check_environment.sh` reports everything green
- [ ] You can SSH from Windows PowerShell into the VM
- [ ] You've finished [`LAB_WALKTHROUGH.md`](LAB_WALKTHROUGH.md) at
      least once

After that, the lab is yours to play with — break the denial,
re-analyze it, write your own detections.
