# Screenshots Guide

What to capture for the GitHub README and a portfolio post. Each shot
below answers a specific question a reviewer will ask. Skip captures
that don't apply to your setup.

## Capture environment

This lab is developed on **Fedora KDE Plasma** (the upstream of RHEL).
Reproducing the look of the screenshots in the README:

- **Terminal:** Konsole (the KDE default). On RHEL/Rocky 9 with GNOME
  the equivalent is GNOME Terminal — same content, slightly different
  chrome.
- **Screenshotter:** [Spectacle](https://apps.kde.org/spectacle/),
  Wayland-compatible. Use `Shift+PrtSc` for a rectangular selection;
  Spectacle copies to clipboard and offers Save As. PNG is preferred
  over JPEG for sharp text.
- **Desktop:** Plasma 6 on Fedora 42 KDE Edition.

On Windows, use `Win+Shift+S` (Snip & Sketch) and save as PNG.

## Conventions

- Crop tight. Don't include irrelevant taskbars or wallpapers.
- Use a font ≥ 14pt in your terminal before capturing.
- Light-on-dark and dark-on-light both work; pick one and stay
  consistent across the set.
- Redact any real hostname, IP, or username your terminal happens to
  show. The lab itself uses `lab-host`, `labuser`, and `192.0.2.x`.

## Suggested captions

For each screenshot, save with a stable filename in a `docs/img/`
directory you create (gitignored if you want — the README's image
references are optional). Use the captions verbatim or rewrite to your
voice.

### 1. Repo homepage

- **Capture:** the GitHub repo page after pushing — title, badges,
  README rendered, file tree.
- **Why it matters:** first thing a recruiter or hiring manager lands
  on.
- **Caption:** _rhel-selinux-policy-lab on GitHub: passing CI, Python
  3.13, MIT license, ruff-formatted._

### 2. Linux VM running `getenforce`

- **Capture:** A Konsole window inside the VM showing:
  - `cat /etc/os-release | head -3`
  - `getenforce` → `Enforcing`
- **Why it matters:** proves the lab is running on a real
  RHEL-compatible host in enforcing mode.
- **Caption:** _Rocky Linux 9.4, SELinux enforcing. The lab's baseline
  state._

### 3. Bash lab setup running

- **Capture:** Konsole running `sudo ./scripts/bash/01_install_lab_tools.sh`
  with the tail of the output visible (`auditd: active`,
  `httpd: active`).
- **Why it matters:** shows the bash automation in motion.
- **Caption:** _01_install_lab_tools.sh installs the SELinux userspace
  toolchain and starts auditd + httpd._

### 4. Triggering the denial

- **Capture:** Output of `sudo ./scripts/bash/03_trigger_selinux_denial.sh`
  ending with `HTTP status: 403` and `Got 403 -- that's the SELinux
  denial we wanted.`
- **Why it matters:** the denial is real and reproducible.
- **Caption:** _Apache returns 403 because /srv/demo-web carries the
  wrong SELinux label. Exactly what the lab wants to see._

### 5. `ausearch` showing the AVC denial

- **Capture:** `sudo ausearch -m AVC -ts recent | tail -10` with the
  `type=AVC` line clearly visible and the `scontext=…:httpd_t:…` and
  `tcontext=…:default_t:…` (or `var_t`) fields legible.
- **Why it matters:** anchors the lab in real audit log output, not
  fixtures.
- **Caption:** _The raw AVC denial in /var/log/audit/audit.log. The
  tcontext type is the smoking gun._

### 6. Python CLI analyzing the audit log

- **Capture:** `python3 -m selinux_lab.cli analyze /tmp/selinux-lab/avc-collected.log`
  showing the rich summary table AND part of the Markdown report.
- **Why it matters:** the Python work in one frame.
- **Caption:** _selinux-lab analyze classifies the denial and generates
  a Markdown remediation report with suggested commands._

### 7. Markdown report on GitHub

- **Capture:** the saved report rendered as Markdown — either on GitHub
  or in VS Code preview.
- **Why it matters:** demonstrates the report format is publication-quality.
- **Caption:** _A generated denial report viewed on GitHub — sections,
  evidence, suggested commands, and "What Not To Do."_

### 8. PowerShell driving the VM remotely

- **Capture:** PowerShell 7 in Windows Terminal running
  `.\Get-SelinuxStatus.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser
  | Format-List` with the structured object output visible.
- **Why it matters:** shows the Windows ⇄ Linux interop story.
- **Caption:** _Get-SelinuxStatus.ps1 returns a structured PowerShell
  object pulled from a remote Rocky Linux VM over SSH._

### 9. GitHub Actions passing

- **Capture:** the Actions tab on the repo, latest run green, with the
  matrix expanded showing Python 3.11 / 3.12 / 3.13 and the
  ShellCheck job.
- **Why it matters:** CI works on a fresh fork; tests + lint + types +
  security all pass.
- **Caption:** _CI: pytest with 95%+ coverage, ruff, ruff format,
  mypy --strict, bandit, pip-audit, and shellcheck — all green._

### 10. The selinux-policy module folder

- **Capture:** `ls selinux-policy/` followed by the head of
  `demo_httpd_custom.te` (the `module` line and the `require {` block).
- **Why it matters:** shows the lab includes a real custom policy
  module, not just analysis.
- **Caption:** _demo_httpd_custom — a minimal least-privilege custom
  SELinux module. Builds with checkmodule + semodule_package._

## Putting them in the README

```markdown
![Repo homepage](docs/img/01-repo-home.png)
![getenforce in the VM](docs/img/02-getenforce.png)
![Bash install script](docs/img/03-install.png)
...
```

GitHub renders relative paths in README.md. Keep image files under
500 KB each — the `.pre-commit-config.yaml` enforces this with the
`check-added-large-files` hook.

## A word on consistency

Recruiters scan READMEs fast. A coherent set of 5–10 screenshots in the
same style does more for you than 30 mixed ones. Pick the most
representative shots from the list above (numbers 4, 5, 6, 8 are the
"money shots" if you only do four) and lead with them.
