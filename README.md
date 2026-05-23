# rhel-selinux-policy-lab

**A hands-on Red Hat Linux and SELinux troubleshooting lab with Python, Bash, and PowerShell automation.**

[![CI](https://github.com/AaronGrillot98/rhel-selinux-policy-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/AaronGrillot98/rhel-selinux-policy-lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![Tests](https://img.shields.io/badge/tests-47%20passing-brightgreen)](#testing)
[![Coverage](https://img.shields.io/badge/coverage-96%25-brightgreen)](#testing)
[![mypy](https://img.shields.io/badge/mypy-strict-2a6db2)](https://mypy-lang.org/)
[![Ruff](https://img.shields.io/badge/code%20style-ruff-261230)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> A defensive, educational lab for learning to **diagnose** SELinux denials
> on Red Hat Enterprise Linux 9 and its rebuilds (Rocky, AlmaLinux, CentOS
> Stream) — not to bypass them. The Python CLI parses real `/var/log/audit/audit.log`
> output, classifies the denial into one of six categories, and produces
> Markdown or JSON remediation reports. The Bash and PowerShell automation
> drives the lab end to end.

---

## What this project does

1. **Parses** raw SELinux AVC denial records from `/var/log/audit/audit.log`
   *and* `ausearch -m AVC` output into typed pydantic models.
2. **Classifies** each denial into one of six categories: wrong file
   context, missing boolean, port labeling, non-standard path, custom
   policy needed, or unknown.
3. **Recommends** a defensive, persistent fix — `semanage fcontext` +
   `restorecon`, `setsebool -P`, `semanage port`, or a reviewed custom
   module. **Never** recommends disabling SELinux.
4. **Generates** Markdown or JSON reports a human can read or a pipeline
   can consume.
5. **Automates** the lab from setup to cleanup with eight shellcheck-clean
   bash scripts.
6. **Bridges** Windows and Linux with four PowerShell 7 helpers that
   return structured objects, not strings.
7. **Demonstrates** a minimal custom SELinux policy module — the *last*
   resort, not the first.

## Why this matters

The job market for cybersecurity, DevSecOps, and platform security
roles assumes you can read an AVC denial and write the right
`semanage fcontext` line. Most candidates can't. This project turns
"I studied SELinux" into "here is a working tool I built that classifies
and explains SELinux denials, with tests, CI, and documentation."

## Skills demonstrated

- **Python:** Typer CLI, pydantic v2 models, ruff + mypy `--strict` +
  bandit, ≥ 95% pytest coverage, custom regex parsers for audit records.
- **Bash:** SPDX-licensed, `set -euo pipefail`, trap-based cleanup,
  `shellcheck`-clean, RHEL-lineage detection, idempotent fixes.
- **PowerShell 7:** `[CmdletBinding(SupportsShouldProcess)]`, approved
  verbs, structured object output, `Invoke-ScriptAnalyzer`-clean,
  `-HostName` (not `-Host`) to avoid the `$Host` collision.
- **Red Hat Enterprise Linux 9** ecosystem: Rocky 9 / AlmaLinux 9 / RHEL
  9 conventions, `dnf` (works on dnf4 *and* dnf5), `auditd`, `httpd`,
  systemd unit management.
- **SELinux:** type enforcement, AVC denial parsing, file contexts,
  booleans, port labeling, custom modules with `checkmodule` +
  `semodule_package`, the relabel vs custom-module decision.
- **Defensive security:** least-privilege custom policy, refusal to
  recommend bypasses, redaction of sensitive fields in reports.
- **Engineering hygiene:** CI matrix across Python 3.11 / 3.12 / 3.13,
  pre-commit hooks (ruff, ruff-format, shellcheck, markdownlint),
  pip-audit, hatchling build, semantic versioning.

## Architecture

```mermaid
flowchart LR
    A[/var/log/audit/audit.log/] -->|ausearch -m AVC| B[Bash:<br/>04_collect_audit_logs.sh]
    B --> C[Python:<br/>audit_parser.py]
    C --> D[Python:<br/>denial_classifier.py]
    D --> E[Python:<br/>recommendations.py]
    E --> F[Python:<br/>report_writer.py]
    F --> G[Markdown report]
    F --> H[JSON report]
    I[Windows PowerShell 7] -->|SSH| J[Linux VM]
    J --> A
    style D fill:#fde68a,stroke:#92400e
    style E fill:#bbf7d0,stroke:#166534
```

## Repository layout

```
rhel-selinux-policy-lab/
├── selinux_lab/              # Python package: parser, classifier, recommendations, CLI
├── tests/                    # 47 tests, 95%+ coverage, no Linux required
├── scripts/
│   ├── bash/                 # 8 lab automation scripts (shellcheck-clean)
│   └── powershell/           # 4 PowerShell 7 helpers (PSScriptAnalyzer-clean)
├── selinux-policy/           # Minimal custom .te/.if/.fc module + build script
├── examples/
│   ├── audit-logs/           # 4 synthetic AVC log fixtures
│   ├── reports/              # Example Markdown reports
│   └── configs/              # Sample httpd.conf + demo-index.html
├── .github/workflows/ci.yml  # Python matrix + shellcheck
├── BEGINNER_SETUP_GUIDE.md   # Windows -> VM -> lab in ~60 minutes
├── LAB_WALKTHROUGH.md        # End-to-end run
├── SELINUX_CONCEPTS.md       # Field guide
├── WINDOWS_POWERSHELL_GUIDE.md
├── SCREENSHOTS_GUIDE.md
├── SECURITY.md               # Security policy + educational-use disclaimer
├── pyproject.toml            # Single source of truth for deps + tool config
└── README.md
```

## Quickstart

### Linux

```bash
git clone https://github.com/AaronGrillot98/rhel-selinux-policy-lab.git
cd rhel-selinux-policy-lab
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Offline demo -- no Linux/SELinux needed, just the Python package.
python3 -m selinux_lab.cli mock-demo

# Real lab (needs Rocky/Alma/RHEL 9 or Fedora KDE).
./scripts/bash/00_check_environment.sh
sudo ./scripts/bash/01_install_lab_tools.sh
# ...follow LAB_WALKTHROUGH.md
```

### Windows (PowerShell 7)

```powershell
git clone https://github.com/AaronGrillot98/rhel-selinux-policy-lab.git
cd rhel-selinux-policy-lab
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

pytest                                          # 47 tests, ~1 second
python -m selinux_lab.cli mock-demo             # offline demo

# Drive a Linux VM remotely:
cd scripts\powershell
.\Connect-RhelLab.ps1 -HostName 127.0.0.1 -Port 2222 -User labuser
```

Full setup: [`BEGINNER_SETUP_GUIDE.md`](BEGINNER_SETUP_GUIDE.md).

## Demo commands

```bash
# Mock demo using bundled fake data:
python3 -m selinux_lab.cli mock-demo

# Analyze a real or sample audit log:
python3 -m selinux_lab.cli analyze examples/audit-logs/mixed-denials.log

# Save the report:
python3 -m selinux_lab.cli analyze examples/audit-logs/httpd-denial.log \
    --save examples/reports/my-report.md

# JSON for automation:
python3 -m selinux_lab.cli analyze examples/audit-logs/port-denial.log --json

# Short explanations of core concepts:
python3 -m selinux_lab.cli explain avc
python3 -m selinux_lab.cli explain contexts
python3 -m selinux_lab.cli explain booleans

# Triage checklist:
python3 -m selinux_lab.cli checklist
```

Both `selinux-lab ...` (installed entry point) and `python -m
selinux_lab.cli ...` work and are interchangeable.

## Screenshots

See [`SCREENSHOTS_GUIDE.md`](SCREENSHOTS_GUIDE.md) for what to capture
and where to put them. The recommended set:

1. `getenforce` on a Rocky 9 VM
2. Bash lab setup running in Konsole
3. The 403 denial triggered
4. `ausearch` showing the AVC record
5. The Python CLI classifying the denial
6. The saved Markdown report rendered on GitHub
7. PowerShell driving the VM remotely
8. GitHub Actions passing

## Developing on Fedora, targeting RHEL

This project is developed on **Fedora KDE Plasma** — the upstream of
RHEL — and validated against **Rocky Linux 9** before any release tag.
That's the same workflow Red Hat itself uses: features land in Fedora
first and stabilize into RHEL.

What's the same and what differs:

- **Same:** package names for the tools this lab uses
  (`policycoreutils`, `policycoreutils-python-utils`,
  `setroubleshoot-server`, `audit`, `httpd`, `setools-console`).
- **Different:** Fedora ships a newer `selinux-policy` than RHEL 9, so
  some types and booleans may differ slightly. Fedora 41+ uses `dnf5`
  by default; the `dnf` shim still works.
- **The scripts** prefer the RHEL-compatible command in every case and
  note the Fedora variant in comments.

If your end goal is to demonstrate competence with the RHEL family in a
job context: develop on Fedora, validate on Rocky 9, tag releases only
after both pass.

## What I learned

- Reading an AVC denial is more useful than reading any documentation
  *about* AVC denials. Six categories cover ~90% of the real-world
  cases.
- The right SELinux fix is almost always the *narrowest* one —
  `semanage fcontext` on one path, not a custom module; one boolean,
  not a `setenforce 0`. The recommendation engine in this lab is
  built around that principle, and writing it made me notice how many
  internet "fixes" violate it.
- Type-checked Python (`mypy --strict`) and pydantic v2 frozen models
  catch a category of bugs that tests don't — and they catch them at
  edit time, not at runtime.
- Bash discipline (`set -euo pipefail`, `shellcheck`, idempotent fixes)
  is the difference between "ran once on my laptop" and
  "demonstrably safe to run again."
- PowerShell 7's object pipeline is a real superpower once you commit
  to never emitting raw strings from your scripts.
- _Developed on Fedora KDE Plasma — the upstream of RHEL — and
  validated against Rocky Linux 9 to mirror Red Hat's own Fedora-to-RHEL
  stabilization workflow._

## Interview talking points

- **"Walk me through fixing an SELinux denial."** Read the AVC record,
  identify scontext/tcontext/permission/tclass, decide whether the
  type is wrong (relabel), a boolean is off, a port is unlabeled, or
  it's an uncommon class (custom module). Apply the narrowest fix.
- **"Why is `chmod 777` not a fix for an AVC denial?"** SELinux runs
  *after* DAC. A denial is a label problem, not a mode problem.
  `chmod` doesn't touch labels.
- **"What's the difference between `chcon` and `semanage fcontext`?"**
  `chcon` changes the on-disk label right now but doesn't persist in
  the policy database; `semanage fcontext` registers the rule so the
  next `restorecon` (or a full relabel) reapplies it. Use the second
  for the actual fix.
- **"When would you write a custom policy module?"** When no existing
  type, no boolean, and no port label fits — *and* you've read every
  rule the module installs. The `audit2allow -M` one-liner is
  triage, not deployment.
- **"How do you keep your bash automation safe?"**
  `set -euo pipefail`, `shellcheck`, `trap` for cleanup, root checks,
  RHEL-lineage detection, and a guard function that refuses to delete
  paths outside the lab's whitelist.

## Resume Bullets

- Built a Red Hat-compatible SELinux troubleshooting lab using Python, Bash, and PowerShell to analyze audit logs, classify AVC denials, and generate remediation reports.
- Automated Linux security lab setup with Bash scripts covering audit tools, Apache service configuration, SELinux file contexts, and controlled denial generation.
- Developed PowerShell helper scripts for remote Linux administration over SSH from Windows, including SELinux status checks and remote command execution.
- Authored beginner-friendly documentation explaining SELinux contexts, booleans, AVC denials, audit logs, and safe remediation workflows.
- Shipped a typed Python CLI (Typer + pydantic v2) with 47 tests at 95%+ coverage, mypy `--strict`, bandit, and pip-audit gates on every commit.

## Roadmap

- [ ] Optional `journalctl --identifier=setroubleshoot` parsing as a
      second input source.
- [ ] Additional classifier rules: dbus denials, container/`container_t`
      domains.
- [ ] HTML report renderer in addition to Markdown.
- [ ] Ansible role wrapping the bash scripts for multi-host labs.
- [ ] A `selinux-lab diff` subcommand that compares two reports and
      shows which denials remain after a fix.

## Testing

```bash
make all       # ruff + mypy --strict + bandit + pip-audit + pytest (with coverage)
make test      # just pytest with coverage (fails below 85%)
make lint      # ruff check
make format    # ruff format
make typecheck # mypy --strict
make security  # bandit + pip-audit
make demo      # python -m selinux_lab.cli mock-demo
```

Current totals: **47 tests, 95.6% coverage, mypy --strict clean,
bandit clean, ruff clean, shellcheck clean, PSScriptAnalyzer clean.**

## License

[MIT](LICENSE). See [`SECURITY.md`](SECURITY.md) for the project's
defensive-use disclaimer and reporting policy.

---

_If this project helped you nail an SELinux interview question, I'd love
to hear about it._
