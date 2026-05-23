# Security & Educational-Use Policy

This single document is the project's security policy **and** its
educational-use disclaimer. If you're looking for a separate
`DISCLAIMER.md`, you're in the right place — the two were merged.

## Scope and intent

rhel-selinux-policy-lab is a **defensive, educational** project. It
exists to help people:

- Understand SELinux on RHEL-compatible systems.
- Read and classify AVC denials.
- Apply persistent, narrow remediations.
- Practice Python, Bash, and PowerShell automation in a Linux-security
  context.

It is not a penetration-testing toolkit, not an offensive-security
training repository, and not a substitute for Red Hat's official
documentation or your organization's change-control process.

## What this project deliberately does **not** include

- No exploit code, payloads, or shellcode.
- No SELinux bypass techniques.
- No methods for disabling, weakening, or evading enforcement.
- No credential collection, brute-forcing, or password automation.
- No persistence mechanisms (rootkits, scheduled-task backdoors, etc.).
- No malicious automation (worms, droppers, lateral-movement helpers).
- No code that escalates privileges beyond what `sudo` itself allows
  for the running user.

If you find content in this repository that you think crosses any of
these lines, treat it as a defect and report it (see "Reporting an
issue" below).

## What the lab can change on a real system

When you run the bash scripts under `scripts/bash/` with `sudo`, they:

- Install packages from your already-configured repositories
  (`policycoreutils`, `setroubleshoot-server`, `audit`, `httpd`,
  `setools-console`).
- Create `/srv/demo-web/` and write a small HTML file in it.
- Write `/etc/httpd/conf.d/demo-web.conf` (removed by the cleanup
  script).
- Add an `fcontext` rule for `/srv/demo-web(/.*)?` (removable with
  `semanage fcontext -d` or by running the restore script).
- Read `/var/log/audit/audit.log` and copy the relevant records into
  `/tmp/selinux-lab/`.
- Run `restorecon -Rv /srv/demo-web` to apply labels.

The cleanup script (`99_cleanup_lab.sh`) removes every lab artifact it
can and refuses to delete anything outside the lab's whitelisted paths.

## Authorization

Run this lab only on systems you own or are explicitly authorized to
administer. The standard cautions apply:

- Do not run on production systems without your change-management
  process approving each step.
- Do not permanently set SELinux to permissive or disabled on systems
  you don't own, even "just to try the lab."
- Validate any persistent fix (`semanage fcontext`, custom modules)
  with an experienced administrator before applying it to a system
  that matters to other people.

## AI and code limitations

Substantial portions of this lab were drafted with the assistance of
AI tooling. Specifically:

- The Python parser, classifier, and recommendation logic have been
  reviewed, type-checked (`mypy --strict`), security-scanned (`bandit`,
  `pip-audit`), and tested (≥ 95% line coverage).
- The Bash scripts pass `shellcheck` at Warning severity.
- The PowerShell scripts pass `Invoke-ScriptAnalyzer` at Warning /
  Error severity.

Those checks raise the floor — they don't guarantee perfection. AI
suggestions can be confidently wrong, particularly about edge cases in
SELinux policy semantics. Treat the analyzer's recommendations as
*starting points*. Read every `audit2allow` `.te` before installing
it; confirm `semanage` commands with `-l` listings before and after;
verify port labels with `semanage port -l`.

This project does **not** replace:

- Red Hat's [SELinux User's and Administrator's Guide](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/9/html/using_selinux/index)
- Your organization's change control and review process
- Hands-on practice on a real lab system

## Reporting an issue

If you find:

- An offensive technique or piece of code that shouldn't be here
- A defect that could cause data loss when a script is run as `sudo`
- A credential, real IP, real hostname, or other PII inadvertently
  committed
- A dependency vulnerability `pip-audit` missed

Please open a GitHub issue with the **bug report** template, or — if
the issue is sensitive — contact the maintainer directly via the email
in your `git log` for the most recent commits.

Please do **not** report generic SELinux policy bugs here; those
belong to upstream (`selinux-policy` package on RHEL, Fedora, or
container-selinux). For the SELinux project itself, see
<https://github.com/SELinuxProject/selinux>.

## Dependencies

Direct runtime dependencies:

- [`typer`](https://typer.tiangolo.com/) — CLI framework.
- [`rich`](https://rich.readthedocs.io/) — terminal formatting.
- [`pydantic`](https://docs.pydantic.dev/) — typed data models.

The CI pipeline runs `pip-audit` against the locked dependency tree on
every push. If a published advisory affects any of the above (or their
transitive deps), CI fails until the lock is bumped.

## Versioning and supportability

- The project follows semantic versioning.
- 0.x releases may break compatibility.
- The Python CLI commits to supporting Python 3.11, 3.12, and 3.13.
  Earlier Pythons are not supported.
- The bash and PowerShell scripts commit to RHEL 9 lineage (Rocky 9,
  AlmaLinux 9, CentOS Stream 9, RHEL 9) plus Fedora as a development
  target. They are not tested on Debian/Ubuntu and will refuse to run
  there.

## License

This project is distributed under the [MIT License](LICENSE). The MIT
license does **not** imply that running the lab on a production system
is safe, supported, or warranted. Read the LICENSE file in full.
