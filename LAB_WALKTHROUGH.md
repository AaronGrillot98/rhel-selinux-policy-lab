# Lab Walkthrough

Run the lab end to end. You'll trigger a real SELinux denial, analyze it
with the Python CLI, fix it with the right tool, and verify the fix.

**Time:** ~15 minutes once the VM is ready.
**Prerequisites:** A Rocky Linux 9 / AlmaLinux 9 VM (or RHEL 9 / Fedora KDE)
with internet access, a regular user with `sudo`, and this repository
cloned into that user's home directory. See
[`BEGINNER_SETUP_GUIDE.md`](BEGINNER_SETUP_GUIDE.md) if you don't have
that yet.

> Every command below is idempotent except where noted. You can re-run
> the walkthrough as many times as you want; the `06_restore_lab.sh`
> script returns the lab to its "broken" starting state.

## 0. Confirm SELinux is enforcing

```bash
$ getenforce
Enforcing
```

If you see `Permissive`, run `sudo setenforce 1`. If you see `Disabled`,
this lab cannot run — re-enable SELinux first (a kernel parameter change
+ reboot on RHEL 9+).

## 1. Run the environment check

```bash
cd ~/rhel-selinux-policy-lab
./scripts/bash/00_check_environment.sh
```

Expected (abbreviated):

```
[00_check_environment.sh] Distribution: Rocky Linux 9.4 (Blue Onyx) (ID=rocky)
[00_check_environment.sh] OK: RHEL-lineage detected. The lab is validated for this family.
[00_check_environment.sh] SELinux mode: Enforcing
[00_check_environment.sh] OK: SELinux is enforcing. The lab will exercise real denials.
[00_check_environment.sh] tool present : ausearch
...
[00_check_environment.sh] === environment check complete ===
```

If tools are missing, run script 01 next.

## 2. Install the lab's tools

```bash
sudo ./scripts/bash/01_install_lab_tools.sh
```

Pulls `policycoreutils`, `policycoreutils-python-utils`,
`setroubleshoot-server`, `audit`, `httpd`, `setools-console` and starts
`auditd` and `httpd`.

## 3. Create the deliberately-mislabeled content

```bash
sudo ./scripts/bash/02_create_demo_web_content.sh
```

Writes `/srv/demo-web/index.html`. Notice the label — it is **not**
`httpd_sys_content_t`:

```
[02_create_demo_web_content.sh] Current labels (note: NOT yet correct -- that is the lab):
unconfined_u:object_r:var_t:s0 /srv/demo-web
unconfined_u:object_r:var_t:s0 /srv/demo-web/index.html
```

(Yours may say `default_t` instead of `var_t` depending on policy version.
Either way it is **not** an httpd content type.)

## 4. Trigger the denial

```bash
sudo ./scripts/bash/03_trigger_selinux_denial.sh
```

This writes `/etc/httpd/conf.d/demo-web.conf`, reloads Apache, and curls
the page. Expected output:

```
[03_trigger_selinux_denial.sh] HTTP status: 403
[03_trigger_selinux_denial.sh] Got 403 -- that's the SELinux denial we wanted.
```

A fresh AVC denial is now in `/var/log/audit/audit.log`.

## 5. View the denial with the audit tools

```bash
sudo ausearch -m AVC -ts recent | tail -20
```

You'll see something like:

```
type=AVC msg=audit(2026-05-15 13:42:11.882:603): avc:  denied  { read } for
  pid=2210 comm="httpd" path="/srv/demo-web/index.html"
  scontext=system_u:system_r:httpd_t:s0
  tcontext=unconfined_u:object_r:var_t:s0
  tclass=file permissive=0
```

The `tcontext` type — `var_t` (or `default_t`) — is the smoking gun.
Apache is denied because the file is *labeled* wrong.

Ask `audit2why` for guidance:

```bash
sudo audit2why < /var/log/audit/audit.log
```

It will suggest the same fix the lab's Python CLI is about to recommend.

## 6. Analyze with the Python CLI

```bash
sudo ./scripts/bash/04_collect_audit_logs.sh
python3 -m selinux_lab.cli analyze /tmp/selinux-lab/avc-collected.log
```

You'll get a Markdown report with category, evidence, recommended fix,
and exact commands. If you don't yet have the Python package installed,
run:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

then retry the `analyze` command. You can also run the offline demo
which does not require a real audit log:

```bash
python3 -m selinux_lab.cli mock-demo
```

For automation, request JSON:

```bash
python3 -m selinux_lab.cli analyze /tmp/selinux-lab/avc-collected.log --json
```

## 7. Read and understand the recommendation

The CLI categorizes the denial as `nonstandard_path` and recommends:

```bash
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/demo-web(/.*)?"
sudo restorecon -Rv /srv/demo-web
ls -Z /srv/demo-web
```

It also tells you what *not* to do — never `setenforce 0`, never
`chmod 777`. The full list is in the "What Not To Do" section of the
report.

## 8. Apply the persistent fix

```bash
sudo ./scripts/bash/05_fix_with_file_context.sh
```

Equivalent to running the three commands above by hand. The script also
verifies with a fresh `curl` — expect `HTTP status: 200`.

## 9. Confirm

```bash
$ ls -Z /srv/demo-web/index.html
system_u:object_r:httpd_sys_content_t:s0 /srv/demo-web/index.html

$ curl -I http://localhost/demo/index.html
HTTP/1.1 200 OK
...

$ sudo ausearch -m AVC -ts recent | wc -l
0
```

The label is right, the page loads, the audit log is quiet.

## 10. Generate a Markdown report you can keep

```bash
sudo ausearch -m AVC -ts "today" > /tmp/selinux-lab/today-avc.log
python3 -m selinux_lab.cli analyze /tmp/selinux-lab/today-avc.log \
    --save examples/reports/my-walkthrough-report.md
```

The local report is gitignored (`examples/reports/my-*.md`) so it won't
end up in commits if you share the repo.

## 11. (Optional) Re-run the lab from the broken state

```bash
sudo ./scripts/bash/06_restore_lab.sh
```

Removes the fcontext rule and relabels `/srv/demo-web` back to whatever
the default policy says, leaving the demo content and Apache vhost in
place so you can immediately go back to step 4.

## 12. (Optional) Try the custom-policy module path

The "correct" answer for this denial is the relabel you did in step 8.
For completeness, the lab also shows what a custom module looks like:

```bash
cd selinux-policy
sudo ./build_policy_module.sh
```

This creates a new type `demo_web_content_t`, labels `/srv/demo-web`
with it, and grants `httpd_t` exactly the read permissions it needs.
Read [`selinux-policy/README.md`](selinux-policy/README.md) before
running this — it explains why custom policy is a last resort.

Remove with `sudo semodule -r demo_httpd_custom` when done.

## 13. Clean up

```bash
sudo ./scripts/bash/99_cleanup_lab.sh
```

Removes `/srv/demo-web`, `/etc/httpd/conf.d/demo-web.conf`, the lab's
fcontext rule, and `/tmp/selinux-lab/`. Does **not** uninstall the
packages — those might be useful for other work. Remove them manually
with `sudo dnf remove setroubleshoot-server setools-console` if you
want a clean slate.

## What you've just demonstrated

1. You can read an AVC denial and identify the broken field.
2. You can choose `semanage fcontext` over `chcon` or `chmod 777`.
3. You can write a Python CLI that parses real audit logs.
4. You can write Bash automation that's idempotent, root-aware, and
   shellcheck-clean.
5. You can articulate *why* SELinux blocked the access — and why the
   common bad fixes are bad.

That's a meaningful slice of a Linux security engineer's daily work.
