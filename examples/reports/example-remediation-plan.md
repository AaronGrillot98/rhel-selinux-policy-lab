# Example Remediation Plan — `/srv/demo-web` SELinux Denial

> Hand-authored companion to [`example-denial-report.md`](example-denial-report.md).
> The CLI report describes one denial; this plan walks an operator through
> diagnosis, fix, verification, and rollback.

## Incident summary

- **System:** `lab-host` (Rocky Linux 9.4, SELinux enforcing)
- **Service:** `httpd.service`
- **Symptom:** `403 Forbidden` when browsing http://lab-host/index.html
- **Underlying error:** `httpd_t` (Apache) is denied `read` on
  `/srv/demo-web/index.html`. The file is labeled `default_t` instead of
  `httpd_sys_content_t`.

## Triage timeline

1. **00:00** — Smoke test fails: `curl -I http://lab-host/` returns `403`.
2. **00:02** — `ls -l /srv/demo-web/index.html` shows mode `0644`, owner
   `root:root`. DAC permissions are not the issue.
3. **00:03** — `sudo getenforce` returns `Enforcing`. SELinux is in scope.
4. **00:04** — `sudo ausearch -m AVC -ts recent` shows a denial whose
   `tcontext` is `unconfined_u:object_r:default_t:s0`.
5. **00:05** — `sudo audit2why < /var/log/audit/audit.log` confirms the
   file context is wrong for `httpd_t`.
6. **00:06** — Decision: declare a persistent file-context rule, not a
   temporary `chcon`, because the content is meant to live there.

## Fix

```bash
# 1. Declare the persistent rule.
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/demo-web(/.*)?"

# 2. Apply it to existing files.
sudo restorecon -Rv /srv/demo-web

# 3. Verify the label.
ls -Z /srv/demo-web/index.html
# expect: unconfined_u:object_r:httpd_sys_content_t:s0
```

## Verification

- `curl -I http://lab-host/` returns `200 OK`.
- `sudo ausearch -m AVC -ts recent` shows no new denials for `httpd_t`.
- `sudo semanage fcontext -l | grep demo-web` shows the rule is registered
  (so a future relabel won't undo it).

## Rollback

If the change has to be backed out (it shouldn't — but for completeness):

```bash
sudo semanage fcontext -d "/srv/demo-web(/.*)?"
sudo restorecon -Rv /srv/demo-web
```

## What was deliberately *not* done

- **No `setenforce 0`.** Disabling enforcement would hide the next denial
  rather than fix this one.
- **No `chcon`.** The label would revert on the next full relabel
  (`touch /.autorelabel && reboot` or `restorecon -RF /`).
- **No custom policy module.** The default policy already permits
  `httpd_t` to read `httpd_sys_content_t` — we only need correct labels.
- **No `chmod 777`.** File modes are not SELinux labels; this is the most
  common bad fix on the internet, and it does not address the denial.

## Lessons

- SELinux denials in `/srv` are almost always wrong-label, because `/srv`
  files inherit `default_t` unless declared otherwise.
- Always look at `tcontext` first; the type is what tells you whether the
  fix is a label, a boolean, a port, or a custom module.
- `audit2why` is the fastest path from a denial to a recommended fix; use
  it before reaching for `audit2allow -M`.
