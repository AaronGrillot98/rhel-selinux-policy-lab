# `selinux-policy/` — a minimal custom SELinux policy module

This directory contains a tiny example of what a hand-rolled SELinux policy
module looks like. It is **educational**: the lab's primary teaching is
that custom policy should be your *last* tool, not your first.

| File | Role |
|---|---|
| [`demo_httpd_custom.te`](demo_httpd_custom.te) | Type enforcement — declares a new type and the allow rules that reference it. This is the only file `checkmodule` actually compiles. |
| [`demo_httpd_custom.fc`](demo_httpd_custom.fc) | File contexts — bundled into the `.pp` via `semodule_package -f` so installing the module also registers the path → type mapping. |
| [`demo_httpd_custom.if`](demo_httpd_custom.if) | Interfaces — documentation-only. Reference-policy macros (`gen_require`, `interface`) are NOT processed by the raw `checkmodule` flow used here. The file lives here to show what an interface would look like. |
| [`build_policy_module.sh`](build_policy_module.sh) | Build script: `checkmodule` → `semodule_package` → `semodule -i` → `restorecon`. |

## What the module does

It creates a brand-new file type — `demo_web_content_t` — for the lab's
demo content under `/srv/demo-web`, and grants the Apache domain
(`httpd_t`) **exactly** the read-side permissions it needs:

```
allow httpd_t demo_web_content_t:dir  { read search getattr open ioctl };
allow httpd_t demo_web_content_t:file { read open getattr ioctl lock };
```

No write. No relabel. No execute. No other domain has any rule mentioning
the new type, so by default only `httpd_t` can touch labels of this type
at all. That is least privilege in concrete terms.

## Why not just relabel?

For the lab's denial, **you should just relabel** — using the existing
`httpd_sys_content_t` type and `semanage fcontext`. That fix is one line
and survives policy reloads:

```bash
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/demo-web(/.*)?"
sudo restorecon -Rv /srv/demo-web
```

The module exists so the lab can show a realistic custom-policy workflow,
not because the relabeling alternative is wrong. **The relabeling
alternative is the right answer for this denial.** If you're following
the lab walkthrough end-to-end, run that fix first; come here only if
you want to see how the other path works.

## When you *should* reach for a custom module

- The type you need genuinely does not exist in the shipped policy.
- The access pattern is unusual enough that no boolean controls it.
- The application is your own, and bundling its policy alongside its
  RPM makes ownership clearer.

If none of these apply, prefer in order:

1. **File context fix** (`semanage fcontext` + `restorecon`).
2. **Boolean** (`getsebool` + `setsebool -P`).
3. **Port label** (`semanage port`).
4. **Custom module** — only after the above are ruled out.

## Build and install

```bash
cd selinux-policy
sudo ./build_policy_module.sh
```

The script:

1. Verifies `checkmodule`, `semodule_package`, `semodule`, and
   `restorecon` are installed.
2. Compiles `demo_httpd_custom.te` → `demo_httpd_custom.mod`.
3. Packages `.mod` + `.fc` → `demo_httpd_custom.pp`.
4. Loads the package: `semodule -i demo_httpd_custom.pp`.
5. Runs `restorecon -Rv /srv/demo-web` so the bundled file contexts
   actually apply to disk.
6. Removes the `.mod` intermediate.

After the install you should see:

```bash
$ ls -Z /srv/demo-web/index.html
system_u:object_r:demo_web_content_t:s0 /srv/demo-web/index.html

$ sudo semodule -l | grep demo_httpd_custom
demo_httpd_custom
```

## Verify the rules actually fire

```bash
# Was httpd_t allowed to read demo_web_content_t files?
sesearch -A -s httpd_t -t demo_web_content_t

# And serve the page?
curl -I http://localhost/demo/index.html   # expect 200 OK
```

If you re-run the lab's `03_trigger_selinux_denial.sh` after this module
is loaded and the labels are applied, the request succeeds without
needing the `httpd_sys_content_t` rule.

## Remove

```bash
sudo semodule -r demo_httpd_custom
sudo restorecon -Rv /srv/demo-web    # reverts to the policy default label
```

`semodule -r` unloads the module, which also removes the file-context
rules it bundled. The next `restorecon` then relabels `/srv/demo-web`
back to whatever the rest of the policy says it should be.

## A word on `audit2allow`

`audit2allow -M my_local` is the famous one-liner that turns recent
denials into a `.te` file you can `semodule -i`. It is genuinely useful
for *triage* — read its output, learn what rules the system would need.
It is **not** a fix-and-forget tool:

- It often grants more than the denial needs.
- It can label-launder real problems (mislabeled files) into permanent
  rule exceptions.
- A `.te` you didn't read is a backdoor you didn't read.

Always review the generated `.te` before you ship it. If the rules look
broad, the right answer was almost certainly a relabel.

## Build artifacts to ignore

The build script removes `demo_httpd_custom.mod` on exit. The
`.gitignore` at the repo root excludes both `*.mod` and `*.pp` so
shipped packages don't leak into commits.
