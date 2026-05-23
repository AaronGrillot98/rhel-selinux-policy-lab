# SELinux Concepts

A field guide to the SELinux ideas the lab assumes you've met. Written for
someone who knows Linux at the `ls -l` / `systemctl` level and wants to
understand *why* SELinux denies them things — not just how to make the
denials go away.

## 1. What SELinux actually is

SELinux is a **mandatory access control (MAC)** layer that sits *above* the
classic UNIX `rwx` permissions you already know. The kernel consults both
before allowing any operation:

```
operation -> DAC check (owner/group/mode) -> MAC check (SELinux) -> allowed?
```

If **either** says "no", the operation is denied. SELinux is not a
replacement for file modes; it's a second wall behind them.

## 2. DAC vs MAC

| Property | DAC (`rwx`) | MAC (SELinux) |
|---|---|---|
| Who sets the policy? | The file's owner | The system administrator (via the policy package) |
| Can the owner relax it? | Yes (`chmod 777`) | No — only root with policy tools |
| What does it protect against? | The wrong user accessing the wrong file | The wrong *process* accessing the wrong file, even when both are root |

That last row is the critical one. `chmod 777` is the wrong tool for an
SELinux problem because file modes do not change SELinux labels — and a
denial in `/var/log/audit/audit.log` is a *label* problem, not a *mode*
problem.

## 3. The three modes

| Mode | What it does | When to use |
|---|---|---|
| `Enforcing` | Logs **and blocks** violations. | Production. Always. |
| `Permissive` | Logs only — does not block. | Short-term debugging while you watch the logs. |
| `Disabled` | SELinux off, no logging. | Almost never. On RHEL 9+ requires a kernel boot parameter. |

`getenforce` returns the current mode. `sudo setenforce 0` toggles to
permissive *until reboot*. The lab teaches you to fix denials in
enforcing mode, not to escape into permissive.

## 4. AVC denials — the actual error message

When SELinux blocks something, it writes an **AVC (Access Vector Cache)**
record to `/var/log/audit/audit.log`:

```
type=AVC msg=audit(...): avc: denied { read } for
  pid=2104 comm="httpd" name="index.html"
  scontext=system_u:system_r:httpd_t:s0
  tcontext=unconfined_u:object_r:user_home_t:s0
  tclass=file permissive=0
```

The fields you'll use most:

- **`scontext`** — the source: the *process's* SELinux context.
- **`tcontext`** — the target: the *file's* SELinux context.
- **`{ read }`** — the permission that was denied.
- **`tclass`** — what kind of object (`file`, `dir`, `tcp_socket`, …).

That single record contains everything you need to classify the fix.
The Python CLI in this lab parses these exact fields.

## 5. Labels — user, role, type, level

Every SELinux context is four parts:

```
system_u:system_r:httpd_t:s0
^        ^        ^       ^
user     role     type    level (MCS / MLS)
```

- **user** — SELinux user (not the Linux user). System processes are
  usually `system_u`, interactive users are `unconfined_u`.
- **role** — used mostly for user roles (`user_r`, `staff_r`). For
  troubleshooting service denials, role rarely matters.
- **type** — the one that does almost all the work. Processes run as
  a type (`httpd_t`); files carry a type (`httpd_sys_content_t`).
- **level** — multi-category/multi-level security (MCS / MLS). `s0`
  means "no extra category." Used heavily by sVirt and container
  isolation; rarely relevant to typical service denials.

If you remember only one thing: **the type is the answer**.

## 6. Type enforcement — the rule that matters

The shipped policy says, in effect:

> A process with type `X` may perform action `P` on an object of type `Y`,
> if and only if there's an `allow X Y:class P` rule somewhere in the
> loaded policy.

Apache runs as `httpd_t`. The policy has rules like:

```
allow httpd_t httpd_sys_content_t:file { read open getattr ... };
```

It does *not* have:

```
allow httpd_t user_home_t:file read;
```

So when an HTML file in `/home/labuser/public_html/` carries the
`user_home_t` label, `httpd_t` is denied — even if the file is `chmod
0644` and owned by `apache`. The fix is the *label*, not the mode.

### A few types you'll see in this lab

| Type | Meaning |
|---|---|
| `httpd_t` | Apache's process domain |
| `httpd_sys_content_t` | Files Apache may serve |
| `httpd_sys_rw_content_t` | Files Apache may read AND write |
| `httpd_log_t` | Apache's log files |
| `user_home_t` | Files inside a user's home directory |
| `user_home_dir_t` | The home directory itself |
| `default_t` | "Nothing in particular claimed this path" — common under `/srv` |
| `var_t` | Generic content under `/var` |
| `unreserved_port_t` | A TCP/UDP port no service has claimed |

## 7. Why a 0644 file can still be unreadable

Standard sequence of events:

1. You drop `index.html` into `/srv/demo-web/`.
2. `/srv` is not declared as web content in the default policy, so the
   new file inherits `default_t`.
3. Apache (running as `httpd_t`) tries to open the file.
4. Linux DAC: `0644`, owned by root, world-readable. ✅
5. SELinux MAC: no rule says `httpd_t` may read `default_t` files. ❌
6. Apache returns 403; an AVC record lands in the audit log.

The page is forbidden not because the file is private but because the
file isn't *labeled* like web content.

## 8. Fixing the label: `chcon` vs `semanage fcontext`

Two tools both relabel files. They behave differently:

| | `chcon` | `semanage fcontext` + `restorecon` |
|---|---|---|
| **Effect** | Changes the label on disk right now | Adds a rule to the policy database |
| **Survives a relabel?** (`restorecon -RF /` or `touch /.autorelabel + reboot`) | ❌ | ✅ |
| **Use for** | Quick experiments | The actual fix |

The right sequence for the lab's denial:

```bash
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/demo-web(/.*)?"
sudo restorecon -Rv /srv/demo-web
ls -Z /srv/demo-web/index.html
```

That registers a rule and then applies it. If anyone ever runs a full
relabel later, the rule is still in the database and the label sticks.

## 9. Ports — `semanage port`

SELinux labels TCP/UDP ports too. The default policy says httpd may bind
to ports labeled `http_port_t` (`80`, `443`, `8008`, `8443`, etc.).
Trying to bind elsewhere produces:

```
avc: denied { name_bind } for ... scontext=...:httpd_t:s0
                                  tcontext=...:unreserved_port_t:s0
                                  tclass=tcp_socket
```

Fix:

```bash
sudo semanage port -l | grep http      # see what's already labeled
sudo semanage port -a -t http_port_t -p tcp 8888
sudo systemctl restart httpd
```

## 10. Booleans — the policy's built-in switches

A **boolean** is a named on/off knob the policy ships with. Examples:

- `httpd_can_network_connect` — allow Apache to make outbound TCP.
- `httpd_read_user_content` — allow Apache to read files under user homes.
- `httpd_enable_homedirs` — allow Apache to serve `~user/` URLs.

List them:

```bash
sudo getsebool -a | grep httpd
```

Toggle one persistently:

```bash
sudo setsebool -P httpd_can_network_connect on
```

`-P` writes the change to disk so it survives a reboot. **Only enable
booleans you understand** — each one expands the surface the policy
permits.

## 11. Custom policy modules — the last resort

When no relabel, no boolean, and no port fix applies, you can write your
own `.te` file declaring exactly the access you need. The example in
[`selinux-policy/`](selinux-policy/README.md) demonstrates the pattern:

```te
module demo_httpd_custom 1.0.0;

require {
    type httpd_t;
    attribute file_type;
    class file { read open getattr ioctl lock };
}

type demo_web_content_t;
typeattribute demo_web_content_t file_type;

allow httpd_t demo_web_content_t:file { read open getattr ioctl lock };
```

Build and load with `checkmodule` + `semodule_package` + `semodule -i`.

**Do not let `audit2allow -M` install rules for you without reading
them.** It's good for *learning what a denial requires*; it is not a
fix-and-forget tool.

## 12. The hidden third class: `dontaudit` rules

SELinux suppresses some "noisy but harmless" denials with `dontaudit`
rules — they happen, but they aren't logged. If you think a denial is
happening but you don't see it in the audit log, temporarily disable
`dontaudit`:

```bash
sudo semodule -DB   # disable dontaudit, rebuild policy
# reproduce the issue
sudo semodule -B    # re-enable dontaudit
```

Never leave `dontaudit` disabled in normal operation — your audit log
will grow enormous.

## 13. Bad fixes vs good fixes

| What people do | Why it's wrong |
|---|---|
| `setenforce 0` and leave it | Hides every future denial too |
| `SELINUX=disabled` in `/etc/selinux/config` | Same, but worse — survives reboot |
| `chmod 777` on the file | Doesn't touch labels at all |
| `chcon` then forget | Reverts on the next relabel |
| `audit2allow -M everything` | Often grants 10x more than the denial needs |
| Permanent permissive | Means "I don't actually want SELinux." Be honest with yourself and reach for the right answer. |

| What you should do | Why it's right |
|---|---|
| `semanage fcontext` + `restorecon` | Persistent, scoped to a path |
| `setsebool -P` for a documented boolean | Policy-supported, reversible |
| `semanage port` for a service port | Persistent, named, auditable |
| A reviewed custom module | When the alternatives genuinely don't apply |

## 14. Developing on Fedora, targeting RHEL

This lab is **developed on Fedora KDE Plasma** (the upstream of RHEL)
and **validated against Rocky Linux 9** before any release tag. That
mirrors Red Hat's own workflow — features land in Fedora first and
stabilize into RHEL.

Things to keep in mind:

- Fedora ships a **newer `selinux-policy`** than RHEL 9. Some types and
  booleans differ slightly. A boolean named `httpd_read_user_content` on
  RHEL 9 may have been folded into something else on Fedora 42.
- Fedora 41+ uses **`dnf5`** by default. The `dnf` command still works
  via a compatibility shim. RHEL 9 uses classic `dnf4`. The lab scripts
  call `dnf` to work on both.
- Package names for the tools this lab uses are identical:
  `policycoreutils`, `policycoreutils-python-utils`,
  `setroubleshoot-server`, `audit`, `httpd`, `setools-console`.
- Where the two diverge, the scripts in this lab prefer the
  RHEL-compatible command and note the Fedora variant in a comment.

If your end goal is to demonstrate competence with the RHEL family in a
job context, develop on Fedora for the modern tooling and validate on
Rocky 9 (or AlmaLinux 9) for the targeted compatibility. That's the
pattern Red Hat itself uses.

## 15. Where to look next

- [`LAB_WALKTHROUGH.md`](LAB_WALKTHROUGH.md) — run the lab end to end.
- [`selinux-policy/README.md`](selinux-policy/README.md) — the custom-module example.
- [`SCREENSHOTS_GUIDE.md`](SCREENSHOTS_GUIDE.md) — what to capture for a portfolio.
- Red Hat's official [SELinux User's and Administrator's Guide](https://access.redhat.com/documentation/en-us/red_hat_enterprise_linux/9/html/using_selinux/index)
  — the authoritative reference. This lab does not replace it.
