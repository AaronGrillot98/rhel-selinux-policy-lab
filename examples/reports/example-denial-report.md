# SELinux Denial Analysis Report

## Summary

The file is labeled `default_t` instead of `httpd_sys_content_t`, which is the label the service expects to read.

## Likely Cause

Content under `/srv/demo-web` lives in a non-standard location and inherited the generic label `default_t`. SELinux blocks the service domain from reading content that is not labeled for it.

## Evidence

- Source domain: `httpd_t`
- Target type: `default_t`
- Denied permission(s): `read`
- Process: `httpd`
- Path: `/srv/demo-web/index.html`
- Object class: `file`

## Classifier

- Category: `nonstandard_path`
- Confidence: `0.85`
- Rationale: Service domain 'httpd_t' accessed '/srv/demo-web/index.html', a non-standard location whose files inherited the generic label 'default_t'. A persistent file-context rule is the right fix.

## Recommended Fix

Declare a persistent file-context rule with `semanage fcontext`, then apply it with `restorecon`. This survives policy reloads and full filesystem relabels.

## Suggested Commands

```bash
sudo semanage fcontext -a -t httpd_sys_content_t "/srv/demo-web(/.*)?"
sudo restorecon -Rv /srv/demo-web
ls -Z /srv/demo-web
```

## What Not To Do

- Do not permanently disable SELinux to fix this issue.
- Do not run `setenforce 0` outside a controlled lab.
- Do not use `chmod 777` to work around SELinux — file modes are not labels.
- Do not rely on `chcon` for the final fix — it does not survive a relabel.
