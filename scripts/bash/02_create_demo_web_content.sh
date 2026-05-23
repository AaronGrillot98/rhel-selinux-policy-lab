#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Create the lab's demo web content under /srv/demo-web.
#           Deliberately does NOT relabel the directory — that is the point
#           of the lab. The files will inherit whichever generic type the
#           policy assigns to /srv (typically var_t or default_t), and
#           Apache will be denied read access when it tries to serve them.
# Safety  : Only writes to /srv/demo-web. Idempotent — re-running it
#           overwrites the demo files but does not touch anything else.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
LAB_ROOT="/srv/demo-web"

on_exit() {
    local rc=$?
    if (( rc != 0 )); then
        printf '\n[%s] failed with exit code %d.\n' "${SCRIPT_NAME}" "${rc}" >&2
    fi
}
trap on_exit EXIT

log()  { printf '[%s] %s\n' "${SCRIPT_NAME}" "$*"; }
warn() { printf '[%s] WARN: %s\n' "${SCRIPT_NAME}" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "${SCRIPT_NAME}" "$*" >&2; exit 1; }

require_root() {
    if (( EUID != 0 )); then
        die "this script must be run as root or via sudo."
    fi
}

distro_id() {
    awk -F= '$1=="ID"{gsub(/"/, "", $2); print $2}' /etc/os-release 2>/dev/null
}

require_rhel_lineage() {
    if [[ ! -r /etc/os-release ]]; then
        die "cannot read /etc/os-release"
    fi
    local id
    id="$(distro_id)"
    case "${id}" in
        rhel|rocky|almalinux|centos)
            ;;
        fedora)
            warn "Fedora detected — policy may differ from RHEL 9."
            ;;
        *)
            die "unsupported distribution (ID=${id:-unknown})."
            ;;
    esac
}

create_content() {
    log "Creating ${LAB_ROOT}/ ..."
    mkdir -p "${LAB_ROOT}"
    cat >"${LAB_ROOT}/index.html" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>rhel-selinux-policy-lab demo</title></head>
<body>
  <h1>Demo content served from /srv/demo-web</h1>
  <p>If you can read this in a browser, Apache successfully read this file.</p>
  <p>If you got a 403 instead, that's the SELinux denial the lab is teaching you to fix.</p>
</body>
</html>
HTML
    chmod 0644 "${LAB_ROOT}/index.html"
    chmod 0755 "${LAB_ROOT}"

    log "Wrote ${LAB_ROOT}/index.html"
    log "Current labels (note: NOT yet correct — that is the lab):"
    ls -Zd "${LAB_ROOT}" "${LAB_ROOT}/index.html"
}

main() {
    require_root
    require_rhel_lineage
    log "=== creating demo web content (deliberately mislabeled) ==="
    create_content
    log "=== content created ==="
    log "Next step: scripts/bash/03_trigger_selinux_denial.sh"
}

main "$@"
