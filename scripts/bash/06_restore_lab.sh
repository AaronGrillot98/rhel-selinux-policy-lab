#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Roll the lab back to the "broken" state so the denial can be
#           reproduced again. Removes the persistent file-context rule and
#           relabels /srv/demo-web back to whatever generic type the policy
#           would assign without our rule. The demo files and Apache vhost
#           stay in place.
# Safety  : Removes one fcontext rule (the one this lab added). Relabels
#           /srv/demo-web only. No other directory is touched.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
LAB_ROOT="/srv/demo-web"
LAB_PATTERN="/srv/demo-web(/.*)?"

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

remove_fcontext_rule() {
    if ! command -v semanage >/dev/null 2>&1; then
        warn "semanage not found — nothing to remove."
        return 0
    fi
    if semanage fcontext -l 2>/dev/null | grep -Fq "${LAB_PATTERN}"; then
        log "Removing fcontext rule for ${LAB_PATTERN}"
        semanage fcontext -d "${LAB_PATTERN}"
    else
        log "No fcontext rule present for ${LAB_PATTERN} — nothing to remove."
    fi
}

relabel_to_default() {
    if [[ -d "${LAB_ROOT}" ]]; then
        log "Restoring labels under ${LAB_ROOT} to policy defaults..."
        restorecon -Rv "${LAB_ROOT}"
        log "Current labels:"
        ls -Z "${LAB_ROOT}"
    else
        warn "${LAB_ROOT} not present — skipping relabel."
    fi
}

main() {
    require_root
    require_rhel_lineage
    log "=== restoring lab to broken state ==="
    remove_fcontext_rule
    relabel_to_default
    log "=== lab restored ==="
    log "Re-run 03_trigger_selinux_denial.sh to reproduce the denial."
}

main "$@"
