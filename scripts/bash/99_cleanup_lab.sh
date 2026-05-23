#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Remove every artifact this lab created:
#             - /srv/demo-web (the demo content)
#             - /etc/httpd/conf.d/demo-web.conf (the vhost snippet)
#             - the fcontext rule for /srv/demo-web (if present)
#             - /tmp/selinux-lab/ (collected audit logs)
#           Does NOT uninstall packages and does NOT change SELinux mode —
#           the user installed those deliberately and may still want them.
# Safety  : Only removes paths this lab created. Will refuse to touch
#           anything outside the lab's own artifact paths.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
LAB_ROOT="/srv/demo-web"
HTTPD_CONF="/etc/httpd/conf.d/demo-web.conf"
LAB_PATTERN="/srv/demo-web(/.*)?"
COLLECT_DIR="/tmp/selinux-lab"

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

# Refuse to delete anything that isn't clearly one of our artifact paths.
guard_path() {
    local target="$1"
    case "${target}" in
        /srv/demo-web|/srv/demo-web/*|/etc/httpd/conf.d/demo-web.conf|/tmp/selinux-lab|/tmp/selinux-lab/*)
            return 0
            ;;
        *)
            die "refusing to delete ${target} — not a lab artifact."
            ;;
    esac
}

remove_path() {
    local target="$1"
    guard_path "${target}"
    if [[ -e "${target}" ]]; then
        log "Removing ${target}"
        rm -rf -- "${target}"
    else
        log "Already absent: ${target}"
    fi
}

remove_vhost() {
    remove_path "${HTTPD_CONF}"
    if systemctl is-active httpd.service >/dev/null 2>&1; then
        log "Reloading httpd to drop the removed config..."
        systemctl reload httpd.service || true
    fi
}

remove_fcontext_rule() {
    if ! command -v semanage >/dev/null 2>&1; then
        return 0
    fi
    if semanage fcontext -l 2>/dev/null | grep -Fq "${LAB_PATTERN}"; then
        log "Removing fcontext rule for ${LAB_PATTERN}"
        semanage fcontext -d "${LAB_PATTERN}"
    fi
}

main() {
    require_root
    require_rhel_lineage
    log "=== cleaning up rhel-selinux-policy-lab artifacts ==="
    remove_vhost
    remove_path "${LAB_ROOT}"
    remove_path "${COLLECT_DIR}"
    remove_fcontext_rule
    log "=== cleanup complete ==="
    log "Packages installed by 01_install_lab_tools.sh were left in place."
    log "Remove them with: sudo dnf remove setroubleshoot-server setools-console"
}

main "$@"
