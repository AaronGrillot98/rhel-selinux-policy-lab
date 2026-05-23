#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Install the userspace tools the rhel-selinux-policy-lab uses:
#             - policycoreutils, policycoreutils-python-utils  (semanage, restorecon)
#             - setroubleshoot-server                          (sealert)
#             - audit                                          (auditd, ausearch, audit2why, audit2allow)
#             - httpd                                          (the service we deliberately trip up)
#             - setools-console                                (sesearch, seinfo)
# Safety  : Installs packages from your configured repositories only. Does
#           not modify SELinux policy, file contexts, or service configs.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"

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
            log "Detected ${id}. The lab targets this lineage directly."
            ;;
        fedora)
            warn "Fedora detected. dnf5 may be the default; the 'dnf' shim is fine."
            warn "Policy versions are newer than RHEL 9 — labels may differ slightly."
            ;;
        *)
            die "unsupported distribution (ID=${id:-unknown})."
            ;;
    esac
}

install_packages() {
    local pkgs=(
        policycoreutils
        policycoreutils-python-utils
        setroubleshoot-server
        audit
        httpd
        setools-console
    )
    log "Installing: ${pkgs[*]}"
    # dnf works on both dnf4 (RHEL 9) and dnf5 (Fedora 41+); -y is non-interactive.
    dnf install -y "${pkgs[@]}"
}

enable_services() {
    log "Enabling and starting auditd and httpd..."
    systemctl enable --now auditd.service
    systemctl enable --now httpd.service
    log "auditd: $(systemctl is-active auditd.service)"
    log "httpd : $(systemctl is-active httpd.service)"
}

main() {
    require_root
    require_rhel_lineage
    log "=== installing lab tools ==="
    install_packages
    enable_services
    log "=== install complete ==="
    log "Next step: scripts/bash/02_create_demo_web_content.sh"
}

main "$@"
