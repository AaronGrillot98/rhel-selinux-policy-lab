#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Compile, package, and install the demo_httpd_custom SELinux
#           policy module from raw .te + .fc sources using checkmodule +
#           semodule_package + semodule. Optionally applies the bundled
#           file contexts to /srv/demo-web.
# Safety  : Installs a custom SELinux module into the running policy.
#           Cleanly removable: sudo semodule -r demo_httpd_custom
# Run as  : root.
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
MODULE="demo_httpd_custom"
HERE="$(cd "$(dirname "$0")" && pwd)"

on_exit() {
    local rc=$?
    if (( rc != 0 )); then
        printf '\n[%s] failed with exit code %d.\n' "${SCRIPT_NAME}" "${rc}" >&2
    fi
    # Always remove the .mod intermediate, success or failure.
    if [[ -f "${HERE}/${MODULE}.mod" ]]; then
        rm -f "${HERE}/${MODULE}.mod"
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
            warn "Fedora detected -- policy may differ from RHEL 9."
            ;;
        *)
            die "unsupported distribution (ID=${id:-unknown})."
            ;;
    esac
}

ensure_tools() {
    for t in checkmodule semodule_package semodule restorecon; do
        if ! command -v "${t}" >/dev/null 2>&1; then
            die "${t} not found. Install policycoreutils and policycoreutils-python-utils."
        fi
    done
}

build() {
    cd "${HERE}"
    log "Compiling ${MODULE}.te ..."
    checkmodule -M -m -o "${MODULE}.mod" "${MODULE}.te"

    log "Packaging ${MODULE}.pp (bundling ${MODULE}.fc) ..."
    semodule_package -o "${MODULE}.pp" -m "${MODULE}.mod" -f "${MODULE}.fc"

    log "Installing module into the running policy ..."
    semodule -i "${MODULE}.pp"

    log "Module list (filtered):"
    semodule -l | grep -F "${MODULE}" || true
}

apply_labels() {
    if [[ -d /srv/demo-web ]]; then
        log "Applying bundled file contexts to /srv/demo-web ..."
        restorecon -Rv /srv/demo-web
        log "Current labels:"
        ls -Z /srv/demo-web
    else
        warn "/srv/demo-web does not exist -- skipping restorecon."
        warn "Run scripts/bash/02_create_demo_web_content.sh first to populate it."
    fi
}

main() {
    require_root
    require_rhel_lineage
    ensure_tools
    log "=== building and installing ${MODULE} ==="
    build
    apply_labels
    log "=== done ==="
    log "Remove later with: sudo semodule -r ${MODULE}"
}

main "$@"
