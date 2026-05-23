#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Wire Apache up to serve /srv/demo-web and make a request that
#           SELinux will deny because the content is mislabeled.
#           Writes /etc/httpd/conf.d/demo-web.conf (a lab artifact — script
#           99_cleanup_lab.sh removes it). Then reloads httpd and curls the
#           page to trigger the AVC denial that the rest of the lab analyzes.
# Safety  : Touches /etc/httpd/conf.d/demo-web.conf and reloads httpd. The
#           file is removed by 99_cleanup_lab.sh. No other system file is
#           modified.
# Run as  : root (or via sudo).
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
HTTPD_CONF="/etc/httpd/conf.d/demo-web.conf"
LAB_ROOT="/srv/demo-web"
TARGET_URL="http://localhost/demo/index.html"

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

precondition_checks() {
    if [[ ! -d "${LAB_ROOT}" ]]; then
        die "${LAB_ROOT} does not exist. Run 02_create_demo_web_content.sh first."
    fi
    if ! command -v httpd >/dev/null 2>&1 && ! systemctl list-unit-files httpd.service >/dev/null 2>&1; then
        die "httpd is not installed. Run 01_install_lab_tools.sh first."
    fi
    if ! command -v curl >/dev/null 2>&1; then
        die "curl is required to trigger the denial."
    fi
}

write_vhost() {
    log "Writing ${HTTPD_CONF} ..."
    cat >"${HTTPD_CONF}" <<APACHE
# rhel-selinux-policy-lab — demo virtual-host snippet.
# Removed by 99_cleanup_lab.sh.

Alias /demo "/srv/demo-web"

<Directory "/srv/demo-web">
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
APACHE
    chmod 0644 "${HTTPD_CONF}"
}

reload_httpd() {
    log "Reloading httpd..."
    systemctl reload httpd.service || systemctl restart httpd.service
    log "httpd: $(systemctl is-active httpd.service)"
}

trigger_request() {
    log "Making a request that should be denied: ${TARGET_URL}"
    # We expect a 403 here, so don't fail the script on a non-2xx response.
    local status
    status="$(curl -sS -o /dev/null -w '%{http_code}' "${TARGET_URL}" || true)"
    log "HTTP status: ${status}"
    if [[ "${status}" == "200" ]]; then
        warn "Got 200 — the labels may already be correct. Run 06_restore_lab.sh first to reset."
    elif [[ "${status}" == "403" ]]; then
        log "Got 403 — that's the SELinux denial we wanted."
    else
        warn "Unexpected status ${status}. Apache may not be reading /srv/demo-web at all."
    fi
}

main() {
    require_root
    require_rhel_lineage
    log "=== triggering controlled SELinux denial ==="
    precondition_checks
    write_vhost
    reload_httpd
    trigger_request
    log "=== denial triggered ==="
    log "Next step: scripts/bash/04_collect_audit_logs.sh"
}

main "$@"
