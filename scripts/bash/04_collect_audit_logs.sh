#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Purpose : Collect recent SELinux AVC denials into /tmp/selinux-lab/ so the
#           Python CLI can analyze them. Uses ausearch with a configurable
#           time window (default: last 10 minutes).
# Safety  : Only reads /var/log/audit/audit.log via ausearch. Only writes to
#           /tmp/selinux-lab/ — a lab artifact path.
# Run as  : root (auditd's log is root-readable only).
#
# Usage   : sudo ./04_collect_audit_logs.sh [SINCE]
#           SINCE defaults to "recent" (last 10 minutes per auditd). Other
#           common values: "today", "10:00:00", "boot".
#
# Part of: rhel-selinux-policy-lab

set -euo pipefail
IFS=$'\n\t'

SCRIPT_NAME="$(basename "$0")"
COLLECT_DIR="/tmp/selinux-lab"
OUT_FILE="${COLLECT_DIR}/avc-collected.log"
SINCE="${1:-recent}"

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
        die "this script must be run as root or via sudo (audit.log is root-readable)."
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

ensure_dir() {
    install -d -m 0755 "${COLLECT_DIR}"
}

collect() {
    if ! command -v ausearch >/dev/null 2>&1; then
        die "ausearch not found. Install the 'audit' package (01_install_lab_tools.sh)."
    fi
    log "Collecting AVC denials since '${SINCE}' into ${OUT_FILE}"
    # ausearch exits non-zero when there are no matches; treat that as "empty".
    if ! ausearch -m AVC -ts "${SINCE}" > "${OUT_FILE}" 2>/dev/null; then
        log "No AVC records matched. Writing an empty placeholder."
        : > "${OUT_FILE}"
    fi
    local lines
    lines="$(wc -l < "${OUT_FILE}")"
    log "Wrote ${lines} line(s) to ${OUT_FILE}"
}

print_summary() {
    if [[ ! -s "${OUT_FILE}" ]]; then
        warn "Collected file is empty. Trigger a denial with 03_trigger_selinux_denial.sh and re-run."
        return 0
    fi
    log "Last few lines for sanity:"
    tail -n 20 "${OUT_FILE}"
    log "Analyze with: python3 -m selinux_lab.cli analyze ${OUT_FILE}"
}

main() {
    require_root
    require_rhel_lineage
    log "=== collecting audit logs ==="
    ensure_dir
    collect
    print_summary
    log "=== collection complete ==="
}

main "$@"
